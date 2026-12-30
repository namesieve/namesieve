//! DNSSEC signatures of the local domain.
//!
//! The signatures are made when a client asks, so that lease names and wildcards work. A name or a
//! type that does not exist has a compact proof (RFC 9824): one NSEC record at the asked name.

use crate::handler::BLOCK_TTL;
use crate::log;
use crate::rate;
use hickory_server::proto::dnssec::crypto::EcdsaSigningKey;
use hickory_server::proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, RRSIG};
use hickory_server::proto::dnssec::{Algorithm, DigestType, DnssecSigner, SigningKey};
use hickory_server::proto::rr::rdata::{NS, SOA};
use hickory_server::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use namesieve_core::config::Config;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject;
use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use time::OffsetDateTime;

const ALGORITHM: Algorithm = Algorithm::ECDSAP384SHA384;
/// Life of a signature.
const VALID: Duration = Duration::from_secs(25 * 3600);
/// Time that a signature stays in use.
const KEEP: Duration = Duration::from_secs(3600);
/// Most signatures that stay in memory.
const MOST_KEPT: usize = 1024;
/// New signatures for UDP queries in one second. They use less than 10% of a CPU core.
const RATE: u32 = 200;
/// The signatures of this time can be made at once.
const BURST: Duration = Duration::from_secs(1);
/// TTL of the key.
const KEY_TTL: u32 = 3600;
/// The type in a proof that says that the name does not exist.
const NXNAME: RecordType = RecordType::Unknown(128);

/// The local domain and its key.
pub struct Zone {
    apex: Name,
    dnskey: DNSKEY,
    signer: DnssecSigner,
    kept: Mutex<HashMap<(Name, RecordType), Kept>>,
    start: Instant,
    /// The part of the budget for new signatures that is used. See `rate::pay`.
    paid: Mutex<Duration>,
}

/// A signature and the records that it is for.
struct Kept {
    records: Vec<Record>,
    signature: RData,
    /// The validity uses the same clock, so a clock that changes also ends the use.
    made: SystemTime,
}

/// The zone of a config, or `None` without `dns.zone_key`.
pub fn load(config: &Config, config_path: &Path) -> Result<Option<Zone>, String> {
    let (Some(file), Some(domain)) = (config.zone_key(), config.local_domain()) else { return Ok(None) };
    let full = config_path.parent().unwrap_or(Path::new("")).join(file);
    Zone::read(&full, domain).map(Some)
}

/// Make the key if the file does not exist. Return the trust anchor.
pub fn key_command(file: &Path, domain: &str) -> Result<String, String> {
    let failed = |e: &dyn std::fmt::Display| format!("error: {}: {e}", file.display());
    if !file.exists() {
        let key = EcdsaSigningKey::generate_pkcs8(ALGORITHM).map_err(|e| failed(&e))?;
        let text = data_encoding::BASE64.encode(key.secret_pkcs8_der());
        let lines: Vec<&str> =
            text.as_bytes().chunks(64).filter_map(|line| std::str::from_utf8(line).ok()).collect();
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"));
        // Only the owner can read the key.
        let mut options = std::fs::OpenOptions::new();
        let mut created =
            options.write(true).create_new(true).mode(0o600).open(file).map_err(|e| failed(&e))?;
        if let Err(error) = created.write_all(pem.as_bytes()) {
            // A part of a key must not stay: the next run would keep it.
            let _removed = std::fs::remove_file(file);
            return Err(failed(&error));
        }
    }
    let zone = Zone::read(file, domain)?;
    let tag = zone.dnskey.calculate_key_tag().map_err(|e| failed(&e))?;
    let digest = zone.dnskey.to_digest(&zone.apex, DigestType::SHA384).map_err(|e| failed(&e))?;
    let apex = &zone.apex;
    Ok(format!(
        "{apex} {KEY_TTL} IN DNSKEY {}\n{apex} {KEY_TTL} IN DS {tag} {} 4 {}\n",
        zone.dnskey,
        u8::from(ALGORITHM),
        data_encoding::HEXLOWER.encode(digest.as_ref()),
    ))
}

impl Zone {
    fn read(file: &Path, domain: &str) -> Result<Zone, String> {
        let failed = |e: &dyn std::fmt::Display| format!("error: {}: {e}", file.display());
        let apex = Name::from_ascii(format!("{domain}.")).map_err(|e| failed(&e))?;
        let der = PrivatePkcs8KeyDer::from_pem_file(file).map_err(|e| failed(&e))?;
        let key = EcdsaSigningKey::from_pkcs8(&der, ALGORITHM).map_err(|e| failed(&e))?;
        let public = key.to_public_key().map_err(|e| failed(&e))?;
        let dnskey = DNSKEY::new(true, true, false, public);
        let signer = DnssecSigner::new(dnskey.clone(), Box::new(key), apex.clone(), VALID);
        Ok(Zone {
            apex,
            dnskey,
            signer,
            kept: Mutex::default(),
            start: Instant::now(),
            paid: Mutex::default(),
        })
    }

    pub fn apex(&self) -> &Name {
        &self.apex
    }

    /// If the name is in the zone.
    pub fn owns(&self, name: &Name) -> bool {
        self.apex.zone_of(name)
    }

    /// The record of the apex with a type, if the zone has one.
    pub fn apex_record(&self, kind: RecordType) -> Option<Record> {
        let (ttl, data) = match kind {
            RecordType::SOA => (BLOCK_TTL, RData::SOA(self.soa())),
            RecordType::NS => (0, RData::NS(NS(self.child("ns")))),
            RecordType::DNSKEY => (KEY_TTL, RData::DNSSEC(DNSSECRData::DNSKEY(self.dnskey.clone()))),
            _ => return None,
        };
        Some(Record::from_rdata(self.apex.clone(), ttl, data))
    }

    fn soa(&self) -> SOA {
        SOA::new(self.child("ns"), self.child("hostmaster"), 1, 3600, 600, 86_400, BLOCK_TTL)
    }

    fn child(&self, label: &str) -> Name {
        // A zone name that is too long for one more label uses itself.
        self.apex.prepend_label(label).unwrap_or_else(|_| self.apex.clone())
    }

    /// The proof that `owner` has only the types of `kinds`. Without `exists`, it has no records.
    pub fn denial(&self, owner: &Name, kinds: Vec<RecordType>, exists: bool) -> Option<Record> {
        // The next name in the order of the zone, so that the proof covers no other name.
        // The case of this name is part of the signature (RFC 6840, 5.1), and the comparison of
        // kept records ignores it.
        let next = owner.to_lowercase().prepend_label([0_u8].as_slice()).ok()?;
        let missing = (!exists).then_some(NXNAME);
        let all = kinds.into_iter().chain([RecordType::RRSIG, RecordType::NSEC]).chain(missing);
        let data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, all)));
        Some(Record::from_rdata(owner.clone(), 0, data))
    }

    /// The record sets of the zone in a section.
    fn sets(&self, section: &[Record]) -> Vec<Vec<Record>> {
        let mut sets: Vec<Vec<Record>> = Vec::new();
        for record in section.iter().filter(|r| self.owns(&r.name) && r.record_type() != RecordType::RRSIG) {
            let same = |set: &&mut Vec<Record>| {
                set[0].name == record.name && set[0].record_type() == record.record_type()
            };
            match sets.iter_mut().find(same) {
                Some(set) => set.push(record.clone()),
                None => sets.push(vec![record.clone()]),
            }
        }
        sets
    }

    fn lock_kept(&self) -> MutexGuard<'_, HashMap<(Name, RecordType), Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The signature of a set, if it was made before for the same records.
    fn kept(&self, set: &[Record]) -> Option<RData> {
        let kept = self.lock_kept();
        let found = kept.get(&(set[0].name.clone(), set[0].record_type()))?;
        // The TTL is part of the signature, but not of the comparison of two records.
        let same = found.records == set && found.records[0].ttl == set[0].ttl;
        (same && found.made.elapsed().is_ok_and(|age| age < KEEP)).then(|| found.signature.clone())
    }

    fn keep(&self, records: Vec<Record>, signature: RData) {
        // Anyone can ask for random names, so do not keep the proofs for them.
        if let RData::DNSSEC(DNSSECRData::NSEC(proof)) = &records[0].data
            && proof.type_bit_maps().any(|kind| kind == NXNAME)
        {
            return;
        }
        let mut kept = self.lock_kept();
        if kept.len() >= MOST_KEPT {
            kept.clear();
        }
        let key = (records[0].name.clone(), records[0].record_type());
        kept.insert(key, Kept { records, signature, made: SystemTime::now() });
    }

    /// The number of new signatures that a section needs.
    pub fn missing(&self, section: &[Record]) -> u32 {
        self.sets(section).iter().map(|set| u32::from(self.kept(set).is_none())).sum()
    }

    /// Count new signatures for a UDP query. False if they are above the limit.
    ///
    /// The source address can be false, so there is no limit for each client.
    pub fn permits(&self, signatures: u32) -> bool {
        let cost = Duration::from_secs(1) / RATE * signatures;
        let mut paid = self.paid.lock().unwrap_or_else(PoisonError::into_inner);
        rate::pay(&mut paid, cost, BURST, self.start.elapsed())
    }

    /// Add a signature for each record set of the zone.
    pub fn sign(&self, section: &mut Vec<Record>) {
        for set in self.sets(section) {
            let (name, ttl) = (set[0].name.clone(), set[0].ttl);
            let data = match self.kept(&set) {
                Some(data) => data,
                None => match self.new_signature(&set) {
                    Ok(signature) => {
                        let data = RData::DNSSEC(DNSSECRData::RRSIG(signature));
                        self.keep(set, data.clone());
                        data
                    }
                    Err(error) => {
                        log::repeated("sign", format!("warning: cannot sign a local record: {error}"));
                        continue;
                    }
                },
            };
            section.push(Record::from_rdata(name, ttl, data));
        }
    }

    fn new_signature(&self, records: &[Record]) -> Result<RRSIG, impl std::fmt::Display + use<>> {
        let first = &records[0];
        let mut set = RecordSet::new(first.name.clone(), first.record_type(), 0);
        set.set_ttl(first.ttl);
        for record in records {
            set.insert(record.clone(), 0);
        }
        // A client with a slow clock must accept a new signature.
        let inception = OffsetDateTime::now_utc() - time::Duration::HOUR;
        RRSIG::from_rrset(&set, DNSClass::IN, inception, &self.signer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_server::proto::rr::rdata::A;

    fn zone(test: &str) -> Zone {
        let file = std::env::temp_dir().join(format!("namesieve-{test}-{}.key", std::process::id()));
        key_command(&file, "home.example").unwrap();
        let zone = Zone::read(&file, "home.example").unwrap();
        std::fs::remove_file(file).unwrap();
        zone
    }

    fn record(ttl: u32, last: u8) -> Vec<Record> {
        let name = Name::from_ascii("nas.home.example.").unwrap();
        vec![Record::from_rdata(name, ttl, RData::A(A::new(192, 0, 2, last)))]
    }

    #[test]
    fn a_kept_signature_is_for_the_same_data_and_a_limited_time() {
        let zone = zone("time");
        let set = record(60, 1);
        zone.sign(&mut set.clone());
        assert_eq!(zone.missing(&set), 0);
        assert_eq!(zone.missing(&record(61, 1)), 1);
        assert_eq!(zone.missing(&record(60, 2)), 1);
        let now = SystemTime::now();
        // A time after now shows a clock that went back.
        for made in [now - KEEP, now + KEEP] {
            zone.lock_kept().values_mut().for_each(|kept| kept.made = made);
            assert_eq!(zone.missing(&set), 1);
        }
    }

    #[test]
    fn the_number_of_kept_signatures_has_a_limit() {
        let zone = zone("number");
        let signature = RData::A(A::new(192, 0, 2, 1));
        for number in 0..=MOST_KEPT {
            let mut set = record(60, 1);
            set[0].name = Name::from_ascii(format!("n{number}.home.example.")).unwrap();
            zone.keep(set, signature.clone());
        }
        assert_eq!(zone.lock_kept().len(), 1);
    }
}
