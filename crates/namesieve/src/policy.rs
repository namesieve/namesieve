//! The rules and the work limit of the DNSSEC validation.
//!
//! `hickory` checks each signature that a reply has. An attacker can make a reply with many false
//! signatures, and keys with one tag, so that the checks use much CPU (RFC 4035, section 5.3.3).

use crate::log;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, RRSIG};
use hickory_resolver::proto::dnssec::{Algorithm, DigestType, PublicKey as _, Verifier as _};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Most work for one query of a client, in units of `cost`. See "DNSSEC" in the design for the size.
pub const QUERY_WORK: u32 = 500;
/// Most work to prepare one reply for the validation.
pub const REPLY_WORK: u32 = 100;
/// `hickory` tries this number of keys with the tag of a signature.
const KEYS_PER_TAG: usize = 2;

/// The signature work of one query.
#[derive(Debug)]
pub struct Work {
    limit: u32,
    used: AtomicU32,
    started: AtomicBool,
}

impl Work {
    pub fn new(limit: u32) -> Work {
        Work { limit, used: AtomicU32::new(0), started: AtomicBool::new(false) }
    }

    /// Count work. An error if the query has used too much.
    pub fn spend(&self, units: u32) -> Result<(), NetError> {
        const TOO_MUCH: &str = "an answer needs too many signature checks";
        let before = self.used.fetch_add(units, Ordering::Relaxed);
        if before + units <= self.limit {
            return Ok(());
        }
        // `hickory` does not tell the reason of a failure.
        if before <= self.limit {
            log::repeated("dnssec work", format!("warning: {TOO_MUCH}"));
        }
        Err(NetError::Message(TOO_MUCH))
    }

    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    /// The next question is one of the client, or a target of its CNAME records.
    pub fn start_question(&self) {
        self.started.store(false, Ordering::Relaxed);
    }

    /// True one time: for the question of the client, and not for those of the validation.
    pub fn is_first(&self) -> bool {
        !self.started.swap(true, Ordering::Relaxed)
    }
}

/// The time of one signature check, in units of about 0.1 ms. `ring` has no fast code for P-384.
fn cost(key: &DNSKEY) -> u32 {
    match key.algorithm() {
        Algorithm::ECDSAP256SHA256 | Algorithm::ED25519 => 1,
        Algorithm::ECDSAP384SHA384 => 10,
        Algorithm::ED448 => 20,
        // RSA: the owner of the key selects its size and exponent.
        _ if key.public_key().public_bytes().len() > 520 => 10,
        _ => 3,
    }
}

/// The algorithms that RFC 9905 treats as not supported: RSASHA1 and RSASHA1-NSEC3-SHA1.
pub fn is_sha1_algorithm(algorithm: Algorithm) -> bool {
    matches!(u8::from(algorithm), 5 | 7)
}

/// The signature of a record, if it is one.
pub fn signature(record: &Record) -> Option<&RRSIG> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) => Some(signature),
        _ => None,
    }
}

fn dnskey(record: &Record) -> Option<&DNSKEY> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(key)) => Some(key),
        _ => None,
    }
}

/// The DS records of `zone`.
pub fn ds_set<'a>(zone: &Name, records: &'a [Record]) -> Vec<&'a DS> {
    let own = records.iter().filter(|record| record.name == *zone);
    own.filter_map(|record| match &record.data {
        RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds),
        _ => None,
    })
    .collect()
}

/// The keys in `records` that can have made a signature.
fn signers<'a>(sig: &'a RRSIG, records: &'a [Record]) -> impl Iterator<Item = &'a DNSKEY> {
    let input = sig.input();
    let zone = records.iter().filter(move |record| record.name == input.signer_name);
    zone.filter_map(dnskey)
        .filter(move |key| key.zone_key() && !key.revoke() && key.algorithm() == input.algorithm)
        .filter(move |key| key.algorithm().is_supported())
        .filter(move |key| key.calculate_key_tag().is_ok_and(|tag| tag == input.key_tag))
        .take(KEYS_PER_TAG)
}

/// The signatures of a set that can be valid at the time `now`, the best first.
///
/// RFC 4035, section 5.3.1: the signer is the zone that contains the set. No reply tells where the zone
/// starts, so this takes the longest signer name. The parent zone signs a DS set.
pub fn candidates(owner: &Name, kind: RecordType, signatures: &[Record], now: u32) -> Vec<Record> {
    let now = SerialNumber::new(now);
    let can_be_valid = |sig: &RRSIG| {
        let input = sig.input();
        input.algorithm.is_supported()
            && input.signer_name.zone_of(owner)
            && (kind != RecordType::DS || input.signer_name != *owner)
            && input.sig_inception <= now
            && now <= input.sig_expiration
    };
    let labels = |record: &Record| signature(record).map_or(0, |sig| sig.input().signer_name.num_labels());
    let mut found: Vec<Record> =
        signatures.iter().filter(|record| signature(record).is_some_and(can_be_valid)).cloned().collect();
    let longest = found.iter().map(labels).max();
    found.retain(|record| Some(labels(record)) == longest);
    found.sort_by_key(|record| signature(record).is_some_and(|sig| is_sha1_algorithm(sig.input().algorithm)));
    found
}

/// If a key in `keys` made this signature of `set`.
pub fn is_valid(record: &Record, set: &[&Record], keys: &[Record], work: &Work) -> Result<bool, NetError> {
    let Some(sig) = signature(record) else { return Ok(false) };
    for key in signers(sig, keys) {
        work.spend(cost(key))?;
        if key.verify_rrsig(&record.name, DNSClass::IN, sig, set.iter().copied()).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The most work that `hickory` has with a reply that holds DNSKEY sets: the signatures of the sets, and
/// the one signature for which it asked for the keys.
pub fn keys_cost(records: &[Record]) -> u32 {
    let of_sets = records.iter().filter_map(signature);
    let of_sets = of_sets.filter(|sig| sig.input().type_covered == RecordType::DNSKEY);
    let of_sets: u32 = of_sets.flat_map(|sig| signers(sig, records)).map(cost).sum();
    let mut tags: Vec<(u16, usize, u32)> = Vec::new();
    for key in records.iter().filter_map(dnskey) {
        let Ok(tag) = key.calculate_key_tag() else { continue };
        match tags.iter_mut().find(|(known, ..)| *known == tag) {
            Some((_, count, sum)) if *count < KEYS_PER_TAG => (*count, *sum) = (*count + 1, *sum + cost(key)),
            Some(_) => {}
            None => tags.push((tag, 1, cost(key))),
        }
    }
    of_sets + tags.iter().map(|(.., sum)| *sum).max().unwrap_or(0)
}

fn is_supported(ds: &DS) -> bool {
    ds.algorithm().is_supported() && ds.digest_type().is_supported()
}

/// If the validation can use a record of a DS set (RFC 9905 excludes RSASHA1).
pub fn is_usable(set: &[&DS]) -> bool {
    set.iter().any(|ds| is_supported(ds) && !is_sha1_algorithm(ds.algorithm()))
}

/// If a DS set makes a zone not secure only because of RFC 9905. `hickory` does not know this rule.
pub fn is_only_sha1(set: &[&DS]) -> bool {
    !is_usable(set) && set.iter().any(|ds| is_supported(ds))
}

/// If a DS record or a trust anchor proves a key that signed the DNSKEY set of `zone` (RFC 4035, section
/// 5.2). `keys` has only valid signatures of this set. `hickory` also accepts a set without a signature,
/// if each key has a DS record.
///
/// RFC 4509, section 3: a SHA-1 digest does not count if the set has a stronger digest. For `hickory`
/// the weakest digest decides.
pub fn is_proven(
    zone: &Name,
    set: &[&DS],
    keys: &[Record],
    is_anchor: &(dyn Fn(&DNSKEY) -> bool + Sync),
) -> bool {
    let is_strong = |ds: &DS| is_supported(ds) && ds.digest_type() != DigestType::SHA1;
    let has_strong = set.iter().any(|ds| is_strong(ds));
    let proves = |ds: &DS, key: &DNSKEY| {
        (is_strong(ds) || !has_strong)
            && ds.algorithm() == key.algorithm()
            && key.calculate_key_tag().is_ok_and(|tag| tag == ds.key_tag())
            && ds.covers(zone, key).unwrap_or(false)
    };
    let own = keys.iter().filter(|record| record.name == *zone).filter_map(signature);
    own.filter(|sig| sig.input().type_covered == RecordType::DNSKEY)
        .flat_map(|sig| signers(sig, keys))
        .any(|key| is_anchor(key) || set.iter().any(|ds| proves(ds, key)))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use hickory_resolver::proto::dnssec::crypto::EcdsaSigningKey;
    use hickory_resolver::proto::dnssec::rdata::SigInput;
    use hickory_resolver::proto::dnssec::{DnssecSigner, PublicKeyBuf, SigningKey};
    use hickory_resolver::proto::rr::RecordSet;
    use hickory_resolver::proto::rr::rdata::A;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    pub fn address(owner: &str) -> Record {
        Record::from_rdata(name(owner), 300, RData::A(A::new(192, 0, 2, 1)))
    }

    /// The key of a zone.
    pub struct Key {
        pub record: Record,
        signer: DnssecSigner,
    }

    impl Key {
        pub fn new(zone: &str) -> Key {
            Key::with(zone, Algorithm::ECDSAP256SHA256)
        }

        pub fn with(zone: &str, algorithm: Algorithm) -> Key {
            let made = EcdsaSigningKey::generate_pkcs8(algorithm).unwrap();
            let key = EcdsaSigningKey::from_pkcs8(&made.secret_pkcs8_der().into(), algorithm).unwrap();
            let dnskey = DNSKEY::new(true, true, false, key.to_public_key().unwrap());
            let data = RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone()));
            let signer = DnssecSigner::new(dnskey, Box::new(key), name(zone), Duration::from_secs(3600));
            Key { record: Record::from_rdata(name(zone), 300, data), signer }
        }

        /// The signature of a record set. It starts `hours` before now, and it is valid for one hour.
        pub fn sign(&self, set: &[Record], hours: i64) -> Record {
            let mut records = RecordSet::new(set[0].name.clone(), set[0].record_type(), 0);
            for record in set {
                records.insert(record.clone(), 0);
            }
            let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(hours);
            let sig = RRSIG::from_rrset(&records, DNSClass::IN, inception, &self.signer).unwrap();
            Record::from_rdata(set[0].name.clone(), 300, RData::DNSSEC(DNSSECRData::RRSIG(sig)))
        }

        /// The DS record of the key. A wrong digest has only zeros.
        pub fn ds(&self, digest: DigestType, right: bool) -> Record {
            let key = dnskey(&self.record).unwrap();
            let bytes = key.to_digest(&self.record.name, digest).unwrap().as_ref().to_vec();
            let bytes = if right { bytes } else { vec![0; bytes.len()] };
            let ds = DS::new(key.calculate_key_tag().unwrap(), key.algorithm(), digest, bytes);
            Record::from_rdata(self.record.name.clone(), 300, RData::DNSSEC(DNSSECRData::DS(ds)))
        }
    }

    /// The same signature with other fields, so that it is false.
    pub fn changed(record: &Record, change: impl Fn(&mut SigInput)) -> Record {
        let sig = signature(record).unwrap();
        let mut input = sig.input().clone();
        change(&mut input);
        let data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig.sig().to_vec())));
        Record::from_rdata(record.name.clone(), record.ttl, data)
    }

    pub fn false_copy(record: &Record) -> Record {
        changed(record, |input| input.original_ttl += 1)
    }

    fn now() -> u32 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32
    }

    #[test]
    fn only_a_signature_that_can_be_valid_is_a_candidate() {
        let set = [address("www.example.")];
        let good = Key::new("example.").sign(&set, 0);
        let all = [
            Key::new("example.").sign(&set, 2),
            changed(&good, |input| input.algorithm = Algorithm::Unknown(17)),
            changed(&good, |input| input.signer_name = name("other.")),
            // The parent zone does not contain the set.
            Key::new(".").sign(&set, 0),
            good.clone(),
        ];
        assert_eq!(candidates(&set[0].name, RecordType::A, &all, now()), [good]);
    }

    #[test]
    fn the_parent_signs_a_ds_set() {
        let key = Key::new("a.example.");
        let ds = [key.ds(DigestType::SHA256, true)];
        let good = Key::new("example.").sign(&ds, 0);
        let all = [key.sign(&ds, 0), good.clone()];
        assert_eq!(candidates(&ds[0].name, RecordType::DS, &all, now()), [good]);
    }

    #[test]
    #[allow(deprecated)]
    fn a_sha1_signature_comes_after_the_others() {
        let set = [address("www.example.")];
        let good = Key::new("example.").sign(&set, 0);
        let old = changed(&good, |input| input.algorithm = Algorithm::RSASHA1);
        let all = [old.clone(), good.clone()];
        assert_eq!(candidates(&set[0].name, RecordType::A, &all, now()), [good, old]);
    }

    #[test]
    fn a_check_costs_work() {
        let set = [address("www.example.")];
        let key = Key::with("example.", Algorithm::ECDSAP384SHA384);
        let (good, keys) = (key.sign(&set, 0), [key.record.clone()]);
        let set: Vec<&Record> = set.iter().collect();
        let work = Work::new(25);
        assert!(is_valid(&good, &set, &keys, &work).unwrap());
        assert!(!is_valid(&false_copy(&good), &set, &keys, &work).unwrap());
        assert_eq!(work.used(), 20);
        // A key with another tag costs nothing.
        let other = [Key::with("example.", Algorithm::ECDSAP384SHA384).record];
        assert!(!is_valid(&good, &set, &other, &work).unwrap());
        assert_eq!(work.used(), 20);
        assert!(is_valid(&good, &set, &keys, &work).is_err());
    }

    #[test]
    fn an_ed448_check_costs_more_than_p384() {
        let key =
            |algorithm, length| DNSKEY::new(true, true, false, PublicKeyBuf::new(vec![1; length], algorithm));
        assert_eq!(cost(&key(Algorithm::ECDSAP384SHA384, 96)), 10);
        assert_eq!(cost(&key(Algorithm::ED448, 57)), 20);
    }

    #[test]
    fn the_work_of_a_key_set_counts_keys_with_one_tag() {
        let (key, other) = (Key::new("example."), Key::new("example."));
        let mut records = vec![key.record.clone(), other.record.clone()];
        records.push(key.sign(&records, 0));
        // The signature of the set, and one for the set that needs the keys.
        assert_eq!(keys_cost(&records), 2);
        // The same key three times: `hickory` tries two of them.
        records.extend([key.record.clone(), key.record.clone()]);
        assert_eq!(keys_cost(&records), 4);
        assert_eq!(keys_cost(&[address("www.example.")]), 0);
    }

    /// If the DS records prove the key, with a signature of the DNSKEY set or without one.
    fn proven(ds: &[Record], key: &Key, signed: bool) -> bool {
        let mut keys = vec![key.record.clone()];
        if signed {
            keys.push(key.sign(&keys, 0));
        }
        let zone = &key.record.name;
        is_proven(zone, &ds_set(zone, ds), &keys, &|_| false)
    }

    #[test]
    fn a_sha1_digest_does_not_count_next_to_a_stronger_one() {
        let key = Key::new("example.");
        let sha1 = key.ds(DigestType::SHA1, true);
        for strong in [DigestType::SHA256, DigestType::SHA384] {
            assert!(!proven(&[sha1.clone(), key.ds(strong, false)], &key, true));
            assert!(proven(&[sha1.clone(), key.ds(strong, true)], &key, true));
            assert!(proven(&[key.ds(DigestType::SHA1, false), key.ds(strong, true)], &key, true));
        }
        assert!(proven(std::slice::from_ref(&sha1), &key, true));
    }

    #[test]
    fn a_ds_record_needs_a_key_that_signs() {
        let key = Key::new("example.");
        let ds = [key.ds(DigestType::SHA256, true)];
        assert!(!proven(&ds, &key, false));
        // The key that signs has no DS record, or only the one with SHA-1.
        let signer = Key::new("example.");
        let mut keys = vec![key.record.clone(), signer.record.clone()];
        keys.push(signer.sign(&keys, 0));
        let zone = name("example.");
        assert!(!is_proven(&zone, &ds_set(&zone, &ds), &keys, &|_| false));
        let both = [ds[0].clone(), signer.ds(DigestType::SHA1, true)];
        assert!(!is_proven(&zone, &ds_set(&zone, &both), &keys, &|_| false));
        // A trust anchor needs no DS record.
        assert!(is_proven(&zone, &ds_set(&zone, &ds), &keys, &|_| true));
    }

    #[test]
    #[allow(deprecated)]
    fn a_zone_with_only_rsasha1_has_no_usable_ds_record() {
        let ds = |algorithm| DS::new(1, algorithm, DigestType::SHA256, vec![0; 32]);
        let (old, new, unknown) =
            (ds(Algorithm::RSASHA1), ds(Algorithm::RSASHA256), ds(Algorithm::Unknown(17)));
        assert!(is_only_sha1(&[&old]) && is_only_sha1(&[&old, &unknown]));
        assert!(!is_only_sha1(&[&old, &new]) && is_usable(&[&old, &new]));
        assert!(!is_only_sha1(&[&unknown]) && !is_usable(&[&unknown]));
        assert!(!is_only_sha1(&[]));
    }
}
