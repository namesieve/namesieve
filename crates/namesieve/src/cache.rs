//! Cache of upstream answers. It holds answers, not decisions, because all groups use it.

use hickory_server::proto::dnssec::rdata::DNSSECRData;
use hickory_server::proto::op::ResponseCode;
use hickory_server::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_server::proto::serialize::binary::BinEncodable;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Longest time that an answer stays, in seconds.
const MAX_TTL: u32 = 86_400;
/// Largest TTL that has a meaning. A larger value counts as zero.
const MAX_WIRE_TTL: u32 = 0x7FFF_FFFF;
/// TTL of an expired record in a reply, as RFC 8767 recommends.
const STALE_TTL: u32 = 30;
/// Most names in the CNAME chain of an answer. Real chains have fewer than 10.
const MAX_CHAIN: usize = 32;
/// Largest answer that stays: the bytes of its records without name compression. An attacker can make large answers.
pub const MAX_ANSWER: usize = 4096;
/// Most memory for each answer of the cache size, on average.
const AVERAGE: usize = 8192;
/// Most memory that one byte on the wire uses, without type bitmaps.
/// An ALPN name of one byte in an HTTPS record is the worst case.
pub const EXPANSION: usize = 28;
/// Most memory for one type of a type bitmap. On the wire, it is one bit.
const BITMAP_TYPE: usize = 16;

/// What the cache finds an answer by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    name: String,
    record_type: RecordType,
    /// The upstream got the DO flag, so the answer has signatures.
    dnssec_ok: bool,
}

impl Key {
    /// Names differ only in case are the same name.
    pub fn new(name: &str, record_type: RecordType) -> Key {
        Key { name: name.to_ascii_lowercase(), record_type, dnssec_ok: false }
    }

    /// The key of an answer that an upstream gave to a query with the DO flag.
    pub fn signed(self, dnssec_ok: bool) -> Key {
        Key { dnssec_ok, ..self }
    }

    /// If the upstream got the DO flag.
    pub fn dnssec_ok(&self) -> bool {
        self.dnssec_ok
    }
}

/// An answer of an upstream server.
#[derive(Debug, Clone)]
pub struct Answer {
    pub code: ResponseCode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    /// DNSSEC validated all records.
    pub secure: bool,
}

impl Answer {
    /// Seconds that the answer can stay, or `None` if it must not be kept.
    fn lifetime(&self, asked: RecordType) -> Option<u32> {
        if !matches!(self.code, ResponseCode::NoError | ResponseCode::NXDomain) {
            return None;
        }
        let answer = self.answers.iter().map(|r| r.ttl).min();
        // The negative TTL of the SOA record (RFC 2308).
        let negative = self.authorities.iter().find_map(|r| match &r.data {
            RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
            _ => None,
        });
        // A CNAME chain can end in a name or a type that does not exist.
        let found =
            self.code == ResponseCode::NoError && self.answers.iter().any(|r| r.record_type() == asked);
        let ttl = match (answer, negative) {
            (Some(answer), Some(negative)) if !found => Some(answer.min(negative)),
            (Some(_), None) if self.code == ResponseCode::NXDomain => None,
            (Some(answer), _) => Some(answer),
            (None, negative) => negative,
        };
        ttl.filter(|&t| t > 0).map(|t| t.min(MAX_TTL))
    }

    /// Remove the records that do not belong to the query. The answer keeps the records of `name`
    /// and of its CNAME and DNAME chain, with their signatures. The authorities keep only what
    /// proves a negative answer. The names get the case of the query. A chain that is too long is a failure.
    pub fn keep_related(&mut self, name: &Name) {
        if !matches!(self.code, ResponseCode::NoError | ResponseCode::NXDomain) {
            return;
        }
        let Some(kept) = chain_records(&self.answers, name) else {
            // Only an attacker makes such a chain.
            self.code = ResponseCode::ServFail;
            self.answers.clear();
            self.authorities.clear();
            return;
        };
        let mut index = 0..;
        self.answers.retain(|_| index.next().is_some_and(|i| kept.contains(&i)));
        self.authorities.retain(is_proof);
        for record in self.answers.iter_mut().chain(&mut self.authorities) {
            recase_record(record, name);
        }
    }

    /// Make the TTLs of an upstream answer fit the rules of RFC 2181.
    pub fn tidy_ttls(&mut self) {
        // A TTL with the top bit set is zero (RFC 2181 section 8).
        let records = self.answers.iter_mut().chain(&mut self.authorities);
        records.filter(|r| r.ttl > MAX_WIRE_TTL).for_each(|r| r.ttl = 0);
        equalize(&mut self.answers);
        equalize(&mut self.authorities);
    }

    fn memory(&self) -> Option<usize> {
        memory(self.answers.iter().chain(&self.authorities), MAX_ANSWER)
    }
}

/// The indexes of the records that belong to `name` and to its CNAME and DNAME chain, in any order.
/// `None` if the chain has more than `MAX_CHAIN` names. The cost is linear in the number of records.
fn chain_records(records: &[Record], name: &Name) -> Option<HashSet<usize>> {
    let (mut owners, mut dnames) = (HashMap::<Name, Vec<usize>>::new(), HashMap::<Name, Vec<usize>>::new());
    for (index, record) in records.iter().enumerate() {
        // A DNAME record is for the names below its owner.
        let map = if set_type(record) == RecordType::DNAME { &mut dnames } else { &mut owners };
        map.entry(record.name.clone()).or_default().push(index);
    }
    let mut names = vec![name.clone()];
    let mut kept = HashSet::new();
    let mut next = 0;
    while let Some(name) = names.get(next).cloned() {
        next += 1;
        let mut found = owners.remove(&name).unwrap_or_default();
        let mut above = name;
        while !dnames.is_empty() {
            found.extend(dnames.remove(&above).unwrap_or_default());
            if above.is_root() || above.num_labels() == 0 {
                break;
            }
            above = above.base_name();
        }
        for index in found {
            kept.insert(index);
            if let RData::CNAME(target) = &records[index].data
                && !names.contains(&target.0)
            {
                if names.len() == MAX_CHAIN {
                    return None;
                }
                names.push(target.0.clone());
            }
        }
    }
    Some(kept)
}

/// Give the names of a record the case of `query`. The data changes only for the types whose names
/// DNSSEC signs in lower case (RFC 4034 section 6.2), so the signatures stay correct.
fn recase_record(record: &mut Record, query: &Name) {
    let fix = |name: &mut Name| {
        if let Some(own) = recase(name, query) {
            *name = own;
        }
    };
    fix(&mut record.name);
    match &mut record.data {
        RData::CNAME(target) => fix(&mut target.0),
        RData::NS(target) => fix(&mut target.0),
        RData::PTR(target) => fix(&mut target.0),
        RData::MX(mx) => fix(&mut mx.exchange),
        RData::SRV(srv) => fix(&mut srv.target),
        RData::SOA(soa) => {
            fix(&mut soa.mname);
            fix(&mut soa.rname);
        }
        _ => {}
    }
}

/// The name with the case of `query` for the labels that both have at the end. The server can
/// compress a name to the labels of the query, and then they have its random case (0x20).
/// `None` if nothing changes.
fn recase(name: &Name, query: &Name) -> Option<Name> {
    let (own, theirs): (Vec<&[u8]>, Vec<&[u8]>) = (name.iter().collect(), query.iter().collect());
    let pairs = || own.iter().rev().zip(theirs.iter().rev());
    let same = pairs().take_while(|(a, b)| a.eq_ignore_ascii_case(b)).count();
    if pairs().take(same).all(|(a, b)| a == b) {
        return None;
    }
    let mut labels = own[..own.len() - same].to_vec();
    labels.extend(&theirs[theirs.len() - same..]);
    let mut found = Name::from_labels(labels).ok()?;
    found.set_fqdn(name.is_fqdn());
    Some(found)
}

/// If a record of the authorities is part of the proof of a negative answer.
fn is_proof(record: &Record) -> bool {
    let proof = [RecordType::SOA, RecordType::NSEC, RecordType::NSEC3];
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) => proof.contains(&signature.input().type_covered),
        data => proof.contains(&data.record_type()),
    }
}

/// The type that a record belongs to for its record set. A signature belongs to the set that it covers.
pub fn set_type(record: &Record) -> RecordType {
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) => signature.input().type_covered,
        _ => record.record_type(),
    }
}

/// Give all records of one record set the lowest TTL of the set (RFC 2181 section 5.2).
fn equalize(records: &mut [Record]) {
    if records.len() < 2 {
        return;
    }
    let mut lowest: HashMap<(&Name, RecordType, DNSClass), u32> = HashMap::new();
    for record in records.iter() {
        let ttl = lowest.entry((&record.name, set_type(record), record.dns_class)).or_insert(record.ttl);
        *ttl = (*ttl).min(record.ttl);
    }
    let ttls: Vec<u32> = records.iter().map(|r| lowest[&(&r.name, set_type(r), r.dns_class)]).collect();
    for (record, ttl) in records.iter_mut().zip(ttls) {
        record.ttl = ttl;
    }
}

/// The most memory that the records use. `None` if they have more than `most` bytes without name compression.
pub fn memory<'a>(records: impl Iterator<Item = &'a Record>, most: usize) -> Option<usize> {
    let (mut wire, mut count, mut types) = (0, 0, 0);
    for record in records {
        let bytes = record.to_bytes().ok()?.len();
        wire += bytes;
        count += 1;
        types += bitmap_types(record, bytes);
        if wire > most {
            return None;
        }
    }
    Some(count * size_of::<Record>() + wire * EXPANSION + types * BITMAP_TYPE)
}

/// The most types in the bitmap of a record of `bytes` bytes. In memory, each type is an entry of a set.
fn bitmap_types(record: &Record, bytes: usize) -> usize {
    match &record.data {
        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => nsec.type_bit_maps().count(),
        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => nsec3.type_bit_maps().count(),
        // It does not show its types. This is the most that can fit.
        RData::CSYNC(_) => bytes * 8,
        _ => 0,
    }
}

#[derive(Debug)]
struct Entry {
    answer: Answer,
    stored: Instant,
    expires: Instant,
    /// The most memory that the entry uses.
    bytes: usize,
}

#[derive(Debug, Default)]
struct Store {
    entries: HashMap<Key, Entry>,
    /// The keys of `entries`, the first to expire first.
    order: BTreeSet<(Instant, Key)>,
    /// The sum of `bytes` of all entries.
    bytes: usize,
}

impl Store {
    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.entries.remove(key) {
            self.order.remove(&(old.expires, key.clone()));
            self.bytes -= old.bytes;
        }
    }
}

/// An answer that the cache has.
#[derive(Debug)]
pub struct Hit {
    pub answer: Answer,
    /// The answer has expired. Ask the upstream for a new one.
    pub stale: bool,
    /// An expired answer with a signature that is past its validity time.
    pub old_signatures: bool,
}

/// If a record is a signature whose validity ended before `now`, in Unix time.
fn is_past(record: &Record, now: u64) -> bool {
    let RData::DNSSEC(DNSSECRData::RRSIG(signature)) = &record.data else { return false };
    // The serial number arithmetic of RFC 4034 section 3.1.5.
    let left = signature.input().sig_expiration.get().wrapping_sub(now as u32);
    left.cast_signed() < 0
}

/// A bounded cache.
#[derive(Debug)]
pub struct Cache {
    size: usize,
    /// Most memory of all entries.
    most_bytes: usize,
    /// How long an expired answer stays in use.
    stale: Duration,
    store: Mutex<Store>,
}

impl Cache {
    /// A cache for `size` answers.
    pub fn new(size: usize, stale: Duration) -> Cache {
        Cache { size, most_bytes: size.saturating_mul(AVERAGE), stale, store: Mutex::default() }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // The store stays correct if a thread panics, so a poisoned lock is usable.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of answers in the cache.
    pub fn len(&self) -> usize {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).entries.len()
    }

    /// Keep an answer, if it has a lifetime and is not too large.
    pub fn insert(&self, key: Key, answer: &Answer, now: Instant) {
        let lifetime = answer.lifetime(key.record_type).filter(|_| self.size > 0);
        // The name is in `entries` and in `order`.
        let own = 2 * (key.name.len() + size_of::<Key>()) + size_of::<Entry>();
        let kept = lifetime.and_then(|ttl| Some((ttl, answer.memory()? + own)));
        let Some((ttl, bytes)) = kept.filter(|&(_, bytes)| bytes <= self.most_bytes) else {
            // A new answer that must not stay also ends the old one. A failure does not.
            if matches!(answer.code, ResponseCode::NoError | ResponseCode::NXDomain) {
                self.store().remove(&key);
            }
            return;
        };
        let mut answer = answer.clone();
        // A client must not keep a record longer than the cache can.
        answer.answers.iter_mut().for_each(|r| r.ttl = r.ttl.min(MAX_TTL));
        answer.authorities.iter_mut().for_each(|r| r.ttl = r.ttl.min(ttl));
        let expires = now + Duration::from_secs(ttl.into());

        let mut store = self.store();
        store.remove(&key);
        while store.entries.len() >= self.size || store.bytes + bytes > self.most_bytes {
            let Some((_, first)) = store.order.first().cloned() else { break };
            store.remove(&first);
        }
        store.bytes += bytes;
        store.order.insert((expires, key.clone()));
        store.entries.insert(key, Entry { answer, stored: now, expires, bytes });
    }

    /// The answer with its TTLs reduced by its age. An expired answer has a TTL of 30.
    pub fn get(&self, key: &Key, now: Instant) -> Option<Hit> {
        let store = self.store();
        let entry = store.entries.get(key)?;
        let stale = entry.expires <= now;
        if stale && now.saturating_duration_since(entry.expires) >= self.stale {
            return None;
        }
        let age = u32::try_from(now.saturating_duration_since(entry.stored).as_secs()).unwrap_or(u32::MAX);
        let mut answer = entry.answer.clone();
        for record in answer.answers.iter_mut().chain(&mut answer.authorities) {
            // A client must not keep an expired record for long (RFC 8767 section 4).
            record.ttl = if stale { STALE_TTL } else { record.ttl.saturating_sub(age) };
        }
        // The signatures can be old, and a new answer can fail to validate.
        answer.secure &= !stale;
        let mut records = answer.answers.iter().chain(&answer.authorities);
        let old_signatures = stale && records.any(|record| is_past(record, crate::metrics::now()));
        Some(Hit { answer, stale, old_signatures })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_server::proto::rr::rdata::{A, CNAME, MX, NS, NULL, PTR, SOA};
    use hickory_server::proto::rr::{Name, RData};
    use hickory_server::proto::serialize::binary::{BinDecodable, BinDecoder};

    fn name() -> Name {
        Name::from_ascii("a.example.").unwrap()
    }

    fn a(ttl: u32) -> Record {
        Record::from_rdata(name(), ttl, RData::A(A::new(192, 0, 2, 1)))
    }

    fn answer(answers: Vec<Record>) -> Answer {
        Answer { code: ResponseCode::NoError, answers, authorities: Vec::new(), secure: false }
    }

    fn negative(ttl: u32, minimum: u32) -> Answer {
        let soa = SOA::new(name(), name(), 1, 1, 1, 1, minimum);
        let authorities = vec![Record::from_rdata(name(), ttl, RData::SOA(soa))];
        Answer { code: ResponseCode::NXDomain, answers: Vec::new(), authorities, secure: false }
    }

    fn key(text: &str) -> Key {
        Key::new(text, RecordType::A)
    }

    fn after(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    fn cache(size: usize) -> Cache {
        Cache::new(size, Duration::ZERO)
    }

    #[test]
    fn expired_entry_stays_until_the_stale_limit() {
        let (cache, start) = (Cache::new(10, Duration::from_secs(100)), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(60)]), start);
        let hit = cache.get(&key("a.example"), after(start, 60)).unwrap();
        assert!(hit.stale && hit.answer.answers[0].ttl == STALE_TTL);
        assert!(cache.get(&key("a.example"), after(start, 159)).is_some());
        assert!(cache.get(&key("a.example"), after(start, 160)).is_none());
    }

    #[test]
    fn expired_answer_is_not_authenticated() {
        let (cache, start) = (Cache::new(10, Duration::from_secs(100)), Instant::now());
        cache.insert(key("a.example"), &Answer { secure: true, ..answer(vec![a(60)]) }, start);
        assert!(cache.get(&key("a.example"), after(start, 59)).unwrap().answer.secure);
        assert!(!cache.get(&key("a.example"), after(start, 60)).unwrap().answer.secure);
    }

    #[test]
    fn new_answer_without_a_lifetime_ends_the_old_one() {
        let (cache, start) = (Cache::new(10, Duration::from_secs(100)), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(60)]), start);
        let failed = Answer { code: ResponseCode::ServFail, ..answer(Vec::new()) };
        cache.insert(key("a.example"), &failed, start);
        assert!(cache.get(&key("a.example"), start).is_some());
        cache.insert(key("a.example"), &answer(vec![a(0)]), start);
        assert!(cache.get(&key("a.example"), start).is_none());
    }

    #[test]
    fn a_ttl_with_the_top_bit_is_zero_and_the_answer_is_not_kept() {
        for ttl in [0x8000_0000, 0x8000_0005, u32::MAX] {
            let (cache, start) = (cache(10), Instant::now());
            let mut found = answer(vec![a(ttl), a(100)]);
            found.tidy_ttls();
            assert!(found.answers.iter().all(|r| r.ttl == 0), "{ttl:#x}");
            cache.insert(key("a.example"), &found, start);
            assert!(cache.get(&key("a.example"), start).is_none(), "{ttl:#x}");
        }
        let mut found = answer(vec![a(0x7FFF_FFFF)]);
        found.tidy_ttls();
        assert_eq!(found.answers[0].ttl, 0x7FFF_FFFF);
    }

    /// The data of a DNAME record. Hickory has no type for it, and the tests do not use the target.
    fn dname_data() -> RData {
        RData::Unknown { code: RecordType::DNAME, rdata: NULL::new() }
    }

    fn at(owner: &str, data: RData) -> Record {
        Record::from_rdata(Name::from_ascii(owner).unwrap(), 60, data)
    }

    fn address(owner: &str) -> Record {
        at(owner, RData::A(A::new(192, 0, 2, 9)))
    }

    fn owners(records: &[Record]) -> Vec<String> {
        records.iter().map(|r| r.name.to_ascii()).collect()
    }

    #[test]
    fn records_of_other_names_do_not_stay() {
        let alias = at("a.example.", RData::CNAME(CNAME(Name::from_ascii("b.example.").unwrap())));
        // The address comes before the alias. An unrelated record is first and last.
        let mut found =
            answer(vec![address("bank.example."), address("b.example."), alias, address("bank.example.")]);
        found.authorities = vec![address("bank.example.")];
        found.keep_related(&name());
        assert_eq!(owners(&found.answers), ["b.example.", "a.example."]);
        assert!(found.authorities.is_empty());
    }

    #[test]
    fn a_dname_chain_and_a_proof_stay() {
        let target = |text: &str| RData::CNAME(CNAME(Name::from_ascii(text).unwrap()));
        let dname = at("d.example.", dname_data());
        let asked = Name::from_ascii("www.d.example.").unwrap();
        let mut found = answer(vec![
            dname,
            at("www.d.example.", target("www.e.example.")),
            address("www.e.example."),
            address("other.e.example."),
            at("other.example.", dname_data()),
        ]);
        found.keep_related(&asked);
        assert_eq!(owners(&found.answers), ["d.example.", "www.d.example.", "www.e.example."]);
        let soa = SOA::new(name(), name(), 1, 1, 1, 1, 60);
        let mut negative = Answer {
            authorities: vec![at("example.", RData::SOA(soa)), address("x.example.")],
            ..answer(Vec::new())
        };
        negative.keep_related(&name());
        assert_eq!(owners(&negative.authorities), ["example."]);
    }

    #[test]
    fn a_signature_stays_with_its_records_only() {
        let signature = |owner: &str| {
            let data = [&[0, 1, 13, 2, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0][..], &[7; 64]].concat();
            let mut record = wire_record(46, &data);
            record.name = Name::from_ascii(owner).unwrap();
            record
        };
        let mut found =
            answer(vec![address("a.example."), signature("a.example."), signature("bank.example.")]);
        found.keep_related(&name());
        assert_eq!(owners(&found.answers), ["a.example.", "a.example."]);
    }

    #[test]
    fn the_records_of_the_query_name_get_its_case() {
        let asked = Name::from_ascii("www.a.Example.").unwrap();
        let alias = RData::CNAME(CNAME(Name::from_ascii("host.A.EXAMPLE.").unwrap()));
        let mut found = answer(vec![at("WWW.A.eXAMPLE.", alias), address("HOST.a.example.")]);
        found.keep_related(&asked);
        assert!(found.answers[0].name.eq_case(&asked));
        let RData::CNAME(target) = &found.answers[0].data else { panic!() };
        assert!(target.0.eq_case(&Name::from_ascii("host.a.Example.").unwrap()));
        assert!(found.answers[1].name.eq_case(&Name::from_ascii("HOST.a.Example.").unwrap()));
    }

    #[test]
    fn a_long_chain_in_reverse_order_costs_little_and_fails() {
        let name = |n: usize| Name::from_ascii(format!("c{n}.example.")).unwrap();
        let link = |n: usize| at(&format!("c{n}.example."), RData::CNAME(CNAME(name(n + 1))));
        // The chain starts at c0, and the records come from the end to the start.
        let records: Vec<Record> = (0..2000).rev().map(link).collect();
        let mut found = answer(records);
        let start = Instant::now();
        found.keep_related(&name(0));
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        assert!(found.code == ResponseCode::ServFail && found.answers.is_empty());
    }

    #[test]
    fn a_chain_of_normal_length_stays_in_any_order() {
        let name = |n: usize| Name::from_ascii(format!("c{n}.example.")).unwrap();
        let link = |n: usize| at(&format!("c{n}.example."), RData::CNAME(CNAME(name(n + 1))));
        let mut found = answer((0..10).rev().map(link).collect());
        found.keep_related(&name(0));
        assert!(found.code == ResponseCode::NoError && found.answers.len() == 10);
    }

    #[test]
    fn names_in_data_and_authorities_get_the_case_of_the_client() {
        let low = |text: &str| Name::from_ascii(text).unwrap();
        let asked = low("a.Example.");
        let mx = at("A.EXAMPLE.", RData::MX(MX::new(10, low("MAIL.EXAMPLE."))));
        let ns = at("A.EXAMPLE.", RData::NS(NS(low("NS.EXAMPLE."))));
        let ptr = at("A.EXAMPLE.", RData::PTR(PTR(low("H.EXAMPLE."))));
        let soa = SOA::new(low("NS.EXAMPLE."), low("ADMIN.EXAMPLE."), 1, 1, 1, 1, 60);
        let mut found =
            Answer { authorities: vec![at("EXAMPLE.", RData::SOA(soa))], ..answer(vec![mx, ns, ptr]) };
        found.keep_related(&asked);
        let same = |found: &Name, text: &str| assert!(found.eq_case(&low(text)), "{found}");
        let RData::MX(mx) = &found.answers[0].data else { panic!() };
        same(&mx.exchange, "MAIL.Example.");
        let RData::NS(ns) = &found.answers[1].data else { panic!() };
        same(&ns.0, "NS.Example.");
        let RData::PTR(ptr) = &found.answers[2].data else { panic!() };
        same(&ptr.0, "H.Example.");
        same(&found.authorities[0].name, "Example.");
        let RData::SOA(soa) = &found.authorities[0].data else { panic!() };
        same(&soa.mname, "NS.Example.");
        same(&soa.rname, "ADMIN.Example.");
    }

    #[test]
    fn records_of_one_set_get_the_lowest_ttl() {
        let other =
            Record::from_rdata(Name::from_ascii("b.example.").unwrap(), 900, RData::A(A::new(192, 0, 2, 2)));
        let mut found = answer(vec![a(100), a(900), other]);
        found.authorities = vec![a(50), a(70)];
        found.tidy_ttls();
        let ttls = |records: &[Record]| records.iter().map(|r| r.ttl).collect::<Vec<_>>();
        assert_eq!(ttls(&found.answers), [100, 100, 900]);
        assert_eq!(ttls(&found.authorities), [50, 50]);
    }

    #[test]
    fn a_signature_has_the_ttl_of_the_set_that_it_covers() {
        // The type covered is A, the algorithm 13, and the signer is the root.
        let data = [&[0, 1, 13, 2, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0][..], &[7; 64]].concat();
        let mut found = answer(vec![a(300), wire_record(46, &data), a(200)]);
        found.tidy_ttls();
        assert!(found.answers.iter().all(|r| r.ttl == 60), "{:?}", found.answers);
    }

    #[test]
    fn ttl_counts_down_until_the_entry_expires() {
        let (cache, start) = (cache(10), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(60), a(30)]), start);
        let found = cache.get(&key("a.example"), after(start, 10)).unwrap().answer;
        assert_eq!(found.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(), [50, 20]);
        assert!(cache.get(&key("a.example"), after(start, 30)).is_none());
    }

    #[test]
    fn negative_answer_uses_the_smaller_soa_value() {
        let (cache, start) = (cache(10), Instant::now());
        cache.insert(key("a.example"), &negative(900, 20), start);
        assert_eq!(
            cache.get(&key("a.example"), after(start, 19)).unwrap().answer.code,
            ResponseCode::NXDomain
        );
        assert!(cache.get(&key("a.example"), after(start, 20)).is_none());
    }

    #[test]
    fn answers_without_a_lifetime_are_not_kept() {
        let (cache, start) = (cache(10), Instant::now());
        cache.insert(key("zero.example"), &answer(vec![a(0)]), start);
        cache.insert(key("empty.example"), &answer(Vec::new()), start);
        let failed = Answer { code: ResponseCode::ServFail, ..answer(vec![a(60)]) };
        cache.insert(key("fail.example"), &failed, start);
        for name in ["zero.example", "empty.example", "fail.example"] {
            assert!(cache.get(&key(name), start).is_none(), "{name}");
        }
    }

    #[test]
    fn full_cache_drops_the_entry_that_expires_first() {
        let (cache, start) = (cache(2), Instant::now());
        cache.insert(key("long.example"), &answer(vec![a(600)]), start);
        cache.insert(key("short.example"), &answer(vec![a(60)]), start);
        cache.insert(key("new.example"), &answer(vec![a(300)]), start);
        assert!(cache.get(&key("short.example"), start).is_none());
        assert!(cache.get(&key("long.example"), start).is_some());
        assert!(cache.get(&key("new.example"), start).is_some());
    }

    #[test]
    fn an_answer_with_signatures_has_its_own_key() {
        let (cache, start) = (cache(10), Instant::now());
        let signed = key("a.example").signed(true);
        cache.insert(signed.clone(), &answer(vec![a(60)]), start);
        assert!(cache.get(&key("a.example"), start).is_none());
        assert!(cache.get(&signed, start).is_some());
        assert!(signed.dnssec_ok() && !key("a.example").dnssec_ok());
    }

    #[test]
    fn size_zero_disables_the_cache() {
        let (cache, start) = (cache(0), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(60)]), start);
        assert!(cache.get(&key("a.example"), start).is_none());
    }

    fn cname(ttl: u32) -> Record {
        Record::from_rdata(name(), ttl, RData::CNAME(CNAME(name())))
    }

    #[test]
    fn cname_to_nothing_uses_the_negative_ttl() {
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let (cache, start) = (cache(10), Instant::now());
            let chain = Answer { code, answers: vec![cname(86_400)], ..negative(900, 60) };
            cache.insert(key("a.example"), &chain, start);
            assert!(cache.get(&key("a.example"), after(start, 59)).is_some(), "{code}");
            assert!(cache.get(&key("a.example"), after(start, 60)).is_none(), "{code}");
        }
    }

    #[test]
    fn ttls_of_a_cached_reply_stay_within_its_cache_time() {
        let (cache, start) = (cache(10), Instant::now());
        cache.insert(key("long.example"), &answer(vec![a(604_800)]), start);
        cache.insert(key("none.example"), &negative(900, 20), start);
        assert_eq!(cache.get(&key("long.example"), start).unwrap().answer.answers[0].ttl, MAX_TTL);
        assert_eq!(cache.get(&key("none.example"), after(start, 15)).unwrap().answer.authorities[0].ttl, 5);
    }

    #[test]
    fn replaced_entry_keeps_its_new_expiry() {
        let (cache, start) = (cache(2), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(10)]), start);
        cache.insert(key("b.example"), &answer(vec![a(60)]), start);
        cache.insert(key("a.example"), &answer(vec![a(600)]), start);
        cache.insert(key("c.example"), &answer(vec![a(300)]), start);
        assert!(cache.get(&key("a.example"), start).is_some());
        assert!(cache.get(&key("b.example"), start).is_none());
    }

    #[test]
    fn a_large_answer_is_not_kept_and_ends_the_old_one() {
        let (cache, start) = (cache(10), Instant::now());
        cache.insert(key("a.example"), &answer(vec![a(60)]), start);
        cache.insert(key("a.example"), &answer(vec![a(60); 1000]), start);
        assert!(cache.get(&key("a.example"), start).is_none());
        assert_eq!(cache.store().bytes, 0);
    }

    #[test]
    fn many_answers_stay_below_the_memory_limit() {
        let (cache, start) = (cache(1000), Instant::now());
        for number in 0..1000 {
            cache.insert(key(&format!("n{number}.example")), &answer(vec![a(60 + number); 100]), start);
        }
        let store = cache.store();
        assert!(store.bytes <= cache.most_bytes && store.entries.len() < 1000);
        assert_eq!(store.bytes, store.entries.values().map(|entry| entry.bytes).sum::<usize>());
        assert_eq!(store.order.len(), store.entries.len());
        // The entry that expires last stays.
        assert!(store.entries.contains_key(&key("n999.example")));
    }

    /// A record from its type and data on the wire.
    fn wire_record(kind: u16, data: &[u8]) -> Record {
        let length = u16::try_from(data.len()).unwrap();
        let mut wire = b"\x01a\x07example\x00".to_vec();
        wire.extend([kind.to_be_bytes(), [0, 1], [0, 0], [0, 60], length.to_be_bytes()].concat());
        wire.extend(data);
        Record::read(&mut BinDecoder::new(&wire)).unwrap()
    }

    #[test]
    fn the_estimate_covers_records_that_grow_in_memory() {
        let bitmap: Vec<u8> = (0..119).flat_map(|window| [&[window, 32][..], &[255; 32]].concat()).collect();
        let names = [1, b'a'].repeat(2020);
        let alpn = [&[0, 1, 0, 0, 1][..], &4040_u16.to_be_bytes(), &names].concat();
        // The memory was measured with a counting allocator and hickory 0.26.4.
        for (kind, data, measured) in [
            (47, [&[0][..], &bitmap].concat(), 398_400),
            (62, [&[0; 6][..], &bitmap].concat(), 398_432),
            (65, alpn, 113_488),
            (16, [1, b'a'].repeat(2030), 97_744),
        ] {
            let memory = answer(vec![wire_record(kind, &data)]).memory().unwrap();
            assert!(memory >= measured, "type {kind}: {memory}");
        }
    }

    #[test]
    fn usual_answers_fill_the_cache_to_its_count() {
        let (cache, start) = (cache(10_000), Instant::now());
        for number in 0..10_000 {
            cache.insert(key(&format!("n{number}.example")), &answer(vec![a(60); 4]), start);
        }
        assert_eq!(cache.len(), 10_000);
    }
}
