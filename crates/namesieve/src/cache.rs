//! Cache of upstream answers. It holds answers, not decisions, because all groups use it.

use hickory_server::proto::dnssec::rdata::DNSSECRData;
use hickory_server::proto::op::ResponseCode;
use hickory_server::proto::rr::{RData, Record, RecordType};
use hickory_server::proto::serialize::binary::BinEncodable;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Longest time that an answer stays, in seconds.
const MAX_TTL: u32 = 86_400;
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
}

impl Key {
    /// Names differ only in case are the same name.
    pub fn new(name: &str, record_type: RecordType) -> Key {
        Key { name: name.to_ascii_lowercase(), record_type }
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

    fn memory(&self) -> Option<usize> {
        memory(self.answers.iter().chain(&self.authorities), MAX_ANSWER)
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

    /// The answer with its TTLs reduced by its age. An expired answer has a TTL of 0.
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
            // The same as dnsmasq: a client must not keep an expired record.
            record.ttl = if stale { 0 } else { record.ttl.saturating_sub(age) };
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
    use hickory_server::proto::rr::rdata::{A, CNAME, SOA};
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
        assert!(hit.stale && hit.answer.answers[0].ttl == 0);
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
