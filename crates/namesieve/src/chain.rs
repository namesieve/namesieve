//! A cache for the queries that the DNSSEC validation makes for itself, and a limit for the replies.
//!
//! Without it, each new name costs the upstream its NS, DS and DNSKEY queries again.

use crate::cache::{EXPANSION, memory};
use crate::policy::{self, Work};
use futures_util::future::{BoxFuture, FutureExt, Shared, WeakShared};
use futures_util::stream::{self, BoxStream, StreamExt};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::FirstAnswer;
use hickory_resolver::net::{DnsError, DnsHandle, NetError};
use hickory_resolver::proto::dnssec::TrustAnchors;
use hickory_resolver::proto::dnssec::rdata::DNSKEY;
use hickory_resolver::proto::op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, Query};
use hickory_resolver::proto::rr::{LowerName, Name, RData, Record, RecordType};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Longest time that a reply stays. The cache holds replies that are not validated yet,
/// so a wrong reply must not stay long.
const MAX_AGE: Duration = Duration::from_secs(60);
/// Shortest time, also for a TTL of 0, so that all steps of one validation see the same records.
const MIN_AGE: Duration = Duration::from_secs(5);
/// Largest reply that gets a validation, in bytes without name compression. Each query that waits for
/// a key holds copies of its reply, and the validation results hold the records.
const MAX_REPLY: usize = 16_384;
/// Most memory of a reply that gets a validation, as an estimate for the worst case.
const MAX_MEMORY: usize = 1 << 20;
/// Most replies. A flood of new names fills the cache, then it starts again.
const SIZE: usize = 4096;
/// Most memory of the replies, as an estimate for the worst case. An attacker can make large replies.
const MOST_BYTES: usize = 64 << 20;
/// Most zones in `Store::sha1_zones`.
const SHA1_ZONES: usize = 1024;

type Key = (Name, RecordType);
type Reply = Result<DnsResponse, NetError>;
/// A question that is on its way, and the signature work for its reply.
type Flight = Shared<BoxFuture<'static, (Reply, u32)>>;

tokio::task_local! {
    /// The work of the client query that this task validates.
    pub static WORK: Arc<Work>;
}

/// A handle that keeps the NS, DS and DNSKEY replies of `inner`.
#[derive(Clone)]
pub struct ChainCache<H> {
    inner: H,
    anchors: Arc<TrustAnchors>,
    store: Arc<Mutex<Store>>,
}

#[derive(Default)]
struct Store {
    replies: HashMap<Key, Entry>,
    /// The sum of `bytes` of all replies.
    bytes: usize,
    /// The questions that wait for a reply. The queries that wait hold them.
    flights: HashMap<Key, WeakShared<BoxFuture<'static, (Reply, u32)>>>,
    /// The zones that have only DS records for RSASHA1. A DS reply sets this before its validation.
    sha1_zones: HashSet<Name>,
}

struct Entry {
    expires: Instant,
    reply: Reply,
    /// The most memory that the reply uses.
    bytes: usize,
}

impl Store {
    /// If a reply of `bytes` bytes does not have a place.
    fn is_full(&self, bytes: usize) -> bool {
        self.replies.len() >= SIZE || self.bytes + bytes > MOST_BYTES
    }

    fn put(&mut self, key: Key, entry: Entry) {
        if self.is_full(entry.bytes) {
            let now = Instant::now();
            self.replies.retain(|_, old| now < old.expires);
            self.bytes = self.replies.values().map(|old| old.bytes).sum();
            // Do not scan again at each new reply.
            if self.replies.len() >= SIZE / 2 || self.bytes >= MOST_BYTES / 2 {
                self.replies.clear();
                self.bytes = 0;
            }
        }
        self.bytes += entry.bytes;
        if let Some(old) = self.replies.insert(key, entry) {
            self.bytes -= old.bytes;
        }
    }
}

impl<H> ChainCache<H> {
    pub fn new(inner: H, anchors: Arc<TrustAnchors>) -> ChainCache<H> {
        ChainCache { inner, anchors, store: Arc::default() }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, key: &Key) -> Option<Reply> {
        let store = self.store();
        store.replies.get(key).filter(|entry| Instant::now() < entry.expires).map(|entry| entry.reply.clone())
    }

    fn put(&self, key: Key, reply: &Reply) {
        let Some(age) = age(reply) else { return };
        let Some(bytes) = size(reply, MAX_REPLY) else { return };
        let entry = Entry { expires: Instant::now() + age, reply: reply.clone(), bytes };
        self.store().put(key, entry);
    }

    /// The nearest zone at or above `name` that has only DS records for RSASHA1. The caller must
    /// validate the DS set before it accepts data because of this.
    pub fn sha1_zone(&self, name: &Name) -> Option<Name> {
        let store = self.store();
        if store.sha1_zones.is_empty() {
            return None;
        }
        let mut zone = name.clone();
        while !zone.is_root() {
            if store.sha1_zones.contains(&zone) {
                return Some(zone);
            }
            zone = zone.base_name();
        }
        None
    }

    fn mark_sha1(&self, zone: &Name, only_sha1: bool) {
        let mut store = self.store();
        if !only_sha1 {
            store.sha1_zones.remove(zone);
            return;
        }
        if store.sha1_zones.len() >= SHA1_ZONES {
            store.sha1_zones.clear();
        }
        store.sha1_zones.insert(zone.clone());
    }
}

impl<H: DnsHandle<Runtime = TokioRuntimeProvider>> ChainCache<H> {
    /// Ask for a reply, and prepare it for `hickory`, so that the validation has little work.
    async fn answer(self, mut request: DnsRequest, work: Arc<Work>) -> Reply {
        disable_checking(&mut request);
        let of_client = work.is_first();
        let options = *request.options();
        let Some(question) = request.queries.first().cloned() else {
            return Err(NetError::Message("a query without a question"));
        };
        let (name, kind) = (question.name(), question.query_type());
        let reply = if matches!(kind, RecordType::NS | RecordType::DS | RecordType::DNSKEY) {
            self.chain_reply((name.clone(), kind), request, &work).await
        } else {
            self.load(request, &work).await
        };
        for section in sections(&reply) {
            work.spend(policy::keys_cost(section))?;
        }
        if let Ok(response) = &reply
            && kind == RecordType::DS
        {
            self.check_ds(name, &response.answers, of_client, options, &work).await?;
        }
        reply
    }

    /// The reply from the store, or from one query to the upstream for all that wait for it.
    async fn chain_reply(&self, key: Key, request: DnsRequest, work: &Work) -> Reply {
        if let Some(reply) = self.get(&key) {
            return reply;
        }
        let (reply, used) = self.flight(key, request).await;
        work.spend(used)?;
        reply
    }

    fn flight(&self, key: Key, request: DnsRequest) -> Flight {
        let mut store = self.store();
        if let Some(flight) = store.flights.get(&key).and_then(WeakShared::upgrade) {
            return flight;
        }
        let (cache, own) = (self.clone(), key.clone());
        let flight = async move {
            let work = Work::new(policy::REPLY_WORK);
            let reply = cache.load(request, &work).await;
            cache.put(own.clone(), &reply);
            cache.store().flights.remove(&own);
            (reply, work.used())
        };
        let flight = flight.boxed().shared();
        // Remove the questions that no query waits for.
        if store.flights.len() >= SIZE {
            store.flights.retain(|_, old| old.upgrade().is_some());
        }
        if let Some(weak) = flight.downgrade() {
            store.flights.insert(key, weak);
        }
        flight
    }

    /// Ask the upstream, and leave out what the validation does not need.
    async fn load(&self, request: DnsRequest, work: &Work) -> Reply {
        let options = *request.options();
        let of_keys = request.queries.first().is_some_and(|q| q.query_type() == RecordType::DNSKEY);
        let mut reply = self.inner.send(request).first_answer().await;
        if is_too_large(&reply) {
            return Err(NetError::Message("the reply is too large for DNSSEC validation"));
        }
        match &mut reply {
            Ok(response) => {
                let response: &mut Message = response;
                // The client does not get this section, and each record set of it costs a check.
                response.additionals.clear();
                for section in [&mut response.answers, &mut response.authorities] {
                    *section = self.thin(std::mem::take(section), of_keys, options, work).await?;
                }
            }
            Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
                if let Some(records) = &none.authorities {
                    none.authorities =
                        Some(self.thin(records.to_vec(), of_keys, options, work).await?.into());
                }
            }
            Err(_) => {}
        }
        reply
    }

    /// Keep one signature for each record set, a valid one if there is one. `hickory` validates all the
    /// keys above a set again for each signature. A DNSKEY set keeps all its valid signatures: a DS
    /// record or a trust anchor decides which key counts.
    ///
    /// The reply to a DNSKEY query (`of_keys`) can have other sets too. They keep the first signature
    /// that can be valid. A question for their keys could be the one that this reply is for, and then
    /// it waits for itself.
    async fn thin(
        &self,
        records: Vec<Record>,
        of_keys: bool,
        options: DnsRequestOptions,
        work: &Work,
    ) -> Result<Vec<Record>, NetError> {
        let (mut signatures, mut records): (Vec<_>, Vec<_>) =
            records.into_iter().partition(|record| policy::signature(record).is_some());
        let mut kept = Vec::new();
        while let Some(first) = signatures.first() {
            let (owner, kind) = (first.name.clone(), covered(first));
            let own;
            (own, signatures) = signatures.into_iter().partition(|r| r.name == owner && covered(r) == kind);
            let set: Vec<&Record> =
                records.iter().filter(|r| r.name == owner && Some(r.record_type()) == kind).collect();
            match kind {
                _ if set.is_empty() => kept.extend(own),
                Some(RecordType::DNSKEY) => kept.extend(valid_signatures(own, &set, &records, work).await?),
                Some(kind) if of_keys => {
                    let found = policy::candidates(&owner, kind, &own, now());
                    kept.extend(found.into_iter().next().or_else(|| own.into_iter().next()));
                }
                Some(kind) if own.len() > 1 => {
                    kept.push(self.best_signature(kind, own, &set, options, work).await?);
                }
                _ => kept.extend(own),
            }
        }
        records.extend(kept);
        Ok(records)
    }

    async fn best_signature(
        &self,
        kind: RecordType,
        mut signatures: Vec<Record>,
        set: &[&Record],
        options: DnsRequestOptions,
        work: &Work,
    ) -> Result<Record, NetError> {
        let mut found = policy::candidates(&signatures[0].name, kind, &signatures, now());
        let signer = found.first().and_then(policy::signature).map(|sig| sig.input().signer_name.clone());
        let Some(signer) = signer else { return Ok(signatures.swap_remove(0)) };
        if found.len() > 1 {
            let keys = self.keys(&signer, options, work).await?;
            for (index, signature) in found.iter().enumerate() {
                if policy::is_valid(signature, set, &keys, work)? {
                    return Ok(found.swap_remove(index));
                }
                // Let the other validations of this thread continue.
                tokio::task::yield_now().await;
            }
        }
        Ok(found.swap_remove(0))
    }

    /// The DNSKEY set of a zone, with its valid signatures only.
    async fn keys(
        &self,
        zone: &Name,
        options: DnsRequestOptions,
        work: &Work,
    ) -> Result<Vec<Record>, NetError> {
        let query = Query::query(zone.clone(), RecordType::DNSKEY);
        let mut request = DnsRequest::from_query(query, options);
        disable_checking(&mut request);
        let reply = self.chain_reply((zone.clone(), RecordType::DNSKEY), request, work).await;
        // Not the error of the reply: `hickory` reads one without records as a negative answer.
        reply
            .map(|mut keys| std::mem::take(&mut keys.answers))
            .map_err(|_| NetError::Message("no DNSKEY set"))
    }

    /// Refuse a DS set that proves no key that signed the DNSKEY set. A zone without a DS set is not
    /// secure, so its keys do not count.
    async fn check_ds(
        &self,
        zone: &Name,
        answers: &[Record],
        of_client: bool,
        options: DnsRequestOptions,
        work: &Work,
    ) -> Result<(), NetError> {
        let set = policy::ds_set(zone, answers);
        if set.is_empty() {
            return Ok(());
        }
        self.mark_sha1(zone, policy::is_only_sha1(&set));
        // The question of a client is about the parent zone. The keys have no effect on its answer.
        if of_client || !policy::is_usable(&set) {
            return Ok(());
        }
        let keys = self.keys(zone, options, work).await?;
        let own = LowerName::from(zone);
        let is_anchor = |key: &DNSKEY| self.anchors.contains_with_name(key.public_key(), &own);
        if policy::is_proven(zone, &set, &keys, &is_anchor) {
            return Ok(());
        }
        Err(NetError::Message("no DS record proves a key that signed the DNSKEY set"))
    }
}

/// The type of the record set that a signature is for.
fn covered(record: &Record) -> Option<RecordType> {
    policy::signature(record).map(|sig| sig.input().type_covered)
}

/// The signatures of a DNSKEY set that its keys made. The others stay out of the validation. One with
/// an algorithm that is not known stays for the client.
async fn valid_signatures(
    signatures: Vec<Record>,
    set: &[&Record],
    keys: &[Record],
    work: &Work,
) -> Result<Vec<Record>, NetError> {
    let known = |r: &Record| policy::signature(r).is_some_and(|sig| sig.input().algorithm.is_supported());
    let current = policy::candidates(&signatures[0].name, RecordType::DNSKEY, &signatures, now());
    let mut valid: Vec<Record> = signatures.into_iter().filter(|record| !known(record)).collect();
    for signature in current {
        if policy::is_valid(&signature, set, keys, work)? {
            valid.push(signature);
        }
        tokio::task::yield_now().await;
    }
    Ok(valid)
}

/// The sections of a reply that the validation reads.
fn sections(reply: &Reply) -> [&[Record]; 2] {
    match reply {
        Ok(response) => [&response.answers, &response.authorities],
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
            [none.authorities.as_deref().unwrap_or(&[]), &[]]
        }
        Err(_) => [&[], &[]],
    }
}

/// If a reply is too large for the validation.
fn is_too_large(reply: &Reply) -> bool {
    let has_records = matches!(reply, Ok(_) | Err(NetError::Dns(DnsError::NoRecordsFound(_))));
    has_records && size(reply, MAX_REPLY).is_none_or(|bytes| bytes > MAX_MEMORY)
}

/// The most memory that a reply uses. `None` if it has no records or more than `most` bytes.
fn size(reply: &Reply, most: usize) -> Option<usize> {
    let own = size_of::<Key>() + size_of::<Entry>();
    match reply {
        Ok(response) => {
            let buffer = response.as_buffer().len();
            let records = response.answers.iter().chain(&response.authorities).chain(&response.additionals);
            // The buffer also stands for the EDNS options.
            let bytes = memory(records, most)? + buffer * EXPANSION + own;
            (buffer <= most).then_some(bytes)
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
            let servers = none.ns.iter().flat_map(|all| all.iter());
            let servers = servers.flat_map(|server| std::iter::once(&server.ns).chain(server.glue.iter()));
            let authorities = none.authorities.iter().flat_map(|all| all.iter());
            Some(memory(authorities.chain(servers), most)? + own)
        }
        Err(_) => None,
    }
}

/// RFC 6840, section 5.9: set CD on each query of the validation. `hickory` clears it, so a validating
/// upstream would give SERVFAIL for a zone that it thinks is bogus, and `namesieve` could not decide
/// with its own anchors and negative trust anchors.
fn disable_checking(request: &mut DnsRequest) {
    request.metadata.checking_disabled = true;
}

/// The time in seconds, for the validity of signatures.
fn now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| time.as_secs() as u32)
}

/// How long a reply can stay. `None` if it must not be kept.
fn age(reply: &Reply) -> Option<Duration> {
    let ttl = match reply {
        Ok(response) => {
            let negative = || {
                let records = response.authorities.iter();
                records.filter(|r| matches!(r.data, RData::SOA(_))).map(|r| r.ttl).min()
            };
            response.answers.iter().map(|r| r.ttl).min().or_else(negative)
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => none.negative_ttl,
        Err(_) => None,
    };
    ttl.map(|t| Duration::from_secs(t.into()).clamp(MIN_AGE, MAX_AGE))
}

impl<H: DnsHandle<Runtime = TokioRuntimeProvider>> DnsHandle for ChainCache<H> {
    type Response = BoxStream<'static, Reply>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let work = WORK.try_with(Arc::clone).unwrap_or_else(|_| Arc::new(Work::new(policy::QUERY_WORK)));
        stream::once(self.clone().answer(request, work)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MAX_ANSWER;
    use crate::policy::tests::{Key as ZoneKey, address, false_copy, name};
    use hickory_resolver::proto::dnssec::{Algorithm, DigestType};
    use hickory_resolver::proto::op::OpCode;
    use hickory_resolver::proto::rr::rdata::{A, TXT};

    fn reply(records: u8, ttl: u32) -> Reply {
        let mut message = Message::response(0, OpCode::Query);
        for number in 0..records {
            let name = Name::from_ascii(format!("name{number}.a.long.example.")).unwrap();
            message.add_answer(Record::from_rdata(name, ttl, RData::A(A::new(192, 0, 2, number))));
        }
        Ok(DnsResponse::from_message(message).unwrap())
    }

    /// An upstream with the records of each question. It counts the queries.
    #[derive(Clone, Default)]
    struct Upstream {
        records: Arc<Vec<(Key, Vec<Record>)>>,
        queries: Arc<Mutex<Vec<(Key, bool)>>>,
    }

    impl DnsHandle for Upstream {
        type Response = BoxStream<'static, Reply>;
        type Runtime = TokioRuntimeProvider;

        fn send(&self, request: DnsRequest) -> Self::Response {
            let query = request.queries[0].clone();
            let key = (query.name().clone(), query.query_type());
            self.queries.lock().unwrap().push((key.clone(), request.metadata.checking_disabled));
            let records = self.records.iter().find(|(k, _)| *k == key).map(|(_, records)| records.clone());
            stream::once(async move {
                tokio::task::yield_now().await;
                records.map(with_answers).unwrap_or(Err(NetError::Timeout))
            })
            .boxed()
        }
    }

    fn with_answers(records: Vec<Record>) -> Reply {
        let mut message = Message::response(0, OpCode::Query);
        for record in records {
            message.add_answer(record);
        }
        Ok(DnsResponse::from_message(message).unwrap())
    }

    /// A cache with an upstream that has these record sets.
    fn cache(sets: Vec<Vec<Record>>) -> ChainCache<Upstream> {
        let keyed = sets.into_iter().map(|set| ((set[0].name.clone(), set[0].record_type()), set));
        let upstream = Upstream { records: Arc::new(keyed.collect()), queries: Arc::default() };
        ChainCache::new(upstream, Arc::new(TrustAnchors::empty()))
    }

    async fn ask(cache: &ChainCache<Upstream>, owner: &str, kind: RecordType, work: &Arc<Work>) -> Reply {
        let request = DnsRequest::from_query(Query::query(name(owner), kind), DnsRequestOptions::default());
        WORK.scope(work.clone(), async { cache.send(request).first_answer().await }).await
    }

    /// Work for a question of the validation, and not of the client.
    fn work() -> Arc<Work> {
        let work = Arc::new(Work::new(policy::QUERY_WORK));
        assert!(work.is_first());
        work
    }

    /// The DNSKEY set of a key, with its signature.
    fn key_set(key: &ZoneKey) -> Vec<Record> {
        let set = vec![key.record.clone()];
        vec![key.record.clone(), key.sign(&set, 0)]
    }

    #[tokio::test]
    async fn a_set_keeps_its_valid_signature() {
        let key = ZoneKey::with("example.", Algorithm::ECDSAP384SHA384);
        let mut set = vec![address("www.example.")];
        let good = key.sign(&set, 0);
        set.extend(vec![false_copy(&good); 7]);
        set.push(good.clone());
        let work = work();
        let cache = cache(vec![set, key_set(&key)]);
        let reply = ask(&cache, "www.example.", RecordType::A, &work).await.unwrap();
        assert_eq!(reply.answers, [address("www.example."), good]);
        // 8 checks for this set, and one for the DNSKEY set.
        assert_eq!(work.used(), 90);
    }

    #[tokio::test]
    async fn a_reply_with_too_many_checks_is_refused() {
        let key = ZoneKey::with("example.", Algorithm::ECDSAP384SHA384);
        let mut set = vec![address("www.example.")];
        set.extend(vec![false_copy(&key.sign(&set, 0)); 60]);
        let cache = cache(vec![set, key_set(&key)]);
        let work = work();
        assert!(ask(&cache, "www.example.", RecordType::A, &work).await.is_err());
        assert!(work.used() <= policy::QUERY_WORK + 10, "{}", work.used());
    }

    #[tokio::test]
    async fn an_attack_on_a_key_set_ends_at_the_limit_of_the_reply() {
        let key = ZoneKey::with("example.", Algorithm::ECDSAP384SHA384);
        let mut set = key_set(&key);
        set.extend(vec![false_copy(&set[1]); 60]);
        let cache = cache(vec![set]);
        let work = work();
        assert!(ask(&cache, "example.", RecordType::DNSKEY, &work).await.is_err());
        assert!(work.used() <= policy::REPLY_WORK + 10, "{}", work.used());
    }

    #[tokio::test]
    async fn one_question_at_a_time_goes_to_the_upstream() {
        let cache = cache(vec![key_set(&ZoneKey::new("example."))]);
        let work = work();
        let asks = (0..8).map(|_| ask(&cache, "example.", RecordType::DNSKEY, &work));
        assert!(futures_util::future::join_all(asks).await.iter().all(Result::is_ok));
        let queries = cache.inner.queries.lock().unwrap();
        // It has the CD flag.
        assert_eq!(*queries, [((name("example."), RecordType::DNSKEY), true)]);
        assert!(cache.store().flights.is_empty());
    }

    #[tokio::test]
    async fn a_key_set_without_a_valid_signature_is_not_an_error() {
        // The zone can have no DS record, and then it is not secure.
        let key = ZoneKey::new("example.");
        let old = key.sign(std::slice::from_ref(&key.record), 2);
        let cache = cache(vec![vec![key.record.clone(), old]]);
        let reply = ask(&cache, "example.", RecordType::DNSKEY, &work()).await.unwrap();
        assert_eq!(reply.answers, [key.record]);
    }

    #[tokio::test]
    async fn a_key_reply_with_another_signed_set_does_not_wait_for_itself() {
        let key = ZoneKey::new("example.");
        let mut set = key_set(&key);
        let other = [address("example.")];
        set.extend([other[0].clone(), key.sign(&other, 0), false_copy(&key.sign(&other, 0))]);
        let cache = cache(vec![set]);
        let work = work();
        let asked = ask(&cache, "example.", RecordType::DNSKEY, &work);
        let reply = tokio::time::timeout(Duration::from_secs(5), asked).await;
        assert!(reply.expect("it waits for itself").is_ok());
    }

    #[tokio::test]
    async fn a_ds_set_needs_a_signed_key_set() {
        let key = ZoneKey::new("a.example.");
        let ds = vec![key.ds(DigestType::SHA256, true)];
        let unsigned = vec![key.record.clone()];
        for (sets, right) in [
            (vec![ds.clone(), key_set(&key)], true),
            (vec![ds.clone(), unsigned], false),
            // There is no reply for the DNSKEY set.
            (vec![ds.clone()], false),
        ] {
            let cache = cache(sets);
            assert_eq!(ask(&cache, "a.example.", RecordType::DS, &work()).await.is_ok(), right);
            // A client can ask for the DS set itself. The parent zone proves it.
            let work = Arc::new(Work::new(policy::QUERY_WORK));
            assert!(ask(&cache, "a.example.", RecordType::DS, &work).await.is_ok());
        }
    }

    #[test]
    fn a_zone_with_only_rsasha1_covers_the_zones_below() {
        let cache = ChainCache::new((), Arc::default());
        cache.mark_sha1(&name("old.example."), true);
        assert_eq!(cache.sha1_zone(&name("a.b.old.example.")), Some(name("old.example.")));
        assert_eq!(cache.sha1_zone(&name("new.example.")), None);
        cache.mark_sha1(&name("old.example."), false);
        assert_eq!(cache.sha1_zone(&name("old.example.")), None);
        for number in 0..=SHA1_ZONES {
            cache.mark_sha1(&name(&format!("n{number}.example.")), true);
        }
        assert_eq!(cache.store().sha1_zones.len(), 1);
    }

    #[test]
    fn a_reply_stays_for_its_ttl_between_5_and_60_seconds() {
        assert_eq!(age(&reply(1, 20)), Some(Duration::from_secs(20)));
        assert_eq!(age(&reply(1, 3600)), Some(Duration::from_secs(60)));
        assert_eq!(age(&reply(1, 0)), Some(Duration::from_secs(5)));
    }

    #[test]
    fn a_large_reply_is_not_kept() {
        assert!(size(&reply(10, 60), MAX_ANSWER).is_some());
        assert_eq!(size(&reply(250, 60), MAX_ANSWER), None);
    }

    #[test]
    fn a_very_large_reply_gets_no_validation() {
        let text = |count: usize| {
            let mut message = Message::response(0, OpCode::Query);
            for _ in 0..count {
                let data = RData::TXT(TXT::try_new(std::iter::once(vec![b'a'; 200])).unwrap());
                message.add_answer(Record::from_rdata(Name::from_ascii("a.example.").unwrap(), 60, data));
            }
            is_too_large(&Ok(DnsResponse::from_message(message).unwrap()))
        };
        // Some domains have many TXT records.
        assert!(!text(50));
        assert!(text(100));
        assert!(!is_too_large(&Err(NetError::Timeout)));
    }

    #[test]
    fn a_reply_with_compressed_names_counts_in_full() {
        let long = [["a"; 60].concat(), ["b"; 60].concat(), ["c"; 60].concat()].join(".");
        let mut message = Message::response(0, OpCode::Query);
        for number in 0..50 {
            let name = Name::from_ascii(format!("n{number}.{long}.example.")).unwrap();
            message.add_answer(Record::from_rdata(name, 60, RData::A(A::new(192, 0, 2, number))));
        }
        let response = DnsResponse::from_message(message).unwrap();
        assert!(response.as_buffer().len() < MAX_ANSWER);
        assert_eq!(size(&Ok(response), MAX_ANSWER), None);
    }

    #[test]
    fn the_replies_stay_below_the_memory_limit() {
        let cache = ChainCache::new((), Arc::default());
        let reply = reply(60, 60);
        let bytes = size(&reply, MAX_ANSWER).unwrap();
        let count = MOST_BYTES / bytes + 1;
        assert!(count < SIZE);
        let key = |number: usize| (Name::from_ascii(format!("n{number}.example.")).unwrap(), RecordType::NS);
        for number in 0..count {
            cache.put(key(number), &reply);
            // The same name again does not count two times.
            cache.put(key(number), &reply);
            let store = cache.store.lock().unwrap();
            assert_eq!(store.bytes, store.replies.len() * bytes);
            assert!(store.bytes <= MOST_BYTES);
        }
        assert!(cache.get(&key(count - 1)).is_some());
        assert!(cache.get(&key(0)).is_none());
    }
}
