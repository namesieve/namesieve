//! A cache for the queries that the DNSSEC validation makes for itself, and a limit for the replies.
//!
//! Without it, each new name costs the upstream its NS, DS and DNSKEY queries again.

use crate::cache::{EXPANSION, MAX_ANSWER, memory};
use futures_util::stream::{self, BoxStream, StreamExt};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::FirstAnswer;
use hickory_resolver::net::{DnsError, DnsHandle, NetError};
use hickory_resolver::proto::op::{DnsRequest, DnsResponse};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Longest time that a reply stays. The cache holds replies that are not validated yet,
/// so a wrong reply must not stay long.
const MAX_AGE: Duration = Duration::from_secs(60);
/// Largest reply that gets a validation, in bytes without name compression. Each query that waits for
/// a key holds copies of its reply, and the validation results hold the records.
const MAX_REPLY: usize = 16_384;
/// Most memory of a reply that gets a validation, as an estimate for the worst case.
const MAX_MEMORY: usize = 1 << 20;
/// Most replies. A flood of new names fills the cache, then it starts again.
const SIZE: usize = 4096;
/// Most memory of the replies, as an estimate for the worst case. An attacker can make large replies.
const MOST_BYTES: usize = 64 << 20;

type Key = (Name, RecordType);
type Reply = Result<DnsResponse, NetError>;

/// A handle that keeps the NS, DS and DNSKEY replies of `inner`.
#[derive(Clone)]
pub struct ChainCache<H> {
    inner: H,
    store: Arc<Mutex<Store>>,
}

#[derive(Default)]
struct Store {
    replies: HashMap<Key, Entry>,
    /// The sum of `bytes` of all replies.
    bytes: usize,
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
    pub fn new(inner: H) -> ChainCache<H> {
        ChainCache { inner, store: Arc::default() }
    }

    fn get(&self, key: &Key) -> Option<Reply> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.replies.get(key).filter(|entry| Instant::now() < entry.expires).map(|entry| entry.reply.clone())
    }

    fn put(&self, key: Key, reply: &Reply) {
        let Some(age) = age(reply) else { return };
        let Some(bytes) = size(reply, MAX_ANSWER) else { return };
        let entry = Entry { expires: Instant::now() + age, reply: reply.clone(), bytes };
        self.store.lock().unwrap_or_else(PoisonError::into_inner).put(key, entry);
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
    ttl.filter(|&t| t > 0).map(|t| Duration::from_secs(t.into()).min(MAX_AGE))
}

impl<H: DnsHandle<Runtime = TokioRuntimeProvider>> DnsHandle for ChainCache<H> {
    type Response = BoxStream<'static, Reply>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let key = request.queries.first().and_then(|query| {
            let kind = query.query_type();
            let chain = matches!(kind, RecordType::NS | RecordType::DS | RecordType::DNSKEY);
            chain.then(|| (query.name().clone(), kind))
        });
        let cache = self.clone();
        stream::once(async move {
            if let Some(found) = key.as_ref().and_then(|key| cache.get(key)) {
                return found;
            }
            let reply = cache.inner.send(request).first_answer().await;
            if is_too_large(&reply) {
                return Err(NetError::Message("the reply is too large for DNSSEC validation"));
            }
            if let Some(key) = key {
                cache.put(key, &reply);
            }
            reply
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::{Message, OpCode};
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, TXT};

    fn reply(records: u8, ttl: u32) -> Reply {
        let mut message = Message::response(0, OpCode::Query);
        for number in 0..records {
            let name = Name::from_ascii(format!("name{number}.a.long.example.")).unwrap();
            message.add_answer(Record::from_rdata(name, ttl, RData::A(A::new(192, 0, 2, number))));
        }
        Ok(DnsResponse::from_message(message).unwrap())
    }

    #[test]
    fn a_reply_stays_for_its_ttl_at_most_one_minute() {
        assert_eq!(age(&reply(1, 20)), Some(Duration::from_secs(20)));
        assert_eq!(age(&reply(1, 3600)), Some(Duration::from_secs(60)));
        assert_eq!(age(&reply(1, 0)), None);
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
        let cache = ChainCache::new(());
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
