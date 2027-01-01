//! The answer to one query: local record, block decision, cache, then upstream.

mod lan;
mod special;

pub use lan::LanServer;

use crate::cache::{Answer, Cache, Key};
use crate::explain;
use crate::leases::Watch;
use crate::lights::Switches;
use crate::log;
use crate::metrics;
use crate::neighbors::Neighbors;
use crate::querylog;
use crate::slots::{self, Slots};
use crate::upstream::Upstreams;
use crate::zone::Zone;
use hickory_server::net::runtime::Time;
use hickory_server::net::xfer::Protocol;
use hickory_server::proto::op::{
    Edns, Header, HeaderCounts, MessageType, Metadata, OpCode, Query, ResponseCode,
};
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::rr::rdata::svcb::SvcParamValue;
use hickory_server::proto::rr::rdata::{A, AAAA, CNAME, HINFO, HTTPS, PTR, SRV, TXT};
use hickory_server::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use namesieve_core::client::ClientId;
use namesieve_core::config::Config;
use namesieve_core::domain;
use namesieve_core::engine::{BlockReply, Engine, QueryType, Reason, Verdict};
use namesieve_core::lease::LeaseMap;
use namesieve_core::records::{self, LocalRecords};
use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::Sender;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio_rustls::rustls::ServerConfig;

/// TTL of a blocked reply, the same as in Pi-hole.
pub(crate) const BLOCK_TTL: u32 = 2;
/// TTL of a local record. Clients must see a change at once.
const LOCAL_TTL: u32 = 0;
/// Largest UDP reply. This size does not cause IP fragments.
const MAX_UDP: u16 = 1232;
/// The queries that wait for an upstream. A reload keeps the count.
static FORWARDS: LazyLock<Slots> = LazyLock::new(|| Slots::new(slots::MAX_TOTAL, slots::MAX_PER_CLIENT));
/// One query at a time makes signatures, so that they use one CPU core at most.
static SIGNING: Semaphore = Semaphore::const_new(1);

/// The MAC addresses of the IPv6 clients. A reload keeps them.
static NEIGHBORS: LazyLock<Neighbors> = LazyLock::new(Neighbors::default);

/// The engine of the lists that are in use. The downloader replaces it.
pub type SharedEngine = Arc<RwLock<Arc<Engine>>>;

pub struct Handler {
    config: Arc<Config>,
    engine: SharedEngine,
    cache: Arc<Cache>,
    upstreams: Arc<Upstreams>,
    /// The DHCP servers, in the order of `Config::forwards`.
    lan: Vec<LanServer>,
    /// The expired answers that a task asks for now.
    refreshing: Arc<Mutex<HashSet<Key>>>,
    leases: Arc<Watch>,
    /// Stops the downloads of this config when the handler is dropped.
    _downloads: Option<Sender<()>>,
    switches: Arc<Switches>,
    keys: Keys,
}

/// The servers that a handler asks.
pub struct Servers {
    pub upstreams: Upstreams,
    pub lan: Vec<LanServer>,
}

/// What a config reads from its key files.
pub struct Keys {
    /// The setup of the DNS over TLS listeners.
    pub tls: Option<Arc<ServerConfig>>,
    /// The signed local domain.
    pub zone: Option<Arc<Zone>>,
}

/// The DNSSEC flags of a query, and if it came over UDP.
#[derive(Clone, Copy)]
struct Flags {
    udp: bool,
    /// The protocol for the metrics.
    protocol: &'static str,
    checking_disabled: bool,
    dnssec_ok: bool,
    /// The RD flag. Without it, only local data and the cache answer.
    recursion_desired: bool,
}

/// The handler of the config that is in use. A reload replaces it.
pub type Current = RwLock<Arc<Handler>>;

/// What goes back to the client.
struct Reply {
    answer: Answer,
    /// The answer comes from a local record.
    authoritative: bool,
    /// For the metrics and the log: what happened and why.
    result: &'static str,
    reason: String,
    /// The number of first answer records that come from the config, a lease or the zone.
    own_records: usize,
    /// The config decides what the last name of the answer has and does not have.
    own_end: bool,
    /// The client must ask again over TCP.
    truncated: bool,
}

impl Reply {
    /// An answer of this server.
    fn local(answer: Answer, reason: &str) -> Reply {
        let own_records = answer.answers.len();
        Reply {
            answer,
            authoritative: true,
            result: "local",
            reason: reason.into(),
            own_records,
            own_end: true,
            truncated: false,
        }
    }
}

impl Handler {
    pub fn new(
        config: Arc<Config>,
        engine: SharedEngine,
        servers: Servers,
        leases: Arc<Watch>,
        downloads: Option<Sender<()>>,
        switches: Arc<Switches>,
        keys: Keys,
    ) -> Handler {
        let cache = Arc::new(Cache::new(config.cache_size(), config.serve_stale()));
        let Servers { upstreams, lan } = servers;
        let upstreams = Arc::new(upstreams);
        Handler {
            config,
            engine,
            cache,
            upstreams,
            lan,
            refreshing: Arc::default(),
            leases,
            _downloads: downloads,
            switches,
            keys,
        }
    }

    /// The TLS setup for new connections.
    pub fn tls(&self) -> Option<Arc<ServerConfig>> {
        self.keys.tls.clone()
    }

    /// The config that this handler uses.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The number of answers in the cache.
    pub fn cache_entries(&self) -> usize {
        self.cache.len()
    }

    /// The name of a client from a record, a reservation or a lease, without the local domain.
    pub fn client_name(&self, client: IpAddr) -> Option<String> {
        let reverse = domain::reverse_name(client);
        let leases = self.leases.map();
        let name = self.config.local_pointer(&reverse).or_else(|| leases.pointer(&reverse))?;
        let short =
            self.config.local_domain().and_then(|domain| name.strip_suffix(domain)?.strip_suffix('.'));
        Some(short.unwrap_or(name).to_owned())
    }

    /// Resolve, then count and log the query.
    async fn answer(&self, query: &Query, client: IpAddr, flags: Flags) -> Reply {
        let started = Instant::now();
        let name = list_name(query.name());
        let mut reply = self.resolve(query, &name, client, flags).await;
        if flags.dnssec_ok {
            self.sign(query, &mut reply, flags.udp).await;
        }
        self.add_negative_soa(query, &name, &mut reply);
        let kind = type_name(query.query_type());
        match reply.result {
            "cached" | "lan_cached" => metrics::answered("cache", started),
            "lan" | "lan_failed" => metrics::answered("lan", started),
            "forwarded" | "failed" => metrics::answered("upstream", started),
            _ => {}
        }
        metrics::query(client, flags.protocol, kind, reply.result);
        if self.config.query_log() {
            let Reply { result, reason, .. } = &reply;
            querylog::write(&querylog::Query { client, name: &name, kind, result, reason });
        }
        reply
    }

    async fn resolve(&self, query: &Query, name: &str, client: IpAddr, flags: Flags) -> Reply {
        let leases = self.leases.map();
        let clients = self.config.clients();
        let mut mac = leases.mac(client);
        if mac.is_none() {
            // Also for a client that the neighbor table has: a new lease can give its name.
            self.leases.read_early();
            if clients.needs_mac(client) {
                mac = NEIGHBORS.mac(client).await;
            }
        }
        if let Some(zone) = &self.keys.zone
            && query.name() == zone.apex()
        {
            // The parent of the zone has the DS records.
            if query.query_type() == RecordType::DS {
                return Reply::local(empty(ResponseCode::NoError), "local name");
            }
            if let Some(record) = zone.apex_record(query.query_type()) {
                let answer = Answer { answers: vec![record], ..empty(ResponseCode::NoError) };
                return Reply::local(answer, "local name");
            }
        }
        if let Some(records) = self.local_records(name, query.query_type(), &leases) {
            return self.local_answer(query, records, &leases, client, flags).await;
        }
        // RFC 4592: a wildcard does not apply to a name that exists, nor to a name below it.
        if let Some(exists) = self.wildcard_stop(name, &leases) {
            let code = if exists { ResponseCode::NoError } else { ResponseCode::NXDomain };
            return Reply::local(empty(code), "local name");
        }
        if let Some(reply) = self.domain_soa(query, name) {
            return reply;
        }

        if query.query_type() == RecordType::PTR
            && let Some(target) = self.config.local_pointer(name).or_else(|| leases.pointer(name))
            && let Some(answer) = pointer_answer(query, target)
        {
            return Reply::local(answer, "local address");
        }

        // The same as `dns.bogusPriv` of Pi-hole: these lookups stay at home. Also the reserved
        // names (RFC 6761, 7686, 8375). A forward, a local record or a lease has priority.
        if let Some(reply) = self.reserved_reply(query, name, &leases) {
            return reply;
        }

        // A signed zone is complete: no other name is in it, and no list applies.
        if self.keys.zone.as_ref().is_some_and(|zone| zone.owns(query.name())) {
            let code = if self.exists(name) { ResponseCode::NoError } else { ResponseCode::NXDomain };
            return Reply::local(empty(code), "local name");
        }
        let groups = clients.groups(&ClientId { ip: Some(client), mac });
        let query_type = match query.query_type() {
            RecordType::A => QueryType::A,
            RecordType::AAAA => QueryType::Aaaa,
            _ => QueryType::Other,
        };
        // One engine for the whole query, also if the lists change now.
        let engine = Arc::clone(&self.engine.read().unwrap_or_else(PoisonError::into_inner));
        let mut decision = engine.decide(name, query_type, groups);
        if self.switches.is_on(&self.config, groups) {
            decision = decision.lights_out();
        }
        let blocked_reply = |block, reason| Reply {
            answer: blocked(query, block),
            authoritative: false,
            result: "blocked",
            reason,
            own_records: 0,
            own_end: false,
            truncated: false,
        };
        let why = || explain::reasons(&self.config, &decision.reason).join("; ");
        match decision.verdict {
            Verdict::Block(block) => {
                for source in block_sources(&self.config, &decision.reason) {
                    metrics::block(&source);
                }
                blocked_reply(block, why())
            }
            Verdict::Allow => self.forward(query, client, flags, why()).await,
            Verdict::Pass => {
                let reply = self.forward(query, client, flags, why()).await;
                // Decide for each client: the cache holds answers, not decisions.
                let decide = |targets: &[String]| {
                    engine.decide_targets(targets.iter().map(String::as_str), query_type, groups)
                };
                match decide(&cname_targets(&reply.answer)) {
                    Verdict::Block(block) => {
                        metrics::block("cname");
                        return blocked_reply(block, "CNAME target".into());
                    }
                    Verdict::Allow => return reply,
                    Verdict::Pass => {}
                }
                // Each service is a choice of the client. An allowed one does not permit the others.
                for target in service_targets(&reply.answer) {
                    if let Verdict::Block(block) = decide(&[target]) {
                        metrics::block("service");
                        return blocked_reply(block, "HTTPS or SVCB target".into());
                    }
                }
                reply
            }
        }
    }

    /// Sign the records of the config, and prove what the zone does not have.
    ///
    /// Data from an upstream never gets a signature, whatever its name is.
    async fn sign(&self, query: &Query, reply: &mut Reply, udp: bool) {
        let Some(zone) = &self.keys.zone else { return };
        let (own_records, own_end) = (reply.own_records, reply.own_end);
        let answer = &mut reply.answer;
        if !matches!(answer.code, ResponseCode::NoError | ResponseCode::NXDomain) {
            return;
        }
        let upstream = answer.answers.split_off(own_records);
        let kind = query.query_type();
        // The name at the end of the CNAME chain of the config.
        let mut owner = query.name().clone();
        for record in &answer.answers {
            if let RData::CNAME(target) = &record.data
                && record.name == owner
                && kind != RecordType::CNAME
            {
                owner = target.0.clone();
            }
        }
        let found = answer.answers.iter().any(|r| r.name == owner && r.record_type() == kind);
        // The parent of the zone proves the DS records, not this key.
        let parent_data = kind == RecordType::DS && &owner == zone.apex();
        let mut proved = false;
        if own_end && !found && !parent_data && zone.owns(&owner) {
            let name = list_name(&owner);
            let mut kinds = self.types_of(&name);
            if &owner == zone.apex() {
                kinds.extend([RecordType::SOA, RecordType::NS, RecordType::DNSKEY]);
            }
            let exists = self.exists(&name);
            match kind {
                // The NSEC record is also there for a name that does not exist.
                RecordType::NSEC => {
                    answer.code = ResponseCode::NoError;
                    answer.answers.extend(zone.denial(&owner, kinds, exists));
                }
                // RFC 8482: one record, so that `ANY` does not say that there is nothing.
                RecordType::ANY if exists => {
                    if answer.answers.iter().all(|r| r.record_type() != RecordType::HINFO) {
                        answer.answers.push(Record::from_rdata(owner.clone(), LOCAL_TTL, hinfo()));
                    }
                }
                RecordType::RRSIG if exists => answer.code = ResponseCode::Refused,
                _ => {
                    if let Some(proof) = zone.denial(&owner, kinds, exists) {
                        answer.code = ResponseCode::NoError;
                        answer.authorities =
                            zone.apex_record(RecordType::SOA).into_iter().chain([proof]).collect();
                        proved = true;
                    }
                }
            }
        }
        let mut sections = vec![std::mem::take(&mut answer.answers)];
        if proved {
            sections.push(std::mem::take(&mut answer.authorities));
        }
        let missing = sections.iter().map(|section| zone.missing(section)).sum();
        if missing == 0 {
            sections.iter_mut().for_each(|section| zone.sign(section));
        } else if udp && !zone.permits(missing) {
            metrics::udp_limited();
            *answer = empty(ResponseCode::NoError);
            reply.truncated = true;
            return;
        } else {
            let zone = Arc::clone(zone);
            let permit = SIGNING.acquire().await;
            // A signature takes much longer than an answer. Other queries must not wait for it.
            let signed = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                sections.iter_mut().for_each(|section| zone.sign(section));
                sections
            });
            let Ok(done) = signed.await else {
                *answer = empty(ResponseCode::ServFail);
                return;
            };
            sections = done;
        }
        let mut sections = sections.into_iter();
        answer.answers = sections.next().unwrap_or_default();
        answer.answers.extend(upstream);
        if let Some(authorities) = sections.next() {
            answer.authorities = authorities;
        }
    }

    /// If the zone has a name: it has a record, or a record is below it.
    fn exists(&self, name: &str) -> bool {
        let apex = self.config.local_domain() == Some(name);
        apex || self.config.has_records_below(name)
            || self.leases.map().addresses(name).is_some()
            || self.leases.map().records().has_below(name)
            || !self.types_of(name).is_empty()
    }

    /// The types of the local records of a name.
    fn types_of(&self, name: &str) -> Vec<RecordType> {
        use RecordType::{A, AAAA, CAA, CNAME, HTTPS, MX, SRV, SSHFP, SVCB, TLSA, TXT};
        let leases = self.leases.map();
        let has = |kind: &RecordType| {
            self.local_records(name, *kind, &leases).is_some_and(|records| {
                if *kind == CNAME {
                    records.cname.is_some()
                } else {
                    records.cname.is_none() && !record_data(&records, *kind).is_empty()
                }
            })
        };
        [A, AAAA, CNAME, TXT, SRV, MX, CAA, HTTPS, SVCB, TLSA, SSHFP].into_iter().filter(has).collect()
    }

    /// The order: a record of the config, a record of Pi-hole, a device name, a wildcard.
    ///
    /// `LeaseMap` ignores a name that a device selects below a wildcard.
    ///
    /// A record without an address or a CNAME adds only its own type to a name.
    fn local_records<'a>(
        &'a self,
        name: &str,
        kind: RecordType,
        leases: &LeaseMap,
    ) -> Option<Cow<'a, LocalRecords>> {
        use RecordType::{DNSKEY, DS, NS, SOA};
        let exact = self.config.local_records(name);
        let answers = |r: &LocalRecords| {
            r.cname.is_some() || !r.addresses.is_empty() || !record_data(r, kind).is_empty()
        };
        if let Some(found) = exact.filter(|r| answers(r)) {
            return Some(Cow::Borrowed(found));
        }
        if let Some(found) = leases.records().get(name) {
            let mut found = found.clone();
            if found.cname.is_none() {
                // dnsmasq also takes an IPv4 address from DHCP when the record has only IPv6.
                let has_v4 = found.addresses.iter().any(IpAddr::is_ipv4);
                let has_v6 = found.addresses.iter().any(IpAddr::is_ipv6);
                let more = leases.addresses(name).unwrap_or_default().iter();
                found.addresses.extend(more.filter(|ip| if ip.is_ipv4() { !has_v4 } else { !has_v6 }));
            }
            return Some(Cow::Owned(found));
        }
        // A device can call itself `com`. Its name must not hide the keys of the real `com`.
        let is_of_zone = matches!(kind, DS | DNSKEY | NS | SOA);
        let is_outside = is_of_zone && !name.contains('.') && !self.config.stays_home(name, false);
        if let Some(addresses) = leases.addresses(name).filter(|_| !is_outside) {
            let addresses = addresses.to_vec();
            return Some(Cow::Owned(LocalRecords { addresses, ..LocalRecords::default() }));
        }
        if let Some(found) = self.config.wildcard_records(name)
            && self.wildcard_stop(name, leases).is_none()
        {
            return Some(Cow::Borrowed(found));
        }
        // A name at home with records has no data for another type. It exists.
        exact.filter(|_| self.config.stays_home(name, true)).map(Cow::Borrowed)
    }

    /// Follow local CNAME records. The upstream resolves a target that is not local.
    ///
    /// The owner of the config chose each target, so the lists do not apply to it.
    async fn local_answer(
        &self,
        query: &Query,
        mut found: Cow<'_, LocalRecords>,
        leases: &LeaseMap,
        client: IpAddr,
        flags: Flags,
    ) -> Reply {
        let kind = query.query_type();
        let mut owner: Name = query.name().clone();
        let mut answer = empty(ResponseCode::NoError);
        while let Some(target) = found.cname.clone() {
            // `check` rejects such a chain in the config, but the records of Pi-hole can make one.
            if answer.answers.len() == records::MAX_CHAIN {
                return Reply::local(empty(ResponseCode::ServFail), "CNAME loop");
            }
            let Ok(next) = Name::from_ascii(format!("{target}.")) else { break };
            let data = RData::CNAME(CNAME(next.clone()));
            answer.answers.push(Record::from_rdata(owner, LOCAL_TTL, data));
            if kind == RecordType::CNAME {
                return Reply::local(answer, "local name");
            }
            owner = next;
            match self.local_records(&target, kind, leases) {
                Some(next) => found = next,
                None => {
                    // RFC 4592: a wildcard does not apply to a target that exists.
                    if let Some(exists) = self.wildcard_stop(&target, leases) {
                        answer.code = if exists { ResponseCode::NoError } else { ResponseCode::NXDomain };
                        return Reply::local(answer, "local CNAME");
                    }
                    let outside = Query::query(owner, kind);
                    let reason = "local CNAME".to_owned();
                    let found = self.forward(&outside, client, flags, reason).await;
                    // Without RD, a target that is not in the cache gives the CNAME records only.
                    if !flags.recursion_desired && found.answer.code == ResponseCode::Refused {
                        let reply = Reply::local(answer, "local CNAME");
                        return Reply { own_end: false, ..reply };
                    }
                    // Only the CNAME records so far are of the config.
                    let own_records = answer.answers.len();
                    let own_end = found.result == "local";
                    answer.code = found.answer.code;
                    answer.answers.extend(found.answer.answers);
                    answer.authorities = found.answer.authorities;
                    // Part of the reply is not local: report it as the upstream part.
                    return Reply { answer, own_records, own_end, ..found };
                }
            }
        }
        let data = record_data(&found, kind).into_iter();
        answer.answers.extend(data.map(|data| Record::from_rdata(owner.clone(), LOCAL_TTL, data)));
        // RFC 8482: one record, so that `ANY` does not say that the name has no data.
        if kind == RecordType::ANY && answer.answers.is_empty() {
            answer.answers.push(Record::from_rdata(owner, LOCAL_TTL, hinfo()));
        }
        Reply::local(answer, "local name")
    }

    /// Get a new answer for an expired one, with no client that waits.
    fn refresh(&self, query: Query, key: Key) {
        let all = self.refreshing.clone();
        if !all.lock().unwrap_or_else(PoisonError::into_inner).insert(key.clone()) {
            return;
        }
        let mark = Refreshing { all, key };
        // At the limit of queries, a later client starts the refresh.
        let Some(permit) = FORWARDS.take_total() else { return };
        let (cache, upstreams) = (self.cache.clone(), self.upstreams.clone());
        tokio::spawn(async move {
            let (answer, edns) = upstreams.ask_signed(query, false, mark.key.dnssec_ok()).await;
            if edns || !mark.key.dnssec_ok() {
                cache.insert(mark.key.clone(), &answer, Instant::now());
            }
            drop((permit, mark));
        });
    }

    /// Ask the cache or an upstream. An answer must not give a public name an address of the home.
    ///
    /// The cache holds the answer as it came, so this check is for each reply.
    async fn forward(&self, query: &Query, client: IpAddr, flags: Flags, reason: String) -> Reply {
        let reply = self.outside_answer(query, client, flags, reason).await;
        // The name of the query decides. An alias for a permitted name can come from an attacker.
        if !has_private_address(&reply.answer) || self.config.permits_private(&list_name(query.name()))
            // The DHCP server decides for its names.
            || reply.result.starts_with("lan")
        {
            return reply;
        }
        metrics::block("private address");
        Reply {
            answer: blocked(query, BlockReply::NoData),
            result: "blocked",
            reason: "private address in the answer".into(),
            ..reply
        }
    }

    async fn outside_answer(&self, query: &Query, client: IpAddr, flags: Flags, reason: String) -> Reply {
        let leases = self.leases.map();
        let name = list_name(query.name());
        if let Some(target) = self.lan_target(query, &name, &leases) {
            let mut reply = self.lan_answer(query, client, target, reason).await;
            // RFC 4592: a name with local records below it exists. Only the NXDOMAIN changes.
            let ends = reply.answer.code == ResponseCode::NXDomain && reply.answer.answers.is_empty();
            if ends && reply.result != "lan_failed" && self.has_local_below(&name, &leases) {
                reply.answer.code = ResponseCode::NoError;
            }
            return reply;
        }
        let checking_disabled = flags.checking_disabled;
        let reply = |answer, result| Reply {
            answer,
            authoritative: false,
            result,
            reason,
            own_records: 0,
            own_end: false,
            truncated: false,
        };
        let address = matches!(query.query_type(), RecordType::A | RecordType::AAAA);
        // The parent of `home.arpa` has the DS record (RFC 8375).
        let parent_data = name == "home.arpa" && query.query_type() == RecordType::DS;
        if self.config.stays_home(&name, address) && !parent_data {
            // The local domain itself exists, and has no data.
            let code = if self.exists(&name) { ResponseCode::NoError } else { ResponseCode::NXDomain };
            return reply(empty(code), "local");
        }
        // A client that validates for itself can get bad data. Do not share it.
        let cached = !checking_disabled;
        // A client with DO needs signatures. A server that validates has them for all queries.
        let dnssec_ok = flags.dnssec_ok && !self.upstreams.validates();
        let key = Key::new(&query.name().to_ascii(), query.query_type()).signed(dnssec_ok);
        if cached {
            let found = self.cache.get(&key, Instant::now());
            // A client that validates must not get signatures that are past their time.
            let found = found.filter(|hit| !(flags.dnssec_ok && hit.old_signatures));
            metrics::cache_lookup(found.as_ref().map(|hit| hit.stale));
            if let Some(hit) = found {
                if hit.stale && flags.recursion_desired {
                    self.refresh(query.clone(), key);
                }
                return reply(hit.answer, "cached");
            }
        }
        // Without RD, only the cache answers.
        if !flags.recursion_desired {
            return reply(empty(ResponseCode::Refused), "refused");
        }
        // Without a limit, a flood of new names uses all the memory.
        let Some(_slot) = FORWARDS.take(client) else {
            return reply(empty(ResponseCode::Refused), "refused");
        };
        let (answer, edns) =
            self.upstreams.ask_signed(query.clone(), checking_disabled, flags.dnssec_ok).await;
        // An upstream without EDNS gives no signatures. Do not keep its answer as a signed one.
        if cached && (edns || !key.dnssec_ok()) {
            self.cache.insert(key, &answer, Instant::now());
        }
        let failed = answer.code == ResponseCode::ServFail;
        reply(answer, if failed { "failed" } else { "forwarded" })
    }
}

/// The mark of one refresh. It goes when the task ends, also after a panic.
struct Refreshing {
    all: Arc<Mutex<HashSet<Key>>>,
    key: Key,
}

impl Drop for Refreshing {
    fn drop(&mut self) {
        self.all.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.key);
    }
}

/// The names of the block metric for one decision.
fn block_sources(config: &Config, reason: &Reason) -> Vec<String> {
    match reason {
        Reason::BlockList(found) => {
            found.iter().map(|f| config.lists()[usize::from(f.list.0)].name.clone()).collect()
        }
        Reason::DenyExact(_) | Reason::DenyRegex(_) => vec!["deny rule".into()],
        Reason::LightsOut => vec!["lights out".into()],
        _ => vec!["special domain".into()],
    }
}

/// A record type as a label. Other types share one label, so that a client cannot make many.
fn type_name(kind: RecordType) -> &'static str {
    match kind {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::CNAME => "CNAME",
        RecordType::DNSKEY => "DNSKEY",
        RecordType::DS => "DS",
        RecordType::HTTPS => "HTTPS",
        RecordType::MX => "MX",
        RecordType::NS => "NS",
        RecordType::PTR => "PTR",
        RecordType::SOA => "SOA",
        RecordType::SRV => "SRV",
        RecordType::SVCB => "SVCB",
        RecordType::TXT => "TXT",
        _ => "other",
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        _ => "other",
    }
}

/// The name in the form that the lists use.
fn list_name(name: &Name) -> String {
    // hickory escapes a hyphen at the start of a label. The lists have such names, without an escape.
    let text = name.to_ascii().replace("\\-", "-");
    // A name that is not valid for a list can still go to the upstream.
    domain::normalize(&text).unwrap_or_else(|_| text.trim_end_matches('.').to_ascii_lowercase())
}

/// The CNAME targets of an answer, in the order of the chain.
fn cname_targets(answer: &Answer) -> Vec<String> {
    let records = answer.answers.iter();
    records
        .filter_map(|record| match &record.data {
            RData::CNAME(target) => Some(list_name(&target.0)),
            _ => None,
        })
        .collect()
}

/// The targets of the HTTPS and SVCB records of an answer. The target `.` is the name itself.
fn service_targets(answer: &Answer) -> Vec<String> {
    let records = answer.answers.iter();
    records
        .filter_map(|record| match &record.data {
            RData::HTTPS(HTTPS(service)) | RData::SVCB(service) => Some(&service.target_name),
            _ => None,
        })
        .filter(|target| !target.is_root())
        .map(list_name)
        .collect()
}

/// If a record of an answer has a private address, also as a hint for a service.
fn has_private_address(answer: &Answer) -> bool {
    let hint = |value: &SvcParamValue| match value {
        SvcParamValue::Ipv4Hint(hints) => hints.0.iter().any(|a| domain::is_private_address(a.0.into())),
        SvcParamValue::Ipv6Hint(hints) => hints.0.iter().any(|a| domain::is_private_address(a.0.into())),
        _ => false,
    };
    let private = |record: &Record| match &record.data {
        RData::A(address) => domain::is_private_address(address.0.into()),
        RData::AAAA(address) => domain::is_private_address(address.0.into()),
        RData::HTTPS(HTTPS(service)) | RData::SVCB(service) => {
            service.svc_params.iter().any(|(_, value)| hint(value))
        }
        _ => false,
    };
    answer.answers.iter().chain(&answer.authorities).any(private)
}

/// An answer with the addresses that fit the query type. Other types get no records.
fn addresses_answer(query: &Query, addresses: &[IpAddr], ttl: u32) -> Answer {
    let name: &Name = query.name();
    let answers = addresses
        .iter()
        .filter_map(|address| address_data(query.query_type(), address))
        .map(|data| Record::from_rdata(name.clone(), ttl, data))
        .collect();
    Answer { code: ResponseCode::NoError, answers, authorities: Vec::new(), secure: false }
}

/// The HINFO record of RFC 8482.
fn hinfo() -> RData {
    RData::HINFO(HINFO::new("RFC8482".into(), String::new()))
}

/// The values of the local records that fit a query type.
fn record_data(records: &LocalRecords, kind: RecordType) -> Vec<RData> {
    match kind {
        RecordType::TXT => records.txt.iter().filter_map(|text| txt(text)).collect(),
        RecordType::SRV => records.srv.iter().filter_map(srv).collect(),
        RecordType::A | RecordType::AAAA => {
            records.addresses.iter().filter_map(|address| address_data(kind, address)).collect()
        }
        _ => records.data.iter().filter(|data| data.record_type() == kind).cloned().collect(),
    }
}

/// A character string of a TXT record has at most 255 bytes.
fn txt(text: &str) -> Option<RData> {
    let mut parts: Vec<&[u8]> = text.as_bytes().chunks(255).collect();
    if parts.is_empty() {
        parts.push(&[]);
    }
    TXT::try_new(parts.into_iter()).ok().map(RData::TXT)
}

fn srv(value: &records::Srv) -> Option<RData> {
    let target = Name::from_ascii(format!("{}.", value.target)).ok()?;
    Some(RData::SRV(SRV::new(value.priority, value.weight, value.port, target)))
}

fn address_data(kind: RecordType, address: &IpAddr) -> Option<RData> {
    match (kind, address) {
        (RecordType::A, IpAddr::V4(ip)) => Some(RData::A(A(*ip))),
        (RecordType::AAAA, IpAddr::V6(ip)) => Some(RData::AAAA(AAAA(*ip))),
        _ => None,
    }
}

/// The PTR record of a local address.
fn pointer_answer(query: &Query, target: &str) -> Option<Answer> {
    let target = Name::from_ascii(format!("{target}.")).ok()?;
    let record = Record::from_rdata(query.name().clone(), LOCAL_TTL, RData::PTR(PTR(target)));
    Some(Answer { answers: vec![record], ..empty(ResponseCode::NoError) })
}

/// Remove the DNSSEC records that the client did not ask for.
fn strip_dnssec(answer: &mut Answer, asked: Option<RecordType>) {
    let wanted = |record: &Record| {
        let kind = record.record_type();
        !matches!(kind, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3) || Some(kind) == asked
    };
    answer.answers.retain(wanted);
    answer.authorities.retain(wanted);
}

fn blocked(query: &Query, block: BlockReply) -> Answer {
    let null = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
    match block {
        BlockReply::NullAddress => addresses_answer(query, &null, BLOCK_TTL),
        BlockReply::NxDomain => Answer { code: ResponseCode::NXDomain, ..addresses_answer(query, &[], 0) },
        BlockReply::NoData => addresses_answer(query, &[], 0),
    }
}

#[async_trait::async_trait]
impl RequestHandler for Handler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        let reply = match request.request_info() {
            Err(_) => refusal(ResponseCode::FormErr),
            Ok(_)
                if request.metadata.message_type != MessageType::Query
                    || request.metadata.op_code != OpCode::Query =>
            {
                refusal(ResponseCode::NotImp)
            }
            // RFC 6891: the reply to a version that is not known is BADVERS.
            Ok(_) if request.edns.as_ref().is_some_and(|e| e.version() > 0) => refusal(ResponseCode::BADVERS),
            // RFC 9824: a type that only a query has gets no answer and no forward.
            Ok(info) if special::query_only(info.query.query_type()).is_some() => {
                refusal(special::query_only(info.query.query_type()).unwrap_or(ResponseCode::FormErr))
            }
            Ok(info) => {
                let query = info.query.original();
                if query.query_class() == DNSClass::IN {
                    // A dual-stack socket gives IPv4 clients as IPv6 addresses.
                    let client = request.src().ip().to_canonical();
                    let flags = Flags {
                        udp: request.protocol() == Protocol::Udp,
                        protocol: protocol_name(request.protocol()),
                        checking_disabled: request.metadata.checking_disabled,
                        dnssec_ok: request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
                        recursion_desired: request.metadata.recursion_desired,
                    };
                    self.answer(query, client, flags).await
                } else {
                    refusal(ResponseCode::NotImp)
                }
            }
        };

        self.send(request, reply, response_handle).await
    }
}

impl Handler {
    /// Tell the client to use TCP, without an answer. The reply is not larger than the query.
    pub async fn send_truncated<R: ResponseHandler>(&self, request: &Request, response_handle: R) {
        let reply = Reply { truncated: true, ..refusal(ResponseCode::NoError) };
        self.send(request, reply, response_handle).await;
    }

    async fn send<R: ResponseHandler>(
        &self,
        request: &Request,
        mut reply: Reply,
        mut response_handle: R,
    ) -> ResponseInfo {
        let dnssec_ok = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        if !dnssec_ok {
            let asked = request.request_info().map(|info| info.query.query_type()).ok();
            strip_dnssec(&mut reply.answer, asked);
        }

        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.truncation = reply.truncated;
        metadata.authoritative = reply.authoritative;
        metadata.response_code = reply.answer.code;
        // RFC 6840 5.8: AD only for a client that asks with AD or DO.
        metadata.authentic_data = reply.answer.secure
            && (request.metadata.authentic_data || dnssec_ok)
            && !request.metadata.checking_disabled;

        let mut builder = MessageResponseBuilder::from_message_request(request);
        let mut edns = request.edns.as_ref().map(|client| {
            let mut edns = Edns::new();
            edns.set_max_payload(client.max_payload().clamp(512, MAX_UDP));
            edns.set_dnssec_ok(dnssec_ok);
            // The high bits of an extended code go in the OPT record.
            edns.set_rcode_high(reply.answer.code.high());
            keepalive(&mut edns, request);
            edns
        });
        if let Some(edns) = &mut edns {
            crate::padding::pad_reply(edns, request, metadata, &reply.answer);
        }
        if let Some(edns) = &edns {
            builder.edns(edns);
        }
        let answer = &reply.answer;
        let response = builder.build(metadata, &answer.answers, &answer.authorities, [], []);
        match response_handle.send_response(response).await {
            Ok(info) => info,
            Err(error) => {
                log::repeated("reply", format!("warning: cannot send a reply to {}: {error}", request.src()));
                Header { metadata, counts: HeaderCounts::default() }.into()
            }
        }
    }
}

/// Tell a TCP or DoT client the idle time, if it sent an empty edns-tcp-keepalive option (RFC 7828).
/// The time has units of 100 ms. A UDP query with the option gets no option.
fn keepalive(edns: &mut Edns, request: &Request) {
    let asked = request.edns.as_ref().and_then(|client| client.option(EdnsCode::Keepalive));
    if request.protocol() == Protocol::Udp
        || !matches!(asked, Some(EdnsOption::Unknown(_, data)) if data.is_empty())
    {
        return;
    }
    let units = u16::try_from(crate::listen::tcp_idle().as_millis() / 100).unwrap_or(u16::MAX);
    edns.options_mut().insert(EdnsOption::Unknown(11, units.to_be_bytes().to_vec()));
}

/// An answer without records.
fn empty(code: ResponseCode) -> Answer {
    Answer { code, answers: Vec::new(), authorities: Vec::new(), secure: false }
}

fn refusal(code: ResponseCode) -> Reply {
    Reply {
        answer: empty(code),
        authoritative: false,
        result: "refused",
        reason: String::new(),
        own_records: 0,
        own_end: false,
        truncated: false,
    }
}
