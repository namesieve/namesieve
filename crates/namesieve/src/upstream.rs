//! Forward queries to the upstream servers, and validate the answers.

use crate::cache::{Answer, set_type};
use crate::chain::{ChainCache, WORK};
use crate::log;
use crate::policy::{self, Work};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverOpts};
use hickory_resolver::net::dnssec::DnssecDnsHandle;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::FirstAnswer;
use hickory_resolver::net::{DnsError, DnsHandle, NetError};
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::dnssec::{Proof, TrustAnchors};
use hickory_resolver::proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, Query, ResponseCode,
};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::BinEncodable;
use hickory_resolver::{NameServerPool, PoolContext, TlsConfig};
use namesieve_core::config::Upstream;
use namesieve_core::domain::is_private_reverse;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinSet;

type Pool = NameServerPool<TokioRuntimeProvider>;

/// Above this count of NSEC3 iterations, an answer gets `ServFail`. RFC 9276, section 4: the point where
/// an answer is not secure is the same, so an attacker cannot make a zone insecure with a high count.
const NSEC3_LIMIT: u16 = 150;
/// Most validation results that stay. Each holds its records. `chain` limits their size.
/// A result that leaves costs one more signature check.
const VALIDATIONS: usize = 64;
/// Longest time of one validation, and of all validations for a chain of CNAME records. Each query to the upstream has its own limit. This one is for a fault that
/// makes a validation wait for itself: it must not keep the place of a client query.
const VALIDATION_TIME: Duration = Duration::from_secs(20);
/// Most targets of CNAME records that one client query asks for, if the reply has no records for them.
const TARGETS: usize = 3;
/// The threads of the validations.
static THREADS: Mutex<Option<Runtime>> = Mutex::new(None);
/// Time in which queries to the upstream have no EDNS after it answered FORMERR or NOTIMP to one.
const LEGACY_TIME: Duration = Duration::from_secs(60);
/// Time in which the names have no random case after a server changed the case and had no TCP.
const FOLD_TIME: Duration = Duration::from_secs(300);
/// Longest wait for the second query, without the check of the case.
const FOLD_WAIT: Duration = Duration::from_secs(1);

/// A time that ends by itself.
struct Period {
    started: Instant,
    /// The end, in milliseconds after `started`.
    until: AtomicU64,
}

impl Period {
    fn new() -> Period {
        Period { started: Instant::now(), until: AtomicU64::new(0) }
    }

    fn millis(time: Duration) -> u64 {
        u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
    }

    fn is_active(&self) -> bool {
        Period::millis(self.started.elapsed()) < self.until.load(Ordering::Relaxed)
    }

    fn start(&self, length: Duration) {
        self.until.store(Period::millis(self.started.elapsed() + length), Ordering::Relaxed);
    }
}

/// The upstream servers. The pool selects a server and tries again after an error.
pub struct Upstreams {
    pool: Pool,
    /// Present if DNSSEC is on.
    validator: Option<Validator>,
    /// Negative trust anchors, with the end time of some in seconds since 1970.
    unvalidated: Vec<(Name, Option<u64>)>,
    /// The warnings can have the names of the queries.
    log_names: bool,
    /// Pad the queries, because all servers use DoT (RFC 8467).
    pad: bool,
    /// Use random case in the names (0x20).
    random_case: bool,
    /// The queries have no EDNS.
    no_edns: Period,
    /// An answer had an OPT record, so the upstream knows EDNS.
    edns_works: AtomicBool,
    /// The names have no random case.
    no_random_case: Period,
}

impl Upstreams {
    /// `anchors` are the trusted keys. `None` turns DNSSEC off.
    /// Names in or below an `unvalidated` domain are not validated.
    pub fn new(
        servers: &[Upstream],
        anchors: Option<TrustAnchors>,
        unvalidated: &[(String, Option<u64>)],
        log_names: bool,
    ) -> Result<Upstreams, String> {
        let pad = servers.iter().all(|server| server.tls);
        let tls = TlsConfig { config: crate::tls::upstream()? };
        let context = Arc::new(PoolContext::new(ResolverOpts::default(), tls));
        let servers = servers.iter().map(name_server);
        let pool = NameServerPool::from_config(servers, context, TokioRuntimeProvider::default());
        let validator = anchors.map(|anchors| Validator::new(pool.clone(), anchors)).transpose()?;
        Ok(Upstreams {
            pool,
            validator,
            unvalidated: anchor_names(unvalidated)?,
            log_names,
            pad,
            // The check of the case is only for UDP.
            random_case: !pad,
            no_edns: Period::new(),
            edns_works: AtomicBool::new(false),
            no_random_case: Period::new(),
        })
    }

    /// Send the names as they are.
    pub fn without_random_case(self) -> Upstreams {
        Upstreams { random_case: false, ..self }
    }

    /// If this server validates the answers. It then asks for signatures for all queries.
    pub fn validates(&self) -> bool {
        self.validator.is_some()
    }

    /// If `name` is below a negative trust anchor that has not ended.
    fn is_unvalidated(&self, name: &Name) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs());
        is_active(name, &self.unvalidated, now)
    }

    /// Ask the upstream servers. An error gives a `ServFail` answer.
    ///
    /// With `checking_disabled` the client validates for itself.
    pub async fn ask(&self, query: Query, checking_disabled: bool) -> Answer {
        self.ask_signed(query, checking_disabled, false).await.0
    }

    /// Ask the upstream servers. With `dnssec_ok` the query has the DO flag also if DNSSEC is off.
    /// A client that validates for itself needs the signatures (RFC 4035 section 3.2.1).
    /// The second value is false if the query had no EDNS, and so no DO flag.
    pub async fn ask_signed(&self, query: Query, checking_disabled: bool, dnssec_ok: bool) -> (Answer, bool) {
        let (name, kind) = (query.name().clone(), query.query_type());
        // The targets share the work of the client query.
        let work = Arc::new(Work::new(policy::QUERY_WORK));
        let deadline = tokio::time::Instant::now() + VALIDATION_TIME;
        let (mut answer, edns) = self.ask_servers(query, checking_disabled, dnssec_ok, &work).await;
        answer.keep_related(&name);
        if self.validator.is_some() && !checking_disabled {
            let proven = self.with_proven_end(answer, name, kind, &work);
            let proven = tokio::time::timeout_at(deadline, proven).await;
            answer = proven.unwrap_or_else(|_| failed(ResponseCode::ServFail));
        }
        answer.tidy_ttls();
        (answer, edns)
    }

    /// `hickory` does not check the proof that the target of a CNAME record does not exist or has no
    /// record of the asked type (RFC 4035 section 5.4). Ask for the target itself, which has the full
    /// check. An attacker can also change a CNAME record that is not secure, so such a chain has no
    /// more queries.
    async fn with_proven_end(
        &self,
        mut answer: Answer,
        mut name: Name,
        kind: RecordType,
        work: &Arc<Work>,
    ) -> Answer {
        for asked in 0..=TARGETS {
            match chain_end(&answer, &name, kind) {
                End::Checked => return answer,
                // The response code has no signature.
                End::Exists => return Answer { code: ResponseCode::NoError, ..answer },
                End::Open(target) if asked < TARGETS => name = target,
                End::Open(_) | End::Loop => break,
            }
            let query = Query::query(name.clone(), kind);
            let mut target = self.ask_servers(query, false, false, work).await.0;
            target.keep_related(&name);
            if !matches!(target.code, ResponseCode::NoError | ResponseCode::NXDomain) {
                break;
            }
            answer.answers.retain(|record| record.name != name);
            keep_proofs(&mut answer.authorities, &target.authorities);
            answer.secure = target.secure && is_secure(answer.answers.iter().chain(&answer.authorities));
            answer.answers.append(&mut target.answers);
            answer.authorities.append(&mut target.authorities);
            answer.code = target.code;
        }
        failed(ResponseCode::ServFail)
    }

    /// Send a query without DNSSEC validation. A server that answers FORMERR or NOTIMP to a query
    /// with EDNS gets one more query without it (RFC 6891 section 7). If the server answers that
    /// one, the next queries in `LEGACY_TIME` have no EDNS, so a server without EDNS costs one
    /// more query only once in a while. After one answer with an OPT record, the server knows EDNS.
    /// Then an error is only for its own name, because the server of a domain can cause it.
    ///
    /// The second value is false if the answer is for a query without EDNS.
    async fn send_plain(
        &self,
        query: Query,
        mut options: DnsRequestOptions,
        checking_disabled: bool,
    ) -> (Result<DnsResponse, NetError>, bool) {
        let legacy = self.no_edns.is_active();
        let first = request(query.clone(), options, checking_disabled, self.pad, !legacy);
        let first = self.send_request(first).await;
        if legacy {
            return (first, false);
        }
        if matches!(&first, Ok(response) if response.edns.is_some()) {
            self.edns_works.store(true, Ordering::Relaxed);
        }
        if !refuses_edns(&first) {
            return (first, true);
        }
        options.use_edns = false;
        let second = self.send_request(request(query, options, checking_disabled, false, false)).await;
        if is_answer(&second) && !self.edns_works.load(Ordering::Relaxed) {
            self.no_edns.start(LEGACY_TIME);
        }
        (second, false)
    }

    /// Send a request with random case in the name. After a reply with a wrong case, hickory asks
    /// over TCP. If that fails, ask once more without the check. Only a reply that shows that the
    /// server changes the case turns the random case off for `FOLD_TIME`.
    async fn send_request(&self, request: DnsRequest) -> Result<DnsResponse, NetError> {
        if !self.random_case || self.no_random_case.is_active() {
            return self.pool.send(request).first_answer().await;
        }
        let first = self.pool.send(with_random_case(request.clone())).first_answer().await;
        if !matches!(&first, Err(error) if error.is_transport_error()) {
            return first;
        }
        let mut second = with_random_case(request);
        second.options_mut().case_randomization = false;
        let sent = second.queries.first().map(|query| query.name().clone());
        let second = tokio::time::timeout(FOLD_WAIT, self.pool.send(second).first_answer()).await;
        let Ok(second) = second else { return first };
        if matches!(&second, Err(error) if error.is_transport_error()) {
            return first;
        }
        if sent.is_some_and(|sent| folds_case(&second, &sent)) {
            self.no_random_case.start(FOLD_TIME);
        }
        second
    }

    async fn ask_servers(
        &self,
        query: Query,
        checking_disabled: bool,
        dnssec_ok: bool,
        work: &Arc<Work>,
    ) -> (Answer, bool) {
        let mut options = DnsRequestOptions::default();
        options.use_edns = true;
        options.recursion_desired = true;
        options.edns_set_dnssec_ok = self.validator.is_some() || dnssec_ok;
        let name = query.name().clone();
        let text = name.to_ascii().to_ascii_lowercase();
        let text = text.trim_end_matches('.');
        let skip = is_private_reverse(text) || self.is_unvalidated(&name);
        let validator = self.validator.as_ref().filter(|_| !checking_disabled && !skip);
        let shown = self.log_names.then_some(&name);
        let (result, edns) = match validator {
            Some(validator) => (validator.ask(query, options, work).await, true),
            None => {
                let unchecked = checking_disabled || (self.validator.is_some() && skip);
                self.send_plain(query, options, unchecked).await
            }
        };
        let answer = match result {
            Ok(response) if validator.is_some() => validated(&response, shown),
            Ok(response) => answer(&response, false),
            // hickory gives an answer without records as an error.
            Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
                let authorities = match (&none.authorities, &none.soa) {
                    (Some(records), _) => records.to_vec(),
                    (None, Some(soa)) => vec![soa.as_ref().clone().into_record_of_rdata()],
                    (None, None) => Vec::new(),
                };
                Answer { authorities, ..failed(passed(none.response_code)) }
            }
            // A negative answer without proof is correct for a zone that is not signed.
            Err(NetError::Dns(DnsError::Nsec { response, proof: Proof::Insecure, .. })) => {
                unproven(&response, shown)
            }
            Err(NetError::Dns(DnsError::Nsec { .. })) => bogus(shown),
            Err(NetError::Dns(DnsError::ResponseCode(code))) => failed(passed(code)),
            Err(error) => {
                // Other errors can have the name in their text.
                let safe = matches!(
                    error,
                    NetError::Timeout | NetError::Io(_) | NetError::NoConnections | NetError::Message(_)
                );
                let line = if safe || self.log_names {
                    format!("warning: upstream query failed: {error}")
                } else {
                    "warning: upstream query failed".into()
                };
                log::repeated("upstream", line);
                failed(ResponseCode::ServFail)
            }
        };
        (answer, edns)
    }
}

/// Use random case in the name of the query, and check it in the reply (0x20, draft-vixie-dnsext-dns0x20).
/// This is only for UDP. If a server does not keep the case, hickory asks it again over TCP, which
/// has no check. A reply of a server that keeps the case has random case in its names.
/// `Answer::keep_related` gives them the case of the client.
fn with_random_case(request: DnsRequest) -> DnsRequest {
    let mut request = request;
    let original = request.queries.first().cloned();
    if let Some(query) = request.queries.first_mut() {
        query.name.randomize_label_case();
    }
    request.options_mut().case_randomization = true;
    request.with_original_query(original)
}

/// If the upstream changed the random case of the name `sent` to lower case.
fn folds_case(result: &Result<DnsResponse, NetError>, sent: &Name) -> bool {
    let name = match result {
        Ok(response) => response.queries.first().map(Query::name),
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => Some(none.query.name()),
        Err(_) => None,
    };
    let lower = sent.to_lowercase();
    !sent.eq_case(&lower) && name.is_some_and(|name| name.eq_case(&lower))
}

/// If the upstream refused the query because of its OPT record.
fn refuses_edns(result: &Result<DnsResponse, NetError>) -> bool {
    let refused = [ResponseCode::FormErr, ResponseCode::NotImp, ResponseCode::BADVERS];
    matches!(result, Err(NetError::Dns(DnsError::ResponseCode(code))) if refused.contains(code))
}

/// If the upstream gave an answer, also one without records. Not a failure of the server.
fn is_answer(result: &Result<DnsResponse, NetError>) -> bool {
    matches!(result, Ok(_) | Err(NetError::Dns(DnsError::NoRecordsFound(_))))
}

/// The DNSSEC validation. It has its own threads, so that it cannot stop the other work of the server.
struct Validator {
    handle: DnssecDnsHandle<ChainCache<Pool>>,
    chain: ChainCache<Pool>,
    threads: Handle,
}

impl Validator {
    fn new(pool: Pool, anchors: TrustAnchors) -> Result<Validator, String> {
        let anchors = Arc::new(anchors);
        let chain = ChainCache::new(pool, Arc::clone(&anchors));
        let handle = DnssecDnsHandle::with_trust_anchor(chain.clone(), anchors)
            // Lower than the defaults of hickory. RFC 9276 asks zones to use no iterations.
            .nsec3_iteration_limits(Some(NSEC3_LIMIT), Some(NSEC3_LIMIT))
            .validation_cache_size(VALIDATIONS)
            // Do not keep a failure. One query that has no more work or gets no reply below a zone would
            // make this zone fail for all clients.
            .negative_validation_ttl(Duration::ZERO..=Duration::ZERO);
        Ok(Validator { handle, chain, threads: threads()? })
    }

    async fn ask(
        &self,
        query: Query,
        options: DnsRequestOptions,
        work: &Arc<Work>,
    ) -> Result<DnsResponse, NetError> {
        work.start_question();
        let (handle, chain) = (self.handle.clone(), self.chain.clone());
        // The set stops the task if the client query stops.
        let mut task = JoinSet::new();
        let lookup = async move {
            let result = handle.lookup(query, options).first_answer().await;
            without_sha1(result, &handle, &chain, options).await
        };
        task.spawn_on(WORK.scope(Arc::clone(work), lookup), &self.threads);
        let result = tokio::time::timeout(VALIDATION_TIME, task.join_next()).await;
        result.ok().flatten().and_then(Result::ok).unwrap_or(Err(NetError::Message("the validation stopped")))
    }
}

/// The threads of the validations: one less than the CPU cores, but at least one. A reload keeps them.
fn threads() -> Result<Handle, String> {
    let mut threads = THREADS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(runtime) = &*threads {
        return Ok(runtime.handle().clone());
    }
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = Builder::new_multi_thread()
        .worker_threads(cores.saturating_sub(1).max(1))
        .thread_name("dnssec")
        // Look for replies and new queries after each signature check, not after many.
        .event_interval(1)
        .global_queue_interval(1)
        .enable_all()
        .build()
        .map_err(|e| format!("error: cannot start the threads of the validation: {e}"))?;
    let handle = runtime.handle().clone();
    *threads = Some(runtime);
    Ok(handle)
}

/// RFC 9905: a zone that has only DS records for RSASHA1 is not secure, and also the zones below it.
/// `hickory` does not know this rule, so change the proof of their records.
async fn without_sha1(
    mut result: Result<DnsResponse, NetError>,
    handle: &DnssecDnsHandle<ChainCache<Pool>>,
    chain: &ChainCache<Pool>,
    options: DnsRequestOptions,
) -> Result<DnsResponse, NetError> {
    let mut zones: Vec<(Name, bool)> = Vec::new();
    let (response, denial): (&mut Message, _) = match &mut result {
        Ok(response) => (response, None),
        Err(NetError::Dns(DnsError::Nsec { query, response, proof, .. })) => {
            (&mut **response, Some((query.name().clone(), proof)))
        }
        Err(_) => return result,
    };
    let records = response.answers.iter_mut().chain(&mut response.authorities);
    let proofs = records.map(|record| (record.name.clone(), &mut record.proof));
    for (name, proof) in proofs.chain(denial) {
        let Some(zone) = chain.sha1_zone(&name) else { continue };
        if *proof != Proof::Secure {
            // A false DS reply must not open a secure zone, so validate it.
            let known = zones.iter().find(|(known, _)| *known == zone).map(|(_, sha1)| *sha1);
            let sha1 = match known {
                Some(sha1) => sha1,
                None => {
                    let sha1 = has_only_sha1(&zone, handle, options).await;
                    zones.push((zone, sha1));
                    sha1
                }
            };
            if !sha1 {
                continue;
            }
        }
        *proof = Proof::Insecure;
    }
    result
}

/// If a secure DS set of `zone` has only RSASHA1.
async fn has_only_sha1(
    zone: &Name,
    handle: &DnssecDnsHandle<ChainCache<Pool>>,
    options: DnsRequestOptions,
) -> bool {
    let query = Query::query(zone.clone(), RecordType::DS);
    let Ok(response) = handle.lookup(query, options).first_answer().await else { return false };
    let mut set = response.answers.iter().filter(|r| r.record_type() == RecordType::DS);
    set.all(|record| record.proof == Proof::Secure)
        && policy::is_only_sha1(&policy::ds_set(zone, &response.answers))
}

fn anchor_names(anchors: &[(String, Option<u64>)]) -> Result<Vec<(Name, Option<u64>)>, String> {
    let parse = |(domain, end): &(String, Option<u64>)| match Name::from_ascii(domain) {
        Ok(name) => Ok((name, *end)),
        Err(e) => Err(format!("error: negative trust anchor {domain}: {e}")),
    };
    anchors.iter().map(parse).collect()
}

/// If `name` is one of the `anchors` or below one, and the anchor has no end or an end after `now`.
/// The match is by label, without case. If all of them have ended, there is a warning.
fn is_active(name: &Name, anchors: &[(Name, Option<u64>)], now: u64) -> bool {
    let mut ended = None;
    for (anchor, end) in anchors.iter().filter(|(anchor, _)| anchor.zone_of(name)) {
        if end.is_none_or(|end| now < end) {
            return true;
        }
        ended = Some(anchor);
    }
    if let Some(anchor) = ended {
        log::repeated("dnssec", format!("warning: the negative trust anchor {anchor} has ended"));
    }
    false
}

/// A request with the CD flag as the client set it. With `pad`, its size is a multiple of 128.
/// Without `edns`, it has no OPT record.
fn request(
    query: Query,
    options: DnsRequestOptions,
    checking_disabled: bool,
    pad: bool,
    edns: bool,
) -> DnsRequest {
    let mut message = Message::query();
    message.add_query(query);
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = checking_disabled;
    if !edns {
        return DnsRequest::new(message, options);
    }
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(options.edns_set_dnssec_ok);
    message.set_edns(edns);
    if pad
        && let Some(padding) = message
            .to_bytes()
            .ok()
            .and_then(|bytes| crate::padding::option(bytes.len(), crate::padding::QUERY_BLOCK))
    {
        message.edns.iter_mut().for_each(|edns| edns.options_mut().insert(padding.clone()));
    }
    DnsRequest::new(message, options)
}

/// `ServFail`, with a warning. Without `name`, the config does not permit names in the log.
fn bogus(name: Option<&Name>) -> Answer {
    let name = name.map_or(String::new(), |name| format!(": {name}"));
    log::repeated("dnssec", format!("warning: DNSSEC validation failed{name}"));
    failed(ResponseCode::ServFail)
}

/// The answer, or `ServFail` if a record did not validate.
fn validated(response: &DnsResponse, shown: Option<&Name>) -> Answer {
    let records = || response.answers.iter().chain(&response.authorities);
    if signed(records()).any(|r| matches!(r.proof, Proof::Bogus | Proof::Indeterminate)) {
        return bogus(shown);
    }
    answer(response, is_secure(records()))
}

/// The records without the signatures. Only the signature that was used has a proof.
fn signed<'a>(records: impl Iterator<Item = &'a Record>) -> impl Iterator<Item = &'a Record> {
    records.filter(|record| record.record_type() != RecordType::RRSIG)
}

/// If there are records, and a signature that is not RSASHA1 proved each one.
fn is_secure<'a>(records: impl Iterator<Item = &'a Record> + Clone) -> bool {
    signed(records.clone()).next().is_some()
        && signed(records.clone()).all(|record| record.proof == Proof::Secure)
        && !uses_sha1(records)
}

/// The end of a CNAME chain.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The validation has checked it, or the chain is not secure.
    Checked,
    /// It has a secure record of the asked type.
    Exists,
    /// The reply has no record of the asked type for this target.
    Open(Name),
    /// The CNAME records have no end.
    Loop,
}

/// Follow the CNAME records from `name`.
fn chain_end(answer: &Answer, name: &Name, asked: RecordType) -> End {
    let records = || signed(answer.answers.iter());
    if records().next().is_none() || records().any(|record| record.proof != Proof::Secure) {
        return End::Checked;
    }
    let mut end = name;
    if !matches!(asked, RecordType::CNAME | RecordType::ANY) {
        let target = |name: &Name| {
            records().find_map(|record| match &record.data {
                RData::CNAME(target) if record.name == *name => Some(&target.0),
                _ => None,
            })
        };
        let mut steps = 0;
        while let Some(next) = target(end) {
            // Each record is for one step.
            if steps == answer.answers.len() {
                return End::Loop;
            }
            steps += 1;
            end = next;
        }
    }
    let is_asked = |kind| asked == RecordType::ANY || kind == asked;
    if records().any(|record| record.name == *end && is_asked(record.record_type())) {
        End::Exists
    } else if end == name {
        End::Checked
    } else {
        End::Open(end.clone())
    }
}

/// Keep the secure NSEC and NSEC3 records that are not in `new`, with their signatures. They can prove that
/// a CNAME record comes from a wildcard (RFC 4035 section 3.1.3.3). A client that validates needs them.
fn keep_proofs(old: &mut Vec<Record>, new: &[Record]) {
    let is_proof = |kind| matches!(kind, RecordType::NSEC | RecordType::NSEC3);
    let secure: Vec<Name> = signed(old.iter())
        .filter(|record| is_proof(record.record_type()) && record.proof == Proof::Secure)
        .map(|record| record.name.clone())
        .collect();
    old.retain(|record| {
        let kind = set_type(record);
        let is_new = new.iter().any(|other| other.name == record.name && set_type(other) == kind);
        is_proof(kind) && secure.contains(&record.name) && !is_new
    });
}

/// If a signature that proved a record uses RSASHA1 or RSASHA1-NSEC3-SHA1 (RFC 9905). This is for a
/// zone that also has a DS record or a trust anchor for another algorithm.
fn uses_sha1<'a>(mut records: impl Iterator<Item = &'a Record>) -> bool {
    records.any(|record| match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) => {
            record.proof == Proof::Secure && policy::is_sha1_algorithm(signature.input().algorithm)
        }
        _ => false,
    })
}

/// A negative answer that has no proof. A bogus record still gives `ServFail`.
fn unproven(response: &DnsResponse, shown: Option<&Name>) -> Answer {
    Answer { secure: false, ..validated(response, shown) }
}

fn answer(response: &DnsResponse, secure: bool) -> Answer {
    Answer {
        code: passed(response.response_code),
        answers: response.answers.clone(),
        authorities: response.authorities.clone(),
        secure,
    }
}

fn failed(code: ResponseCode) -> Answer {
    Answer { code, answers: Vec::new(), authorities: Vec::new(), secure: false }
}

/// Other codes tell the client that its own query is bad.
fn passed(code: ResponseCode) -> ResponseCode {
    match code {
        ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::Refused => code,
        _ => ResponseCode::ServFail,
    }
}

/// A plain server uses UDP, and TCP for large answers.
fn name_server(upstream: &Upstream) -> NameServerConfig {
    let ip = upstream.address.ip();
    let mut connections = if upstream.tls {
        // The certificate of the server must name its IP address.
        vec![ConnectionConfig::tls(Arc::from(ip.to_string()))]
    } else {
        vec![ConnectionConfig::udp(), ConnectionConfig::tcp()]
    };
    for connection in &mut connections {
        connection.port = upstream.address.port();
    }
    NameServerConfig::new(ip, true, connections)
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_anchor_ends_at_its_end_time() {
        let list =
            [("a.example", Some(100)), ("b.example", None), ("c.example", Some(100)), ("c.example", None)];
        let anchors = super::anchor_names(&list.map(|(name, end)| (name.to_owned(), end))).unwrap();
        let active = |name: &str, now| {
            let name = hickory_resolver::proto::rr::Name::from_ascii(name).unwrap();
            super::is_active(&name, &anchors, now)
        };
        assert!(active("x.a.example.", 99));
        assert!(!active("x.a.example.", 100));
        // An anchor without an end stays.
        assert!(active("x.b.example.", u64::MAX));
        // Also if the same domain has an entry that has ended.
        assert!(active("x.c.example.", u64::MAX));
    }

    #[test]
    fn an_anchor_matches_by_label() {
        let anchors = super::anchor_names(&[("bogus.signed.test".to_owned(), None)]).unwrap();
        let below = |name: &str| {
            let name = hickory_resolver::proto::rr::Name::from_ascii(name).unwrap();
            super::is_active(&name, &anchors, 0)
        };
        assert!(below("bogus.signed.test.") && below("A.Bogus.Signed.test."));
        assert!(!below("xbogus.signed.test.") && !below("signed.test."));
        // One label with a dot in it is not two labels.
        assert!(!below("x\\.bogus.signed.test."));
    }

    use super::*;
    use hickory_resolver::proto::dnssec::Algorithm;
    use hickory_resolver::proto::op::OpCode;
    use hickory_resolver::proto::rr::rdata::{A, CNAME};
    use hickory_resolver::proto::rr::{Name, RData};

    fn response(proof: Proof) -> DnsResponse {
        let data = RData::A(A::new(192, 0, 2, 1));
        let mut record = Record::from_rdata(Name::from_ascii("a.example.").unwrap(), 60, data);
        record.proof = proof;
        let mut message = Message::response(0, OpCode::Query);
        message.add_answer(record);
        DnsResponse::from_message(message).unwrap()
    }

    /// A validated answer with a signature that has this algorithm and proof.
    fn signed_answer(algorithm: Algorithm, proof: Proof) -> Answer {
        use hickory_resolver::proto::dnssec::rdata::{RRSIG, SigInput};
        use hickory_resolver::proto::rr::SerialNumber;
        let input = SigInput {
            type_covered: RecordType::A,
            algorithm,
            num_labels: 2,
            original_ttl: 60,
            sig_expiration: SerialNumber::new(2_000_000_000),
            sig_inception: SerialNumber::new(1_000_000_000),
            key_tag: 1,
            signer_name: Name::from_ascii("example.").unwrap(),
        };
        let data = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![1; 64])));
        let mut signature = Record::from_rdata(Name::from_ascii("a.example.").unwrap(), 60, data);
        signature.proof = proof;
        let mut message = Message::response(0, OpCode::Query);
        message.add_answer(response(Proof::Secure).answers[0].clone());
        message.add_answer(signature);
        validated(&DnsResponse::from_message(message).unwrap(), None)
    }

    #[test]
    #[allow(deprecated)]
    fn an_answer_that_a_sha1_signature_proves_is_not_secure() {
        for algorithm in [Algorithm::RSASHA1, Algorithm::RSASHA1NSEC3SHA1] {
            let answer = signed_answer(algorithm, Proof::Secure);
            // The answer is not refused, but it has no AD flag.
            assert_eq!((answer.code, answer.answers.len(), answer.secure), (ResponseCode::NoError, 2, false));
        }
        assert!(signed_answer(Algorithm::RSASHA256, Proof::Secure).secure);
    }

    #[test]
    fn a_chain_ends_at_the_last_target() {
        let name = |text: &str| Name::from_ascii(text).unwrap();
        let record = |owner: &str, data, proof| {
            let mut record = Record::from_rdata(name(owner), 60, data);
            record.proof = proof;
            record
        };
        let alias =
            |owner: &str, target: &str| record(owner, RData::CNAME(CNAME(name(target))), Proof::Secure);
        let address = |owner: &str| record(owner, RData::A(A::new(192, 0, 2, 1)), Proof::Secure);
        let end = |answers: &[Record], asked| {
            // A false code does not change the end.
            let code = ResponseCode::NXDomain;
            let answer = Answer { code, answers: answers.to_vec(), authorities: Vec::new(), secure: true };
            chain_end(&answer, &name("a.example."), asked)
        };
        let (a, b) = (alias("a.example.", "b.example."), alias("b.example.", "c.example."));
        let open = |target| End::Open(name(target));
        assert_eq!(end(&[b.clone(), a.clone()], RecordType::A), open("c.example."));
        assert_eq!(end(&[a.clone(), b.clone(), address("c.example.")], RecordType::A), End::Exists);
        // The record must be at the end, not at the name that has the CNAME record.
        assert_eq!(end(&[a.clone(), address("a.example.")], RecordType::A), open("b.example."));
        assert_eq!(end(std::slice::from_ref(&a), RecordType::CNAME), End::Exists);
        assert_eq!(end(std::slice::from_ref(&a), RecordType::ANY), End::Exists);
        assert_eq!(end(&[address("a.example.")], RecordType::A), End::Exists);
        // The validation has checked a denial for the name of the query.
        assert_eq!(end(&[], RecordType::A), End::Checked);
        assert_eq!(end(&[address("a.example.")], RecordType::AAAA), End::Checked);
        let insecure = record("a.example.", a.data.clone(), Proof::Insecure);
        assert_eq!(end(&[insecure], RecordType::A), End::Checked);
        // A loop is not a checked denial, also if it does not go back to the first name.
        let back = |target| alias("b.example.", target);
        assert_eq!(end(&[a.clone(), back("a.example.")], RecordType::A), End::Loop);
        assert_eq!(end(&[a, back("b.example.")], RecordType::A), End::Loop);
    }

    #[test]
    fn a_padded_query_has_a_size_that_is_a_multiple_of_128() {
        for text in ["a.example.", "much-longer-name.example.", "x.y.z.a.b.c.d.e.f.g.h.example."] {
            let query = Query::query(Name::from_ascii(text).unwrap(), RecordType::A);
            let size = |pad| {
                request(query.clone(), DnsRequestOptions::default(), false, pad, true)
                    .to_bytes()
                    .unwrap()
                    .len()
            };
            assert_eq!(size(true) % 128, 0, "{text}");
            assert!(size(false) < size(true) + 1 && size(false) % 128 != 0, "{text}");
        }
    }

    #[test]
    fn only_an_answer_without_edns_support_gets_a_second_query() {
        let code = |code| Err(NetError::Dns(DnsError::ResponseCode(code)));
        for refused in [ResponseCode::FormErr, ResponseCode::NotImp, ResponseCode::BADVERS] {
            assert!(refuses_edns(&code(refused)));
        }
        for other in [ResponseCode::ServFail, ResponseCode::Refused] {
            assert!(!refuses_edns(&code(other)));
        }
        assert!(!refuses_edns(&Err(NetError::Timeout)) && !refuses_edns(&Ok(response(Proof::Secure))));
        assert!(is_answer(&Ok(response(Proof::Secure))) && !is_answer(&Err(NetError::Timeout)));
        assert!(!is_answer(&code(ResponseCode::FormErr)));
    }

    #[test]
    fn only_a_reply_in_lower_case_shows_a_server_that_changes_the_case() {
        let sent = Name::from_ascii("Www.ExAmple.").unwrap();
        let reply = |text: &str| {
            let mut message = Message::response(0, OpCode::Query);
            message.add_query(Query::query(Name::from_ascii(text).unwrap(), RecordType::A));
            Ok(DnsResponse::from_message(message).unwrap())
        };
        assert!(folds_case(&reply("www.example."), &sent));
        assert!(!folds_case(&reply("Www.ExAmple."), &sent) && !folds_case(&reply("wWw.example."), &sent));
        assert!(!folds_case(&Err(NetError::Timeout), &sent));
        // The random case can be all lower case. Then the reply shows nothing.
        let lower = Name::from_ascii("www.example.").unwrap();
        assert!(!folds_case(&reply("www.example."), &lower));
    }

    #[test]
    fn queries_are_padded_only_if_all_servers_use_tls() {
        let server = |tls| Upstream { address: "192.0.2.1:53".parse().unwrap(), tls };
        let pad = |servers: &[Upstream]| Upstreams::new(servers, None, &[], false).unwrap().pad;
        assert!(pad(&[server(true), server(true)]));
        assert!(!pad(&[server(true), server(false)]) && !pad(&[server(false)]));
    }

    #[test]
    fn a_request_without_edns_has_no_opt_record() {
        let query = Query::query(Name::from_ascii("a.example.").unwrap(), RecordType::A);
        let plain = request(query.clone(), DnsRequestOptions::default(), true, true, false);
        assert!(plain.edns.is_none() && plain.metadata.checking_disabled);
        assert!(request(query, DnsRequestOptions::default(), false, false, true).edns.is_some());
    }

    #[test]
    fn an_insecure_proof_does_not_pass_a_bogus_record() {
        assert_eq!(unproven(&response(Proof::Bogus), None).code, ResponseCode::ServFail);
        let answer = unproven(&response(Proof::Insecure), None);
        assert_eq!((answer.code, answer.answers.len(), answer.secure), (ResponseCode::NoError, 1, false));
        assert!(!unproven(&response(Proof::Secure), None).secure);
    }
}
