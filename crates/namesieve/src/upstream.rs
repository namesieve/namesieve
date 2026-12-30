//! Forward queries to the upstream servers, and validate the answers.

use crate::cache::Answer;
use crate::chain::ChainCache;
use crate::log;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverOpts};
use hickory_resolver::net::dnssec::DnssecDnsHandle;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::xfer::FirstAnswer;
use hickory_resolver::net::{DnsError, DnsHandle, NetError};
use hickory_resolver::proto::dnssec::{Proof, TrustAnchors};
use hickory_resolver::proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, Query, ResponseCode,
};
use hickory_resolver::proto::rr::{Name, Record, RecordType};
use hickory_resolver::{NameServerPool, PoolContext, TlsConfig};
use namesieve_core::config::Upstream;
use namesieve_core::domain::is_private_reverse;
use std::sync::Arc;

type Pool = NameServerPool<TokioRuntimeProvider>;

/// Above this count of NSEC3 iterations, an answer is not secure.
const NSEC3_SOFT: u16 = 50;
/// Above this count, an answer gets `ServFail`.
const NSEC3_HARD: u16 = 150;
/// Most validation results that stay. Each holds its records. `chain` limits their size.
/// A result that leaves costs one more signature check.
const VALIDATIONS: usize = 64;

/// The upstream servers. The pool selects a server and tries again after an error.
pub struct Upstreams {
    pool: Pool,
    /// Present if DNSSEC is on.
    validator: Option<DnssecDnsHandle<ChainCache<Pool>>>,
    /// Negative trust anchors.
    unvalidated: Vec<Name>,
    /// The warnings can have the names of the queries.
    log_names: bool,
}

impl Upstreams {
    /// `anchors` are the trusted keys. `None` turns DNSSEC off.
    /// Names in or below an `unvalidated` domain are not validated.
    pub fn new(
        servers: &[Upstream],
        anchors: Option<TrustAnchors>,
        unvalidated: &[String],
        log_names: bool,
    ) -> Result<Upstreams, String> {
        let tls = TlsConfig { config: crate::tls::upstream()? };
        let context = Arc::new(PoolContext::new(ResolverOpts::default(), tls));
        let servers = servers.iter().map(name_server);
        let pool = NameServerPool::from_config(servers, context, TokioRuntimeProvider::default());
        let validator = anchors.map(|anchors| {
            let handle = DnssecDnsHandle::with_trust_anchor(ChainCache::new(pool.clone()), Arc::new(anchors));
            // Lower than the defaults of hickory. RFC 9276 asks zones to use no iterations.
            let handle = handle.nsec3_iteration_limits(Some(NSEC3_SOFT), Some(NSEC3_HARD));
            handle.validation_cache_size(VALIDATIONS)
        });
        Ok(Upstreams { pool, validator, unvalidated: anchor_names(unvalidated)?, log_names })
    }

    /// Ask the upstream servers. An error gives a `ServFail` answer.
    ///
    /// With `checking_disabled` the client validates for itself.
    pub async fn ask(&self, query: Query, checking_disabled: bool) -> Answer {
        let mut options = DnsRequestOptions::default();
        options.use_edns = true;
        options.recursion_desired = true;
        options.edns_set_dnssec_ok = self.validator.is_some();
        let name = query.name().clone();
        let text = name.to_ascii().to_ascii_lowercase();
        let text = text.trim_end_matches('.');
        let skip = is_private_reverse(text) || is_within(&name, &self.unvalidated);
        let validator = self.validator.as_ref().filter(|_| !checking_disabled && !skip);
        let shown = self.log_names.then_some(&name);
        let result = match validator {
            Some(validator) => validator.lookup(query, options).first_answer().await,
            None => {
                let request = request(query, options, checking_disabled);
                self.pool.send(request).first_answer().await
            }
        };
        match result {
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
        }
    }
}

fn anchor_names(domains: &[String]) -> Result<Vec<Name>, String> {
    let parse =
        |d: &String| Name::from_ascii(d).map_err(|e| format!("error: negative trust anchor {d}: {e}"));
    domains.iter().map(parse).collect()
}

/// If `name` is one of the `anchors` or below one. The match is by label, without case.
fn is_within(name: &Name, anchors: &[Name]) -> bool {
    anchors.iter().any(|anchor| anchor.zone_of(name))
}

/// A request with the CD flag as the client set it.
fn request(query: Query, options: DnsRequestOptions, checking_disabled: bool) -> DnsRequest {
    let mut message = Message::query();
    message.add_query(query);
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = checking_disabled;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(options.edns_set_dnssec_ok);
    message.set_edns(edns);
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
    // Only the signature that was used has a proof, so look at the signed records.
    let records = || {
        let all = response.answers.iter().chain(&response.authorities);
        all.filter(|r| r.record_type() != RecordType::RRSIG)
    };
    if records().any(|r| matches!(r.proof, Proof::Bogus | Proof::Indeterminate)) {
        return bogus(shown);
    }
    let secure = records().next().is_some() && records().all(|r: &Record| r.proof == Proof::Secure);
    answer(response, secure)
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
    fn an_anchor_matches_by_label() {
        let anchors = super::anchor_names(&["bogus.signed.test".to_owned()]).unwrap();
        let below = |name: &str| {
            let name = hickory_resolver::proto::rr::Name::from_ascii(name).unwrap();
            super::is_within(&name, &anchors)
        };
        assert!(below("bogus.signed.test.") && below("A.Bogus.Signed.test."));
        assert!(!below("xbogus.signed.test.") && !below("signed.test."));
        // One label with a dot in it is not two labels.
        assert!(!below("x\\.bogus.signed.test."));
    }

    use super::*;
    use hickory_resolver::proto::op::OpCode;
    use hickory_resolver::proto::rr::rdata::A;
    use hickory_resolver::proto::rr::{Name, RData};

    fn response(proof: Proof) -> DnsResponse {
        let data = RData::A(A::new(192, 0, 2, 1));
        let mut record = Record::from_rdata(Name::from_ascii("a.example.").unwrap(), 60, data);
        record.proof = proof;
        let mut message = Message::response(0, OpCode::Query);
        message.add_answer(record);
        DnsResponse::from_message(message).unwrap()
    }

    #[test]
    fn an_insecure_proof_does_not_pass_a_bogus_record() {
        assert_eq!(unproven(&response(Proof::Bogus), None).code, ResponseCode::ServFail);
        let answer = unproven(&response(Proof::Insecure), None);
        assert_eq!((answer.code, answer.answers.len(), answer.secure), (ResponseCode::NoError, 1, false));
        assert!(!unproven(&response(Proof::Secure), None).secure);
    }
}
