//! Names that this server answers itself: reserved names, private reverse zones, negative replies.

use super::{BLOCK_TTL, Handler, LOCAL_TTL, Reply, addresses_answer, empty};
use crate::cache::Answer;
use hickory_server::proto::op::{Query, ResponseCode};
use hickory_server::proto::rr::rdata::{NS, SOA};
use hickory_server::proto::rr::{Name, RData, Record, RecordType};
use namesieve_core::domain;
use namesieve_core::lease::LeaseMap;
use namesieve_core::zones::{self, Reserved};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Types that only a query can have. A resolver does not forward them.
pub(super) fn query_only(kind: RecordType) -> Option<ResponseCode> {
    match kind {
        // RFC 9824 (NXNAME), RFC 6891 (OPT) and RFC 8945 (TSIG) are not types of a question.
        RecordType::Unknown(128) | RecordType::OPT | RecordType::TSIG => Some(ResponseCode::FormErr),
        // A resolver has no zone to transfer.
        RecordType::AXFR | RecordType::IXFR => Some(ResponseCode::Refused),
        _ => None,
    }
}

fn name_of(text: &str) -> Option<Name> {
    Name::from_ascii(format!("{text}.")).ok()
}

/// The SOA record of RFC 6303 for a private reverse zone.
fn reverse_soa(zone: &Name, ttl: u32) -> Record {
    let (mname, rname) = (name_of("localhost"), name_of("nobody.invalid"));
    let data = SOA::new(
        mname.unwrap_or_else(|| zone.clone()),
        rname.unwrap_or_else(|| zone.clone()),
        1,
        3600,
        1200,
        604_800,
        BLOCK_TTL,
    );
    Record::from_rdata(zone.clone(), ttl, RData::SOA(data))
}

/// The SOA record of a zone that this server makes up.
fn made_soa(apex: &Name, ttl: u32) -> Record {
    let child = |label: &str| apex.prepend_label(label).unwrap_or_else(|_| apex.clone());
    let data = SOA::new(child("ns"), child("hostmaster"), 1, 3600, 600, 86_400, BLOCK_TTL);
    Record::from_rdata(apex.clone(), ttl, RData::SOA(data))
}

impl Handler {
    /// The local reply for a reserved name or a private reverse name, or `None` if the query goes on.
    ///
    /// A forward, a local record and a lease are checked before this, or here.
    pub(super) fn reserved_reply(&self, query: &Query, name: &str, leases: &LeaseMap) -> Option<Reply> {
        let kind = query.query_type();
        let switches = self.config.special_domains();
        if let Some(zone) = zones::private_reverse_zone(name) {
            if !switches.private_reverse || self.config.reverse_to_upstream(&zone) {
                return None;
            }
            // The DHCP server of the network answers, for each type.
            if domain::reverse_address(name).is_some_and(|ip| self.config.forward_for_address(ip).is_some()) {
                return None;
            }
            return Some(self.reverse_reply(query, name, &zone, leases));
        }
        let reserved = Reserved::of(name)?;
        // The local domain has its own rules. A forward is a choice of the owner.
        if self.config.stays_home(name, false) || self.config.forward_for_name(name).is_some() {
            return None;
        }
        // RFC 4592: a name with local data, or with local data below it, exists.
        let nothing = || {
            let exists = self.config.local_records(name).is_some()
                || self.config.has_records_below(name)
                || leases.records().get(name).is_some()
                || leases.records().has_below(name);
            empty(if exists { ResponseCode::NoError } else { ResponseCode::NXDomain })
        };
        let answer = match reserved {
            Reserved::Onion | Reserved::Invalid => nothing(),
            Reserved::Test if switches.test_domain => nothing(),
            Reserved::Localhost => {
                let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
                addresses_answer(query, &loopback, LOCAL_TTL)
            }
            Reserved::HomeArpa if switches.home_arpa => {
                // The parent zone has the DS record of `home.arpa`.
                if name == "home.arpa" && kind == RecordType::DS {
                    return None;
                }
                if name == "home.arpa" { empty(ResponseCode::NoError) } else { nothing() }
            }
            _ => return None,
        };
        Some(Reply::local(answer, "reserved name"))
    }

    fn reverse_reply(&self, query: &Query, name: &str, zone: &str, leases: &LeaseMap) -> Reply {
        let apex = name_of(zone);
        if name == zone
            && let Some(apex) = apex
        {
            let mut answer = empty(ResponseCode::NoError);
            match query.query_type() {
                RecordType::SOA => answer.answers.push(reverse_soa(&apex, BLOCK_TTL)),
                RecordType::NS => {
                    let data = RData::NS(NS(name_of("localhost").unwrap_or_else(|| apex.clone())));
                    answer.answers.push(Record::from_rdata(apex, BLOCK_TTL, data));
                }
                _ => {}
            }
            return Reply::local(answer, "private address");
        }
        // RFC 8020: a name with fewer labels than an address can have names below it.
        if domain::reverse_address(name).is_none() && zones::reverse_network(name).is_some() {
            return Reply::local(empty(ResponseCode::NoError), "private address");
        }
        // The name of a local address has no data for another type.
        let known = self.config.local_pointer(name).or_else(|| leases.pointer(name)).is_some();
        let code = if known && query.query_type() != RecordType::PTR {
            ResponseCode::NoError
        } else {
            ResponseCode::NXDomain
        };
        Reply::local(empty(code), "private address")
    }

    /// If local records or leases are below a name of the local domain (RFC 4592).
    pub(super) fn has_local_below(&self, name: &str, leases: &LeaseMap) -> bool {
        self.config.stays_home(name, false)
            && (self.config.has_records_below(name) || leases.records().has_below(name))
    }

    /// RFC 4592: a name that exists stops the wildcard. See `Config::wildcard_stop`.
    ///
    /// The result is `Some(true)` if the name exists, and `Some(false)` if a name above it does.
    pub(super) fn wildcard_stop(&self, name: &str, leases: &LeaseMap) -> Option<bool> {
        let records = leases.records();
        self.config.wildcard_records(name)?;
        self.config.wildcard_stop(name, &|other| records.get(other).is_some() || records.has_below(other))
    }

    /// The SOA record of the unsigned local domain, for a query for it.
    pub(super) fn domain_soa(&self, query: &Query, name: &str) -> Option<Reply> {
        let apex = self.config.local_domain().filter(|domain| *domain == name)?;
        if query.query_type() != RecordType::SOA || self.keys.zone.is_some() {
            return None;
        }
        let record = made_soa(&name_of(apex)?, BLOCK_TTL);
        Some(Reply::local(Answer { answers: vec![record], ..empty(ResponseCode::NoError) }, "local name"))
    }

    /// The SOA record for a negative reply about `name` (RFC 2308).
    fn soa_record(&self, fallback: &Name, name: &str) -> Option<Record> {
        if let Some(zone) = self.config.local_domain().filter(|_| self.config.stays_home(name, false)) {
            if let Some(signed) = &self.keys.zone {
                return signed.apex_record(RecordType::SOA);
            }
            return name_of(zone).map(|apex| made_soa(&apex, BLOCK_TTL));
        }
        if let Some(zone) = zones::private_reverse_zone(name) {
            return name_of(&zone).map(|apex| reverse_soa(&apex, BLOCK_TTL));
        }
        let owner = match Reserved::of(name) {
            Some(Reserved::HomeArpa) => name_of("home.arpa"),
            Some(Reserved::Onion) => name_of("onion"),
            Some(Reserved::Invalid) => name_of("invalid"),
            Some(Reserved::Test) => name_of("test"),
            Some(Reserved::Localhost) => name_of("localhost"),
            None => None,
        };
        let owner = owner.unwrap_or_else(|| fallback.clone());
        Some(made_soa(&owner, BLOCK_TTL))
    }

    /// Add the SOA record to a negative reply of this server, so that it can be cached.
    pub(super) fn add_negative_soa(&self, query: &Query, name: &str, reply: &mut Reply) {
        let Answer { code, answers, authorities, .. } = &reply.answer;
        let own = matches!(reply.result, "local" | "blocked");
        // The parent of a signed zone has its DS record. This zone has no proof for it.
        let parent_data = query.query_type() == RecordType::DS
            && self.keys.zone.as_ref().is_some_and(|z| query.name() == z.apex());
        let negative = matches!(code, ResponseCode::NoError | ResponseCode::NXDomain);
        if !own || parent_data || !negative || !authorities.is_empty() || reply.truncated {
            return;
        }
        // A local CNAME chain that ends without data: the SOA is for the last target.
        let (name, owner) = match answers.last() {
            None => (name.to_owned(), query.name().clone()),
            // A CNAME or ANY query for an alias has its answer.
            Some(_) if matches!(query.query_type(), RecordType::CNAME | RecordType::ANY) => return,
            Some(Record { data: RData::CNAME(target), .. })
                if reply.own_end && answers.iter().all(|r| matches!(r.data, RData::CNAME(_))) =>
            {
                (super::list_name(&target.0), target.0.clone())
            }
            Some(_) => return,
        };
        reply.answer.authorities.extend(self.soa_record(&owner, &name));
    }
}
