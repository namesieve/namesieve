//! LAN names and PTR queries of the networks: the DHCP server answers them.

use super::{Handler, Reply, empty};
use crate::cache::{Answer, Key};
use crate::leases::is_kept;
use crate::slots::{self, Slots};
use crate::upstream::Upstreams;
use crate::{log, metrics};
use hickory_server::proto::op::{Query, ResponseCode};
use hickory_server::proto::rr::{Name, RecordType};
use namesieve_core::domain;
use namesieve_core::lease::{LeaseMap, is_special};
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::time::timeout;

/// The queries that wait for a DHCP server. A dead server cannot use the slots of the upstreams.
static LAN_FORWARDS: LazyLock<Slots> = LazyLock::new(|| Slots::new(slots::MAX_TOTAL, slots::MAX_PER_CLIENT));

/// Longest wait for one try. There are two, because one packet can get lost. The server is on the LAN.
const WAIT: Duration = Duration::from_millis(500);
/// A server that is down gets no query for this time, so that clients do not wait.
const PAUSE: Duration = Duration::from_secs(10);

/// A DHCP server that answers names.
pub struct LanServer {
    server: Upstreams,
    address: SocketAddr,
    /// When the server gets queries again.
    paused_until: Mutex<Option<Instant>>,
}

impl LanServer {
    pub fn new(server: Upstreams, address: SocketAddr) -> LanServer {
        LanServer { server, address, paused_until: Mutex::new(None) }
    }

    /// Ask the server. `None` if it is down or has an error.
    async fn ask(&self, query: Query) -> Option<Answer> {
        let paused = || self.paused_until.lock().unwrap_or_else(PoisonError::into_inner);
        if paused().is_some_and(|end| Instant::now() < end) {
            return None;
        }
        let ask = |query| timeout(WAIT, self.server.ask(query, false));
        let mut result = ask(query.clone()).await;
        if result.is_err() {
            // The server can be silent for one name only. It knows its own address, so that query shows if it is down.
            let own = Query::query(Name::from(self.address.ip()), RecordType::PTR);
            let (again, check) = tokio::join!(ask(query), ask(own));
            if again.is_err() && check.is_err() {
                *paused() = Some(Instant::now() + PAUSE);
                log::repeated("lan", format!("warning: the server {} of [[forwards]] is down", self.address));
            }
            result = again;
        }
        let answer = result.ok()?;
        // An error can be about one name only, so there is no pause.
        Some(answer).filter(|answer| matches!(answer.code, ResponseCode::NoError | ResponseCode::NXDomain))
    }
}

/// Where a query for a LAN name goes.
pub(super) enum Target {
    /// The number of the forward, and the name to ask for.
    Server(usize, Name),
    /// The rules of the leases keep the name from the DHCP server.
    Kept { exists: bool },
}

impl Handler {
    /// If a PTR query is for a network of a forward.
    pub(super) fn is_lan_pointer(&self, name: &str) -> bool {
        let found = domain::reverse_address(name).and_then(|ip| self.config.forward_for_address(ip));
        found.is_some()
    }

    /// The DHCP server for a query, if the config has one. `name` is normalized.
    pub(super) fn lan_target(&self, query: &Query, name: &str, leases: &LeaseMap) -> Option<Target> {
        if self.lan.is_empty() {
            return None;
        }
        let kind = query.query_type();
        if kind == RecordType::PTR
            && let Some(index) =
                domain::reverse_address(name).and_then(|ip| self.config.forward_for_address(ip))
        {
            // The name of this address is not the lease of a device that the rules ignore.
            let ip = domain::reverse_address(name);
            if ip.is_some_and(|ip| leases.ignored().iter().any(|(_, other)| *other == ip)) {
                return Some(Target::Kept { exists: false });
            }
            return Some(Target::Server(index, query.name().clone()));
        }
        let local = self.config.local_domain();
        let plain =
            matches!(kind, RecordType::A | RecordType::AAAA) && !name.is_empty() && !name.contains('.');
        let (index, wire) = if let Some(index) = self.config.forward_for_name(name) {
            (index, name.to_owned())
        } else {
            let domain = local.filter(|_| plain)?;
            (self.config.forward_for_name(domain)?, format!("{name}.{domain}"))
        };
        // The rules of the leases: a guest must not take a name through the DHCP server.
        let label = wire.split('.').next().unwrap_or_default();
        let is_device = local.is_some_and(|domain| {
            wire.strip_suffix(domain).and_then(|rest| rest.strip_suffix('.')) == Some(label)
        });
        let records = leases.records();
        let kept = |name: &str| is_kept(&self.config, records, name, None);
        // An owner gave the name to a device that is offline: a guest could take it.
        let reserved = leases.is_reserved(name) || leases.is_reserved(&wire);
        if is_special(label) || reserved || kept(name) || kept(&wire) || is_device && kept(label) {
            // A name with a record exists, so a type without data gets NODATA.
            let exists = self.config.local_records(&wire).is_some() || records.get(&wire).is_some();
            return Some(Target::Kept { exists });
        }
        let wire =
            if wire == name { query.name().clone() } else { Name::from_ascii(format!("{wire}.")).ok()? };
        Some(Target::Server(index, wire))
    }

    /// Ask the DHCP server. Without its answer, the reply is NXDOMAIN, the same as without a forward.
    /// No stale answer, no upstream.
    pub(super) async fn lan_answer(
        &self,
        query: &Query,
        client: IpAddr,
        target: Target,
        reason: String,
    ) -> Reply {
        let (index, wire) = match target {
            Target::Server(index, wire) => (index, wire),
            Target::Kept { exists } => {
                let code = if exists { ResponseCode::NoError } else { ResponseCode::NXDomain };
                return Reply::local(empty(code), "LAN name kept");
            }
        };
        let reply = |answer, result| Reply {
            answer,
            authoritative: false,
            result,
            reason: reason.clone(),
            own_records: 0,
            own_end: false,
            truncated: false,
        };
        let key = Key::new(&query.name().to_ascii(), query.query_type());
        // An expired answer is a miss.
        if let Some(hit) = self.cache.get(&key, Instant::now()).filter(|hit| !hit.stale) {
            metrics::cache_lookup(Some(false));
            return reply(hit.answer, "lan_cached");
        }
        metrics::cache_lookup(None);
        let Some(_slot) = LAN_FORWARDS.take(client) else {
            return reply(empty(ResponseCode::Refused), "refused");
        };
        let Some(mut answer) = self.lan[index].ask(Query::query(wire.clone(), query.query_type())).await
        else {
            // SERVFAIL would stop the search list of a client before it tries the complete name.
            return reply(empty(ResponseCode::NXDomain), "lan_failed");
        };
        // The reply has the name of the query.
        for record in answer.answers.iter_mut().filter(|record| record.name == wire) {
            record.name = query.name().clone();
        }
        self.cache.insert(key, &answer, Instant::now());
        reply(answer, "lan")
    }
}
