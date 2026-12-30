//! The queries that wait for an upstream, for all clients and for each client.

use crate::listen::network;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Queries that can wait for an upstream at one time, the same as in dnsmasq.
pub const MAX_TOTAL: usize = 150;
/// Queries of one IPv4 address or IPv6 /64 that can wait at one time.
///
/// A browser asks for A, AAAA and HTTPS for each name, so a page with 30 names has 90 queries
/// in work on a cold cache. With 100, one busy client still resolves normally, and 50 slots stay
/// for the other clients. A loopback client has no limit of its own, because a local forwarder
/// asks for all the clients behind it. A forwarder that is not on loopback has one limit for
/// all its clients.
pub const MAX_PER_CLIENT: usize = 100;

/// The slots of one server. A reload keeps them.
pub struct Slots {
    total: Arc<Semaphore>,
    per_client: Mutex<HashMap<IpAddr, usize>>,
    most_per_client: usize,
}

/// A slot that a query holds. The drop gives it back.
pub struct Slot<'a> {
    owner: &'a Slots,
    network: Option<IpAddr>,
    _permit: OwnedSemaphorePermit,
}

impl Slots {
    pub fn new(total: usize, per_client: usize) -> Slots {
        Slots {
            total: Arc::new(Semaphore::new(total)),
            per_client: Mutex::default(),
            most_per_client: per_client,
        }
    }

    /// Take a slot for a query of this client, or `None` at a limit.
    pub fn take(&self, client: IpAddr) -> Option<Slot<'_>> {
        let network = (!client.to_canonical().is_loopback()).then(|| network(client));
        if let Some(network) = network {
            let mut counts = self.per_client.lock().unwrap_or_else(PoisonError::into_inner);
            let count = counts.entry(network).or_default();
            if *count >= self.most_per_client {
                return None;
            }
            *count += 1;
        }
        let Ok(permit) = self.total.clone().try_acquire_owned() else {
            self.give_back(network);
            return None;
        };
        Some(Slot { owner: self, network, _permit: permit })
    }

    /// Take a slot for a refresh that no client waits for. It counts only for the total.
    pub fn take_total(&self) -> Option<OwnedSemaphorePermit> {
        self.total.clone().try_acquire_owned().ok()
    }

    fn give_back(&self, network: Option<IpAddr>) {
        let Some(network) = network else { return };
        let mut counts = self.per_client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&network) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&network);
            }
        }
    }

    #[cfg(test)]
    fn clients(&self) -> usize {
        self.per_client.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.owner.give_back(self.network);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_client_cannot_take_more_than_its_limit() {
        let slots = Slots::new(10, 3);
        let held: Vec<_> = (0..3).map(|_| slots.take(ip("192.0.2.1")).unwrap()).collect();
        assert!(slots.take(ip("192.0.2.1")).is_none());
        // Other clients still get a slot.
        assert!(slots.take(ip("192.0.2.2")).is_some());
        drop(held);
        assert!(slots.take(ip("192.0.2.1")).is_some());
    }

    #[test]
    fn an_ipv6_network_shares_its_limit() {
        let slots = Slots::new(10, 2);
        let _a = slots.take(ip("2001:db8::1")).unwrap();
        let _b = slots.take(ip("2001:db8::2")).unwrap();
        assert!(slots.take(ip("2001:db8::3")).is_none());
        assert!(slots.take(ip("2001:db8:0:1::1")).is_some());
    }

    #[test]
    fn an_ipv4_address_in_an_ipv6_socket_counts_as_ipv4() {
        let slots = Slots::new(10, 1);
        let _a = slots.take(ip("192.0.2.1")).unwrap();
        assert!(slots.take(ip("::ffff:192.0.2.1")).is_none());
    }

    #[test]
    fn loopback_has_no_limit_of_its_own() {
        let slots = Slots::new(10, 1);
        let held: Vec<_> = (0..10).map(|_| slots.take(ip("127.0.0.1")).unwrap()).collect();
        // The total limit still holds.
        assert!(slots.take(ip("127.0.0.1")).is_none());
        assert!(slots.take(ip("::1")).is_none());
        drop(held);
        assert!(slots.take(ip("::1")).is_some());
    }

    #[test]
    fn a_full_total_gives_back_the_client_count() {
        let slots = Slots::new(1, 5);
        let held = slots.take(ip("192.0.2.1")).unwrap();
        assert!(slots.take(ip("192.0.2.2")).is_none());
        drop(held);
        // The client of the failed take left no count.
        assert_eq!(slots.clients(), 0);
        assert!(slots.take(ip("192.0.2.2")).is_some());
    }

    #[test]
    fn a_refresh_counts_only_for_the_total() {
        let slots = Slots::new(2, 1);
        let _a = slots.take(ip("192.0.2.1")).unwrap();
        let _b = slots.take_total().unwrap();
        assert!(slots.take_total().is_none());
    }
}
