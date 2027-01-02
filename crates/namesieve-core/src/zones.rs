//! The names that this server answers itself, and not through an upstream.
//!
//! The reverse zones are from RFC 6303 and RFC 7793. The reserved names are from RFC 6761,
//! RFC 7686 and RFC 8375.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The reverse zones of addresses that are not on the internet.
const REVERSE: [&str; 22] = [
    "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "0.in-addr.arpa",
    "10.in-addr.arpa",
    "127.in-addr.arpa",
    "255.255.255.255.in-addr.arpa",
    "168.192.in-addr.arpa",
    "254.169.in-addr.arpa",
    "2.0.192.in-addr.arpa",
    "100.51.198.in-addr.arpa",
    "113.0.203.in-addr.arpa",
    "c.f.ip6.arpa",
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
    "c.e.f.ip6.arpa",
    "d.e.f.ip6.arpa",
    "e.e.f.ip6.arpa",
    "f.e.f.ip6.arpa",
    "8.b.d.0.1.0.0.2.ip6.arpa",
];

fn within(name: &str, zone: &str) -> bool {
    crate::domain::is_within(name, zone)
}

/// The private reverse zone that has a name, or the name itself if it is a zone. `name` is normalized.
pub fn private_reverse_zone(name: &str) -> Option<String> {
    // Most names are not reverse names. This test does not allocate.
    if !name.ends_with(".arpa") {
        return None;
    }
    if let Some(zone) = REVERSE.iter().find(|zone| within(name, zone)) {
        return Some((*zone).into());
    }
    let mut labels = name.strip_suffix(".in-addr.arpa")?.rsplit('.');
    let (first, second) = (labels.next()?, labels.next()?);
    let range = match first {
        "172" => 16..=31,
        "100" => 64..=127,
        _ => return None,
    };
    let number: u8 = second.parse().ok()?;
    (range.contains(&number) && number.to_string() == second)
        .then(|| format!("{second}.{first}.in-addr.arpa"))
}

/// The network of a reverse name, also if the name is not complete. `name` is normalized.
pub fn reverse_network(name: &str) -> Option<IpNet> {
    if within(name, "in-addr.arpa") {
        let rest = name.strip_suffix("in-addr.arpa")?.trim_end_matches('.');
        let labels: Vec<&str> = rest.split('.').filter(|l| !l.is_empty()).collect();
        let octets: Vec<u8> = labels.iter().rev().map(|l| l.parse().ok()).collect::<Option<_>>()?;
        if octets.len() > 4 {
            return None;
        }
        let mut full = [0_u8; 4];
        full[..octets.len()].copy_from_slice(&octets);
        let prefix = u8::try_from(octets.len() * 8).ok()?;
        return IpNet::new(IpAddr::V4(Ipv4Addr::from(full)), prefix).ok();
    }
    if within(name, "ip6.arpa") {
        let rest = name.strip_suffix("ip6.arpa")?.trim_end_matches('.');
        let mut bits = 0_u128;
        let mut count = 0_u8;
        for label in rest.split('.').filter(|l| !l.is_empty()).collect::<Vec<_>>().into_iter().rev() {
            let [digit] = label.as_bytes() else { return None };
            bits = bits << 4 | u128::from(char::from(*digit).to_digit(16)?);
            count += 1;
        }
        if count > 32 {
            return None;
        }
        let bits = if count == 0 { 0 } else { bits << (4 * (32 - u32::from(count))) };
        return IpNet::new(IpAddr::V6(Ipv6Addr::from(bits)), count * 4).ok();
    }
    None
}

/// A name that has a fixed meaning in a standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserved {
    /// RFC 7686: NXDOMAIN.
    Onion,
    /// RFC 6761, section 6.4: NXDOMAIN.
    Invalid,
    /// RFC 6761, section 6.2: NXDOMAIN, with a switch.
    Test,
    /// RFC 6761, section 6.3: the loopback address.
    Localhost,
    /// RFC 8375: the names of a home network.
    HomeArpa,
}

impl Reserved {
    /// The kind of a name, with the name itself. `name` is normalized.
    pub fn of(name: &str) -> Option<Reserved> {
        [
            ("onion", Reserved::Onion),
            ("invalid", Reserved::Invalid),
            ("test", Reserved::Test),
            ("localhost", Reserved::Localhost),
            ("home.arpa", Reserved::HomeArpa),
        ]
        .into_iter()
        .find(|(zone, _)| within(name, zone))
        .map(|(_, kind)| kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain;

    #[test]
    fn the_zones_are_the_same_as_the_check_of_the_domain_module() {
        for zone in REVERSE {
            assert_eq!(private_reverse_zone(zone).as_deref(), Some(zone));
            assert!(domain::is_private_reverse(&format!("x.{zone}")));
        }
        for name in ["16.172.in-addr.arpa", "a.31.172.in-addr.arpa", "64.100.in-addr.arpa"] {
            assert!(private_reverse_zone(name).is_some(), "{name}");
            assert!(domain::is_private_reverse(name), "{name}");
        }
        for name in ["32.172.in-addr.arpa", "128.100.in-addr.arpa", "1.in-addr.arpa", "example"] {
            assert_eq!(private_reverse_zone(name), None, "{name}");
            assert!(!domain::is_private_reverse(name), "{name}");
        }
    }

    #[test]
    fn reverse_networks_have_a_prefix() {
        let net = |name: &str| reverse_network(name).map(|n| n.to_string());
        assert_eq!(net("1.0.0.10.in-addr.arpa").as_deref(), Some("10.0.0.1/32"));
        assert_eq!(net("0.0.10.in-addr.arpa").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(net("10.in-addr.arpa").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(net("in-addr.arpa").as_deref(), Some("0.0.0.0/0"));
        assert_eq!(net("c.f.ip6.arpa").as_deref(), Some("fc00::/8"));
        assert_eq!(net("8.b.d.0.1.0.0.2.ip6.arpa").as_deref(), Some("2001:db8::/32"));
        let address = format!("1.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23));
        assert_eq!(net(&address).as_deref(), Some("2001:db8::1/128"));
        assert_eq!(net(&format!("0.{address}")), None);
        assert_eq!(net("example"), None);
        assert_eq!(net("1.2.3.4.5.in-addr.arpa"), None);
        assert_eq!(net("x.10.in-addr.arpa"), None);
    }

    #[test]
    fn reserved_names() {
        assert_eq!(Reserved::of("x.onion"), Some(Reserved::Onion));
        assert_eq!(Reserved::of("onion"), Some(Reserved::Onion));
        assert_eq!(Reserved::of("a.b.invalid"), Some(Reserved::Invalid));
        assert_eq!(Reserved::of("foo.localhost"), Some(Reserved::Localhost));
        assert_eq!(Reserved::of("x.home.arpa"), Some(Reserved::HomeArpa));
        assert_eq!(Reserved::of("home.arpa"), Some(Reserved::HomeArpa));
        assert_eq!(Reserved::of("xhome.arpa"), None);
        assert_eq!(Reserved::of("example"), None);
        assert_eq!(Reserved::of("onion.example"), None);
    }
}
