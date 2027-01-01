//! Selection of the groups of a client.
//!
//! An IP address or subnet entry has priority over a MAC address entry, as in Pi-hole.

use crate::config::GroupSet;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

/// A hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr([u8; 6]);

/// The text is not a MAC address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address: {0:?}")]
pub struct MacError(String);

impl From<[u8; 6]> for MacAddr {
    fn from(bytes: [u8; 6]) -> MacAddr {
        MacAddr(bytes)
    }
}

impl FromStr for MacAddr {
    type Err = MacError;

    fn from_str(text: &str) -> Result<Self, MacError> {
        let error = || MacError(text.to_owned());
        let mut bytes = [0; 6];
        let mut parts = text.split([':', '-']);
        for byte in &mut bytes {
            let part = parts.next().filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
            *byte = u8::from_str_radix(part.ok_or_else(error)?, 16).map_err(|_| error())?;
        }
        if parts.next().is_some() { Err(error()) } else { Ok(MacAddr(bytes)) }
    }
}

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// What is known about the sender of a query.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientId {
    /// Source address.
    pub ip: Option<IpAddr>,
    /// Hardware address.
    pub mac: Option<MacAddr>,
}

/// The configured clients and their groups.
#[derive(Debug, Default)]
pub struct ClientTable {
    pub(crate) subnets: Vec<(IpNet, GroupSet)>,
    pub(crate) macs: HashMap<MacAddr, GroupSet>,
    pub(crate) default: GroupSet,
}

impl ClientTable {
    /// The groups of a client. A client that is not listed gets the `default` group.
    pub fn groups(&self, client: &ClientId) -> &GroupSet {
        let by_ip = client.ip.and_then(|ip| {
            let matches = self.subnets.iter().filter(|(net, _)| net.contains(&ip));
            matches.max_by_key(|(net, _)| net.prefix_len())
        });
        let by_mac = || client.mac.and_then(|mac| self.macs.get(&mac));
        by_ip.map(|(_, groups)| groups).or_else(by_mac).unwrap_or(&self.default)
    }

    /// If the MAC address of a client can change its groups.
    pub fn needs_mac(&self, ip: IpAddr) -> bool {
        !self.macs.is_empty() && !self.subnets.iter().any(|(net, _)| net.contains(&ip))
    }

    /// Each configured client: its text, and a sender that it matches.
    pub fn identifiers(&self) -> impl Iterator<Item = (String, ClientId)> + '_ {
        let subnets = self.subnets.iter().map(|(net, _)| {
            let text = if net.prefix_len() == net.max_prefix_len() {
                net.addr().to_string()
            } else {
                net.to_string()
            };
            (text, ClientId { ip: Some(net.addr()), mac: None })
        });
        let macs = self.macs.keys().map(|mac| (mac.to_string(), ClientId { ip: None, mac: Some(*mac) }));
        subnets.chain(macs)
    }

    /// Number of configured clients.
    pub fn len(&self) -> usize {
        self.subnets.len() + self.macs.len()
    }

    /// True if no client is configured.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use crate::client::ClientId;
    use crate::config::Config;

    const CONFIG: &str = r#"
        [groups.default]
        [groups.adults]
        [groups.kids]
        [groups.older]
        [[clients]]
        match = "192.0.2.0/24"
        groups = ["kids"]
        [[clients]]
        match = "192.0.2.10"
        groups = ["adults"]
        [[clients]]
        match = "02:00:00:00:00:01"
        groups = ["older"]
    "#;

    fn names(ip: Option<&str>, mac: Option<&str>) -> Vec<String> {
        let config = Config::parse(CONFIG).unwrap();
        let client = ClientId { ip: ip.map(|i| i.parse().unwrap()), mac: mac.map(|m| m.parse().unwrap()) };
        config.clients().groups(&client).iter().map(|g| config.group_name(g).to_owned()).collect()
    }

    #[test]
    fn ip_has_priority_over_mac() {
        let mac = Some("02-00-00-00-00-01");
        assert_eq!(names(Some("192.0.2.10"), mac), ["adults"]);
        assert_eq!(names(Some("192.0.2.99"), mac), ["kids"]);
        assert_eq!(names(Some("198.51.100.1"), mac), ["older"]);
        assert_eq!(names(Some("198.51.100.1"), None), ["default"]);
        assert_eq!(names(None, mac), ["older"]);
    }

    #[test]
    fn only_a_client_without_an_ip_entry_needs_a_mac_address() {
        let needs =
            |text: &str, ip: &str| Config::parse(text).unwrap().clients().needs_mac(ip.parse().unwrap());
        assert!(needs(CONFIG, "2001:db8::1") && !needs(CONFIG, "192.0.2.99"));
        assert!(!needs("[groups.default]", "2001:db8::1"));
    }

    #[test]
    fn mac_text_forms() {
        use super::MacAddr;
        assert_eq!("02:00:00:00:00:0A".parse::<MacAddr>(), "02-00-00-00-00-0a".parse::<MacAddr>());
        for bad in
            ["02:00:00", "02:00:00:00:00:00:00", "02:00:00:00:00:0g", "2:0:0:0:0:1", "+2:00:00:00:00:01"]
        {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad}");
        }
    }
}
