//! The devices that Pi-hole knows: DHCP leases and static reservations.

use crate::client::MacAddr;
use crate::domain;
use crate::pihole_dns::PiholeRecords;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// Time that an expired lease stays, if the API does not answer.
const KEEP: u64 = 600;
/// Most leases in a reply. A changed reply must not use all the memory or processor time.
const MAX_LEASES: usize = 10_000;
/// Most fields in the reservations of a reply. One line can have many addresses.
const MAX_FIELDS: usize = 20_000;
/// Names that programs look for by themselves. Only the owner can give them to a device.
const SPECIAL: [&str; 3] = ["isatap", "localhost", "wpad"];

/// If programs look for the name by themselves. Only the owner can give it to a device.
pub fn is_special(name: &str) -> bool {
    SPECIAL.contains(&name)
}

/// One address of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Address of the device. `None` for a reservation that gives only a name.
    pub ip: Option<IpAddr>,
    /// Hardware address, if Pi-hole knows one.
    pub mac: Option<MacAddr>,
    /// Host name, one label.
    pub name: Option<String>,
    /// Unix time. `None` for a reservation and for a lease that does not end.
    pub expires: Option<u64>,
}

#[derive(Deserialize)]
struct LeaseReply {
    leases: Vec<RawLease>,
}

#[derive(Deserialize)]
struct RawLease {
    expires: u64,
    hwaddr: String,
    ip: String,
    name: String,
}

/// Read the reply of `GET /api/dhcp/leases`.
pub fn parse_leases(reply: &[u8]) -> Result<Vec<Device>, serde_json::Error> {
    let reply: LeaseReply = serde_json::from_slice(reply)?;
    check_count(reply.leases.len(), MAX_LEASES, "devices")?;
    let device = |lease: RawLease| {
        Some(Device {
            ip: Some(lease.ip.parse().ok()?),
            mac: lease.hwaddr.parse().ok(),
            name: host_name(&lease.name),
            expires: Some(lease.expires).filter(|&time| time > 0),
        })
    };
    Ok(reply.leases.into_iter().filter_map(device).collect())
}

#[derive(Deserialize)]
struct ConfigReply {
    config: RawConfig,
}

#[derive(Deserialize)]
struct RawConfig {
    dhcp: RawDhcp,
}

#[derive(Deserialize)]
struct RawDhcp {
    hosts: Vec<String>,
}

/// Read the reply of `GET /api/config/dhcp`.
pub fn parse_reservations(reply: &[u8]) -> Result<Vec<Device>, serde_json::Error> {
    let hosts = serde_json::from_slice::<ConfigReply>(reply)?.config.dhcp.hosts;
    check_count(hosts.iter().map(|host| host.split(',').count()).sum(), MAX_FIELDS, "fields")?;
    Ok(hosts.iter().flat_map(|host| reservation(host)).collect())
}

fn check_count(count: usize, most: usize, what: &str) -> Result<(), serde_json::Error> {
    if count > most {
        return Err(serde::de::Error::custom(format!("more than {most} {what}")));
    }
    Ok(())
}

/// The devices of one `dhcp-host` line of dnsmasq. The fields have no fixed order.
fn reservation(line: &str) -> Vec<Device> {
    let (mut macs, mut name, mut addresses) = (Vec::new(), None, Vec::new());
    for field in line.split(',').map(str::trim) {
        let bare = field.strip_prefix('[').and_then(|f| f.strip_suffix(']')).unwrap_or(field);
        if let Ok(found) = field.parse() {
            macs.push(found);
        } else if let Ok(ip) = bare.parse::<IpAddr>() {
            addresses.push(ip);
        } else if !is_lease_time(field) {
            // dnsmasq uses the first label of a full name.
            let full = domain::normalize(field).ok();
            name = name.or_else(|| full.and_then(|n| n.split('.').next().map(String::from)));
        }
    }
    // With two devices on a line, the address does not say which one has it.
    let mac = if let [mac] = macs[..] { Some(mac) } else { None };
    let device = |ip, mac| Device { ip, mac, name: name.clone(), expires: None };
    // Each device of the line can use the name.
    let owners = macs.iter().filter(|_| name.is_some()).map(|&mac| device(None, Some(mac)));
    addresses.into_iter().map(|ip| device(Some(ip), mac)).chain(owners).collect()
}

fn is_lease_time(field: &str) -> bool {
    let number = field.strip_suffix(['s', 'm', 'h', 'd', 'w']).unwrap_or(field);
    field == "infinite" || field == "ignore" || number.parse::<u64>().is_ok()
}

/// A name that a device gives. A full domain name is not permitted.
fn host_name(text: &str) -> Option<String> {
    domain::normalize(text).ok().filter(|name| !name.contains('.'))
}

/// The devices by address and by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LeaseMap {
    macs: HashMap<IpAddr, MacAddr>,
    addresses: HashMap<String, Vec<IpAddr>>,
    pointers: HashMap<String, String>,
    ignored: BTreeSet<(String, IpAddr)>,
    /// The names that a reservation gives, also without an address.
    reserved: BTreeSet<String>,
    records: PiholeRecords,
}

impl LeaseMap {
    /// A lease has priority over a reservation for the same address.
    ///
    /// A device selects its own name, so it cannot take a name that the owner gave to another
    /// device, or a name for which `is_taken` is true.
    pub fn new(
        leases: &[Device],
        reservations: &[Device],
        now: u64,
        local_domain: Option<&str>,
        is_taken: impl Fn(&str, IpAddr) -> bool,
    ) -> LeaseMap {
        let mut owners: HashMap<&str, Vec<&Device>> = HashMap::new();
        for device in reservations {
            if let Some(name) = &device.name {
                owners.entry(name).or_default().push(device);
            }
        }
        let long_name = |name: &str| local_domain.map(|domain| format!("{name}.{domain}"));
        let is_owner = |lease: &Device, given: &Device| match (given.mac, lease.mac) {
            (Some(given), Some(mac)) => given == mac,
            // A reservation by client identifier, or a DHCPv6 lease: these have no MAC address.
            _ => given.ip.is_some() && given.ip == lease.ip,
        };
        let is_ignored = |lease: &Device, ip: IpAddr, name: &str| match owners.get(name) {
            Some(given) => !given.iter().any(|given| is_owner(lease, given)),
            None => {
                is_special(name)
                    || is_taken(name, ip)
                    || long_name(name).is_some_and(|name| is_taken(&name, ip))
            }
        };
        let mut map = LeaseMap::default();
        for name in owners.keys() {
            map.reserved.extend([(*name).to_owned()].into_iter().chain(long_name(name)));
        }
        let active = leases.iter().filter(|d| d.expires.is_none_or(|end| end.saturating_add(KEEP) > now));
        let mut devices: BTreeMap<IpAddr, Device> =
            reservations.iter().filter_map(|d| Some((d.ip?, d.clone()))).collect();
        for lease in active {
            let Some(ip) = lease.ip else { continue };
            let mut device = lease.clone();
            if let Some(name) = device.name.take_if(|name| is_ignored(lease, ip, name)) {
                map.ignored.insert((name, ip));
            }
            // A lease without a name keeps the name of the reservation of the same device.
            if let Some(old) = devices.get(&ip).filter(|old| old.mac == lease.mac) {
                device.name = device.name.or_else(|| old.name.clone());
            }
            devices.insert(ip, device);
        }

        for (ip, device) in devices {
            if let Some(mac) = device.mac {
                map.macs.insert(ip, mac);
            }
            let Some(name) = device.name else { continue };
            let long = long_name(&name);
            let pointer = long.clone().unwrap_or_else(|| name.clone());
            map.pointers.insert(domain::reverse_name(ip), pointer);
            for name in [Some(name), long].into_iter().flatten() {
                map.addresses.entry(name).or_default().push(ip);
            }
        }
        map
    }

    /// Add the local DNS records of Pi-hole.
    pub fn with_records(self, records: PiholeRecords) -> LeaseMap {
        LeaseMap { records, ..self }
    }

    /// The local DNS records of Pi-hole.
    pub fn records(&self) -> &PiholeRecords {
        &self.records
    }

    /// The hardware address of the device that has an address.
    pub fn mac(&self, ip: IpAddr) -> Option<MacAddr> {
        self.macs.get(&ip).copied()
    }

    /// The addresses of a device name. `name` is normalized.
    pub fn addresses(&self, name: &str) -> Option<&[IpAddr]> {
        self.addresses.get(name).map(Vec::as_slice)
    }

    /// If a reservation gives the name. `name` is normalized.
    pub fn is_reserved(&self, name: &str) -> bool {
        self.reserved.contains(name)
    }

    /// The names of leases that are not in use, because the owner did not permit them.
    pub fn ignored(&self) -> &BTreeSet<(String, IpAddr)> {
        &self.ignored
    }

    /// The record or device name of an address. `name` is a reverse name.
    pub fn pointer(&self, name: &str) -> Option<&str> {
        // The owner selected the name in a record.
        self.records.pointer(name).or_else(|| self.pointers.get(name).map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_reservation_lines() {
        let found = reservation("02:00:00:00:00:01,192.0.2.5,Desk,24h");
        // The second one is the owner of the name.
        assert_eq!(found.iter().map(|d| d.ip.is_some()).collect::<Vec<_>>(), [true, false]);
        assert_eq!((found[0].ip.unwrap(), found[0].name.as_deref()), (ip("192.0.2.5"), Some("desk")));
        assert_eq!(found[0].mac, "02:00:00:00:00:01".parse().ok());
        let found = reservation("set:iot,[2001:db8::5],192.0.2.6,infinite");
        assert_eq!(
            found.iter().map(|d| d.ip.unwrap()).collect::<Vec<_>>(),
            [ip("2001:db8::5"), ip("192.0.2.6")]
        );
        assert_eq!(found[0].name, None);
        assert!(reservation("02:00:00:00:00:01,ignore").is_empty());
        // The address can go to each of the two devices, so it names none of them.
        let found = reservation("02:00:00:00:00:01,02:00:00:00:00:02,192.0.2.7");
        assert_eq!(found[0].mac, None);
    }

    #[test]
    fn ignores_names_that_are_domains() {
        let reply = br#"{"leases":[
            {"expires":0,"hwaddr":"02:00:00:00:00:01","ip":"192.0.2.1","name":"www.example.com"},
            {"expires":0,"hwaddr":"x","ip":"192.0.2.2","name":"*"}]}"#;
        let found = parse_leases(reply).unwrap();
        assert!(found.iter().all(|d| d.name.is_none()));
        assert_eq!((found[1].mac, found[1].expires), (None, None));
    }

    #[test]
    fn a_lease_has_its_end_time() {
        let reply =
            br#"{"leases":[{"expires":1000,"hwaddr":"02:00:00:00:00:01","ip":"192.0.2.1","name":"tv"}]}"#;
        assert_eq!(parse_leases(reply).unwrap()[0].expires, Some(1000));
    }

    #[test]
    fn removes_leases_ten_minutes_after_they_end() {
        let mac = "02:00:00:00:00:01".parse().ok();
        let lease = [Device { ip: Some(ip("192.0.2.1")), mac, name: None, expires: Some(1000) }];
        assert_eq!(LeaseMap::new(&lease, &[], 1599, None, |_, _| false).mac(ip("192.0.2.1")), mac);
        assert_eq!(LeaseMap::new(&lease, &[], 1600, None, |_, _| false).mac(ip("192.0.2.1")), None);
    }

    #[test]
    fn a_lease_keeps_the_name_of_its_reservation() {
        let device = |mac: &str, name: Option<&str>| Device {
            ip: Some(ip("192.0.2.1")),
            mac: mac.parse().ok(),
            name: name.map(String::from),
            expires: None,
        };
        let reserved = [device("02:00:00:00:00:01", Some("desk"))];
        let name = |lease: Device| {
            let map = LeaseMap::new(&[lease], &reserved, 0, None, |_, _| false);
            map.pointer(&domain::reverse_name(ip("192.0.2.1"))).map(String::from)
        };
        assert_eq!(name(device("02:00:00:00:00:01", None)).as_deref(), Some("desk"));
        assert_eq!(name(device("02:00:00:00:00:02", None)), None);
    }

    #[test]
    fn a_device_cannot_take_a_name_of_the_owner() {
        let lease = |last: u8, mac: &str, name: &str| Device {
            ip: Some(IpAddr::from([192, 0, 2, last])),
            mac: mac.parse().ok(),
            name: Some(name.into()),
            expires: None,
        };
        let (known, other) = ("02:00:00:00:00:01", "02:00:00:00:00:02");
        let leases = [
            lease(1, known, "nas"),
            lease(2, other, "nas"),
            lease(3, other, "wpad"),
            lease(4, other, "vault"),
            lease(5, other, "x"),
            lease(6, other, "printer"),
            // Without a MAC address, the owner of the reservation is not known.
            lease(7, "", "nas"),
            // The address of the reservation is not sufficient.
            lease(8, other, "desk"),
            lease(20, other, "tv"),
            lease(21, other, "radio"),
            // The taken name is for this address.
            lease(12, other, "x"),
            // One name in two lines, by MAC address and by identifier.
            lease(30, known, "book"),
            lease(31, other, "book"),
            lease(32, other, "book"),
            // A reservation with a full name.
            lease(40, other, "full"),
        ];
        let reserved: Vec<Device> = [
            "{},nas",
            "{},192.0.2.8,desk",
            "{},192.0.2.9,wpad",
            "id:tv,192.0.2.20,tv",
            "id:radio,192.0.2.22,radio",
            "{},book",
            "id:book,192.0.2.31,book",
            "{},full.home.example",
        ]
        .iter()
        .flat_map(|line| reservation(&line.replace("{}", known)))
        .collect();
        let taken = |name: &str, ip: IpAddr| {
            ip != IpAddr::from([192, 0, 2, 12]) && ["vault.home.example", "x"].contains(&name)
        };
        let map = LeaseMap::new(&leases, &reserved, 0, Some("home.example"), taken);
        let last = |name: &str| map.addresses(name).map(|ips| ips.to_vec());
        assert_eq!(last("nas.home.example"), Some(vec![ip("192.0.2.1")]));
        assert_eq!(last("wpad"), Some(vec![ip("192.0.2.9")]));
        assert_eq!(last("printer"), Some(vec![ip("192.0.2.6")]));
        assert_eq!(last("tv"), Some(vec![ip("192.0.2.20")]));
        assert_eq!(last("radio"), Some(vec![ip("192.0.2.22")]));
        assert_eq!(
            [last("vault"), last("vault.home.example"), last("full"), last("desk")],
            [None, None, None, None]
        );
        assert_eq!(last("x"), Some(vec![ip("192.0.2.12")]));
        assert_eq!(last("book"), Some(vec![ip("192.0.2.30"), ip("192.0.2.31")]));
        let ignored: Vec<_> = map.ignored().iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(ignored, ["book", "desk", "full", "nas", "nas", "radio", "vault", "wpad", "x"]);
        // A lease still gives the device its groups.
        assert!(map.mac(ip("192.0.2.4")).is_some());
    }

    #[test]
    fn a_reservation_without_an_address_still_has_its_name() {
        let found = reservation("02:00:00:00:00:01,nas");
        let map = LeaseMap::new(&[], &found, 0, Some("home.example"), |_, _| false);
        assert!(map.is_reserved("nas") && map.is_reserved("nas.home.example"));
        assert!(map.addresses("nas").is_none() && !map.is_reserved("tv"));
    }
}
