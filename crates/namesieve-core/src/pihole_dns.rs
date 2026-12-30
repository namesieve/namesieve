//! The local DNS records of Pi-hole: `dns.hosts` and `dns.cnameRecords`.

use crate::domain;
use crate::lease::is_special;
use crate::records::LocalRecords;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// Most names in a reply. A changed reply must not fill the memory.
const MAX_NAMES: usize = 10_000;
/// Longest text of an entry in a warning.
const MAX_SHOWN: usize = 100;

#[derive(Deserialize)]
struct Reply {
    config: RawConfig,
}

#[derive(Deserialize)]
struct RawConfig {
    dns: Entries,
}

/// The entries as Pi-hole gives them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Entries {
    hosts: Vec<String>,
    #[serde(rename = "cnameRecords")]
    cnames: Vec<String>,
}

/// Read the reply of `GET /api/config/dns`.
pub fn parse(reply: &[u8]) -> Result<Entries, serde_json::Error> {
    let entries = serde_json::from_slice::<Reply>(reply)?.config.dns;
    let hosts = entries.hosts.iter().map(|line| line.split_whitespace().count());
    let cnames = entries.cnames.iter().map(|line| line.split(',').count());
    if hosts.chain(cnames).sum::<usize>() > MAX_NAMES {
        return Err(serde::de::Error::custom(format!("more than {MAX_NAMES} names")));
    }
    Ok(entries)
}

/// The records by name and by address.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PiholeRecords {
    exact: HashMap<String, LocalRecords>,
    pointers: HashMap<String, String>,
    ignored: BTreeSet<String>,
}

impl PiholeRecords {
    /// The API has no protection against changes on the network, so only names without a dot and
    /// names in `local_domain` or in `domains` are used.
    pub fn new(entries: &Entries, local_domain: Option<&str>, domains: &[String]) -> PiholeRecords {
        let mut records = PiholeRecords::default();
        // The same as `dns.expandHosts` of Pi-hole.
        let long = |name: String| match local_domain {
            Some(domain) if !name.contains('.') && name != "localhost" => format!("{name}.{domain}"),
            _ => name,
        };
        let is_permitted = |name: &str| {
            let within = |domain: &str| domain::is_within(name, domain);
            !name.contains('.') || local_domain.is_some_and(within) || domains.iter().any(|d| within(d))
        };
        // Programs look for these names by themselves. Only a record of the config can have them.
        let is_special = |name: &str| is_special(name.split('.').next().unwrap_or_default());
        let own =
            |text: &str| domain::normalize(text).ok().filter(|name| is_permitted(name) && !is_special(name));
        for line in &entries.hosts {
            let mut words = line.split('#').next().unwrap_or_default().split_whitespace();
            let Some(first) = words.next() else { continue };
            let Ok(ip) = first.parse::<IpAddr>() else {
                records.ignore(line);
                continue;
            };
            for word in words {
                let Some(name) = own(word) else {
                    records.ignore(line);
                    continue;
                };
                // The first name of an address names it, the same as in dnsmasq.
                let pointer = long(name.clone());
                records.pointers.entry(domain::reverse_name(ip)).or_insert(pointer);
                for name in BTreeSet::from([long(name.clone()), name]) {
                    let addresses = &mut records.exact.entry(name).or_default().addresses;
                    if !addresses.contains(&ip) {
                        addresses.push(ip);
                    }
                }
            }
        }
        // `name,[name,...]target[,TTL]`
        for line in &entries.cnames {
            let mut fields: Vec<&str> = line.split(',').map(str::trim).collect();
            if fields.len() > 2 && fields.last().is_some_and(|last| last.parse::<u32>().is_ok()) {
                fields.pop();
            }
            let given = fields.pop().and_then(|target| domain::normalize(target).ok());
            let target = given.clone().map(&long);
            let (Some(target), false) = (target, fields.is_empty()) else {
                records.ignore(line);
                continue;
            };
            for field in fields {
                let Some(field) = own(field) else {
                    records.ignore(line);
                    continue;
                };
                let is_same = given.as_ref() == Some(&field);
                for name in BTreeSet::from([long(field.clone()), field.clone()]) {
                    // `nas,nas.home.example`: only the short name is an alias.
                    if name == target && name != field {
                        continue;
                    }
                    // A CNAME record is the only record of its name. The first entry stays.
                    if name == target || is_same || records.exact.contains_key(&name) {
                        records.ignore(line);
                        continue;
                    }
                    let cname = Some(target.clone());
                    records.exact.insert(name, LocalRecords { cname, ..LocalRecords::default() });
                }
            }
        }
        records
    }

    /// The text comes from the network, so keep it short and without control characters.
    fn ignore(&mut self, line: &str) {
        let short: String = line.chars().take(MAX_SHOWN).collect();
        self.ignored.insert(format!("{short:?}"));
    }

    /// The records of a name. `name` is normalized.
    pub fn get(&self, name: &str) -> Option<&LocalRecords> {
        self.exact.get(name)
    }

    /// If a record is below `name`.
    pub fn has_below(&self, name: &str) -> bool {
        self.exact.keys().any(|owner| owner != name && domain::is_within(owner, name))
    }

    /// The name of an address. `name` is a reverse name.
    pub fn pointer(&self, name: &str) -> Option<&str> {
        self.pointers.get(name).map(String::as_str)
    }

    /// All names with their records.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &LocalRecords)> {
        self.exact.iter().map(|(name, records)| (name.as_str(), records))
    }

    /// The entries that are not valid, not permitted, or in conflict.
    pub fn ignored(&self) -> &BTreeSet<String> {
        &self.ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(hosts: &[&str], cnames: &[&str]) -> PiholeRecords {
        let own = |lines: &[&str]| lines.iter().map(ToString::to_string).collect();
        let entries = Entries { hosts: own(hosts), cnames: own(cnames) };
        PiholeRecords::new(&entries, Some("home.example"), &["lab.example".into()])
    }

    fn addresses(records: &PiholeRecords, name: &str) -> Vec<String> {
        records.get(name).map(|r| r.addresses.iter().map(ToString::to_string).collect()).unwrap_or_default()
    }

    #[test]
    fn reads_hosts_lines() {
        let found = records(
            &[
                "192.0.2.1 NAS files.home.example # comment",
                "2001:db8::1\tnas",
                "192.0.2.2 a.lab.example",
                "192.0.2.1 nas",
                "# only a comment",
                "",
                "192.0.2.3 lab.example",
            ],
            &[],
        );
        assert_eq!(addresses(&found, "nas"), ["192.0.2.1", "2001:db8::1"]);
        assert_eq!(addresses(&found, "nas.home.example"), ["192.0.2.1", "2001:db8::1"]);
        assert_eq!(addresses(&found, "files.home.example"), ["192.0.2.1"]);
        assert_eq!(addresses(&found, "a.lab.example"), ["192.0.2.2"]);
        assert_eq!(addresses(&found, "lab.example"), ["192.0.2.3"]);
        assert_eq!(found.pointer("1.2.0.192.in-addr.arpa"), Some("nas.home.example"));
        assert!(found.has_below("lab.example") && !found.has_below("a.lab.example"));
        assert!(found.ignored().is_empty());
    }

    #[test]
    fn ignores_entries_that_are_not_valid_or_not_permitted() {
        let found = records(
            &["192.0.2.1 bank.example good", "nowhere x", "192.0.2.2 notlab.example", "192.0.2.4 a\u{1b}b"],
            &["www.bank.example,nas", "alone", "self,self"],
        );
        assert_eq!(addresses(&found, "good"), ["192.0.2.1"]);
        assert_eq!(found.get("bank.example"), None);
        assert_eq!(found.get("www.bank.example"), None);
        assert_eq!(found.ignored().len(), 7);
        assert!(found.ignored().iter().all(|text| !text.contains('\u{1b}')));
        // A name without a dot must not become a permitted name of another domain.
        assert!(found.iter().all(|(name, _)| name == "good" || name == "good.home.example"));
    }

    #[test]
    fn ignores_the_names_that_programs_look_for() {
        let found = records(
            &["192.0.2.66 wpad", "192.0.2.66 WPAD.home.example", "192.0.2.66 isatap", "192.0.2.1 nas"],
            &["isatap,nas", "wpad.home.example,nas", "www,nas"],
        );
        for name in ["wpad", "wpad.home.example", "isatap", "isatap.home.example"] {
            assert_eq!(found.get(name), None, "{name}");
        }
        assert_eq!(addresses(&found, "nas"), ["192.0.2.1"]);
        assert_eq!(found.get("www").and_then(|r| r.cname.as_deref()), Some("nas.home.example"));
        assert_eq!(found.ignored().len(), 5);
    }

    #[test]
    fn an_escaped_dot_is_not_below_a_name() {
        let found = records(&["192.0.2.1 a.lab.example"], &[]);
        assert!(found.has_below("lab.example"));
        assert!(!found.has_below("x\\.lab.example") && !found.has_below("b\\.a.lab.example"));
    }

    #[test]
    fn reads_cname_lines() {
        let found =
            records(&["192.0.2.1 nas"], &["www,files,nas,300", "nas,other", "out.lab.example,x.example.com"]);
        let target = |name: &str| found.get(name).and_then(|r| r.cname.as_deref());
        for name in ["www", "www.home.example", "files"] {
            assert_eq!(target(name), Some("nas.home.example"));
        }
        assert_eq!(target("out.lab.example"), Some("x.example.com"));
        // An address record stays.
        assert_eq!((target("nas"), found.ignored().len()), (None, 1));
    }

    #[test]
    fn a_short_alias_of_a_long_name() {
        let found = records(&["192.0.2.1 nas.home.example"], &["nas,nas.home.example"]);
        assert_eq!(found.get("nas").and_then(|r| r.cname.as_deref()), Some("nas.home.example"));
        assert_eq!(addresses(&found, "nas.home.example"), ["192.0.2.1"]);
        assert!(found.ignored().is_empty());
        // A name is not an alias of itself.
        let found = records(&[], &["nas,nas", "app.home.example,app"]);
        assert_eq!((found.iter().count(), found.ignored().len()), (0, 2));
    }

    #[test]
    fn rejects_a_reply_with_too_many_names() {
        let reply = |hosts: &str, cnames: &str| {
            parse(
                format!(r#"{{"config":{{"dns":{{"hosts":["{hosts}"],"cnameRecords":["{cnames}"]}}}}}}"#)
                    .as_bytes(),
            )
        };
        assert!(reply(&"a ".repeat(5_000), &"a,".repeat(4_999)).is_ok());
        assert!(reply(&"a ".repeat(5_001), &"a,".repeat(4_999)).is_err());
    }

    #[test]
    fn rejects_a_reply_without_the_keys() {
        assert!(parse(br#"{"config":{"dns":{}}}"#).is_err());
        assert!(parse(br#"{"error":{"key":"x"}}"#).is_err());
        let empty = parse(br#"{"config":{"dns":{"hosts":[],"cnameRecords":[],"port":53}}}"#).unwrap();
        assert_eq!(empty, Entries::default());
    }
}
