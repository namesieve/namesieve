//! The local DNS records of a config.

use crate::domain;
use hickory_proto::rr::rdata::svcb::{Mandatory, SvcParamKey, SvcParamValue};
use hickory_proto::rr::{RData, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest TXT value, in bytes. A DKIM key has less than 1000.
const MAX_TXT: usize = 4096;

/// Longest zone file value, in bytes. It keeps a record below its wire limit.
const MAX_ZONE: usize = 16_384;

/// Most local CNAME records in a chain. A reply holds them all.
pub const MAX_CHAIN: usize = 16;

/// One `[[records]]` entry as written. It has a name and one value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRecord {
    name: String,
    ip: Option<String>,
    cname: Option<String>,
    txt: Option<String>,
    srv: Option<RawSrv>,
    // The next values are in zone file form, as `dig` prints them.
    mx: Option<String>,
    caa: Option<String>,
    https: Option<String>,
    svcb: Option<String>,
    tlsa: Option<String>,
    sshfp: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSrv {
    #[serde(default)]
    priority: u16,
    #[serde(default)]
    weight: u16,
    port: u16,
    target: String,
}

/// An SRV value. An empty `target` means that the service is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// Lower values come first.
    pub priority: u16,
    /// Share between equal priorities.
    pub weight: u16,
    /// Port of the service.
    pub port: u16,
    /// Host of the service, normalized.
    pub target: String,
}

/// All local records of one name. With a `cname`, the other fields are empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRecords {
    /// A and AAAA.
    pub addresses: Vec<IpAddr>,
    /// The normalized target.
    pub cname: Option<String>,
    /// Each value is one TXT record.
    pub txt: Vec<String>,
    /// Each value is one SRV record.
    pub srv: Vec<Srv>,
    /// MX, CAA, HTTPS, SVCB, TLSA and SSHFP records.
    pub data: Vec<RData>,
}

#[derive(Debug, Default)]
pub(crate) struct RecordTable {
    exact: HashMap<String, LocalRecords>,
    /// By the name after `*.`.
    wildcard: HashMap<String, LocalRecords>,
    /// Reverse name of each address to its name.
    pointers: HashMap<String, String>,
}

enum Value {
    Address(IpAddr),
    Cname(String),
    Txt(String),
    Srv(Srv),
    Data(RData),
}

impl RecordTable {
    pub(crate) fn exact(&self, name: &str) -> Option<&LocalRecords> {
        self.exact.get(name)
    }

    /// The nearest wildcard above `name`.
    pub(crate) fn wildcard(&self, name: &str) -> Option<&LocalRecords> {
        let mut rest = name;
        while let Some(parent) = crate::domain::parent(rest) {
            if let Some(found) = self.wildcard.get(parent) {
                return Some(found);
            }
            rest = parent;
        }
        None
    }

    /// RFC 4592: a name that exists, between the nearest wildcard and `name`, stops the wildcard.
    ///
    /// `other` tells if a name exists for another reason. The result is `Some(true)` if `name`
    /// itself exists, `Some(false)` if a name above it exists, and `None` if the wildcard applies.
    pub(crate) fn wildcard_stop(&self, name: &str, other: &dyn Fn(&str) -> bool) -> Option<bool> {
        let mut rest = name;
        let top = loop {
            let parent = domain::parent(rest)?;
            if self.wildcard.contains_key(parent) {
                break parent;
            }
            rest = parent;
        };
        let mut rest = name;
        while rest != top {
            if self.exact.contains_key(rest) || self.has_below(rest) || other(rest) {
                return Some(rest == name);
            }
            rest = domain::parent(rest)?;
        }
        None
    }

    /// If a record is below `name`. A wildcard is below the name that it has.
    pub(crate) fn has_below(&self, name: &str) -> bool {
        let below = |owner: &str| owner != name && crate::domain::is_within(owner, name);
        self.exact.keys().any(|owner| below(owner))
            || self.wildcard.keys().any(|owner| owner == name || below(owner))
    }

    pub(crate) fn pointer(&self, reverse_name: &str) -> Option<&str> {
        self.pointers.get(reverse_name).map(String::as_str)
    }

    pub(crate) fn new(
        records: &[RawRecord],
        local_domain: Option<&str>,
        errors: &mut Vec<String>,
    ) -> RecordTable {
        let mut table = RecordTable::default();
        for record in records {
            table.add(record, local_domain, errors);
        }
        table.check_cnames(errors);
        // Pi-hole answers these from the hosts file of its host. A record replaces them.
        let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
        for ip in loopback {
            table.pointers.entry(domain::reverse_name(ip)).or_insert_with(|| "localhost".into());
        }
        let addresses = loopback.to_vec();
        table
            .exact
            .entry("localhost".into())
            .or_insert_with(|| LocalRecords { addresses, ..LocalRecords::default() });
        table
    }

    fn add(&mut self, record: &RawRecord, local_domain: Option<&str>, errors: &mut Vec<String>) {
        let (wildcard, text) = match record.name.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, record.name.as_str()),
        };
        let name = domain::normalize(text)
            .map_err(|e| errors.push(format!("records: {e}")))
            .and_then(|name| fits(name).map_err(|e| errors.push(format!("record {:?}: {e}", record.name))));
        let value =
            value(record, local_domain).map_err(|e| errors.push(format!("record {:?}: {e}", record.name)));
        let (Ok(name), Ok(value)) = (name, value) else { return };
        // Such a wildcard replaces the replies for private addresses.
        if wildcard && (name == "arpa" || name.ends_with(".arpa")) {
            errors.push(format!("record {:?}: no wildcard under `arpa`", record.name));
            return;
        }
        // The same as `dns.expandHosts` of Pi-hole.
        // A trailing dot makes a name complete.
        let short = !name.contains('.') && !text.ends_with('.');
        let long = match local_domain.filter(|_| short).map(|domain| append(&name, domain)).transpose() {
            Ok(long) => long,
            Err(e) => {
                errors.push(format!("record {:?}: {e}", record.name));
                return;
            }
        };
        if wildcard {
            for name in [Some(name), long].into_iter().flatten() {
                put(self.wildcard.entry(name).or_default(), &value, &record.name, errors);
            }
            return;
        }
        if let Value::Address(ip) = value {
            // The first record of an address names it, the same as in dnsmasq.
            let pointer = long.as_ref().unwrap_or(&name).clone();
            self.pointers.entry(domain::reverse_name(ip)).or_insert(pointer);
        }
        for name in [Some(name), long].into_iter().flatten() {
            put(self.exact.entry(name).or_default(), &value, &record.name, errors);
        }
    }

    /// A chain of local CNAME records must end, and must not be too long.
    fn check_cnames(&self, errors: &mut Vec<String>) {
        let owners = self.exact.iter().chain(&self.wildcard);
        let mut looped: Vec<&str> = Vec::new();
        let mut long: Vec<&str> = Vec::new();
        for (owner, records) in owners {
            let mut seen = HashSet::new();
            let mut next = records.cname.as_deref();
            while let Some(target) = next {
                if !seen.insert(target) {
                    looped.push(owner);
                    break;
                }
                if seen.len() > MAX_CHAIN {
                    long.push(owner);
                    break;
                }
                next = self.exact(target).or_else(|| self.wildcard(target)).and_then(|r| r.cname.as_deref());
            }
        }
        // One message, in a stable order.
        if let Some(owner) = looped.into_iter().min() {
            errors.push(format!("records: CNAME loop at {owner:?}"));
        }
        if let Some(owner) = long.into_iter().min() {
            errors.push(format!("records: CNAME chain at {owner:?} has more than {MAX_CHAIN} records"));
        }
    }
}

/// The longest DNS name in text form, without the last dot.
const MAX_DNS_NAME: usize = 253;

/// A name in a record must fit in a DNS message. The list rules allow 255, but a reply cannot.
fn fits(name: String) -> Result<String, String> {
    if name.len() <= MAX_DNS_NAME {
        Ok(name)
    } else {
        Err(format!("the name is too long ({} characters, at most {MAX_DNS_NAME}): {name:?}", name.len()))
    }
}

/// Append the local domain to a short name. The result must fit.
fn append(name: &str, domain: &str) -> Result<String, String> {
    fits(format!("{name}.{domain}")).map_err(|e| format!("{e} with `dns.local_domain`"))
}

fn value(record: &RawRecord, local_domain: Option<&str>) -> Result<Value, String> {
    // A short target gets the local domain, the same as a short name.
    let target = |text: &str| {
        let name = domain::normalize(text).map_err(|e| e.to_string())?;
        match local_domain {
            Some(domain) if !name.contains('.') && !text.ends_with('.') && name != "localhost" => {
                append(&name, domain)
            }
            _ => fits(name),
        }
    };
    let zone = [
        (RecordType::MX, &record.mx),
        (RecordType::CAA, &record.caa),
        (RecordType::HTTPS, &record.https),
        (RecordType::SVCB, &record.svcb),
        (RecordType::TLSA, &record.tlsa),
        (RecordType::SSHFP, &record.sshfp),
    ];
    let mut zone = zone.into_iter().filter_map(|(kind, text)| Some((kind, text.as_deref()?)));
    let first = zone.next();
    let set = [record.ip.is_some(), record.cname.is_some(), record.txt.is_some(), record.srv.is_some()];
    let count = set.into_iter().filter(|set| *set).count() + usize::from(first.is_some()) + zone.count();
    if count != 1 {
        return Err("set exactly one value, for example `ip`, `cname` or `mx`".into());
    }
    if let Some((kind, text)) = first {
        return zone_value(kind, text).map(Value::Data);
    }
    if let Some(ip) = &record.ip {
        return ip.parse().map(Value::Address).map_err(|_| format!("not an IP address: {ip:?}"));
    }
    if let Some(cname) = &record.cname {
        return target(cname).map(Value::Cname);
    }
    if let Some(txt) = &record.txt {
        return if txt.len() <= MAX_TXT {
            Ok(Value::Txt(txt.clone()))
        } else {
            Err(format!("a `txt` value has at most {MAX_TXT} bytes"))
        };
    }
    let Some(srv) = &record.srv else { return Err("no value".into()) };
    let RawSrv { priority, weight, port, .. } = *srv;
    let name = if srv.target == "." { String::new() } else { target(&srv.target)? };
    Ok(Value::Srv(Srv { priority, weight, port, target: name }))
}

/// Parse a value in zone file form.
///
/// A value that passes here must also encode, else each query for it fails.
fn zone_value(kind: RecordType, text: &str) -> Result<RData, String> {
    let key = kind.to_string().to_lowercase();
    let invalid = |e: &dyn std::fmt::Display| format!("not a valid `{key}` value: {e}");
    if text.len() > MAX_ZONE {
        return Err(format!("a `{key}` value has at most {MAX_ZONE} bytes"));
    }
    let words = words(text).map_err(|e| invalid(&e))?;
    // `hickory` ignores more words after these values.
    let limit = match kind {
        RecordType::MX => Some(2),
        RecordType::CAA => Some(3),
        _ => None,
    };
    if limit.is_some_and(|limit| words.len() > limit) {
        return Err(invalid(&"too many words"));
    }
    // RFC 8659. `hickory` sends a bad tag, and then cannot read it.
    let tag_is_valid =
        |tag: &&str| (1..=15).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_alphanumeric());
    if kind == RecordType::CAA && !words.get(1).is_some_and(tag_is_valid) {
        return Err(invalid(&"a CAA tag has 1 to 15 letters and digits"));
    }
    let mut data = RData::try_from_str(kind, text).map_err(|e| invalid(&e))?;
    let service = match &mut data {
        RData::HTTPS(https) => Some(&mut https.0),
        RData::SVCB(svcb) => Some(svcb),
        _ => None,
    };
    if let Some(service) = service {
        if service.svc_priority == 0 && !service.svc_params.is_empty() {
            return Err(format!("`{key}`: priority 0 takes no parameters"));
        }
        // The wire form has one order. The text form has any order.
        service.svc_params.sort_by_key(|(name, _)| u16::from(*name));
        check_mandatory(&mut service.svc_params).map_err(|e| format!("`{key}`: {e}"))?;
    }
    data.to_bytes().map_err(|e| invalid(&e))?;
    Ok(data)
}

/// Check the `mandatory` list of a service record (RFC 9460, section 8), and put its keys in
/// the order of the wire form.
fn check_mandatory(params: &mut [(SvcParamKey, SvcParamValue)]) -> Result<(), String> {
    let present: Vec<SvcParamKey> = params.iter().map(|(key, _)| *key).collect();
    for (_, value) in params.iter_mut() {
        let SvcParamValue::Mandatory(Mandatory(keys)) = value else { continue };
        // Compare the numbers: two forms of a name (`key1` and `alpn`) can be one key.
        keys.sort_by_key(|key| u16::from(*key));
        if keys.windows(2).any(|pair| u16::from(pair[0]) == u16::from(pair[1])) {
            return Err("a key is two times in `mandatory`".into());
        }
        if keys.iter().any(|key| u16::from(*key) == 0) {
            return Err("`mandatory` is in its own list".into());
        }
        if let Some(key) = keys.iter().find(|key| !present.iter().any(|p| u16::from(*p) == u16::from(**key)))
        {
            return Err(format!("the record has no `{key}`, but `mandatory` has it"));
        }
    }
    Ok(())
}

/// Split a value at spaces. A text in quotes is part of one word.
///
/// A comment or parentheses would remove a part of the value without an error.
fn words(text: &str) -> Result<Vec<&str>, &'static str> {
    let (mut words, mut start, mut quoted, mut escaped) = (Vec::new(), None, false, false);
    for (at, c) in text.char_indices() {
        if !quoted && !escaped && matches!(c, ';' | '(' | ')') {
            return Err("to use `;`, `(` or `)`, put it in quotes");
        }
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        if !quoted && c.is_whitespace() {
            words.extend(start.take().map(|from| &text[from..at]));
        } else {
            start.get_or_insert(at);
        }
    }
    words.extend(start.map(|from| &text[from..]));
    Ok(words)
}

/// Add a value to the records of a name. A value that is there stays one time.
fn put(records: &mut LocalRecords, value: &Value, owner: &str, errors: &mut Vec<String>) {
    let other = !records.addresses.is_empty()
        || !records.txt.is_empty()
        || !records.srv.is_empty()
        || !records.data.is_empty();
    let conflict = match value {
        Value::Cname(target) => other || records.cname.as_ref().is_some_and(|old| old != target),
        _ => records.cname.is_some(),
    };
    if conflict {
        errors.push(format!("record {owner:?}: a CNAME record must be the only record of its name"));
        return;
    }
    // RFC 7505: a null MX record must be the only MX record of its name.
    if let Value::Data(RData::MX(new)) = value
        && records.data.iter().any(|old| matches!(old, RData::MX(old) if old != new && (old.exchange.is_root() || new.exchange.is_root())))
    {
        errors.push(format!("record {owner:?}: a null MX record must be the only MX record of its name"));
        return;
    }
    match value {
        // A short record and its long form can be two records.
        Value::Address(ip) if !records.addresses.contains(ip) => records.addresses.push(*ip),
        Value::Cname(target) => records.cname = Some(target.clone()),
        Value::Txt(text) if !records.txt.contains(text) => records.txt.push(text.clone()),
        Value::Srv(srv) if !records.srv.contains(srv) => records.srv.push(srv.clone()),
        Value::Data(data) if !records.data.contains(data) => records.data.push(data.clone()),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    /// One value of each kind that is not a CNAME.
    const VALUES: [&str; 4] = [
        "ip = '192.0.2.1'",
        "txt = 'text'",
        "srv = { port = 1, target = 'nas.example' }",
        "mx = '10 mail.example.'",
    ];

    /// The records of `a.example`, with one `[[records]]` entry for each text.
    fn records(entries: &[&str]) -> Result<LocalRecords, String> {
        let entries: String =
            entries.iter().map(|entry| format!("[[records]]\nname = 'a.example'\n{entry}\n")).collect();
        let config = Config::parse(&format!("[groups.default]\n{entries}")).map_err(|e| e.to_string())?;
        Ok(config.local_records("a.example").unwrap().clone())
    }

    #[test]
    fn a_cname_is_the_only_record_of_its_name() {
        let cname = "cname = 'b.example'";
        for value in VALUES {
            for entries in [[value, cname], [cname, value]] {
                let error = records(&entries).unwrap_err();
                assert!(error.contains("must be the only record"), "{entries:?}: {error}");
            }
        }
        assert!(records(&[cname, "cname = 'c.example'"]).unwrap_err().contains("must be the only record"));
        assert_eq!(records(&[cname, cname]).unwrap().cname.as_deref(), Some("b.example"));
    }

    #[test]
    fn a_value_that_is_there_stays_one_time() {
        for value in VALUES {
            assert_eq!(records(&[value, value]), records(&[value]), "{value}");
        }
    }

    #[test]
    fn an_entry_has_one_value() {
        let error = records(&["ip = '192.0.2.1'\nmx = '10 mail.example.'\ncaa = '0 issue \"ca.example\"'"]);
        assert!(error.unwrap_err().contains("set exactly one value"));
    }

    #[test]
    fn a_text_in_quotes_is_part_of_one_word() {
        assert_eq!(words(r#"0 issue "a; (b) c""#), Ok(vec!["0", "issue", r#""a; (b) c""#]));
        // An escaped quote does not end the text.
        assert_eq!(words(r#""a\" ; b" c"#), Ok(vec![r#""a\" ; b""#, "c"]));
        // The second backslash is the escaped one, so the quote ends the text.
        assert_eq!(words(r#""a\\" b"#), Ok(vec![r#""a\\""#, "b"]));
        assert!(words(r#""a" ; b"#).is_err());
    }
}
