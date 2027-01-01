//! The `explain` command.

use crate::neighbors::Neighbors;
use clap::ValueEnum;
use namesieve_core::client::ClientId;
use namesieve_core::config::{Config, Matcher};
use namesieve_core::domain;
use namesieve_core::engine::{BlockReply, Engine, QueryType, Reason, RuleId, Verdict};
use namesieve_core::index::ListMatch;
use namesieve_core::list::{Entry, ListAction};
use namesieve_core::zones::{self, Reserved};
use std::fmt::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// Query type on the command line.
#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "UPPER")]
pub enum Type {
    A,
    Aaaa,
    Other,
}

impl From<Type> for QueryType {
    fn from(query_type: Type) -> QueryType {
        match query_type {
            Type::A => QueryType::A,
            Type::Aaaa => QueryType::Aaaa,
            Type::Other => QueryType::Other,
        }
    }
}

/// Return the decision for a domain and its cause.
pub fn run(name: &str, config: &Path, client: Option<&str>, query_type: Type) -> Result<String, String> {
    let name = domain::normalize(name).map_err(|e| format!("error: {e}"))?;
    let mut id = client.map(parse_client).transpose()?.unwrap_or_default();
    let loaded = Arc::new(crate::load_config(config)?);
    // As in `serve`: the last leases that it read give the MAC address, then the neighbor table.
    if let Some(ip) = id.ip {
        let neighbor = || loaded.clients().needs_mac(ip).then(|| Neighbors::default().mac(ip)).flatten();
        id.mac = crate::leases::Watch::copies(&loaded, config).mac(ip).or_else(neighbor);
    }
    let index = crate::lists::load(&loaded, config)?;
    let engine = Engine::new(Arc::clone(&loaded), index);

    let query_type = QueryType::from(query_type);
    let groups = loaded.clients().groups(&id);
    let mut decision = engine.decide(&name, query_type, groups);
    if crate::lights::Switches::load(&loaded, config).is_on(&loaded, groups) {
        decision = decision.lights_out();
    }

    let mut group_names: Vec<&str> = groups.iter().map(|g| loaded.group_name(g)).collect();
    if group_names.is_empty() {
        group_names.push("(none)");
    }
    let result = match decision.verdict {
        Verdict::Allow => "ALLOWED",
        Verdict::Pass => "NOT BLOCKED",
        Verdict::Block(_) => "BLOCKED",
    };
    let reply = match decision.verdict {
        Verdict::Block(BlockReply::NullAddress) => "reply:   null address\n",
        Verdict::Block(BlockReply::NxDomain) => "reply:   NXDOMAIN\n",
        Verdict::Block(BlockReply::NoData) => "reply:   NODATA\n",
        Verdict::Allow | Verdict::Pass => "",
    };
    let mut output = format!(
        "domain:  {name}\nclient:  {}\ngroups:  {}\nresult:  {result}\n{reply}",
        client.unwrap_or("(not specified)"),
        group_names.join(", "),
    );
    for reason in reasons(&loaded, &decision.reason) {
        // Writes to a String do not fail.
        let _ = writeln!(output, "reason:  {reason}");
    }
    if let Some(forward) = forward(&loaded, &name, query_type != QueryType::Other) {
        let _ = writeln!(output, "forward: {forward}");
    }
    if let Some(local) = local_rule(&loaded, &name) {
        let _ = writeln!(output, "local:   {local}");
    }
    Ok(output)
}

/// The rule that makes `serve` answer a reserved name or a private reverse name itself.
///
/// A forward, a local record or a lease can still have priority.
fn local_rule(config: &Config, name: &str) -> Option<String> {
    let switches = config.special_domains();
    if let Some(zone) = zones::private_reverse_zone(name) {
        let on = switches.private_reverse && !config.reverse_to_upstream(&zone);
        return on.then(|| format!("private reverse zone {zone} (RFC 6303): all types answered at home"));
    }
    let (text, on) = match Reserved::of(name)? {
        Reserved::Onion => ("onion (RFC 7686): NXDOMAIN", true),
        Reserved::Invalid => ("invalid (RFC 6761): NXDOMAIN", true),
        Reserved::Test => ("test (RFC 6761): NXDOMAIN", switches.test_domain),
        Reserved::Localhost => ("localhost (RFC 6761): loopback address", true),
        Reserved::HomeArpa => ("home.arpa (RFC 8375): answered at home", switches.home_arpa),
    };
    on.then(|| text.to_owned())
}

/// The DHCP server for a name, if a forward has one. The rules of the leases can still keep the name.
fn forward(config: &Config, name: &str, address: bool) -> Option<String> {
    let by_address = domain::reverse_address(name).and_then(|ip| config.forward_for_address(ip));
    // As in `serve`: a name without a dot gets the local domain for an A or AAAA query.
    let plain = config.local_domain().filter(|_| address && !name.contains('.'));
    let index =
        by_address.or_else(|| config.forward_for_name(name)).or_else(|| config.forward_for_name(plain?))?;
    Some(format!("{} (names that the lease rules keep do not go there)", config.forwards()[index].server))
}

fn parse_client(text: &str) -> Result<ClientId, String> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        // `serve` does the same: an IPv4-mapped address is the IPv4 address.
        return Ok(ClientId { ip: Some(ip.to_canonical()), mac: None });
    }
    let mac = text.parse().map_err(|_| format!("error: not an IP address or MAC address: {text:?}"))?;
    Ok(ClientId { ip: None, mac: Some(mac) })
}

/// One line of text for each cause of the decision.
pub fn reasons(config: &Config, reason: &Reason) -> Vec<String> {
    let rule = |id: &RuleId| match &config.rules()[usize::from(id.0)].matcher {
        Matcher::Exact(name) => name.clone(),
        Matcher::Regex(regex) => regex.as_str().to_owned(),
    };
    match reason {
        Reason::AllowRule(id) => vec![format!("allow rule {}", rule(id))],
        Reason::DenyExact(id) | Reason::DenyRegex(id) => vec![format!("deny rule {}", rule(id))],
        Reason::SpecialDomain => vec!["special domain".to_owned()],
        Reason::AllowList(found) => list_reasons(config, "allow", found),
        Reason::BlockList(found) => list_reasons(config, "block", found),
        Reason::NoMatch => vec!["no match".to_owned()],
        Reason::LightsOut => vec!["lights out".to_owned()],
    }
}

fn list_reasons(config: &Config, kind: &str, found: &[ListMatch]) -> Vec<String> {
    let line = |found: &ListMatch| {
        let list = &config.lists()[usize::from(found.list.0)];
        let entry = match (&found.entry, list.action) {
            (Entry::Exact(name), _) => name.clone(),
            (Entry::Subtree(name), ListAction::Block) => format!("||{name}^"),
            (Entry::Subtree(name), ListAction::Allow) => format!("@@||{name}^"),
        };
        format!("{kind} list {} ({entry})", list.name)
    };
    found.iter().map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv4_mapped_client_is_the_ipv4_address() {
        let ip = |text: &str| parse_client(text).unwrap().ip;
        assert_eq!(ip("::ffff:192.0.2.10"), ip("192.0.2.10"));
        assert_eq!(ip("2001:db8::1"), Some("2001:db8::1".parse().unwrap()));
    }
}
