//! The `compare` command: find where the decisions differ from a live Pi-hole.
//!
//! It only reads from Pi-hole. A Pi-hole decision comes from its search API.

use crate::explain::{Type, reasons};
use crate::leases::{Api, Watch};
use crate::log::printable;
use namesieve_core::client::{ClientId, MacAddr};
use namesieve_core::config::{Config, GroupSet, Leases};
use namesieve_core::domain;
use namesieve_core::engine::{Engine, QueryType, Reason, Verdict};
use namesieve_core::pihole_dns;
use namesieve_core::records::LocalRecords;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Most results that Pi-hole returns for each table.
const MAX_RESULTS: usize = 10000;

#[derive(Deserialize)]
struct Groups {
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    id: i64,
    name: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct Clients {
    clients: Vec<Client>,
}

#[derive(Deserialize)]
struct Client {
    client: String,
    groups: Vec<i64>,
}

#[derive(Deserialize)]
struct Search {
    search: Found,
}

#[derive(Deserialize)]
struct Found {
    domains: Vec<Item>,
    gravity: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "type")]
    kind: String,
    enabled: bool,
    groups: Vec<i64>,
    /// `exact` or `regex`. Only an entry of the domain list has it.
    #[serde(default, rename = "kind")]
    form: Option<String>,
}

/// The names of the active groups of a client or of an entry, in lower case.
type Names = BTreeSet<String>;

/// The groups and the clients of Pi-hole.
struct Pihole {
    groups: HashMap<i64, String>,
    clients: Vec<Client>,
}

impl Pihole {
    fn names(&self, ids: &[i64]) -> Names {
        ids.iter().filter_map(|id| self.groups.get(id).cloned()).collect()
    }

    /// The groups that Pi-hole gives to a client: subnet, then MAC address, then default.
    fn groups_of(&self, client: &ClientId) -> Names {
        let by_ip = client.ip.and_then(|ip| {
            let matches = self.clients.iter().filter_map(|c| Some((subnet(&c.client)?, c)));
            matches.filter(|(net, _)| net.0.contains(&ip)).max_by_key(|(net, _)| net.0.prefix_len())
        });
        let by_mac = || {
            let mac = client.mac?;
            self.clients.iter().find(|c| c.client.parse::<MacAddr>() == Ok(mac))
        };
        match by_ip.map(|(_, c)| c).or_else(by_mac) {
            Some(found) => self.names(&found.groups),
            // The default group of Pi-hole has the number 0.
            None => self.names(&[0]),
        }
    }

    /// If Pi-hole blocks a name for these groups.
    ///
    /// The order of FTL: allow domain, exact deny, allow list, block list, regex deny.
    fn blocks(&self, found: &Found, groups: &Names) -> bool {
        let active = |item: &&Item| item.enabled && !self.names(&item.groups).is_disjoint(groups);
        let domains: Vec<&Item> = found.domains.iter().filter(active).collect();
        let gravity: Vec<&Item> = found.gravity.iter().filter(active).collect();
        if domains.iter().any(|item| item.kind == "allow") {
            return false;
        }
        if domains.iter().any(|item| item.form.as_deref() == Some("exact")) {
            return true;
        }
        if gravity.iter().any(|item| item.kind == "allow") {
            return false;
        }
        !gravity.is_empty() || !domains.is_empty()
    }
}

/// An IP address or a subnet of a Pi-hole client.
struct Subnet(ipnet::IpNet);

fn subnet(text: &str) -> Option<Subnet> {
    let net = text.parse::<IpAddr>().map(ipnet::IpNet::from);
    net.ok().or_else(|| text.parse().ok()).map(Subnet)
}

/// The clients to test for a Pi-hole client entry: the two ends of a subnet.
fn identities(text: &str) -> Vec<ClientId> {
    if let Ok(mac) = text.parse() {
        return vec![ClientId { ip: None, mac: Some(mac) }];
    }
    let Some(Subnet(net)) = subnet(text) else { return Vec::new() };
    ends(net)
}

/// The first and the last address of a subnet, as clients.
fn ends(net: ipnet::IpNet) -> Vec<ClientId> {
    let mut ends = vec![net.network(), net.broadcast()];
    ends.dedup();
    ends.into_iter().map(|ip| ClientId { ip: Some(ip), mac: None }).collect()
}

fn get<T: DeserializeOwned>(api: &mut Api, path: &str) -> Result<T, String> {
    let data = api.get(path).map_err(|e| format!("error: {e}"))?;
    // A gravity result of Pi-hole has `type` two times. `Value` accepts this, a struct does not.
    let value = serde_json::from_slice::<serde_json::Value>(&data);
    value.and_then(serde_json::from_value).map_err(|e| format!("error: reply of {path} is not valid ({e})"))
}

fn joined(names: &Names) -> String {
    if names.is_empty() {
        return "(none)".to_owned();
    }
    names.iter().map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// The groups of the config with these names, without case.
/// `None` if the config does not have one of them.
fn group_set(config: &Config, names: &Names) -> Option<GroupSet> {
    let id = |name: &String| {
        let found = config.groups().find(|(_, own)| own.to_lowercase() == *name);
        found.map(|(id, _)| id)
    };
    names.iter().map(id).collect()
}

/// Compare the decisions and the client groups with those of the Pi-hole at `url`.
pub fn run(
    url: &str,
    config: &Path,
    password_file: Option<PathBuf>,
    names_file: &Path,
) -> Result<String, String> {
    if password_file.is_some() && url.starts_with("http://") {
        crate::log::write(format!("warning: {}", namesieve_core::config::clear_password_warning("--pihole")));
    }
    let text = std::fs::read_to_string(names_file)
        .map_err(|e| format!("error: cannot read {}: {e}", names_file.display()))?;
    let loaded = Arc::new(crate::load_config(config)?);
    let engine = Engine::new(Arc::clone(&loaded), crate::lists::load(&loaded, config)?);
    let leases = Watch::copies(&loaded, config);

    // The CA of the lease API of the config also applies here.
    let ca_file = loaded.leases().and_then(|leases| leases.ca_file.as_ref());
    let ca_file = ca_file.map(|file| config.parent().unwrap_or(Path::new("")).join(file));
    let source = Leases {
        url: url.to_owned(),
        password_file: None,
        ca_file,
        interval: Duration::ZERO,
        records: false,
        record_domains: Vec::new(),
    };
    let mut api = Api::new(source, password_file);
    let groups: Groups = get(&mut api, "groups")?;
    let clients: Clients = get(&mut api, "clients")?;
    let active = groups.groups.into_iter().filter(|g| g.enabled);
    let pihole = Pihole {
        groups: active.map(|g| (g.id, printable(&g.name.to_lowercase()))).collect(),
        clients: clients.clients,
    };

    let mut differences = String::new();
    let mut count = 0usize;
    let mut differ = |line: String| {
        count += 1;
        // Writes to a String do not fail.
        let _ = writeln!(differences, "differs: {line}");
    };

    // The local DNS records. `serve` reads them from Pi-hole, but the config can replace or refuse one.
    let mut records = 0usize;
    if loaded.leases().is_some_and(|source| source.records) {
        let data = api.get("config/dns").map_err(|e| format!("error: {e}"))?;
        let entries = pihole_dns::parse(&data).map_err(|e| format!("error: reply of config/dns ({e})"))?;
        let found = crate::leases::pihole_records(&entries, &loaded);
        for entry in found.ignored() {
            differ(format!("record {entry}: not used, see leases.record_domains"));
        }
        let mut names: Vec<_> = found.iter().collect();
        names.sort_unstable_by_key(|(name, _)| *name);
        records = names.len();
        for (name, theirs) in names {
            let addresses = |r: &LocalRecords| r.addresses.iter().copied().collect::<BTreeSet<_>>();
            let same =
                |ours: &LocalRecords| ours.cname == theirs.cname && addresses(ours) == addresses(theirs);
            let own = loaded.local_records(name).filter(|r| r.cname.is_some() || !r.addresses.is_empty());
            if own.is_some_and(|ours| !same(ours)) {
                differ(format!("record {name}: the config has a different value"));
            }
        }
    }

    // Each client that one of the two configurations names.
    let mut clients: Vec<(String, Vec<ClientId>)> = Vec::new();
    let pihole_clients = pihole.clients.iter().map(|c| (printable(&c.client), identities(&c.client)));
    let own_clients = loaded.clients().identifiers().map(|(text, id)| {
        // An address or a subnet has two ends. A MAC address has only itself.
        let both = identities(&text);
        (text, if both.is_empty() { vec![id] } else { both })
    });
    for (text, ids) in pihole_clients.chain(own_clients) {
        if ids.is_empty() {
            differ(format!("client {text}: only an IP address, subnet or MAC address can match"));
        } else if clients.iter().all(|(_, known)| *known != ids) {
            clients.push((text, ids));
        }
    }
    for (text, ids) in &clients {
        for id in ids {
            let mut id = *id;
            if let Some(ip) = id.ip {
                id.mac = leases.mac(ip);
            }
            let theirs = pihole.groups_of(&id);
            let ours = loaded.clients().groups(&id);
            let ours: Names = ours.iter().map(|g| loaded.group_name(g).to_lowercase()).collect();
            if theirs != ours {
                differ(format!(
                    "client {text}: Pi-hole groups {}, namesieve groups {}",
                    joined(&theirs),
                    joined(&ours)
                ));
                break;
            }
        }
    }

    // A tier is a set of groups that a client can have: each group, and each set in use.
    let mut tiers: Vec<(Names, GroupSet)> = Vec::new();
    let mut single = Vec::new();
    for (_, name) in loaded.groups() {
        let name = name.to_lowercase();
        if pihole.groups.values().any(|known| *known == name) {
            single.push(Names::from([name]));
        } else {
            differ(format!("group {name}: not a group of Pi-hole"));
        }
    }
    let in_use = pihole.clients.iter().map(|c| pihole.names(&c.groups));
    for names in single.into_iter().chain(in_use) {
        if let Some(set) = group_set(&loaded, &names)
            && !names.is_empty()
            && tiers.iter().all(|(known, _)| *known != names)
        {
            tiers.push((names, set));
        }
    }

    let (mut compared, mut skipped) = (0usize, 0usize);
    let lines = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'));
    for line in lines {
        let Ok(name) = domain::normalize(line) else {
            skipped += 1;
            continue;
        };
        let decisions: Vec<_> =
            tiers.iter().map(|(_, set)| engine.decide(&name, QueryType::from(Type::A), set)).collect();
        // Pi-hole does not report its special domains.
        if decisions.iter().any(|d| d.reason == Reason::SpecialDomain) {
            skipped += 1;
            continue;
        }
        compared += 1;
        let path = format!("search/{}?partial=false&N={MAX_RESULTS}", encode(&name));
        let found = get::<Search>(&mut api, &path)?.search;
        for ((names, _), decision) in tiers.iter().zip(decisions) {
            let theirs = pihole.blocks(&found, names);
            let ours = matches!(decision.verdict, Verdict::Block(_));
            if theirs != ours {
                let word = |blocked| if blocked { "blocked" } else { "allowed" };
                differ(format!(
                    "{name} (groups {}): Pi-hole {}, namesieve {} ({})",
                    joined(names),
                    word(theirs),
                    word(ours),
                    reasons(&loaded, &decision.reason).join("; ")
                ));
            }
        }
    }

    let tiers: Vec<String> = tiers.iter().map(|(names, _)| joined(names)).collect();
    let mut output = format!("names:       {compared}\n");
    if skipped > 0 {
        let _ = writeln!(output, "skipped:     {skipped}");
    }
    if records > 0 {
        let _ = writeln!(output, "records:     {records}");
    }
    let _ = write!(
        output,
        "tiers:       {}\nclients:     {}\n{differences}differences: {count}\n",
        tiers.join("; "),
        clients.len()
    );
    if count == 0 {
        return Ok(output);
    }
    print!("{output}");
    Err(format!("error: {count} differences from Pi-hole"))
}

/// A name as one part of a URL path.
fn encode(name: &str) -> String {
    let mut text = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._".contains(&byte) {
            text.push(char::from(byte));
        } else {
            let _ = write!(text, "%{byte:02X}");
        }
    }
    text
}
