//! The TOML config file: model and validation.
//!
//! An unknown key stops the parse. All other errors are collected and reported together.

use crate::client::{ClientTable, MacAddr};
use crate::domain;
use crate::list::ListAction;
use crate::records::{LocalRecords, RawRecord, RecordTable};
use crate::zones;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The config cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The text is not TOML, or it has an unknown key or a wrong type.
    #[error("{0}")]
    Toml(String),
    /// The values are not valid.
    #[error("{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

/// Number of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupId(pub u16);

/// A set of groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupSet(BTreeSet<GroupId>);

impl FromIterator<GroupId> for GroupSet {
    fn from_iter<I: IntoIterator<Item = GroupId>>(ids: I) -> GroupSet {
        GroupSet(ids.into_iter().collect())
    }
}

impl GroupSet {
    /// True if the two sets have a group in common.
    pub fn intersects(&self, other: &GroupSet) -> bool {
        !self.0.is_disjoint(&other.0)
    }

    /// The groups, in the order of their numbers.
    pub fn iter(&self) -> impl Iterator<Item = GroupId> + '_ {
        self.0.iter().copied()
    }
}

/// Where a list comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSource {
    /// Downloaded from an HTTP or HTTPS address.
    Url(String),
    /// A local file. A relative path starts at the directory of the config file.
    Path(PathBuf),
}

/// One block list or allow list.
#[derive(Debug)]
pub struct ListConfig {
    /// The name in the logs and the metrics. It has no password or query of the URL.
    pub name: String,
    /// Where the list comes from.
    pub source: ListSource,
    /// What a match does.
    pub action: ListAction,
    /// The groups that use the list.
    pub groups: GroupSet,
}

/// What a rule compares with the name.
#[derive(Debug)]
pub enum Matcher {
    /// The full name.
    Exact(String),
    /// A regular expression, without case sensitivity and without anchors.
    Regex(Regex),
}

/// One allow or deny rule.
#[derive(Debug)]
pub struct RuleConfig {
    /// What the rule matches.
    pub matcher: Matcher,
    /// `Block` for a deny rule.
    pub action: ListAction,
    /// The groups that use the rule.
    pub groups: GroupSet,
}

/// Switches for the domains that have a fixed reply.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SpecialDomains {
    /// `use-application-dns.net`
    pub mozilla_canary: bool,
    /// `mask.icloud.com` and `mask-h2.icloud.com`
    pub icloud_private_relay: bool,
    /// `resolver.arpa`
    pub designated_resolver: bool,
    /// `test` and the names below it get NXDOMAIN (RFC 6761). Off: they go to the upstream.
    pub test_domain: bool,
    /// `home.arpa` and the names below it stay at home (RFC 8375).
    pub home_arpa: bool,
    /// The private reverse zones (RFC 6303) answer all types. Off: they go to the upstream.
    pub private_reverse: bool,
}

impl Default for SpecialDomains {
    fn default() -> Self {
        SpecialDomains {
            mozilla_canary: true,
            icloud_private_relay: true,
            designated_resolver: true,
            test_domain: true,
            home_arpa: true,
            private_reverse: true,
        }
    }
}

/// Number of cached answers, the same as in Pi-hole.
const DEFAULT_CACHE_SIZE: usize = 10_000;
/// The same as `dns.cache.optimizer` of Pi-hole.
const DEFAULT_SERVE_STALE_SECONDS: u32 = 3600;
const MAX_SERVE_STALE_SECONDS: u32 = 86_400;
const DEFAULT_TCP_CONNECTIONS: usize = 150;
/// Seconds that an idle TCP connection stays open, and the limit (RFC 7828 counts the time in 100 ms units).
const DEFAULT_TCP_IDLE_SECONDS: u32 = 10;
const MAX_TCP_IDLE_SECONDS: u32 = 3600;
/// Pi-hole permits 1000 queries of one client in 60 seconds.
const DEFAULT_UDP_REPLIES: u32 = 200;
/// Loopback, private and link-local addresses. The internet cannot be a client.
const DEFAULT_ALLOW_CLIENTS: [&str; 8] = [
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// How the lists that have a URL are downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloads {
    /// Where the last good copy of each list is. A relative path starts at the config file.
    pub directory: PathBuf,
    /// Time between two downloads of the lists.
    pub interval: Duration,
    /// Longest wait at the start for a list that has no copy.
    pub start_wait: Duration,
}

/// The DNS over TLS listeners and their files.
#[derive(Debug, Clone)]
pub struct Tls {
    /// The addresses to serve on.
    pub listen: Vec<SocketAddr>,
    /// A PEM file with the certificate chain.
    pub certificate: PathBuf,
    /// A PEM file with the private key.
    pub key: PathBuf,
}

/// Where the leases come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leases {
    /// Base URL of the Pi-hole API.
    pub url: String,
    /// File with the API password. A relative path starts at the config file.
    pub password_file: Option<PathBuf>,
    /// Certificate of the CA of the API, in PEM format. A relative path starts at the config file.
    pub ca_file: Option<PathBuf>,
    /// Time between two reads.
    pub interval: Duration,
    /// If the local DNS records of Pi-hole are read.
    pub records: bool,
    /// The domains that such a record can be in, together with `dns.local_domain`.
    pub record_domains: Vec<String>,
}

/// The second instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The address of the peer.
    pub address: SocketAddr,
    /// The address to listen on for the peer.
    pub listen: SocketAddr,
    /// A PEM file with the certificate of this instance.
    pub certificate: PathBuf,
    /// A PEM file with the private key of this instance.
    pub key: PathBuf,
    /// A PEM file with the only certificate that the peer can use.
    pub peer_certificate: PathBuf,
    /// Time between two comparisons.
    pub interval: Duration,
}

/// Which of the two instances gets a new release first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// It takes the newest release when the two have the same version.
    First,
    /// It takes the version of its peer when that ran for `after`.
    Second,
}

/// Where the updater gets a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// GitHub, with this file. It has a token that can only read the repository.
    GitHub(PathBuf),
    /// A local directory with the files of one release. Its writer needs no trust: the files have a signature.
    Directory(PathBuf),
}

/// How this instance updates itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// The GitHub repository of the releases, as `owner/name`.
    pub repository: String,
    /// Base URL of the GitHub API.
    pub api: String,
    /// The source of the releases.
    pub source: Source,
    /// A PEM file with the key of the releases. `None` is the key in the program.
    pub public_key: Option<PathBuf>,
    /// `None` if there is no peer.
    pub order: Option<Order>,
    /// How long the first instance runs a version before the second one takes it.
    pub after: Duration,
    /// The only version to install. It can be an older one.
    pub pin: Option<String>,
    /// A name that must have an address.
    pub check_allowed: String,
    /// A name that must be blocked.
    pub check_blocked: String,
    /// A name of the home that must have an address.
    pub check_local: String,
    /// The program that the service runs.
    pub binary: PathBuf,
    /// The directory with the last good program.
    pub directory: PathBuf,
    /// The file with the result, which the metrics show.
    pub state_file: PathBuf,
    /// The systemd unit to restart.
    pub service: String,
    /// Longest time from a restart to the first correct answers.
    pub start_wait: Duration,
    /// How long the answers must then stay correct.
    pub settle: Duration,
}

/// A server that queries are forwarded to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upstream {
    /// Address and port.
    pub address: SocketAddr,
    /// Use DNS over TLS.
    pub tls: bool,
}

/// A DHCP server that answers the names and the PTR queries of the LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// Address and port.
    pub server: SocketAddr,
    /// These domains and all names below them.
    pub domains: Vec<String>,
    /// The PTR queries for the addresses of these networks.
    pub networks: Vec<IpNet>,
}

/// A validated config.
#[derive(Debug)]
pub struct Config {
    tls: Option<Tls>,
    warnings: Vec<String>,
    groups: Vec<String>,
    lights_out: Vec<bool>,
    lists: Vec<ListConfig>,
    rules: Vec<RuleConfig>,
    clients: ClientTable,
    special_domains: SpecialDomains,
    listen: Vec<SocketAddr>,
    upstreams: Vec<Upstream>,
    cache_size: usize,
    serve_stale: Duration,
    tcp_connections: usize,
    tcp_idle: Duration,
    allow_clients: Vec<IpNet>,
    udp_replies: u32,
    metrics_listen: Option<SocketAddr>,
    query_log: bool,
    dnssec: bool,
    trust_anchor: Option<PathBuf>,
    negative_trust_anchors: Vec<(String, Option<u64>)>,
    rebind_protection: bool,
    rebind_allow: Vec<String>,
    private_reverse_upstream: Vec<String>,
    forwards: Vec<Forward>,
    records: RecordTable,
    leases: Option<Leases>,
    peer: Option<Peer>,
    update: Option<Update>,
    shared_text: String,
    local_domain: Option<String>,
    zone_key: Option<PathBuf>,
    downloads: Downloads,
}

impl Config {
    /// Parse and validate the text of a config file.
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Toml(toml_error(text, &e)))?;
        let (mut errors, mut warnings) = (Vec::new(), Vec::new());
        let (mut listen, mut upstreams, mut cache_size) = (Vec::new(), Vec::new(), DEFAULT_CACHE_SIZE);
        if let Some(dns) = &raw.dns {
            (listen, upstreams) = check_dns(dns, &mut errors);
            cache_size = dns.cache_size.unwrap_or(DEFAULT_CACHE_SIZE);
        }
        let serve_stale = raw.dns.as_ref().and_then(|dns| dns.serve_stale_seconds);
        let serve_stale = serve_stale.unwrap_or(DEFAULT_SERVE_STALE_SECONDS);
        if serve_stale > MAX_SERVE_STALE_SECONDS {
            errors.push(format!("dns.serve_stale_seconds must be {MAX_SERVE_STALE_SECONDS} or less"));
        }
        let downloads = check_downloads(raw.downloads.as_ref(), &mut errors);
        let tls = raw.dns.as_ref().and_then(|dns| check_tls(dns, &mut errors));
        let dnssec = raw.dns.as_ref().is_some_and(|dns| dns.dnssec);
        let trust_anchor = raw.dns.as_ref().and_then(|dns| dns.trust_anchor.clone());
        let domains = |key: &str, names: Option<&Vec<String>>, errors: &mut Vec<String>| {
            let mut found = Vec::new();
            for name in names.into_iter().flatten() {
                match domain::normalize(name) {
                    Ok(name) => found.push(name),
                    Err(e) => errors.push(format!("dns.{key}: {e}")),
                }
            }
            found
        };
        let dns = raw.dns.as_ref();
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_secs());
        let list = dns.map_or(&[][..], |dns| &dns.negative_trust_anchors);
        let negative_trust_anchors = crate::anchor::check(list, now, &mut errors, &mut warnings);
        let rebind_allow = domains("rebind_allow", dns.map(|dns| &dns.rebind_allow), &mut errors);
        let private_reverse_upstream = check_reverse_upstream(dns, &mut errors);
        let rebind_protection = dns.and_then(|dns| dns.rebind_protection).unwrap_or(true);
        let tcp_connections = raw.dns.as_ref().and_then(|dns| dns.tcp_connections);
        let tcp_connections = tcp_connections.unwrap_or(DEFAULT_TCP_CONNECTIONS);
        if tcp_connections == 0 {
            errors.push("dns.tcp_connections must be 1 or more".into());
        }
        let tcp_idle =
            raw.dns.as_ref().and_then(|dns| dns.tcp_idle_seconds).unwrap_or(DEFAULT_TCP_IDLE_SECONDS);
        if !(1..=MAX_TCP_IDLE_SECONDS).contains(&tcp_idle) {
            errors.push(format!("dns.tcp_idle_seconds must be between 1 and {MAX_TCP_IDLE_SECONDS}"));
        }
        let allow_clients = raw.dns.as_ref().and_then(|dns| dns.allow_clients.clone());
        let allow_clients = check_allow_clients(allow_clients, &mut errors, &mut warnings);
        let udp_replies = raw.dns.as_ref().and_then(|dns| dns.udp_replies_per_second);
        let udp_replies = udp_replies.unwrap_or(DEFAULT_UDP_REPLIES);
        let metrics_listen = raw.metrics.as_ref().and_then(|metrics| {
            let error = |_| format!("metrics.listen: not an IP:port address: {:?}", metrics.listen);
            metrics.listen.parse().map_err(|e| errors.push(error(e))).ok()
        });
        let query_log = raw.log.queries.unwrap_or(true);
        let leases = raw.leases.map(|leases| check_leases(leases, &mut errors));
        let peer = raw.peer.and_then(|peer| check_peer(peer, &mut errors));
        let update = raw.update.map(|update| check_update(update, peer.is_some(), &mut errors));
        let local_domain = raw.dns.as_ref().and_then(|dns| dns.local_domain.as_deref()).and_then(|name| {
            domain::normalize(name).map_err(|e| errors.push(format!("dns.local_domain: {e}"))).ok()
        });
        let zone_key = raw.dns.as_ref().and_then(|dns| dns.zone_key.clone());
        if zone_key.is_some() && local_domain.is_none() {
            errors.push("dns.zone_key needs dns.local_domain".into());
        }
        let records = RecordTable::new(&raw.records, local_domain.as_deref(), &mut errors);
        let signed = zone_key.is_some();
        let forwards = check_forwards(&raw.forwards, &listen, local_domain.as_deref(), signed, &mut errors);
        if !raw.groups.contains_key("default") {
            errors.push("the group `default` is missing: add [groups.default]".into());
        }
        for (what, count) in
            [("groups", raw.groups.len()), ("lists", raw.lists.len()), ("rules", raw.rules.len())]
        {
            if count > usize::from(u16::MAX) + 1 {
                errors.push(format!("too many {what}: {count}"));
            }
        }
        // In the order of `GroupId`, the same as the names.
        let lights_out: Vec<bool> = raw.groups.values().map(|group| group.lights_out).collect();
        let groups: Vec<String> = raw.groups.into_keys().collect();
        let set = |names: &[String], owner: &str, errors: &mut Vec<String>| {
            let mut set = GroupSet::default();
            for name in names {
                match groups.binary_search(name) {
                    Ok(index) => _ = set.0.insert(GroupId(index as u16)),
                    Err(_) => errors.push(format!("{owner}: unknown group {name:?}")),
                }
            }
            set
        };

        let mut clients = ClientTable::default();
        if let Ok(index) = groups.binary_search(&"default".to_owned()) {
            clients.default.0.insert(GroupId(index as u16));
        }
        let mut seen = HashMap::new();
        for client in raw.clients {
            let owner = format!("client {:?}", client.r#match);
            let members = set(&client.groups, &owner, &mut errors);
            let Some(key) = parse_client(&client.r#match) else {
                errors.push(format!("{owner}: not a MAC address, IP address or subnet"));
                continue;
            };
            if let ClientKey::Net(net) = key
                && client.r#match.parse::<IpNet>().is_ok_and(|given| given.addr() != net.addr())
            {
                warnings.push(format!("{owner}: the subnet has host bits, it means {net}"));
            }
            if let Some(first) = seen.get(&key) {
                errors.push(format!("duplicate client {:?}: the same as {first:?}", client.r#match));
                continue;
            }
            seen.insert(key, client.r#match);
            if let ClientKey::Net(net) = key
                && !listen.is_empty()
                && !allow_clients.iter().any(|allow| allow.contains(&net) || net.contains(allow))
            {
                warnings.push(format!("{owner}: it gets no replies, because it is not in dns.allow_clients"));
            }
            match key {
                ClientKey::Mac(mac) => _ = clients.macs.insert(mac, members),
                ClientKey::Net(net) => clients.subnets.push((net, members)),
            }
        }

        let mut lists: Vec<ListConfig> = Vec::new();
        for (number, list) in raw.lists.into_iter().enumerate() {
            let owner = format!("list {}", number + 1);
            let members = set(&list.groups, &owner, &mut errors);
            if list.name.as_ref().is_some_and(String::is_empty) {
                errors.push(format!("{owner}: the name is empty"));
            }
            let source = match (list.url, list.path) {
                (Some(url), None) if is_url(&url) => {
                    if url.starts_with("http://") {
                        warnings.push(format!("{owner}: without https, the network can change the list"));
                    }
                    ListSource::Url(url)
                }
                (Some(_), None) => {
                    errors.push(format!("{owner}: {NOT_A_URL}"));
                    continue;
                }
                (None, Some(path)) if path.to_string_lossy().contains(":/") => {
                    errors.push(format!("{owner}: `path` must be a file. Use `url` for a URL"));
                    continue;
                }
                (None, Some(path)) => ListSource::Path(path),
                _ => {
                    errors.push(format!("{owner}: set exactly one of `url` and `path`"));
                    continue;
                }
            };
            let action = match list.action {
                RawListAction::Block => ListAction::Block,
                RawListAction::Allow => ListAction::Allow,
            };
            let name = list.name.unwrap_or_else(|| match &source {
                ListSource::Url(url) => public_url(url).unwrap_or(owner),
                ListSource::Path(path) => path.display().to_string(),
            });
            lists.push(ListConfig { name, source, action, groups: members });
        }
        number_same_names(&mut lists);

        let mut rules = Vec::new();
        for (number, rule) in raw.rules.into_iter().enumerate() {
            let owner = format!("rule {}", number + 1);
            let members = set(&rule.groups, &owner, &mut errors);
            let matcher = match (rule.exact, rule.regex) {
                (Some(exact), None) => {
                    domain::normalize(&exact).map(Matcher::Exact).map_err(|e| e.to_string())
                }
                (None, Some(regex)) => compile(&regex),
                _ => Err("set exactly one of `exact` and `regex`".into()),
            };
            let action = match rule.action {
                RawRuleAction::Deny => ListAction::Block,
                RawRuleAction::Allow => ListAction::Allow,
            };
            match matcher {
                Ok(matcher) => rules.push(RuleConfig { matcher, action, groups: members }),
                Err(reason) => errors.push(format!("{owner}: {reason}")),
            }
        }

        if leases.as_ref().is_some_and(|l| l.password_file.is_some() && l.url.starts_with("http://")) {
            warnings.push(clear_password_warning("leases.url"));
        }
        if !errors.is_empty() {
            return Err(ConfigError::Invalid(errors));
        }
        let special_domains = raw.special_domains;
        Ok(Config {
            groups,
            warnings,
            lights_out,
            lists,
            rules,
            clients,
            special_domains,
            tls,
            listen,
            upstreams,
            cache_size,
            serve_stale: Duration::from_secs(serve_stale.into()),
            tcp_connections,
            tcp_idle: Duration::from_secs(tcp_idle.into()),
            allow_clients,
            udp_replies,
            metrics_listen,
            query_log,
            dnssec,
            trust_anchor,
            negative_trust_anchors,
            rebind_protection,
            rebind_allow,
            private_reverse_upstream,
            forwards,
            records,
            leases,
            peer,
            update,
            shared_text: shared_text(text),
            local_domain,
            zone_key,
            downloads,
        })
    }

    /// The lists. The index of a list is its `ListId`.
    pub fn lists(&self) -> &[ListConfig] {
        &self.lists
    }

    /// The rules. The index of a rule is its `RuleId`.
    pub fn rules(&self) -> &[RuleConfig] {
        &self.rules
    }

    /// The clients.
    pub fn clients(&self) -> &ClientTable {
        &self.clients
    }

    /// Problems that do not make the config invalid.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Number of groups.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Find a group by name.
    pub fn group_id(&self, name: &str) -> Option<GroupId> {
        self.groups.iter().position(|g| g == name).map(|index| GroupId(index as u16))
    }

    /// The name of a group.
    ///
    /// The `id` must come from this config.
    pub fn group_name(&self, id: GroupId) -> &str {
        &self.groups[usize::from(id.0)]
    }

    /// All groups with their names.
    pub fn groups(&self) -> impl Iterator<Item = (GroupId, &str)> {
        self.groups.iter().enumerate().map(|(index, name)| (GroupId(index as u16), name.as_str()))
    }

    /// If the config puts the group in lights out. The `id` must come from this config.
    pub fn lights_out(&self, id: GroupId) -> bool {
        self.lights_out[usize::from(id.0)]
    }

    /// The addresses to serve on.
    pub fn listen(&self) -> &[SocketAddr] {
        &self.listen
    }

    /// The DNS over TLS listeners, if there are some.
    pub fn tls(&self) -> Option<&Tls> {
        self.tls.as_ref()
    }

    /// If a client with this address gets replies.
    pub fn permits(&self, client: IpAddr) -> bool {
        // A dual-stack socket gives IPv4 clients as IPv6 addresses.
        let client = client.to_canonical();
        self.allow_clients.iter().any(|net| net.contains(&client))
    }

    /// Most UDP replies to one address in a second. Zero disables the limit.
    pub fn udp_replies(&self) -> u32 {
        self.udp_replies
    }

    /// The servers to forward to.
    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    /// Number of answers to cache. Zero disables the cache.
    pub fn cache_size(&self) -> usize {
        self.cache_size
    }

    /// How long an expired answer stays in use while a new one comes. Zero disables this.
    pub fn serve_stale(&self) -> Duration {
        self.serve_stale
    }

    /// Validate the answers of the upstream with DNSSEC.
    pub fn dnssec(&self) -> bool {
        self.dnssec
    }

    /// A file of trusted keys, in place of the keys of the root zone.
    pub fn trust_anchor(&self) -> Option<&Path> {
        self.trust_anchor.as_deref()
    }

    /// Domains that are not validated, with all names below them (RFC 7646).
    pub fn negative_trust_anchors(&self) -> &[(String, Option<u64>)] {
        &self.negative_trust_anchors
    }

    /// If the answer of an upstream for `name` can have a private address. `name` is normalized.
    pub fn permits_private(&self, name: &str) -> bool {
        !self.rebind_protection || self.rebind_allow.iter().any(|domain| domain::is_within(name, domain))
    }

    /// The local records of a name. `name` is normalized.
    pub fn local_records(&self, name: &str) -> Option<&LocalRecords> {
        self.records.exact(name)
    }

    /// The records of the nearest wildcard above a name.
    pub fn wildcard_records(&self, name: &str) -> Option<&LocalRecords> {
        self.records.wildcard(name)
    }

    /// If a name between the nearest wildcard and `name` exists (RFC 4592). See `RecordTable`.
    pub fn wildcard_stop(&self, name: &str, other: &dyn Fn(&str) -> bool) -> Option<bool> {
        self.records.wildcard_stop(name, other)
    }

    /// The name of the PTR record of a local address. `name` is a reverse name.
    pub fn local_pointer(&self, name: &str) -> Option<&str> {
        self.records.pointer(name)
    }

    /// If a query with no local record must not go upstream. `name` is normalized.
    pub fn stays_home(&self, name: &str, address_query: bool) -> bool {
        // The same as `dns.domainNeeded` of Pi-hole. The root has an empty name.
        let plain = address_query && !name.is_empty() && !name.contains('.');
        let local = self.local_domain.as_deref().is_some_and(|domain| domain::is_within(name, domain));
        plain || local
    }

    /// If a private reverse zone goes to the upstream (`dns.private_reverse_upstream`).
    pub fn reverse_to_upstream(&self, zone: &str) -> bool {
        self.private_reverse_upstream.iter().any(|z| z == zone)
    }

    /// The DHCP servers that answer the LAN.
    pub fn forwards(&self) -> &[Forward] {
        &self.forwards
    }

    /// The forward for a name. The longest domain wins. `name` is normalized.
    pub fn forward_for_name(&self, name: &str) -> Option<usize> {
        let within = |domain: &str| domain::is_within(name, domain);
        let found = self.forwards.iter().enumerate();
        let found = found.flat_map(|(index, f)| f.domains.iter().map(move |d| (d, index)));
        found
            .filter(|(domain, _)| within(domain))
            .max_by_key(|(domain, _)| domain.len())
            .map(|(_, index)| index)
    }

    /// The forward for a PTR query. The smallest network wins.
    pub fn forward_for_address(&self, address: IpAddr) -> Option<usize> {
        let found = self.forwards.iter().enumerate();
        let found = found.flat_map(|(index, f)| f.networks.iter().map(move |n| (n, index)));
        found
            .filter(|(net, _)| net.contains(&address))
            .max_by_key(|(net, _)| net.prefix_len())
            .map(|(_, index)| index)
    }

    /// The address of the metrics page, if it is on.
    pub fn metrics_listen(&self) -> Option<SocketAddr> {
        self.metrics_listen
    }

    /// If each query goes to the log.
    pub fn query_log(&self) -> bool {
        self.query_log
    }

    /// Time that an idle TCP or DoT connection stays open.
    pub fn tcp_idle(&self) -> Duration {
        self.tcp_idle
    }

    /// Most TCP connections at one time.
    pub fn tcp_connections(&self) -> usize {
        self.tcp_connections
    }

    /// The lease source, if one is configured.
    pub fn leases(&self) -> Option<&Leases> {
        self.leases.as_ref()
    }

    /// The second instance, if there is one.
    pub fn peer(&self) -> Option<&Peer> {
        self.peer.as_ref()
    }

    /// How to update the program, if it updates itself.
    pub fn update(&self) -> Option<&Update> {
        self.update.as_ref()
    }

    /// The settings that must be the same on the two instances, in a fixed order.
    pub fn shared_text(&self) -> &str {
        &self.shared_text
    }

    /// The domain of the names that stay at home.
    pub fn local_domain(&self) -> Option<&str> {
        self.local_domain.as_deref()
    }

    /// The key that signs the local domain, if signing is on.
    pub fn zone_key(&self) -> Option<&Path> {
        self.zone_key.as_deref()
    }

    /// If a local record is below this name.
    pub fn has_records_below(&self, name: &str) -> bool {
        self.records.has_below(name)
    }

    /// How to download the lists.
    pub fn downloads(&self) -> &Downloads {
        &self.downloads
    }

    /// The switches for the special domains.
    pub fn special_domains(&self) -> SpecialDomains {
        self.special_domains
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClientKey {
    Mac(MacAddr),
    Net(IpNet),
}

fn parse_client(text: &str) -> Option<ClientKey> {
    if let Ok(mac) = text.parse() {
        return Some(ClientKey::Mac(mac));
    }
    let net = match text.parse::<IpAddr>() {
        Ok(ip) => IpNet::from(ip),
        Err(_) => text.parse::<IpNet>().ok()?.trunc(),
    };
    Some(ClientKey::Net(net))
}

/// The text of a TOML error. The line of the config is not in it, because it can have a password.
/// Some messages have a value or a key of the config. This can be a URL that is at a wrong place.
fn toml_error(text: &str, error: &toml::de::Error) -> String {
    let start = error.span().and_then(|span| text.get(..span.start));
    let line = start.map(|start| format!("line {}: ", start.matches('\n').count() + 1));
    let message = error.message();
    let message = if message.contains(['/', '@', '?']) { "a key or a value is not valid" } else { message };
    format!("{}{message}", line.unwrap_or_default())
}

/// An error text without the URL, because the URL can have a password.
const NOT_A_URL: &str = "the URL is not valid, or not http or https (percent-encode the password)";

/// If the text is a URL with http or https, and its port is a number.
///
/// A password with a `/` that is not percent-encoded looks like a port.
fn is_url(url: &str) -> bool {
    let host = url_parts(url).1;
    let ipv6 = host.starts_with('[') && host.ends_with(']');
    let port = host.rsplit_once(':').filter(|_| !ipv6).map_or("", |(_, port)| port);
    is_http(url) && port.bytes().all(|b| b.is_ascii_digit())
}

/// The scheme, the host with its port, and all that follows the host.
fn url_parts(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let (host, rest) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    (scheme, host.rsplit('@').next().unwrap_or_default(), rest)
}

/// A URL without the user, the password, the query and the fragment.
///
/// `None` if a part of a password can be left: `12#34@host` can be a host and a fragment, or a password.
fn public_url(url: &str) -> Option<String> {
    let (scheme, host, rest) = url_parts(url);
    if rest.contains('@') {
        return None;
    }
    let path = rest.split(['?', '#']).next().unwrap_or_default();
    Some(format!("{scheme}://{host}{path}"))
}

/// Add the number of the list to each name that more than one list has.
fn number_same_names(lists: &mut [ListConfig]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for list in &*lists {
        *counts.entry(list.name.clone()).or_default() += 1;
    }
    for (number, list) in lists.iter_mut().enumerate() {
        if counts[&list.name] > 1 {
            list.name = format!("{} (list {})", list.name, number + 1);
        }
    }
}

/// The warning for a password that goes to an `http` URL. `source` names the URL.
pub fn clear_password_warning(source: &str) -> String {
    format!("{source}: the password goes as clear text: use https and leases.ca_file")
}

fn is_http(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

fn compile(regex: &str) -> Result<Matcher, String> {
    if regex.contains(';') {
        return Err(format!("Pi-hole extensions such as `;querytype` are not supported: {regex}"));
    }
    RegexBuilder::new(regex)
        .case_insensitive(true)
        .build()
        .map(Matcher::Regex)
        .map_err(|error| format!("invalid regex {regex}: {error}").replace('\n', " "))
}

fn check_dns(dns: &RawDns, errors: &mut Vec<String>) -> (Vec<SocketAddr>, Vec<Upstream>) {
    let mut listen = Vec::new();
    for text in &dns.listen {
        match text.parse() {
            Ok(address) => listen.push(address),
            Err(_) => errors.push(format!("dns.listen: not an IP:port address: {text:?}")),
        }
    }
    let mut upstreams = Vec::new();
    for text in &dns.upstreams {
        match parse_upstream(text) {
            Some(upstream) => upstreams.push(upstream),
            None => errors.push(format!("dns.upstreams: not IP, IP:port or tls://IP[:port]: {text:?}")),
        }
    }
    (listen, upstreams)
}

/// The networks whose clients get replies.
fn check_allow_clients(
    given: Option<Vec<String>>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<IpNet> {
    let texts = given.unwrap_or_else(|| DEFAULT_ALLOW_CLIENTS.map(str::to_owned).to_vec());
    if texts.is_empty() {
        errors.push("dns.allow_clients needs at least one address or subnet".into());
    }
    let mut networks = Vec::new();
    for text in texts {
        match parse_client(&text) {
            // The address of a client never has this form. See `Config::permits`.
            Some(ClientKey::Net(IpNet::V6(net))) if net.addr().to_ipv4_mapped().is_some() => {
                errors.push(format!("dns.allow_clients: write the IPv4 address, not {text:?}"));
            }
            Some(ClientKey::Net(net)) => {
                if text.parse::<IpNet>().is_ok_and(|given| given.addr() != net.addr()) {
                    warnings.push(format!("dns.allow_clients: {text:?} has host bits, it means {net}"));
                }
                networks.push(net);
            }
            _ => errors.push(format!("dns.allow_clients: not an IP address or subnet: {text:?}")),
        }
    }
    networks
}

/// The zones of `dns.private_reverse_upstream`. Each one is a private reverse zone.
fn check_reverse_upstream(dns: Option<&RawDns>, errors: &mut Vec<String>) -> Vec<String> {
    let mut found = Vec::new();
    for zone in dns.into_iter().flat_map(|dns| &dns.private_reverse_upstream) {
        match domain::normalize(zone) {
            Ok(name) if zones::private_reverse_zone(&name).as_deref() == Some(&name) => found.push(name),
            Ok(_) => {
                errors.push(format!("dns.private_reverse_upstream: {zone:?} is not a private reverse zone"))
            }
            Err(e) => errors.push(format!("dns.private_reverse_upstream: {e}")),
        }
    }
    found
}

fn check_tls(dns: &RawDns, errors: &mut Vec<String>) -> Option<Tls> {
    let mut listen = Vec::new();
    for text in &dns.tls_listen {
        match text.parse() {
            Ok(address) => listen.push(address),
            Err(_) => errors.push(format!("dns.tls_listen: not an IP:port address: {text:?}")),
        }
    }
    match (&dns.tls_certificate, &dns.tls_key) {
        (Some(certificate), Some(key)) if !dns.tls_listen.is_empty() => {
            Some(Tls { listen, certificate: certificate.clone(), key: key.clone() })
        }
        (None, None) if dns.tls_listen.is_empty() => None,
        _ if dns.tls_listen.is_empty() => {
            errors.push("dns: a TLS certificate or key needs dns.tls_listen".into());
            None
        }
        _ => {
            errors.push("dns.tls_listen needs dns.tls_certificate and dns.tls_key".into());
            None
        }
    }
}

fn parse_upstream(text: &str) -> Option<Upstream> {
    let (address, tls) = match text.strip_prefix("tls://") {
        Some(address) => (address, true),
        None => (text, false),
    };
    let default_port = if tls { 853 } else { 53 };
    let address = match address.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, default_port),
        Err(_) => address.parse().ok()?,
    };
    Some(Upstream { address, tls })
}

fn check_leases(leases: RawLeases, errors: &mut Vec<String>) -> Leases {
    if leases.source != "pihole" {
        errors.push(format!("leases.source: only \"pihole\" is supported, not {:?}", leases.source));
    }
    if !is_url(&leases.url) {
        errors.push(format!("leases.url: {NOT_A_URL}"));
    }
    let seconds = leases.interval_seconds.unwrap_or(30);
    if seconds == 0 {
        errors.push("leases.interval_seconds must be 1 or more".into());
    }
    let interval = Duration::from_secs(seconds);
    let mut record_domains = Vec::new();
    for name in &leases.record_domains {
        match domain::normalize(name) {
            Ok(name) => record_domains.push(name),
            Err(e) => errors.push(format!("leases.record_domains: {e}")),
        }
    }
    let RawLeases { url, password_file, ca_file, records, .. } = leases;
    let records = records.unwrap_or(true);
    Leases { url, password_file, ca_file, interval, records, record_domains }
}

/// The private networks: RFC 1918, shared, loopback, link-local, unique local and documentation.
const PRIVATE_BLOCKS: [&str; 12] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "fc00::/7",
    "fe80::/10",
    "2001:db8::/32",
];

/// The DHCP servers. A loop, a network that is not private and a double entry are errors.
fn check_forwards(
    raw: &[RawForward],
    listen: &[SocketAddr],
    local_domain: Option<&str>,
    signed: bool,
    errors: &mut Vec<String>,
) -> Vec<Forward> {
    let (mut seen_domains, mut seen_networks) = (BTreeSet::new(), BTreeSet::new());
    let mut forwards = Vec::new();
    for (number, entry) in raw.iter().enumerate() {
        let owner = format!("forwards {}", number + 1);
        let mut error = |text: String| errors.push(format!("{owner}: {text}"));
        if entry.domains.is_empty() && entry.networks.is_empty() {
            error("needs a domain or a network".into());
        }
        let server = match parse_upstream(&entry.server) {
            Some(Upstream { address, tls: false }) => Some(address),
            _ => {
                error(format!("server: not IP or IP:port: {:?}", entry.server));
                None
            }
        };
        // A server on the address of this host sends each query back.
        let is_loop = |server: SocketAddr| {
            listen.iter().any(|own| {
                let wildcard = own.ip().is_unspecified() && server.ip().is_loopback();
                own.port() == server.port()
                    && (own.ip() == server.ip() || wildcard && own.is_ipv4() == server.is_ipv4())
            })
        };
        if server.is_some_and(is_loop) {
            error("server: it is an address of dns.listen".into());
        }
        let mut domains = Vec::new();
        for text in &entry.domains {
            match domain::normalize(text) {
                Ok(name) if !seen_domains.insert(name.clone()) => {
                    error(format!("domain {name} is a double entry"))
                }
                Ok(name) => {
                    let within = domain::is_within;
                    let overlap = local_domain.is_some_and(|zone| within(&name, zone) || within(zone, &name));
                    if overlap && signed {
                        error(format!(
                            "domain {name} and dns.local_domain overlap, and dns.zone_key signs it"
                        ));
                    }
                    domains.push(name);
                }
                Err(e) => error(format!("domains: {e}")),
            }
        }
        let mut networks = Vec::new();
        for text in &entry.networks {
            let Ok(net) = text.parse::<IpNet>() else {
                error(format!("networks: not an address with a prefix length: {text:?}"));
                continue;
            };
            let net = net.trunc();
            // One private block must hold the whole network.
            if !PRIVATE_BLOCKS
                .iter()
                .any(|block| block.parse::<IpNet>().is_ok_and(|block| block.contains(&net)))
            {
                error(format!("networks: {net} is not a private network"));
            } else if !seen_networks.insert(net) {
                error(format!("network {net} is a double entry"));
            } else {
                networks.push(net);
            }
        }
        if let Some(server) = server {
            forwards.push(Forward { server, domains, networks });
        }
    }
    forwards
}

fn check_peer(raw: RawPeer, errors: &mut Vec<String>) -> Option<Peer> {
    let mut address = |key: &str, text: &str| {
        let parsed = text.parse::<SocketAddr>();
        parsed.map_err(|_| errors.push(format!("peer.{key}: not an IP:port address: {text:?}"))).ok()
    };
    let (listen, address) = (address("listen", &raw.listen), address("address", &raw.address));
    let seconds = raw.interval_seconds.unwrap_or(30);
    if seconds == 0 {
        errors.push("peer.interval_seconds must be 1 or more".into());
    }
    let RawPeer { certificate, key, peer_certificate, .. } = raw;
    let interval = Duration::from_secs(seconds);
    Some(Peer { address: address?, listen: listen?, certificate, key, peer_certificate, interval })
}

fn check_update(raw: RawUpdate, has_peer: bool, errors: &mut Vec<String>) -> Update {
    if raw.order.is_some() != has_peer {
        errors.push("update.order and [peer] need each other".into());
    }
    let source = match (raw.token_file, raw.release_directory) {
        (Some(file), None) => Source::GitHub(file),
        (None, Some(directory)) => Source::Directory(directory),
        (file, _) => {
            errors.push("update: give token_file or release_directory, and not the two".into());
            Source::GitHub(file.unwrap_or_default())
        }
    };
    let is_part = |part: &str| {
        !part.trim_matches('.').is_empty()
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    let repository = raw.repository.unwrap_or_else(|| "namesieve/namesieve".into());
    if !repository.split_once('/').is_some_and(|(owner, name)| is_part(owner) && is_part(name)) {
        errors.push(format!("update.repository: not owner/name: {repository:?}"));
    }
    let api = raw.api.unwrap_or_else(|| "https://api.github.com".into());
    // The token must not go over the network in plain text.
    if api.contains('@')
        || !is_url(&api)
        || !(api.starts_with("https://") || api.starts_with("http://127.0.0.1:"))
    {
        errors.push("update.api: not an https URL".into());
    }
    if let Some(pin) = &raw.pin
        && release_number(pin).is_none()
    {
        errors.push(format!("update.pin: not a version such as 0.1.50: {pin:?}"));
    }
    if raw.after_hours == Some(0) {
        // The second instance could then restart during the test of the first one.
        errors.push("update.after_hours: must be 1 or more".into());
    }
    let mut name = |key: &str, name: &str| match domain::normalize(name) {
        Ok(name) => name,
        Err(e) => {
            errors.push(format!("update.{key}: {e}"));
            String::new()
        }
    };
    Update {
        check_allowed: name("check_allowed", &raw.check_allowed),
        check_blocked: name("check_blocked", &raw.check_blocked),
        check_local: name("check_local", &raw.check_local),
        repository,
        api,
        source,
        public_key: raw.public_key,
        order: raw.order,
        after: Duration::from_secs(3600 * u64::from(raw.after_hours.unwrap_or(24))),
        pin: raw.pin,
        binary: raw.binary.unwrap_or_else(|| "/usr/local/bin/namesieve".into()),
        directory: raw.directory.unwrap_or_else(|| "/usr/local/lib/namesieve".into()),
        state_file: raw.state_file.unwrap_or_else(|| "/var/lib/namesieve-update/state.json".into()),
        service: raw.service.unwrap_or_else(|| "namesieve.service".into()),
        start_wait: Duration::from_secs(raw.start_wait_seconds.unwrap_or(120).into()),
        settle: Duration::from_secs(raw.settle_seconds.unwrap_or(30).into()),
    }
}

/// The number of a release, such as `0.1.50`. Other builds have none. A larger number is newer.
pub fn release_number(version: &str) -> Option<[u64; 3]> {
    let parts: Vec<u64> = version.split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
    let number: [u64; 3] = parts.try_into().ok()?;
    // Only one text for each number: the text is part of file names.
    (number.map(|part| part.to_string()).join(".") == version).then_some(number)
}

/// The config without the keys that are for one host only. The parser sorts the keys.
fn shared_text(text: &str) -> String {
    let Ok(mut table) = text.parse::<toml::Table>() else { return String::new() };
    for section in ["peer", "update", "metrics", "log", "downloads"] {
        table.remove(section);
    }
    if let Some(toml::Value::Table(dns)) = table.get_mut("dns") {
        for key in [
            "listen",
            "tls_listen",
            "tls_certificate",
            "tls_key",
            "cache_size",
            "tcp_connections",
            "tcp_idle_seconds",
        ] {
            dns.remove(key);
        }
    }
    table.to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawForward {
    server: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    address: String,
    listen: String,
    certificate: PathBuf,
    key: PathBuf,
    peer_certificate: PathBuf,
    interval_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdate {
    repository: Option<String>,
    api: Option<String>,
    token_file: Option<PathBuf>,
    release_directory: Option<PathBuf>,
    public_key: Option<PathBuf>,
    order: Option<Order>,
    after_hours: Option<u32>,
    pin: Option<String>,
    check_allowed: String,
    check_blocked: String,
    check_local: String,
    binary: Option<PathBuf>,
    directory: Option<PathBuf>,
    state_file: Option<PathBuf>,
    service: Option<String>,
    start_wait_seconds: Option<u32>,
    settle_seconds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    dns: Option<RawDns>,
    metrics: Option<RawMetrics>,
    #[serde(default)]
    log: RawLog,
    leases: Option<RawLeases>,
    peer: Option<RawPeer>,
    update: Option<RawUpdate>,
    #[serde(default)]
    special_domains: SpecialDomains,
    downloads: Option<RawDownloads>,
    #[serde(default)]
    groups: BTreeMap<String, RawGroup>,
    #[serde(default)]
    clients: Vec<RawClient>,
    #[serde(default)]
    lists: Vec<RawList>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    records: Vec<RawRecord>,
    #[serde(default)]
    forwards: Vec<RawForward>,
}

fn check_downloads(raw: Option<&RawDownloads>, errors: &mut Vec<String>) -> Downloads {
    let directory = raw.and_then(|r| r.directory.clone()).unwrap_or_else(|| "list-cache".into());
    let seconds = raw.and_then(|r| r.interval_seconds).unwrap_or(86_400);
    if seconds == 0 {
        errors.push("downloads: interval_seconds must be 1 or more".into());
    }
    let start_wait = Duration::from_secs(raw.and_then(|r| r.start_wait_seconds).unwrap_or(30));
    Downloads { directory, interval: Duration::from_secs(seconds), start_wait }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetrics {
    listen: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLog {
    queries: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDownloads {
    directory: Option<PathBuf>,
    interval_seconds: Option<u64>,
    start_wait_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    local_domain: Option<String>,
    zone_key: Option<PathBuf>,
    #[serde(default)]
    tls_listen: Vec<String>,
    tls_certificate: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    #[serde(default)]
    listen: Vec<String>,
    #[serde(default)]
    upstreams: Vec<String>,
    cache_size: Option<usize>,
    serve_stale_seconds: Option<u32>,
    tcp_connections: Option<usize>,
    tcp_idle_seconds: Option<u32>,
    allow_clients: Option<Vec<String>>,
    udp_replies_per_second: Option<u32>,
    #[serde(default)]
    dnssec: bool,
    trust_anchor: Option<PathBuf>,
    #[serde(default)]
    negative_trust_anchors: Vec<crate::anchor::RawAnchor>,
    rebind_protection: Option<bool>,
    #[serde(default)]
    rebind_allow: Vec<String>,
    #[serde(default)]
    private_reverse_upstream: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeases {
    source: String,
    url: String,
    password_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    interval_seconds: Option<u64>,
    records: Option<bool>,
    #[serde(default)]
    record_domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    #[serde(default)]
    lights_out: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    r#match: String,
    groups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    name: Option<String>,
    url: Option<String>,
    path: Option<PathBuf>,
    #[serde(default)]
    action: RawListAction,
    groups: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawListAction {
    #[default]
    Block,
    Allow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    action: RawRuleAction,
    exact: Option<String>,
    regex: Option<String>,
    groups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawRuleAction {
    Deny,
    Allow,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The error text for a minimal config with `extra` added.
    fn error(extra: &str) -> String {
        Config::parse(&format!("[groups.default]\n{extra}")).unwrap_err().to_string()
    }

    #[test]
    fn the_shared_text_has_no_settings_of_one_host() {
        let text = |own: &str, more: &str| {
            let peer = "certificate = 'a.pem'\nkey = 'a.key'\npeer_certificate = 'b.pem'";
            let config = format!(
                "[dns]\nlisten = ['{own}:53']\ndnssec = true\n[peer]\nlisten = '{own}:8853'\n\
                 address = '192.0.2.9:8853'\n{peer}\n[groups.default]\n{more}"
            );
            Config::parse(&config).unwrap().shared_text().to_owned()
        };
        assert_eq!(text("192.0.2.1", ""), text("192.0.2.2", "# a comment"));
        assert_ne!(text("192.0.2.1", ""), text("192.0.2.1", "[groups.kids]"));
    }

    const FORWARD: &str = "[[forwards]]\nserver = '192.0.2.1'\ndomains = ['home.example']\n\
                           networks = ['192.0.2.0/24', '198.51.100.64/26']\n";

    #[test]
    fn forwards_are_off_by_default_and_checked() {
        assert!(Config::parse("[groups.default]").unwrap().forwards().is_empty());
        let config = Config::parse(&format!("[groups.default]\n{FORWARD}")).unwrap();
        assert_eq!(config.forwards()[0].server, "192.0.2.1:53".parse().unwrap());
        assert_error("[[forwards]]\nserver = '192.0.2.1'", "needs a domain or a network");
        assert_error(
            "[[forwards]]\nserver = 'tls://192.0.2.1'\ndomains = ['a.example']",
            "forwards 1: server",
        );
        assert_error("[[forwards]]\nserver = 'x'\ndomains = ['a.example']", "forwards 1: server");
        assert_error("[[forwards]]\nserver = '192.0.2.1'\ndomains = ['']", "forwards 1: domains");
        assert_error("[[forwards]]\nserver = '192.0.2.1'\nnetworks = ['']", "forwards 1: networks");
        assert_error(
            "[[forwards]]\nserver = '192.0.2.1'\nnetworks = ['8.8.8.0/24']",
            "not a private network",
        );
        assert_error(
            "[[forwards]]\nserver = '192.0.2.1'\nnetworks = ['10.0.0.0/7']",
            "not a private network",
        );
        for net in ["0.0.0.0/0", "0.0.0.0/1", "::/0", "fc00::/6", "2001:db8::/31"] {
            let text = format!("[[forwards]]\nserver = '192.0.2.1'\nnetworks = ['{net}']");
            assert_error(&text, "not a private network");
        }
        for net in ["fd00::/8", "2001:db8:1::/48", "100.64.0.0/10", "10.1.0.0/16"] {
            let text = format!("[groups.default]\n[[forwards]]\nserver = '192.0.2.1'\nnetworks = ['{net}']");
            assert!(Config::parse(&text).is_ok(), "{net}");
        }
        let twice = "[[forwards]]\nserver = '192.0.2.1'\n";
        assert_error(
            &format!("{twice}domains = ['a.example']\n{twice}domains = ['A.example.']"),
            "double entry",
        );
        let nets = "networks = ['192.0.2.0/24']\n";
        assert_error(&format!("{twice}{nets}{twice}{nets}"), "network 192.0.2.0/24 is a double entry");
    }

    #[test]
    fn a_forward_to_this_server_is_a_loop() {
        let config = |listen: &str, server: &str| {
            let dns = format!("[dns]\nlisten = ['{listen}']\n");
            format!("{dns}[groups.default]\n[[forwards]]\nserver = '{server}'\ndomains = ['a.example']")
        };
        for (listen, server) in
            [("192.0.2.1:53", "192.0.2.1"), ("0.0.0.0:53", "127.0.0.1"), ("[::]:53", "[::1]:53")]
        {
            let text = Config::parse(&config(listen, server)).unwrap_err().to_string();
            assert!(text.contains("dns.listen"), "{listen} {server}: {text}");
        }
        // Another host, another port, and another family are not a loop.
        for (listen, server) in
            [("0.0.0.0:53", "192.0.2.1"), ("192.0.2.1:53", "192.0.2.1:5353"), ("[::]:53", "127.0.0.1")]
        {
            assert!(Config::parse(&config(listen, server)).is_ok(), "{listen} {server}");
        }
    }

    #[test]
    fn a_signed_zone_has_no_forward() {
        let config = |domain: &str| {
            format!(
                "[dns]\nlocal_domain = 'home.example'\nzone_key = 'k'\n[groups.default]\n\
                 [[forwards]]\nserver = '192.0.2.1'\ndomains = ['{domain}']"
            )
        };
        for domain in ["home.example", "a.home.example", "example"] {
            assert!(Config::parse(&config(domain)).unwrap_err().to_string().contains("zone_key"), "{domain}");
        }
        assert!(Config::parse(&config("lab.example")).is_ok());
    }

    #[test]
    fn the_longest_domain_and_the_smallest_network_win() {
        let text = format!(
            "[groups.default]\n{FORWARD}[[forwards]]\nserver = '192.0.2.2'\ndomains = ['lab.home.example']\n\
             networks = ['192.0.2.128/25']\n"
        );
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.forward_for_name("nas.home.example"), Some(0));
        assert_eq!(config.forward_for_name("home.example"), Some(0));
        assert_eq!(config.forward_for_name("a.lab.home.example"), Some(1));
        assert_eq!(config.forward_for_name("xhome.example"), None);
        assert_eq!(config.forward_for_name("x\\.home.example"), None);
        let address = |text: &str| config.forward_for_address(text.parse().unwrap());
        assert_eq!((address("192.0.2.5"), address("192.0.2.200")), (Some(0), Some(1)));
        assert_eq!((address("198.51.100.70"), address("198.51.100.10")), (Some(0), None));
    }

    #[test]
    fn the_peers_compare_the_forwards() {
        let text = |more: &str| {
            Config::parse(&format!("[groups.default]\n{more}")).unwrap().shared_text().to_owned()
        };
        assert_ne!(text(""), text(FORWARD));
        assert_eq!(text(FORWARD), text(FORWARD));
    }

    #[test]
    fn checks_the_peer() {
        let files = "certificate = 'a'\nkey = 'b'\npeer_certificate = 'c'\n";
        let peer = |rest: &str| format!("[peer]\n{files}{rest}");
        assert_error(&peer("listen = 'x'\naddress = '192.0.2.1:1'"), "peer.listen: not an IP:port");
        assert_error(
            &peer("listen = '192.0.2.1:1'\naddress = '192.0.2.2:1'\ninterval_seconds = 0"),
            "peer.interval_seconds",
        );
    }

    #[test]
    fn checks_the_update() {
        let update = |rest: &str| {
            format!(
                "[update]\ntoken_file = 't'\ncheck_allowed = 'a.example'\ncheck_blocked = 'b.example'\n\
                 check_local = 'c.example'\n{rest}"
            )
        };
        assert!(Config::parse(&format!("[groups.default]\n{}", update(""))).is_ok());
        assert_error(&update("release_directory = 'd'"), "release_directory, and not the two");
        assert_error(&update("").replace("token_file = 't'\n", ""), "token_file or release_directory");
        assert_error(&update("order = 'first'"), "update.order and [peer]");
        assert_error(&update("order = 'third'"), "third");
        assert_error(&update("api = 'http://api.example'"), "update.api");
        assert_error(&update("api = 'http://127.0.0.1:80@api.example'"), "update.api");
        assert_error(&update("pin = 'v0.1.2'"), "update.pin");
        assert_error(&update("after_hours = 0"), "update.after_hours");
        for repository in ["x", "../x", "a/b/c", "a/b?c"] {
            assert_error(&update(&format!("repository = '{repository}'")), "update.repository");
        }
    }

    #[test]
    fn release_numbers_are_strict() {
        assert!(release_number("0.1.10") > release_number("0.1.9"));
        for version in ["0.1", "0.1.2-dev", "0.1.02", "0.1.+2", "v0.1.2", "0.1.2.3", ""] {
            assert_eq!(release_number(version), None, "{version}");
        }
    }

    fn assert_error(extra: &str, part: &str) {
        let text = error(extra);
        assert!(text.contains(part), "{part} is not in: {text}");
    }

    #[test]
    fn minimal_config_is_valid() {
        let config = Config::parse("[groups.default]").unwrap();
        let switches = config.special_domains();
        assert!(switches.mozilla_canary && switches.icloud_private_relay && switches.designated_resolver);
    }

    #[test]
    fn example_config_is_valid() {
        let config = Config::parse(include_str!("../../../examples/config.toml")).unwrap();
        let adults = config.group_id("adults").unwrap();
        assert_eq!(config.group_name(adults), "adults");
        assert_eq!(config.group_count(), 2);
        assert_eq!(config.clients().count(), 2);
        let [hosts, allow] = config.lists() else { panic!("two lists") };
        assert_eq!(hosts.source, ListSource::Url("https://lists.example/hosts".into()));
        assert_eq!(hosts.action, ListAction::Block);
        assert_eq!(allow.source, ListSource::Path("lists/allow.txt".into()));
        assert_eq!(allow.action, ListAction::Allow);
        assert_eq!(allow.groups, [adults].into_iter().collect());
        let [deny, permit] = config.rules() else { panic!("two rules") };
        assert!(matches!(&deny.matcher, Matcher::Regex(r) if r.is_match("A.BLOCKED.example")));
        assert!(matches!(&permit.matcher, Matcher::Exact(n) if n == "ok.example"));
        assert_eq!(permit.action, ListAction::Allow);
        assert!(!config.special_domains().designated_resolver);
    }

    #[test]
    fn unknown_key() {
        assert_error("[dns]\nupstream = []", "upstream");
    }

    #[test]
    fn unknown_group() {
        assert_error("[[clients]]\nmatch = \"192.0.2.1\"\ngroups = [\"adutls\"]", "adutls");
    }

    #[test]
    fn missing_default_group() {
        let text = Config::parse("[groups.adults]").unwrap_err().to_string();
        assert!(text.contains("default"), "{text}");
    }

    #[test]
    fn bad_client() {
        assert_error("[[clients]]\nmatch = \"02:00:00\"\ngroups = []", "02:00:00");
    }

    #[test]
    fn duplicate_client() {
        let client = |m: &str| format!("[[clients]]\nmatch = \"{m}\"\ngroups = []\n");
        let both = client("02:00:00:00:00:0a") + &client("02-00-00-00-00-0A");
        assert_error(&both, "02-00-00-00-00-0A");
        let both = client("192.0.2.1") + &client("192.0.2.1/32");
        assert_error(&both, "duplicate");
    }

    #[test]
    fn list_needs_one_source() {
        assert_error("[[lists]]\nurl = \"https://lists.example/x\"\npath = \"x\"\ngroups = []", "url");
        assert_error("[[lists]]\ngroups = []", "url");
    }

    #[test]
    fn public_url_has_no_secret() {
        for (url, public) in [
            ("https://lists.example/a", "https://lists.example/a"),
            ("https://u:p@lists.example:8443/a?t=1#x", "https://lists.example:8443/a"),
            ("https://u:p@q@lists.example", "https://lists.example"),
            ("https://lists.example?t=a/b", "https://lists.example"),
            ("https://[2001:db8::1]:8443/a", "https://[2001:db8::1]:8443/a"),
            ("https://[2001:db8::1]/a", "https://[2001:db8::1]/a"),
        ] {
            assert_eq!(super::public_url(url).as_deref(), Some(public));
            assert!(super::is_url(url));
        }
        for user in ["u:12#34", "u:12/34", "u:p@q/r", "u:p@q#r", "u:p]/q", "t/u", "t#u"] {
            assert_eq!(super::public_url(&format!("https://{user}@lists.example/a")), None);
        }
        assert!(
            !super::is_url("https://u:p/q@lists.example/a") && !super::is_url("https:/u:p@lists.example")
        );
    }

    #[test]
    fn list_name_is_not_empty() {
        assert_error("[[lists]]\nname = \"\"\npath = \"x\"\ngroups = []", "name is empty");
    }

    #[test]
    fn list_url_is_http() {
        assert_error(
            "[[lists]]\nurl = \"ftp://lists.example/x\"\ngroups = []",
            "list 1: the URL is not valid",
        );
    }

    #[test]
    fn rule_needs_one_matcher() {
        assert_error(
            "[[rules]]\naction = \"deny\"\nexact = \"a.example\"\nregex = \"a\"\ngroups = []",
            "regex",
        );
        assert_error("[[rules]]\naction = \"deny\"\ngroups = []", "regex");
    }

    #[test]
    fn regex_extension() {
        assert_error("[[rules]]\naction = \"deny\"\nregex = 'ads;querytype=A'\ngroups = []", ";querytype");
    }

    #[test]
    fn regex_back_reference() {
        assert_error("[[rules]]\naction = \"deny\"\nregex = '(a)\\1'\ngroups = []", "(a)\\1");
    }

    #[test]
    fn bad_upstream() {
        assert_error("[dns]\nupstreams = [\"9.9.9.9.9\"]", "9.9.9.9.9");
    }

    #[test]
    fn upstream_forms() {
        let text = "[groups.default]\n[dns]\nupstreams = [\"192.0.2.1\", \"2001:db8::1\", \
                    \"[2001:db8::1]:853\", \"tls://192.0.2.1\", \"tls://192.0.2.1:853\"]";
        Config::parse(text).unwrap();
    }

    #[test]
    fn default_networks_are_at_home() {
        let config = Config::parse("[groups.default]").unwrap();
        let permits = |ip: &str| config.permits(ip.parse().unwrap());
        for ip in
            ["127.0.0.1", "::1", "10.1.2.3", "172.31.0.1", "192.168.1.1", "169.254.1.1", "fd00::1", "fe80::1"]
        {
            assert!(permits(ip), "{ip}");
        }
        assert!(permits("::ffff:192.168.1.1"));
        for ip in ["192.0.2.1", "172.32.0.1", "2001:db8::1", "::ffff:192.0.2.1", "::"] {
            assert!(!permits(ip), "{ip}");
        }
    }

    #[test]
    fn given_networks_replace_the_default() {
        let text = |list: &str| format!("[groups.default]\n[dns]\nallow_clients = [{list}]");
        let config = Config::parse(&text("\"192.0.2.0/24\", \"2001:db8::1\"")).unwrap();
        assert!(config.permits("192.0.2.9".parse().unwrap()));
        assert!(config.permits("2001:db8::1".parse().unwrap()));
        assert!(!config.permits("2001:db8::2".parse().unwrap()));
        assert!(!config.permits("192.168.1.1".parse().unwrap()));
        assert_error("[dns]\nallow_clients = []", "allow_clients");
        assert_error("[dns]\nallow_clients = [\"02:00:00:00:00:01\"]", "02:00:00:00:00:01");
        assert_error("[dns]\nallow_clients = [\"::ffff:192.0.2.1\"]", "IPv4 address");
        let config = Config::parse(&text("\"192.0.2.1/0\"")).unwrap();
        assert!(config.warnings()[0].contains("it means 0.0.0.0/0"), "{:?}", config.warnings());
    }

    #[test]
    fn a_client_outside_the_networks_gives_a_warning() {
        let warnings = |client: &str| {
            let text = format!(
                "[groups.default]\n[dns]\nlisten = [\"127.0.0.1:53\"]\n\
                 [[clients]]\nmatch = \"{client}\"\ngroups = [\"default\"]"
            );
            Config::parse(&text).unwrap().warnings().len()
        };
        assert_eq!(warnings("192.0.2.1"), 1);
        assert_eq!(warnings("192.168.1.0/24"), 0);
        // Only a part of it is permitted.
        assert_eq!(warnings("192.0.0.0/8"), 0);
        assert_eq!(warnings("02:00:00:00:00:01"), 0);
    }

    #[test]
    fn tcp_idle_time_has_limits() {
        let text = |n| format!("[groups.default]\n[dns]\ntcp_idle_seconds = {n}");
        assert_eq!(Config::parse(&text(3600)).unwrap().tcp_idle().as_secs(), 3600);
        assert!(Config::parse(&text(0)).is_err() && Config::parse(&text(3601)).is_err());
        assert_eq!(Config::parse("[groups.default]").unwrap().tcp_idle().as_secs(), 10);
    }

    #[test]
    fn serve_stale_has_a_limit() {
        let text = |n| format!("[groups.default]\n[dns]\nserve_stale_seconds = {n}");
        assert!(Config::parse(&text(86_400)).is_ok());
        assert!(Config::parse(&text(86_401)).is_err());
    }

    #[test]
    fn dns_settings() {
        let text = "[groups.default]\n[dns]\nlisten = [\"127.0.0.1:5353\"]\ncache_size = 7\ndnssec = true\ntrust_anchor = \"a.key\"\n\
                    upstreams = [\"192.0.2.1\", \"192.0.2.2:5300\", \"tls://192.0.2.3\", \"[2001:db8::1]:53\"]";
        let config = Config::parse(text).unwrap();
        assert_eq!(config.listen(), ["127.0.0.1:5353".parse().unwrap()]);
        assert_eq!(config.cache_size(), 7);
        assert!(config.dnssec());
        assert_eq!(config.trust_anchor(), Some(Path::new("a.key")));
        let upstream = |a: &str, tls| Upstream { address: a.parse().unwrap(), tls };
        assert_eq!(
            config.upstreams(),
            [
                upstream("192.0.2.1:53", false),
                upstream("192.0.2.2:5300", false),
                upstream("192.0.2.3:853", true),
                upstream("[2001:db8::1]:53", false),
            ]
        );
    }

    #[test]
    fn private_answers_need_a_permitted_domain() {
        let config = |dns: &str| Config::parse(&format!("[groups.default]\n[dns]\n{dns}")).unwrap();
        let allow = config("rebind_allow = [\"LAN.example.\"]");
        assert!(allow.permits_private("lan.example") && allow.permits_private("a.lan.example"));
        assert!(!allow.permits_private("a\\.lan.example"));
        assert!(!allow.permits_private("alan.example") && !allow.permits_private("example"));
        assert!(config("rebind_protection = false").permits_private("example"));
        assert!(!config("").permits_private("example"));
        assert_error("[dns]\nrebind_allow = [\"a b\"]", "dns.rebind_allow");
    }

    #[test]
    fn an_escaped_dot_does_not_use_a_wildcard_record() {
        let config = Config::parse(
            "[groups.default]\n[[records]]\nname = \"*.a.example\"\nip = \"192.0.2.1\"\n\
             [[records]]\nname = \"b.c.example\"\nip = \"192.0.2.2\"\n",
        )
        .unwrap();
        assert!(config.wildcard_records("x.a.example").is_some());
        assert!(config.wildcard_records("x\\.a.example").is_none());
        assert!(config.records.has_below("c.example"));
        assert!(!config.records.has_below("c\\.example"));
        assert!(!config.records.has_below("example\\.b.c.example"));
    }

    #[test]
    fn the_mandatory_keys_are_compared_as_numbers() {
        let parse = |value: &str| {
            Config::parse(&format!(
                "[groups.default]\n[[records]]\nname = \"a.example\"\nhttps = \"{value}\"\n"
            ))
        };
        assert!(parse("1 . mandatory=key1 alpn=h2").is_ok());
        assert!(parse("1 . mandatory=alpn,key1 alpn=h2").is_err());
        assert!(parse("1 . mandatory=key0").is_err());
    }

    #[test]
    fn a_dot_inside_a_label_is_not_in_the_local_domain() {
        let config = Config::parse("[groups.default]\n[dns]\nlocal_domain = \"home.example\"").unwrap();
        assert!(config.stays_home("a.home.example", true));
        assert!(!config.stays_home("x\\.home.example", true));
    }

    #[test]
    fn dns_defaults() {
        let config = Config::parse("[groups.default]").unwrap();
        assert!(config.listen().is_empty() && config.upstreams().is_empty());
        assert_eq!(config.cache_size(), 10_000);
        assert_eq!(config.serve_stale().as_secs(), 3600);
        let downloads = config.downloads();
        assert_eq!(downloads.start_wait.as_secs(), 30);
        assert_eq!(
            (downloads.directory.as_path(), downloads.interval.as_secs()),
            (Path::new("list-cache"), 86_400)
        );
        assert!(!config.dnssec() && config.trust_anchor().is_none());
    }

    #[test]
    fn download_settings() {
        let text = "[groups.default]\n[downloads]\ndirectory = \"copies\"\ninterval_seconds = 60\nstart_wait_seconds = 5";
        let downloads = Config::parse(text).unwrap().downloads().clone();
        assert_eq!((downloads.directory, downloads.interval.as_secs()), ("copies".into(), 60));
        assert_eq!(downloads.start_wait.as_secs(), 5);
        assert_error("[downloads]\ninterval_seconds = 0", "interval_seconds");
    }

    #[test]
    fn short_targets_and_wildcards_get_the_local_domain() {
        let config = Config::parse(
            "[groups.default]\n[dns]\nlocal_domain = \"home.example\"\n\
             [[records]]\nname = \"www\"\ncname = \"nas\"\n\
             [[records]]\nname = \"self\"\ncname = \"localhost\"\n\
             [[records]]\nname = \"_smb._tcp.home.example\"\nsrv = { port = 445, target = \"nas\" }\n\
             [[records]]\nname = \"*.apps\"\nip = \"192.0.2.1\"\n",
        )
        .unwrap();
        let cname = |name: &str| config.local_records(name).unwrap().cname.clone().unwrap();
        assert_eq!(cname("www"), "nas.home.example");
        assert_eq!(cname("self"), "localhost");
        assert_eq!(config.local_records("_smb._tcp.home.example").unwrap().srv[0].target, "nas.home.example");
        assert!(config.wildcard_records("x.apps").is_some());
        assert!(config.wildcard_records("x.apps.home.example").is_some());
    }

    #[test]
    fn the_mandatory_list_of_a_service_record_is_checked() {
        let record = |value: &str| format!("[[records]]\nname = \"a.example\"\nhttps = \"{value}\"\n");
        let parse = |value: &str| Config::parse(&format!("[groups.default]\n{}", record(value)));
        // The keys have the order of the wire form.
        let config = parse("1 . mandatory=port,alpn port=1 alpn=h2").unwrap();
        let text = format!("{:?}", config.local_records("a.example").unwrap().data);
        assert!(text.contains("Mandatory(Mandatory([Alpn, Port]))"), "{text}");
        for (value, error) in [
            ("1 . mandatory=mandatory", "`mandatory` is in its own list"),
            ("1 . mandatory=alpn port=1", "has no `alpn`"),
            ("1 . mandatory=port,port port=1", "two times"),
        ] {
            let text = parse(value).unwrap_err().to_string();
            assert!(text.contains(error), "{error} is not in: {text}");
        }
    }

    #[test]
    fn a_tls_certificate_needs_an_address() {
        let text = "[groups.default]\n[dns]\ntls_certificate = \"cert.pem\"\ntls_key = \"key.pem\"\n";
        let error = Config::parse(text).unwrap_err().to_string();
        assert!(error.contains("needs dns.tls_listen"), "{error}");
    }

    #[test]
    fn only_a_password_over_http_gives_a_warning() {
        let warns = |lines: &str| {
            let text = format!("[groups.default]\n[leases]\nsource = \"pihole\"\n{lines}");
            let config = Config::parse(&text).unwrap();
            config.warnings().iter().any(|w| w.contains("clear text"))
        };
        let password = "password_file = \"password\"\n";
        assert!(warns(&format!("url = \"http://pihole.example/api\"\n{password}")));
        assert!(!warns(&format!("url = \"https://pihole.example/api\"\n{password}")));
        assert!(!warns("url = \"http://pihole.example/api\"\n"));
    }

    #[test]
    fn a_null_mx_record_is_the_only_mx_record() {
        let mx = |values: &[&str]| {
            let records: String =
                values.iter().map(|v| format!("[[records]]\nname = \"a.example\"\nmx = \"{v}\"\n")).collect();
            Config::parse(&format!("[groups.default]\n{records}"))
        };
        for values in [["0 .", "10 a.example."], ["10 a.example.", "0 ."]] {
            let text = mx(&values).unwrap_err().to_string();
            assert!(text.contains("null MX record must be the only"), "{text}");
        }
        assert!(mx(&["0 .", "0 ."]).is_ok());
        assert!(mx(&["10 a.example.", "20 b.example."]).is_ok());
        assert!(mx(&["0 ."]).is_ok());
    }

    #[test]
    fn a_name_that_is_too_long_with_the_local_domain_is_an_error() {
        let label = "a".repeat(60);
        let domain = format!("{label}.{label}.{label}.{label}");
        let base = format!("[groups.default]\n[dns]\nlocal_domain = \"{domain}\"\n");
        let check = |records: &str| Config::parse(&format!("{base}{records}"));
        let short = "b".repeat(20);
        for records in [
            format!("[[records]]\nname = \"{short}\"\nip = \"192.0.2.1\"\n"),
            format!("[[records]]\nname = \"*.{short}\"\nip = \"192.0.2.1\"\n"),
            format!("[[records]]\nname = \"www.example\"\ncname = \"{short}\"\n"),
            format!("[[records]]\nname = \"_s._tcp.example\"\nsrv = {{ port = 1, target = \"{short}\" }}\n"),
        ] {
            let text = check(&records).unwrap_err().to_string();
            assert!(text.contains("too long"), "{text}");
        }
        check("[[records]]\nname = \"b\"\nip = \"192.0.2.1\"\n").unwrap();
    }

    #[test]
    fn a_name_has_at_most_253_characters() {
        let name = |length: usize| {
            let label = "a".repeat(63);
            format!("{label}.{label}.{label}.{}", "b".repeat(length - 192))
        };
        let parse = |records: String| Config::parse(&format!("[groups.default]\n{records}"));
        for (length, fine) in [(253, true), (254, false), (255, false)] {
            let long = name(length);
            assert_eq!(long.len(), length);
            for records in [
                format!("[[records]]\nname = \"{long}\"\nip = \"192.0.2.1\"\n"),
                format!("[[records]]\nname = \"www.example\"\ncname = \"{long}\"\n"),
                format!(
                    "[[records]]\nname = \"_s._tcp.example\"\nsrv = {{ port = 1, target = \"{long}\" }}\n"
                ),
                format!("[[records]]\nname = \"www.example\"\ncname = \"{long}.\"\n"),
            ] {
                let result = parse(records);
                assert_eq!(result.is_ok(), fine, "{length}: {:?}", result.err().map(|e| e.to_string()));
                if !fine {
                    assert!(result.unwrap_err().to_string().contains("too long"));
                }
            }
        }
    }

    #[test]
    fn a_trailing_dot_makes_a_target_complete() {
        let config = Config::parse(
            "[groups.default]\n[dns]\nlocal_domain = \"home.example\"\n\
             [[records]]\nname = \"www\"\ncname = \"nas.\"\n\
             [[records]]\nname = \"top.\"\nip = \"192.0.2.1\"\n\
             [[records]]\nname = \"_s._tcp.home.example\"\nsrv = { port = 1, target = \"nas.\" }\n",
        )
        .unwrap();
        assert_eq!(config.local_records("www").unwrap().cname.as_deref(), Some("nas"));
        assert_eq!(config.local_records("_s._tcp.home.example").unwrap().srv[0].target, "nas");
        assert!(config.local_records("top").is_some());
        assert!(config.local_records("top.home.example").is_none());
    }

    #[test]
    fn a_long_cname_chain_is_an_error() {
        let chain = |length: usize| -> String {
            (0..length)
                .map(|i| format!("[[records]]\nname = \"c{i}.example\"\ncname = \"c{}.example\"\n", i + 1))
                .collect()
        };
        Config::parse(&format!("[groups.default]\n{}", chain(16))).unwrap();
        assert_error(&chain(17), "CNAME chain");
    }

    #[test]
    fn local_records_collect_all_addresses_of_a_name() {
        let record = |name: &str, ip: &str| format!("[[records]]\nname = \"{name}\"\nip = \"{ip}\"\n");
        let text = String::from("[groups.default]\n")
            + &record("NAS.home.example.", "192.0.2.10")
            + &record("nas.home.example", "2001:db8::10");
        let config = Config::parse(&text).unwrap();
        let ips: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "2001:db8::10".parse().unwrap()];
        assert_eq!(config.local_records("nas.home.example").map(|r| &r.addresses), Some(&ips.to_vec()));
        assert_eq!(config.local_records("other.home.example"), None);
    }

    #[test]
    fn bad_values_in_other_sections() {
        assert_error("[dns]\nlisten = [\"nowhere\"]", "nowhere");
        assert_error("[leases]\nsource = \"isc\"\nurl = \"http://pihole.example/api\"", "isc");
        assert_error(
            "[leases]\nsource = \"pihole\"\nurl = \"pihole.example\"",
            "leases.url: the URL is not valid",
        );
        assert_error(
            "[leases]\nsource = \"pihole\"\nurl = \"http://pihole.example/api\"\nrecord_domains = [\"a b\"]",
            "leases.record_domains",
        );
        assert_error("[dns]\nlocal_domain = \"a b\"", "dns.local_domain");
        assert_error("[[records]]\nname = \"a b\"\nip = \"192.0.2.1\"", "a b");
        assert_error("[[records]]\nname = \"a.example\"\nip = \"nope\"", "nope");
        assert_error("[[rules]]\naction = \"deny\"\nexact = \"a b\"\ngroups = []", "a b");
    }

    #[test]
    fn reports_all_errors() {
        let text = error("[[clients]]\nmatch = \"bad-client\"\ngroups = [\"adutls\"]");
        assert!(text.contains("bad-client") && text.contains("adutls"), "{text}");
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    #[test]
    fn a_wildcard_stops_at_a_name_that_exists() {
        let text = "[groups.default]\n[[records]]\nname = \"*.apps.example\"\nip = \"192.0.2.1\"\n\
            [[records]]\nname = \"x.apps.example\"\ntxt = \"t\"\n\
            [[records]]\nname = \"b.c.apps.example\"\ntxt = \"t\"\n";
        let config = Config::parse(text).unwrap();
        // The nearest wildcard is always there. `wildcard_stop` tells if a name stops it.
        let stop = |name: &str| config.wildcard_stop(name, &|other| other == "pi.apps.example");
        assert!(config.wildcard_records("x.apps.example").is_some());
        assert_eq!(stop("z.apps.example"), None);
        assert_eq!(stop("a.d.apps.example"), None);
        assert_eq!(stop("c.d.apps.example"), None);
        // The name has a record, or a name below it has.
        assert_eq!(stop("x.apps.example"), Some(true));
        assert_eq!(stop("c.apps.example"), Some(true));
        assert_eq!(stop("y.x.apps.example"), Some(false));
        assert_eq!(stop("a.b.c.apps.example"), Some(false));
        // A name that exists for another reason, for example a record of Pi-hole.
        assert_eq!(stop("q.pi.apps.example"), Some(false));
        assert_eq!(stop("pi.apps.example"), Some(true));
        assert_eq!(stop("other.example"), None);
    }

    #[test]
    fn special_names_have_switches_and_zones_are_checked() {
        let config = Config::parse("[groups.default]\n").unwrap();
        let switches = config.special_domains();
        assert!(switches.test_domain && switches.home_arpa && switches.private_reverse);
        let text = "[groups.default]\n[dns]\nprivate_reverse_upstream = [\"10.in-addr.arpa.\"]";
        assert!(Config::parse(text).unwrap().reverse_to_upstream("10.in-addr.arpa"));
        assert_error("[dns]\nprivate_reverse_upstream = [\"x.10.in-addr.arpa\"]", "private reverse zone");
        assert_error("[dns]\nprivate_reverse_upstream = [\"example\"]", "private reverse zone");
    }
}
