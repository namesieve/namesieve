//! Read the leases and the local DNS records of Pi-hole, and keep a copy for a time when the API fails.

use crate::lists;
use crate::log;
use namesieve_core::config::{Config, Leases};
use namesieve_core::lease::{Device, LeaseMap, parse_leases, parse_reservations};
use namesieve_core::pihole_dns::{self, Entries, PiholeRecords};
use namesieve_core::records::LocalRecords;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};
use ureq::Agent;
use ureq::tls::{Certificate, RootCerts};

/// Longest time for one request.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait at the start for the first read, if there is no copy.
const START_WAIT: Duration = Duration::from_secs(5);
/// Oldest copy that stays without a change. It is less than the time that an expired lease stays.
const COPY_AGE: Duration = Duration::from_secs(300);
/// Shortest time between two reads that unknown clients request.
const EARLY_GAP: Duration = Duration::from_secs(5);
/// First wait after a failed login. It doubles up to `LOGIN_WAIT_LIMIT`.
const LOGIN_WAIT: Duration = Duration::from_secs(60);
const LOGIN_WAIT_LIMIT: Duration = Duration::from_secs(900);
/// Most names in one warning.
const MOST_NAMES: usize = 10;

/// The data of one source.
#[derive(Clone)]
enum Data {
    Devices(Vec<Device>),
    Records(Entries),
}

type Parse = fn(&[u8]) -> Result<Data, serde_json::Error>;

/// The path in the API, the copy, and the reader of the leases, the reservations and the records.
const SOURCES: [(&str, &str, Parse); 3] = [
    ("dhcp/leases", "pihole-leases.json", |data| parse_leases(data).map(Data::Devices)),
    ("config/dhcp", "pihole-dhcp.json", |data| parse_reservations(data).map(Data::Devices)),
    ("config/dns", "pihole-dns.json", |data| pihole_dns::parse(data).map(Data::Records)),
];

/// The last good data of each source. A source that is off or was never read has none.
#[derive(Default)]
struct Known {
    leases: Vec<Device>,
    reservations: Vec<Device>,
    entries: Entries,
}

impl Known {
    /// Keep the data of a source. Return true if it is new.
    fn set(&mut self, source: usize, data: Data) -> bool {
        match data {
            Data::Devices(devices) => {
                let known = if source == 0 { &mut self.leases } else { &mut self.reservations };
                let differs = !same_devices(known, &devices);
                *known = devices;
                differs
            }
            Data::Records(entries) => {
                let differs = self.entries != entries;
                self.entries = entries;
                differs
            }
        }
    }
}

/// The devices that are known now.
pub struct Watch {
    map: RwLock<Arc<LeaseMap>>,
    /// Requests an early read. `None` if no lease source is configured.
    wake: Option<SyncSender<()>>,
}

impl Watch {
    /// Load the copies, then read the API at each interval in a thread.
    ///
    /// Without a copy, wait for the first read, so that a known client does not get the default.
    pub fn start(config: &Arc<Config>, config_path: &Path) -> Arc<Watch> {
        let Some(source) = config.leases().cloned() else {
            crate::metrics::pihole_names(0);
            return Arc::new(Watch { map: RwLock::default(), wake: None });
        };
        let copies = copy_paths(config, config_path);
        let mut known = load_copies(&copies);
        let first = build(&known, config);
        warn_ignored(&LeaseMap::default(), &first);
        crate::metrics::pihole_names(first.records().iter().count());
        let map = RwLock::new(Arc::new(first));
        let (wake, woken) = mpsc::sync_channel(1);
        let watch = Arc::new(Watch { map, wake: Some(wake) });
        let relative = |file: &PathBuf| config_path.parent().unwrap_or(Path::new("")).join(file);
        let password_file = source.password_file.as_ref().map(relative);
        let source = Leases { ca_file: source.ca_file.as_ref().map(relative), ..source };

        // The thread stops when the last user drops the map and thus the sender.
        let shared = Arc::downgrade(&watch);
        let config = Arc::clone(config);
        let wait = copies.iter().any(|copy| !copy.exists());
        let (done, first_read) = mpsc::channel();
        std::thread::spawn(move || {
            let mut api = Api::new(source, password_file);
            let mut last_error = None;
            loop {
                let started = Instant::now();
                let mut error = None;
                for (index, ((path, _, parse), copy)) in SOURCES.iter().zip(&copies).enumerate() {
                    let read = api.get(path).and_then(|data| {
                        let found =
                            parse(&data).map_err(|e| format!("reply of {path} is not valid ({e})"))?;
                        Ok((data, found))
                    });
                    match read {
                        Ok((data, found)) => {
                            if (known.set(index, found) || is_old(copy))
                                && let Err(e) = lists::save(copy, &data)
                            {
                                log::write(format!("warning: {e}: {}", copy.display()));
                            }
                        }
                        Err(e) => error = Some(e),
                    }
                }
                crate::metrics::leases_read(error.is_none());
                // Log a failure one time, not at each interval.
                if error != last_error {
                    match &error {
                        Some(e) => log::write(format!("warning: cannot read leases: {e}")),
                        None => log::write("leases are read again".into()),
                    }
                    last_error = error;
                }
                let Some(watch) = shared.upgrade() else { return };
                watch.replace(build(&known, &config));
                drop(watch);
                // Only the first read has a receiver.
                let _ = done.send(());
                match woken.recv_timeout(api.source.interval) {
                    Ok(()) => std::thread::sleep(EARLY_GAP.saturating_sub(started.elapsed())),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        if wait {
            let _ = first_read.recv_timeout(START_WAIT);
        }
        watch
    }

    /// The devices from the copies, for a command that does not serve.
    pub fn copies(config: &Config, config_path: &Path) -> LeaseMap {
        build(&load_copies(&copy_paths(config, config_path)), config)
    }

    pub fn map(&self) -> Arc<LeaseMap> {
        Arc::clone(&self.map.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Note a query of a client. An unknown client gets an early read.
    pub fn seen(&self, client: IpAddr, map: &LeaseMap) {
        if let Some(wake) = &self.wake
            && map.mac(client).is_none()
        {
            // A request that waits is sufficient.
            let _ = wake.try_send(());
        }
    }

    fn replace(&self, new: LeaseMap) {
        // Compare before the lock, so that queries do not wait.
        let old = self.map();
        if *old != new {
            warn_ignored(&old, &new);
            crate::metrics::pihole_names(new.records().iter().count());
            let mut current = self.map.write().unwrap_or_else(PoisonError::into_inner);
            *current = Arc::new(new);
            log::write("leases updated".into());
        }
    }
}

/// A client of the API. With `ca_file`, it trusts only that CA.
fn agent(ca_file: Option<&Path>) -> Result<Agent, String> {
    // A redirect must not get the session.
    let mut config = Agent::config_builder().timeout_global(Some(TIMEOUT)).max_redirects(0);
    let mut tls = crate::tls::http();
    if let Some(file) = ca_file {
        let failed = |e: &dyn std::fmt::Display| format!("cannot use the CA file {} ({e})", file.display());
        let pem = std::fs::read(file).map_err(|e| failed(&e))?;
        let ca = Certificate::from_pem(&pem).map_err(|e| failed(&e))?;
        let roots = RootCerts::new_with_certs(&[ca]);
        tls = tls.root_certs(roots);
    }
    config = config.tls_config(tls.build());
    Ok(config.build().into())
}

/// If the devices differ. A new end time of a lease is not a difference.
fn same_devices(old: &[Device], new: &[Device]) -> bool {
    let key = |d: &Device| (d.ip, d.mac, d.name.clone());
    old.iter().map(key).eq(new.iter().map(key))
}

/// If the end times in a copy are old. Too frequent writes wear the storage.
fn is_old(copy: &Path) -> bool {
    let written = std::fs::metadata(copy).and_then(|m| m.modified());
    written.map_or(true, |time| time.elapsed().is_ok_and(|age| age > COPY_AGE))
}

/// The copy of each source that is on. The records are the last source.
fn copy_paths(config: &Config, config_path: &Path) -> Vec<PathBuf> {
    let directory = config_path.parent().unwrap_or(Path::new("")).join(&config.downloads().directory);
    let count = if config.leases().is_some_and(|source| source.records) { 3 } else { 2 };
    SOURCES.iter().take(count).map(|(_, file, _)| directory.join(file)).collect()
}

/// The data of each copy. A copy that is missing or not valid gives none.
fn load_copies(copies: &[PathBuf]) -> Known {
    let mut known = Known::default();
    for (index, ((_, _, parse), copy)) in SOURCES.iter().zip(copies).enumerate() {
        if let Some(data) = std::fs::read(copy).ok().and_then(|data| parse(&data).ok()) {
            known.set(index, data);
        }
    }
    known
}

/// The records of Pi-hole that the config permits.
pub fn pihole_records(entries: &Entries, config: &Config) -> PiholeRecords {
    let domains = config.leases().map_or(&[][..], |source| &source.record_domains);
    PiholeRecords::new(entries, config.local_domain(), domains)
}

/// If a record or the zone keeps a name from the devices.
///
/// A record does not take a name from the device that has the address of the record.
/// With `ip` as `None`, a record of any address keeps the name.
pub fn is_kept(config: &Config, records: &PiholeRecords, name: &str, ip: Option<IpAddr>) -> bool {
    let other = |records: &LocalRecords| ip.is_none_or(|ip| !records.addresses.contains(&ip));
    let serves = |records: &LocalRecords| records.cname.is_some() || !records.addresses.is_empty();
    config.local_records(name).is_some_and(other)
        || records.get(name).is_some_and(other)
        || config.wildcard_records(name).is_some_and(|records| serves(records) && other(records))
        // The names of the zone itself.
        || config.local_domain() == Some(name)
        || (config.zone_key().is_some() && name == "ns")
}

fn build(known: &Known, config: &Config) -> LeaseMap {
    let records = pihole_records(&known.entries, config);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let is_taken = |name: &str, ip: IpAddr| is_kept(config, &records, name, Some(ip));
    let Known { leases, reservations, .. } = known;
    let map = LeaseMap::new(leases, reservations, now.as_secs(), config.local_domain(), is_taken);
    map.with_records(records)
}

/// Tell the owner which names of devices and which records are newly ignored.
fn warn_ignored(old: &LeaseMap, new: &LeaseMap) {
    let names = new.ignored().difference(old.ignored()).map(|(name, ip)| format!("{name} ({ip})"));
    // A device can change its name again and again.
    warn_names("name", "these device names", &names.collect::<Vec<_>>());
    let entries = new.records().ignored().difference(old.records().ignored()).cloned();
    warn_names("record", "these records of Pi-hole", &entries.collect::<Vec<_>>());
}

fn warn_names(kind: &'static str, what: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let more = match names.len().saturating_sub(MOST_NAMES) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let names = names[..names.len().min(MOST_NAMES)].join(", ");
    log::repeated(kind, format!("warning: {what} are ignored: {names}{more}"));
}

/// The Pi-hole API, with its session.
pub struct Api {
    source: Leases,
    password_file: Option<PathBuf>,
    /// The error if the CA file is not usable.
    agent: Result<Agent, String>,
    session: Option<String>,
    failed_login: Option<FailedLogin>,
}

/// Pi-hole limits the logins, so a failed login is not repeated at each read.
struct FailedLogin {
    error: String,
    next: Instant,
    wait: Duration,
}

impl Api {
    pub fn new(source: Leases, password_file: Option<PathBuf>) -> Api {
        let agent = agent(source.ca_file.as_deref());
        Api { source, password_file, agent, session: None, failed_login: None }
    }

    pub fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}/{path}", self.source.url.trim_end_matches('/'));
        let failed = |e: ureq::Error| format!("request for {path} failed ({e})");
        let mut result = self.call(&url);
        if matches!(result, Err(ureq::Error::StatusCode(401))) && self.password_file.is_some() {
            self.log_in_after_wait()?;
            result = self.call(&url);
        }
        result.map_err(failed)
    }

    fn agent(&self) -> Result<&Agent, String> {
        self.agent.as_ref().map_err(String::clone)
    }

    fn call(&self, url: &str) -> Result<Vec<u8>, ureq::Error> {
        let agent = self.agent().map_err(|e| ureq::Error::Io(std::io::Error::other(e)))?;
        let mut request = agent.get(url);
        if let Some(session) = &self.session {
            request = request.header("X-FTL-SID", session);
        }
        request.call()?.body_mut().read_to_vec()
    }

    fn log_in_after_wait(&mut self) -> Result<(), String> {
        if let Some(failed) = &self.failed_login
            && Instant::now() < failed.next
        {
            return Err(failed.error.clone());
        }
        let result = self.log_in();
        self.failed_login = result.as_ref().err().map(|error| {
            let wait = self.failed_login.as_ref().map_or(LOGIN_WAIT, |f| (f.wait * 2).min(LOGIN_WAIT_LIMIT));
            FailedLogin { error: error.clone(), next: Instant::now() + wait, wait }
        });
        result
    }

    /// Get a session. Pi-hole limits the number of sessions, so keep it.
    fn log_in(&mut self) -> Result<(), String> {
        let Some(file) = &self.password_file else { return Ok(()) };
        let password =
            std::fs::read_to_string(file).map_err(|e| format!("cannot read {} ({e})", file.display()))?;
        let body = serde_json::json!({ "password": password.trim_end_matches(['\r', '\n']) }).to_string();
        let url = format!("{}/auth", self.source.url.trim_end_matches('/'));
        let failed = |e: ureq::Error| format!("login failed ({e})");
        let request = self.agent()?.post(&url).header("Content-Type", "application/json");
        let data = request.send(body).map_err(failed)?.body_mut().read_to_vec().map_err(failed)?;
        let reply: serde_json::Value =
            serde_json::from_slice(&data).map_err(|e| format!("login reply is not valid ({e})"))?;
        self.session = reply["session"]["sid"].as_str().map(String::from);
        match self.session {
            Some(_) => Ok(()),
            None => Err("login failed (no session)".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_keeps_a_name_that_a_record_below_it_stops() {
        // A guest device must not take the name of a service behind a wildcard.
        let text = "[groups.default]\n[dns]\nlocal_domain = 'home.example'\n\
            [[records]]\nname = '*.home.example'\nip = '192.0.2.1'\n\
            [[records]]\nname = '_https._tcp.grafana.home.example'\ntxt = 'x'\n";
        let config = Config::parse(text).unwrap();
        let guest: IpAddr = "192.0.2.77".parse().unwrap();
        let records = PiholeRecords::default();
        assert!(is_kept(&config, &records, "grafana.home.example", Some(guest)));
    }
}
