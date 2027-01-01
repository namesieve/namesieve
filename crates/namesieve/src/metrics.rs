//! Counters for Prometheus, and the page that shows them.
//!
//! A domain name that a client asks for is never a label. The name of a client is one.

use crate::handler::Current;
use crate::lists;
use namesieve_core::config::{Config, ListConfig, ListSource};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Most clients with a count. A new client replaces the one that is idle for the longest time.
const MAX_CLIENTS: usize = 256;
/// Upper bounds of the latency buckets, in seconds.
const BUCKETS: [f64; 8] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];
/// Longest request of a scrape, in bytes.
const MAX_REQUEST: usize = 4096;
/// Longest time for one scrape.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Scrapes at one time.
const MAX_SCRAPES: usize = 4;

#[derive(Clone, Default)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

/// What one client asked.
#[derive(Clone, Default)]
struct Client {
    queries: u64,
    blocked: u64,
    /// Number of the last query.
    last: u64,
}

/// The queries of each client that was active last.
#[derive(Clone, Default)]
struct Clients {
    counts: BTreeMap<IpAddr, Client>,
    queries: u64,
}

impl Clients {
    fn count(&mut self, client: IpAddr, blocked: bool) {
        self.queries += 1;
        if self.counts.len() >= MAX_CLIENTS && !self.counts.contains_key(&client) {
            let idle = self.counts.iter().min_by_key(|(_, client)| client.last).map(|(&ip, _)| ip);
            idle.map(|ip| self.counts.remove(&ip));
        }
        let entry = self.counts.entry(client).or_default();
        entry.queries += 1;
        entry.blocked += u64::from(blocked);
        entry.last = self.queries;
    }
}

#[derive(Clone, Default)]
struct Counters {
    clients: Clients,
    /// By record type and result.
    queries: BTreeMap<(&'static str, &'static str), u64>,
    /// By protocol and IP version of the client.
    transports: BTreeMap<(&'static str, &'static str), u64>,
    blocks: BTreeMap<String, u64>,
    /// By the source of the answer: `cache` or `upstream`.
    latency: BTreeMap<&'static str, Histogram>,
    cache_hits: u64,
    /// The hits that had expired.
    cache_stale_hits: u64,
    cache_misses: u64,
    list_entries: BTreeMap<String, usize>,
    list_downloads: BTreeMap<String, bool>,
    /// Unix time of the last complete read of the leases.
    lease_read: Option<u64>,
    lease_errors: u64,
    /// Names from the local DNS records of Pi-hole.
    pihole_names: usize,
    /// If the last call to the peer had an answer.
    peer_up: Option<bool>,
    /// Unix time of the last exchange with the peer.
    peer_synced: Option<u64>,
    peer_differences: Vec<&'static str>,
    reloads: BTreeMap<&'static str, u64>,
    log_dropped: u64,
    /// Queries and connections of clients that are not permitted, by protocol.
    refused: BTreeMap<&'static str, u64>,
    udp_limited: u64,
}

/// Unix time of the start of the server.
static STARTED: LazyLock<u64> = LazyLock::new(now);
static COUNTERS: LazyLock<Mutex<Counters>> = LazyLock::new(Mutex::default);

fn counters() -> MutexGuard<'static, Counters> {
    COUNTERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Unix time in seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn query(client: IpAddr, protocol: &'static str, kind: &'static str, result: &'static str) {
    let family = if client.is_ipv4() { "ipv4" } else { "ipv6" };
    let mut counters = counters();
    counters.clients.count(client, result == "blocked");
    *counters.transports.entry((protocol, family)).or_default() += 1;
    *counters.queries.entry((kind, result)).or_default() += 1;
}

pub fn block(source: &str) {
    *counters().blocks.entry(source.to_owned()).or_default() += 1;
}

/// Note the time of an answer from the cache or from an upstream.
pub fn answered(from: &'static str, started: Instant) {
    let seconds = started.elapsed().as_secs_f64();
    let mut counters = counters();
    let histogram = counters.latency.entry(from).or_default();
    for (bucket, bound) in histogram.buckets.iter_mut().zip(BUCKETS) {
        *bucket += u64::from(seconds <= bound);
    }
    histogram.count += 1;
    histogram.sum += seconds;
}

/// Count a lookup. A hit says if the answer had expired.
pub fn cache_lookup(hit: Option<bool>) {
    let mut counters = counters();
    match hit {
        Some(stale) => {
            counters.cache_hits += 1;
            counters.cache_stale_hits += u64::from(stale);
        }
        None => counters.cache_misses += 1,
    }
}

/// The number of entries of each list of the index that is now in use.
pub fn lists_loaded(entries: BTreeMap<String, usize>) {
    counters().list_entries = entries;
}

pub fn downloaded(list: &str, ok: bool) {
    counters().list_downloads.insert(list.to_owned(), ok);
}

pub fn leases_read(ok: bool) {
    let mut counters = counters();
    if ok {
        counters.lease_read = Some(now());
    } else {
        counters.lease_errors += 1;
    }
}

pub fn pihole_names(count: usize) {
    counters().pihole_names = count;
}

pub fn peer_up(up: bool) {
    counters().peer_up = Some(up);
}

/// Note an exchange with the peer, and what is not the same.
pub fn peer_synced(differences: Vec<&'static str>) {
    let mut counters = counters();
    counters.peer_synced = Some(now());
    counters.peer_differences = differences;
}

pub fn reload(ok: bool) {
    *counters().reloads.entry(if ok { "ok" } else { "failed" }).or_default() += 1;
}

pub fn log_dropped() {
    counters().log_dropped += 1;
}

/// Count a query or a connection of a client that is not permitted.
pub fn refused(protocol: &'static str) {
    *counters().refused.entry(protocol).or_default() += 1;
}

/// Count a query above the limit of the UDP replies.
pub fn udp_limited() {
    counters().udp_limited += 1;
}

/// A label value in the text format.
fn label(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// The age of the copy of each list that has a URL.
fn list_ages(config: &Config, config_path: &Path) -> BTreeMap<String, u64> {
    let age = |list: &ListConfig| {
        let ListSource::Url(url) = &list.source else { return None };
        let copy = lists::copy_path(config, config_path, url);
        let written = std::fs::metadata(copy).and_then(|m| m.modified()).ok()?;
        Some((list.name.clone(), written.elapsed().unwrap_or_default().as_secs()))
    };
    config.lists().iter().filter_map(age).collect()
}

/// The page in the text format of Prometheus.
///
/// `name` gives the name of a client.
fn page(
    config: &Config,
    config_path: &Path,
    cache_entries: usize,
    name: impl Fn(IpAddr) -> Option<String>,
) -> String {
    let ages = list_ages(config, config_path);
    // A copy, so that queries do not wait while the page is made.
    let counters = counters().clone();
    let mut page = String::new();
    // Writes to a String do not fail.
    let mut metric = |name: &str, kind: &str, samples: Vec<(String, String)>| {
        let _ = writeln!(page, "# TYPE {name} {kind}");
        for (labels, value) in samples {
            let _ = writeln!(page, "{name}{labels} {value}");
        }
    };
    let one = |value: u64| vec![(String::new(), value.to_string())];
    let by =
        |key: &str, value: &str, count: u64| (format!("{{{key}=\"{}\"}}", label(value)), count.to_string());

    let queries = counters.queries.iter().map(|((kind, result), count)| {
        (format!("{{type=\"{kind}\",result=\"{result}\"}}"), count.to_string())
    });
    metric("namesieve_queries_total", "counter", queries.collect());
    let transports = counters.transports.iter().map(|((protocol, family), count)| {
        (format!("{{protocol=\"{protocol}\",family=\"{family}\"}}"), count.to_string())
    });
    metric("namesieve_transport_queries_total", "counter", transports.collect());
    let clients = &counters.clients.counts;
    let queries = clients.iter().map(|(ip, client)| by("client", &ip.to_string(), client.queries));
    metric("namesieve_client_queries_total", "counter", queries.collect());
    let blocked = clients.iter().map(|(ip, client)| by("client", &ip.to_string(), client.blocked));
    metric("namesieve_client_blocked_total", "counter", blocked.collect());
    // Each client has a row, so that a join in a query loses no client.
    let names = clients.keys().map(|&ip| {
        let shown = name(ip).unwrap_or_else(|| ip.to_string());
        (format!("{{client=\"{ip}\",name=\"{}\"}}", label(&shown)), "1".to_owned())
    });
    metric("namesieve_client_info", "gauge", names.collect());
    let blocks = counters.blocks.iter().map(|(source, &count)| by("source", source, count));
    metric("namesieve_blocks_total", "counter", blocks.collect());
    metric("namesieve_cache_hits_total", "counter", one(counters.cache_hits));
    metric("namesieve_cache_stale_hits_total", "counter", one(counters.cache_stale_hits));
    metric("namesieve_cache_misses_total", "counter", one(counters.cache_misses));
    metric("namesieve_cache_entries", "gauge", one(cache_entries as u64));
    let entries = counters.list_entries.iter().map(|(list, &count)| by("list", list, count as u64));
    metric("namesieve_list_entries", "gauge", entries.collect());
    let downloads = counters.list_downloads.iter().map(|(list, &ok)| by("list", list, u64::from(ok)));
    metric("namesieve_list_download_ok", "gauge", downloads.collect());
    let ages = ages.iter().map(|(list, age)| by("list", list, *age));
    metric("namesieve_list_age_seconds", "gauge", ages.collect());
    let lease_age = counters.lease_read.map(|read| now().saturating_sub(read));
    metric("namesieve_lease_age_seconds", "gauge", lease_age.map(one).unwrap_or_default());
    metric("namesieve_lease_read_errors_total", "counter", one(counters.lease_errors));
    metric("namesieve_pihole_names", "gauge", one(counters.pihole_names as u64));
    if let Some(up) = counters.peer_up {
        metric("namesieve_peer_up", "gauge", one(u64::from(up)));
    }
    if let Some(synced) = counters.peer_synced {
        metric("namesieve_peer_sync_age_seconds", "gauge", one(now().saturating_sub(synced)));
        let differs = |what| by("what", what, u64::from(counters.peer_differences.contains(&what)));
        metric("namesieve_peer_differs", "gauge", ["version", "config", "list", "pin"].map(differs).to_vec());
    }
    if let Some(update) = config.update() {
        let state = crate::update::State::load(&update.state_file);
        metric("namesieve_update_age_seconds", "gauge", one(now().saturating_sub(state.checked)));
        metric("namesieve_update_rolled_back", "gauge", one(u64::from(state.rolled_back.is_some())));
    }
    let reloads = counters.reloads.iter().map(|(result, &count)| by("result", result, count));
    metric("namesieve_reloads_total", "counter", reloads.collect());
    metric("namesieve_log_dropped_total", "counter", one(counters.log_dropped));
    let refused = counters.refused.iter().map(|(protocol, &count)| by("protocol", protocol, count));
    metric("namesieve_clients_refused_total", "counter", refused.collect());
    metric("namesieve_udp_limited_total", "counter", one(counters.udp_limited));

    let build =
        format!("{{version=\"{}\",commit=\"{}\"}}", label(crate::VERSION), label(env!("BUILD_COMMIT")));
    metric("namesieve_build_info", "gauge", vec![(build, "1".to_owned())]);
    metric("namesieve_start_time_seconds", "gauge", one(*STARTED));

    let _ = writeln!(page, "# TYPE namesieve_answer_seconds histogram");
    for (from, histogram) in &counters.latency {
        let name = "namesieve_answer_seconds";
        for (count, bound) in histogram.buckets.iter().zip(BUCKETS) {
            let _ = writeln!(page, "{name}_bucket{{from=\"{from}\",le=\"{bound}\"}} {count}");
        }
        let _ = writeln!(page, "{name}_bucket{{from=\"{from}\",le=\"+Inf\"}} {}", histogram.count);
        let _ = writeln!(page, "{name}_sum{{from=\"{from}\"}} {}", histogram.sum);
        let _ = writeln!(page, "{name}_count{{from=\"{from}\"}} {}", histogram.count);
    }
    page
}

/// Answer `GET /metrics`.
pub async fn serve(listener: TcpListener, current: Arc<Current>, config_path: std::path::PathBuf) {
    LazyLock::force(&STARTED);
    let scrapes = Arc::new(Semaphore::new(MAX_SCRAPES));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&scrapes).try_acquire_owned() else { continue };
        let handler = Arc::clone(&current.read().unwrap_or_else(PoisonError::into_inner));
        let path = config_path.clone();
        tokio::spawn(async move {
            let name = |client| handler.client_name(client);
            let body = || page(handler.config(), &path, handler.cache_entries(), name);
            // An error here is an error of the scraper.
            let _ = tokio::time::timeout(TIMEOUT, answer(stream, body)).await;
            drop(permit);
        });
    }
}

async fn answer(mut stream: TcpStream, body: impl FnOnce() -> String) -> io::Result<()> {
    let mut request = Vec::new();
    let mut buffer = [0; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await?;
        if read == 0 || request.len() > MAX_REQUEST {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..read]);
    }
    let (status, body) = if request.starts_with(b"GET /metrics ") {
        ("200 OK", body())
    } else {
        ("404 Not Found", String::new())
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all((head + &body).as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_idle_client_leaves_a_full_table() {
        let ip = |n: usize| IpAddr::from([10, 0, (n / 256) as u8, (n % 256) as u8]);
        let mut clients = Clients::default();
        for n in 0..MAX_CLIENTS {
            clients.count(ip(n), false);
        }
        clients.count(ip(0), true);
        clients.count(ip(MAX_CLIENTS), false);
        assert_eq!(clients.counts.len(), MAX_CLIENTS);
        assert!(!clients.counts.contains_key(&ip(1)));
        assert_eq!(clients.counts[&ip(0)].queries, 2);
        assert_eq!(clients.counts[&ip(0)].blocked, 1);
        assert_eq!(clients.counts[&ip(MAX_CLIENTS)].queries, 1);
    }
}
