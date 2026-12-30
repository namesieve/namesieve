//! The link to the second instance: `docs/design.md`, "Sync between two instances".

use crate::handler::{Current, Handler};
use crate::lights::{self, Switch, Switches};
use crate::{log, metrics, tls};
use namesieve_core::config::Peer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Longest time for one exchange, with the TLS handshake.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Longest message, in bytes.
const MAX_MESSAGE: u64 = 256 << 10;
/// Shortest time between two exchanges in one direction.
const GAP: Duration = Duration::from_millis(500);

/// All that one instance tells the other. An unknown key is ignored, so that versions can differ.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    version: String,
    /// How long the program runs, in seconds.
    #[serde(default)]
    uptime: u64,
    /// The hash of the settings that must be the same.
    config: String,
    /// The hash of each list, by its name.
    lists: BTreeMap<String, String>,
    lights_out: BTreeMap<String, Switch>,
    /// The version that the updater must keep.
    #[serde(default)]
    pin: Option<String>,
}

/// The hash of each list that is in use now.
static LISTS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

pub fn lists_loaded(hashes: BTreeMap<String, String>) {
    *LISTS.lock().unwrap_or_else(PoisonError::into_inner) = hashes;
}

/// What the updater needs to know about the peer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    /// If the last call had an answer.
    pub up: bool,
    pub version: String,
    /// In seconds.
    pub uptime: u64,
    pub pin: Option<String>,
}

static STATUS: Mutex<Option<Status>> = Mutex::new(None);

fn change_status(change: impl FnOnce(&mut Status)) {
    change(STATUS.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_default());
}

/// The state of the peer as one line of JSON. `null` if the sync does not run.
pub fn status() -> String {
    let status = STATUS.lock().unwrap_or_else(PoisonError::into_inner).clone();
    serde_json::to_string(&status).unwrap_or_default() + "\n"
}

static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);

/// SHA-256 as text.
pub fn hash(data: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
}

/// The connection to the peer, and what is known about it.
struct Link {
    peer: Peer,
    current: Arc<Current>,
    switches: Arc<Switches>,
    /// The differences and the error that the log has. The two directions share them.
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    differences: BTreeMap<&'static str, String>,
    error: Option<String>,
}

/// Start the listener and the client. An error here must not stop DNS.
pub async fn start(
    peer: Peer,
    config_path: &Path,
    current: Arc<Current>,
    switches: Arc<Switches>,
) -> Result<(), String> {
    LazyLock::force(&STARTED);
    let (server, client) = tls::peer(&peer, config_path)?;
    let listener = TcpListener::bind(peer.listen)
        .await
        .map_err(|e| format!("cannot listen on {} for the peer: {e}", peer.listen))?;
    let link = Arc::new(Link { peer, current, switches, seen: Mutex::default() });
    tokio::spawn(serve(Arc::clone(&link), listener, TlsAcceptor::from(server)));
    tokio::spawn(call(link, TlsConnector::from(client)));
    Ok(())
}

/// Answer the peer, one connection at a time.
async fn serve(link: Arc<Link>, listener: TcpListener, tls: TlsAcceptor) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            sleep(Duration::from_secs(1)).await;
            continue;
        };
        // Before the handshake, so that another host cannot use the CPU or the one place.
        if from.ip().to_canonical() != link.peer.address.ip().to_canonical() {
            metrics::refused("peer");
            continue;
        }
        let answer = async {
            let mut stream = tls.accept(stream).await?;
            let theirs = receive(&mut stream).await?;
            take(&link, theirs).await?;
            send(&mut stream, &link.state()).await?;
            stream.shutdown().await
        };
        if !matches!(timeout(TIMEOUT, answer).await, Ok(Ok(()))) {
            metrics::refused("peer");
        }
        sleep(GAP).await;
    }
}

/// Call the peer at the start, after each change of a switch, and at each interval.
async fn call(link: Arc<Link>, tls: TlsConnector) {
    loop {
        let result = match timeout(TIMEOUT, exchange(&link, &tls)).await {
            Ok(result) => result.map_err(|e| e.to_string()),
            Err(_) => Err("no answer in time".into()),
        };
        link.report(result.err());
        // More changes in this time go in one exchange.
        sleep(GAP).await;
        // A change does not wait for the interval.
        let _ = timeout(link.peer.interval, link.switches.changed()).await;
    }
}

/// Send the state, then take the state of the peer. After this, the two are equal.
async fn exchange(link: &Arc<Link>, tls: &TlsConnector) -> io::Result<()> {
    let address = link.peer.address;
    let stream = TcpStream::connect(address).await?;
    let mut stream = tls.connect(ServerName::from(address.ip()), stream).await?;
    send(&mut stream, &link.state()).await?;
    let theirs = receive(&mut stream).await?;
    take(link, theirs).await
}

/// Merge on a thread for storage, so that DNS does not wait for a slow disk.
async fn take(link: &Arc<Link>, theirs: State) -> io::Result<()> {
    let link = Arc::clone(link);
    tokio::task::spawn_blocking(move || link.merge(theirs)).await?
}

impl Link {
    fn handler(&self) -> Arc<Handler> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn state(&self) -> State {
        let handler = self.handler();
        let config = handler.config();
        State {
            version: crate::VERSION.into(),
            uptime: STARTED.elapsed().as_secs(),
            config: hash(config.shared_text().as_bytes()),
            lists: LISTS.lock().unwrap_or_else(PoisonError::into_inner).clone(),
            lights_out: self.switches.known(config),
            pin: config.update().and_then(|update| update.pin.clone()),
        }
    }

    /// Take the newer switches of the peer, and report the differences.
    fn merge(&self, theirs: State) -> io::Result<()> {
        let changes = self.switches.merge(&theirs.lights_out, self.handler().config());
        for (group, on) in changes.map_err(io::Error::other)? {
            log::write(format!("lights out is {} for {group}, from the peer", lights::word(on)));
        }
        change_status(|status| {
            status.version = shorten(&theirs.version, 40);
            status.uptime = theirs.uptime;
            status.pin = theirs.pin.as_deref().map(|pin| shorten(pin, 40));
        });
        let found = differences(&self.state(), &theirs);
        metrics::peer_synced(found.keys().copied().collect());
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        for (what, text) in &found {
            if seen.differences.get(what) != Some(text) {
                log::write(format!("warning: the peer has a different {what}{text}"));
            }
        }
        for what in seen.differences.keys().filter(|what| !found.contains_key(*what)) {
            log::write(format!("the peer has the same {what} again"));
        }
        seen.differences = found;
        Ok(())
    }

    /// Log a new error one time, not at each interval.
    fn report(&self, error: Option<String>) {
        metrics::peer_up(error.is_none());
        change_status(|status| status.up = error.is_none());
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.error == error {
            return;
        }
        match &error {
            Some(e) => log::write(format!("warning: cannot sync with the peer: {e}")),
            None => log::write("the peer answers again".into()),
        }
        seen.error = error;
    }
}

/// The start of a text of the peer, which can be long.
fn shorten(text: &str, length: usize) -> String {
    text.chars().take(length).collect()
}

/// What is not the same, with a text for the log. The text of the peer is escaped.
fn differences(ours: &State, theirs: &State) -> BTreeMap<&'static str, String> {
    let mut found = BTreeMap::new();
    if ours.version != theirs.version {
        found.insert("version", format!(": {:?}", shorten(&theirs.version, 40)));
    }
    if ours.config != theirs.config {
        found.insert("config", String::new());
    }
    if ours.pin != theirs.pin {
        found.insert("pin", String::new());
    }
    let names: BTreeSet<_> = ours.lists.keys().chain(theirs.lists.keys()).collect();
    let mut names = names.into_iter().filter(|name| ours.lists.get(*name) != theirs.lists.get(*name));
    // A short text also for a peer that sends many or long names.
    if let Some(name) = names.next() {
        found.insert("list", format!(": {:?} and {} more", shorten(name, 100), names.count()));
    }
    found
}

/// One message is one line of JSON.
async fn send(stream: &mut (impl AsyncWrite + Unpin), state: &State) -> io::Result<()> {
    let mut line = serde_json::to_vec(state)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.flush().await
}

async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<State> {
    let mut line = Vec::new();
    BufReader::new(stream.take(MAX_MESSAGE)).read_until(b'\n', &mut line).await?;
    if line.last() != Some(&b'\n') {
        return Err(io::Error::new(ErrorKind::InvalidData, "the message is not complete or too long"));
    }
    // The error of the parser can have a long text of the peer.
    serde_json::from_slice(&line)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "the message is not valid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_message_has_a_limit_and_an_end() {
        let state = State { version: "1".into(), ..State::default() };
        let mut data = Vec::new();
        send(&mut data, &state).await.unwrap();
        assert_eq!(receive(&mut data.as_slice()).await.unwrap(), state);
        data.pop();
        assert!(receive(&mut data.as_slice()).await.is_err());
        let long = vec![b' '; MAX_MESSAGE as usize + 1];
        assert!(receive(&mut long.as_slice()).await.is_err());
        let wrong = format!("{{\"version\":\"1\",\"config\":[\"{}\"]}}\n", "x".repeat(9000));
        let error = receive(&mut wrong.as_bytes()).await.unwrap_err();
        assert_eq!(error.to_string(), "the message is not valid");
    }

    #[test]
    fn shows_each_difference() {
        let state = |version: &str, config: &str, list: &str| State {
            version: version.into(),
            config: config.into(),
            lists: BTreeMap::from([("ads".into(), list.into())]),
            ..State::default()
        };
        let ours = state("1", "a", "x");
        assert!(differences(&ours, &ours).is_empty());
        let found = differences(&ours, &state("2\u{1b}", "b", "y"));
        assert_eq!(found["version"], r#": "2\u{1b}""#);
        assert_eq!(found["list"], r#": "ads" and 0 more"#);
        assert_eq!(found.len(), 3);
        // A list that only one side has shows on the two sides.
        let empty = State { lists: BTreeMap::new(), ..ours.clone() };
        assert!(differences(&ours, &empty).contains_key("list"));
        assert!(differences(&empty, &ours).contains_key("list"));
    }
}
