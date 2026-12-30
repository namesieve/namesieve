//! The `update` command: `docs/design.md`, "Updates".
//!
//! It is part of the program, but root runs it from the last good copy. Thus a bad release cannot stop the
//! way back.

use crate::{log, metrics, peer};
use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use namesieve_core::config::{Config, Order, Source, Update, release_number};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};
use tokio_rustls::rustls::pki_types::SubjectPublicKeyInfoDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use ureq::Agent;

/// The key of the releases.
const PUBLIC_KEY: &[u8] = include_bytes!("../../../deploy/release.pub.pem");
/// Largest program, in bytes.
const MAX_PROGRAM: u64 = 200 << 20;
/// Largest reply of the API, in bytes.
const MAX_REPLY: u64 = 4 << 20;
/// Longest time for one download.
const DOWNLOAD: Duration = Duration::from_secs(300);
/// Longest time for one run of a program.
const RUN: Duration = Duration::from_secs(120);
/// Longest time for one DNS reply, and how often to ask.
const REPLY: Duration = Duration::from_secs(2);
const TRIES: usize = 3;
const PAUSE: Duration = Duration::from_millis(500);

/// The result of the updates. The metrics of `serve` show it.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Unix time of the last run that found no problem and did not wait for the peer.
    pub checked: u64,
    /// The version that the last update went back from. An update that works removes it.
    pub rolled_back: Option<String>,
    /// The versions that were not healthy.
    bad: BTreeSet<String>,
}

impl State {
    /// A missing or damaged file is the same as no good run, so the age in the metrics is large.
    pub fn load(file: &Path) -> State {
        std::fs::read(file).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default()
    }

    fn save(&self, file: &Path) -> Result<(), String> {
        let data = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        // `serve` has a different user.
        place(&data, file, 0o644)
    }
}

/// Which version to install.
enum Target {
    Newest,
    Version(String),
}

/// One update, or the cause why there is none.
pub fn run(config_path: &Path, force: bool) -> Result<String, String> {
    let config = crate::load_config(config_path)?;
    let update = config.update().ok_or("error: the config has no [update]")?;
    let updater = Updater { config: &config, config_path, update };
    let failed = |e: io::Error| format!("error: {}: {e}", update.directory.display());
    DirBuilder::new().recursive(true).mode(0o755).create(&update.directory).map_err(failed)?;
    // Two runs at one time would use the same files. The end of the process frees the lock.
    let lock = File::create(update.directory.join("lock")).map_err(failed)?;
    lock.try_lock().map_err(|_| "error: another update runs")?;

    let mut state = State::load(&update.state_file);
    let result = updater.run(&mut state, force);
    if matches!(result, Ok(_) | Err(Stop::Stay(_))) {
        state.checked = metrics::now();
    }
    let result = match result {
        Ok(text) | Err(Stop::Stay(text) | Stop::Wait(text)) => Ok(text + "\n"),
        Err(Stop::Failed(text)) => Err(format!("error: {text}")),
    };
    match (state.save(&update.state_file), result) {
        (Ok(()), result) => result,
        (Err(error), Ok(_)) => Err(format!("error: {error}")),
        (Err(error), Err(first)) => Err(format!("{first}\nerror: {error}")),
    }
}

/// Why a run ends without an update.
enum Stop {
    /// All is as it must be.
    Stay(String),
    /// Nothing is wrong here, but the peer must change first. It possibly never does, so the metrics show it.
    Wait(String),
    Failed(String),
}

impl From<String> for Stop {
    fn from(error: String) -> Stop {
        Stop::Failed(error)
    }
}

struct Updater<'a> {
    config: &'a Config,
    config_path: &'a Path,
    update: &'a Update,
}

impl Updater<'_> {
    fn good(&self) -> PathBuf {
        self.update.directory.join("good")
    }

    fn run(&self, state: &mut State, force: bool) -> Result<String, Stop> {
        self.recover(state)?;
        let ours = program_version(&self.update.binary)?;
        let stay = |reason: String| Err(Stop::Stay(format!("{ours} stays: {reason}")));
        let target = self.target(&ours, force)?;
        let releases = Releases::new(self.config_path, self.update)?;
        let release = releases.release(&target)?;
        let version = release.version()?;
        if version == ours {
            return stay("it is up to date".into());
        }
        // Only a pin can go back to an older version. This is `None` for a build that is not a release.
        let is_newer = release_number(&version) > release_number(&ours);
        if self.update.pin.is_none() && !is_newer {
            return stay(format!("the release {version} is older"));
        }
        if !force {
            if state.bad.contains(&version) {
                return stay(format!("{version} was not healthy before"));
            }
            // The selection of the version had this check for a second instance.
            if self.update.order == Some(Order::First) {
                self.peer_permits(&ours, &version)?;
            }
        }
        // Without this, a problem of the network would look like a bad release.
        self.healthy().map_err(|e| format!("{ours} is not healthy, so there is no update: {e}"))?;

        let program = releases.program(&release, &version)?;
        self.try_program(&program, &version)?;
        if !force {
            // The download can take a long time, and the peer can stop in it.
            self.peer_permits(&ours, &version)?;
        }
        log::write(format!("update from {ours} to {version}"));
        place(&program, &self.update.binary, 0o755)?;
        match self.restart_and_wait() {
            Ok(()) => {
                place(&program, &self.good(), 0o755)?;
                state.rolled_back = None;
                state.bad.remove(&version);
                Ok(format!("updated from {ours} to {version}"))
            }
            Err(error) => Err(self.roll_back(state, &version, &error).into()),
        }
    }

    /// End an update that a power loss stopped, or accept a program that a person installed.
    ///
    /// The two programs are the same after each complete run.
    fn recover(&self, state: &mut State) -> Result<(), String> {
        let active = read(&self.update.binary)?;
        let good = match std::fs::read(self.good()) {
            Ok(good) => Some(good),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", self.good().display())),
        };
        if good.as_ref() == Some(&active) {
            return Ok(());
        }
        log::write("the program is not the last good one: test it".into());
        // The server can still run the old program.
        match self.restart_and_wait() {
            Ok(()) => {
                state.rolled_back = None;
                place(&active, &self.good(), 0o755)
            }
            Err(error) if good.is_some() => {
                let version = program_version(&self.update.binary).unwrap_or_else(|_| "unknown".into());
                Err(self.roll_back(state, &version, &error))
            }
            Err(error) => Err(format!("the program is not healthy, and there is no good one: {error}")),
        }
    }

    /// Put the last good program back. Return the text of the error.
    fn roll_back(&self, state: &mut State, version: &str, error: &str) -> String {
        log::write(format!("warning: {version} is not healthy: {error}"));
        state.rolled_back = Some(version.to_owned());
        let back = read(&self.good()).and_then(|good| place(&good, &self.update.binary, 0o755));
        match back.and_then(|()| self.restart_and_wait()) {
            Ok(()) => {
                state.bad.insert(version.to_owned());
                format!("{version} is not healthy, the old version is back: {error}")
            }
            // The cause is possibly not the version, so a later run can try it again.
            Err(second) => {
                format!("{version} is not healthy: {error}\nerror: nor is the old version: {second}")
            }
        }
    }

    /// The version to install, or the reason to stay.
    fn target(&self, ours: &str, force: bool) -> Result<Target, Stop> {
        let pin = self.update.pin.as_deref();
        let stay = |reason: String| Err(Stop::Stay(format!("{ours} stays: {reason}")));
        if pin == Some(ours) {
            return stay("it is the pinned version".into());
        }
        if force || self.update.order != Some(Order::Second) {
            return Ok(pin.map_or(Target::Newest, |pin| Target::Version(pin.to_owned())));
        }
        let peer = self.peer()?;
        let theirs = release_number(&peer.version)
            .ok_or_else(|| format!("the version of the peer is not a release: {:?}", peer.version))?;
        let is_next = match pin {
            Some(pin) => pin == peer.version,
            None => Some(theirs) > release_number(ours),
        };
        if !is_next {
            let reason = format!("the peer has {}", peer.version);
            return if peer.version == ours {
                stay(reason)
            } else {
                Err(Stop::Wait(format!("{ours} waits: {reason}")))
            };
        }
        if Duration::from_secs(peer.uptime) < self.update.after {
            return Err(Stop::Wait(format!("{ours} waits: the peer has {} for a short time", peer.version)));
        }
        Ok(Target::Version(peer.version))
    }

    /// Make sure that the peer continues to answer while this instance changes to `version`.
    fn peer_permits(&self, ours: &str, version: &str) -> Result<(), Stop> {
        match self.update.order {
            None => Ok(()),
            // The peer of a second instance is a first one. It starts nothing while the versions differ.
            Some(Order::Second) => match self.target(ours, false)? {
                Target::Version(now) if now == version => Ok(()),
                _ => Err(Stop::Wait(format!("{ours} waits: the peer changes its version"))),
            },
            Some(Order::First) => {
                let wait = |reason: String| Err(Stop::Wait(format!("{ours} waits: {reason}")));
                let peer = self.peer()?;
                // A second instance changes only to a newer version of this one or, with a pin, only when
                // this one has the pinned version.
                let is_idle = self.update.pin.is_some()
                    || peer.version == ours
                    || release_number(&peer.version) > release_number(ours);
                if !is_idle {
                    return wait(format!("the peer has {}", peer.version));
                }
                // The peer can still go back to its old version.
                if Duration::from_secs(peer.uptime) < 2 * (self.update.start_wait + self.update.settle) {
                    return wait("the peer started a short time ago".into());
                }
                Ok(())
            }
        }
    }

    /// The state of the peer, from the peer. Root asks it over the pinned TLS connection. The server of this
    /// host has an unprivileged user, so its socket is not a source.
    fn peer(&self) -> Result<peer::Status, Stop> {
        let status = peer::ask(self.config, self.config_path).map_err(|e| match e {
            peer::Asked::Setup(text) => Stop::Failed(text),
            peer::Asked::Down(text) => Stop::Wait(format!("no update: {text}")),
        })?;
        if !status.up || status.version.is_empty() {
            return Err(Stop::Wait("no update: the peer does not answer".into()));
        }
        // The text goes to a terminal and to the journal.
        if !status.version.bytes().all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c)) {
            return Err(Stop::Failed(format!("the peer has a wrong version: {:?}", status.version)));
        }
        // Each side would think that the other one starts nothing.
        if status.pin != self.update.pin {
            return Err(Stop::Wait("no update: the peer has a different pin".into()));
        }
        Ok(status)
    }

    /// Run the new program before the server uses it.
    fn try_program(&self, program: &[u8], version: &str) -> Result<(), String> {
        let file = self.update.directory.join("new");
        place(program, &file, 0o755)?;
        let result = program_version(&file).and_then(|found| {
            if found != version {
                return Err(format!("the release {version} has the program {found}"));
            }
            output(Command::new(&file).arg("check").arg(self.config_path))
                .map(drop)
                .map_err(|e| format!("{version} does not accept the config: {e}"))
        });
        let _ = std::fs::remove_file(&file);
        result
    }

    /// Restart the server. It must answer correctly in time, and then stay correct.
    fn restart_and_wait(&self) -> Result<(), String> {
        finish(Command::new("systemctl").arg("restart").arg(&self.update.service))?;
        let end = Instant::now() + self.update.start_wait;
        while let Err(error) = self.healthy() {
            if Instant::now() >= end {
                return Err(error);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let end = Instant::now() + self.update.settle;
        while Instant::now() < end {
            std::thread::sleep(Duration::from_secs(1));
            self.healthy()?;
        }
        Ok(())
    }

    /// Ask the server for a permitted name, a blocked name and a name of the home.
    fn healthy(&self) -> Result<(), String> {
        let update = self.update;
        let server = self.config.listen().first().ok_or("dns.listen has no address")?;
        for name in [&update.check_allowed, &update.check_local] {
            let found = addresses(*server, name)?;
            if found.is_empty() || found.contains(&Ipv4Addr::UNSPECIFIED) {
                return Err(format!("{name} has no address"));
            }
        }
        let found = addresses(*server, &update.check_blocked)?;
        if found != [Ipv4Addr::UNSPECIFIED] {
            return Err(format!("{} is not blocked", update.check_blocked));
        }
        Ok(())
    }
}

/// The IPv4 addresses of a name.
fn addresses(mut server: SocketAddr, name: &str) -> Result<Vec<Ipv4Addr>, String> {
    match server.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => server.set_ip(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(ip) if ip.is_unspecified() => server.set_ip(Ipv6Addr::LOCALHOST.into()),
        _ => {}
    }
    let mut tries = 1;
    loop {
        match ask(server, name) {
            Err(e) if tries < TRIES => {
                // A server with too much work refuses at once. But a closed port is a crash: a pause here
                // would give the server the time to start again, and hide it.
                if e.kind() == io::ErrorKind::Other {
                    std::thread::sleep(PAUSE);
                }
                tries += 1;
            }
            result => return result.map_err(|e| format!("no correct reply for {name}: {e}")),
        }
    }
}

fn ask(server: SocketAddr, name: &str) -> io::Result<Vec<Ipv4Addr>> {
    let clock = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let mut query = Message::new(clock.subsec_micros() as u16, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let owner = Name::from_ascii(format!("{name}.")).map_err(io::Error::other)?;
    query.add_query(Query::query(owner, RecordType::A));
    let local: IpAddr =
        if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    // Connected, so that only the server can answer, and a closed port is an error at once.
    let socket = UdpSocket::bind((local, 0))?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(REPLY))?;
    socket.send(&query.to_vec().map_err(io::Error::other)?)?;
    let mut buffer = [0; 4096];
    let length = socket.recv(&mut buffer)?;
    let reply = Message::from_vec(&buffer[..length]).map_err(io::Error::other)?;
    if reply.metadata.id != query.metadata.id {
        return Err(io::Error::other("the reply is for a different query"));
    }
    let code = reply.metadata.response_code;
    if reply.metadata.truncation || !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
        let what = if reply.metadata.truncation { "without all data".into() } else { format!("{code:?}") };
        return Err(io::Error::other(format!("the server replies {what}")));
    }
    let address = |data: &RData| if let RData::A(a) = data { Some(a.0) } else { None };
    Ok(reply.answers.iter().filter_map(|record| address(&record.data)).collect())
}

fn read(file: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))
}

/// Replace a file in one step. A power loss leaves the old file or the new one.
fn place(data: &[u8], file: &Path, mode: u32) -> Result<(), String> {
    let directory = file.parent().unwrap_or(Path::new("/"));
    let mut name = file.file_name().unwrap_or_default().to_owned();
    name.push(".part");
    let part = directory.join(name);
    let write = || {
        match std::fs::remove_file(&part) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut new = OpenOptions::new().write(true).create_new(true).mode(mode).open(&part)?;
        // The umask of a shell can remove the rights of the server.
        new.set_permissions(Permissions::from_mode(mode))?;
        new.write_all(data)?;
        new.sync_all()?;
        drop(new);
        std::fs::rename(&part, file)?;
        File::open(directory)?.sync_all()
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&part);
        format!("cannot write {}: {e}", file.display())
    })
}

/// The version of a program, such as `0.1.50`.
fn program_version(program: &Path) -> Result<String, String> {
    let text = output(Command::new(program).arg("--version"))?;
    let version = text.trim().strip_prefix("namesieve ");
    version.map(str::to_owned).ok_or_else(|| format!("{} shows no version", program.display()))
}

/// Run a program and return its standard output.
fn output(command: &mut Command) -> Result<String, String> {
    let mut child = finish(command.stdout(Stdio::piped()))?;
    let mut text = String::new();
    if let Some(out) = child.stdout.take() {
        out.take(4096).read_to_string(&mut text).map_err(|e| e.to_string())?;
    }
    Ok(text)
}

/// Run a program up to its end, which must come in time. Its standard error goes to the journal.
fn finish(command: &mut Command) -> Result<Child, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let failed = |e: io::Error| format!("cannot run {name}: {e}");
    let mut child = command.stdin(Stdio::null()).spawn().map_err(failed)?;
    let end = Instant::now() + RUN;
    loop {
        match child.try_wait().map_err(failed)? {
            Some(status) if status.success() => return Ok(child),
            Some(status) => return Err(format!("{name}: {status}")),
            None if Instant::now() >= end => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} does not end"));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// A release, as the API shows it.
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    id: u64,
    name: String,
}

impl Release {
    fn version(&self) -> Result<String, String> {
        let version = self.tag_name.strip_prefix('v').filter(|version| release_number(version).is_some());
        version.map(str::to_owned).ok_or_else(|| format!("not a release: {:?}", self.tag_name))
    }
}

/// The releases of the source, and the key that signed them.
struct Releases<'a> {
    place: Place<'a>,
    key: Vec<u8>,
}

enum Place<'a> {
    GitHub(GitHub<'a>),
    Directory(PathBuf),
}

impl<'a> Releases<'a> {
    fn new(config_path: &Path, update: &'a Update) -> Result<Releases<'a>, String> {
        let directory = config_path.parent().unwrap_or(Path::new(""));
        let place = match &update.source {
            Source::GitHub(token) => Place::GitHub(GitHub::new(&directory.join(token), update)?),
            Source::Directory(path) => Place::Directory(directory.join(path)),
        };
        let pem = update.public_key.as_ref().map(|key| read(&directory.join(key))).transpose()?;
        let key = SubjectPublicKeyInfoDer::from_pem_slice(pem.as_deref().unwrap_or(PUBLIC_KEY))
            .map_err(|e| format!("the public key is not valid: {e}"))?;
        Ok(Releases { place, key: key.to_vec() })
    }

    /// The release to install.
    fn release(&self, target: &Target) -> Result<Release, Stop> {
        let directory = match &self.place {
            Place::GitHub(github) => return Ok(github.release(target)?),
            Place::Directory(directory) => directory,
        };
        // The delivery puts this file there last.
        let version = if directory.join("SHA256SUMS.sig").exists() {
            // `program` checks the signature. Before that, a wrong version can only stop the update.
            let sums = read_part(&directory.join("SHA256SUMS"), MAX_REPLY)?;
            let version = version_for(&sums, std::env::consts::ARCH);
            Some(version.ok_or_else(|| format!("{}: no program for this computer", directory.display()))?)
        } else {
            None
        };
        match (target, version) {
            (Target::Version(wanted), version) if version.as_ref() != Some(wanted) => {
                Err(Stop::Wait(format!("no update: the directory does not have {wanted}")))
            }
            (_, Some(version)) => Ok(Release { tag_name: format!("v{version}"), assets: Vec::new() }),
            (_, None) => Err(Stop::Stay("no update: the directory has no release".into())),
        }
    }

    fn file(&self, release: &Release, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        match &self.place {
            Place::GitHub(github) => github.asset(release, name, limit),
            Place::Directory(directory) => read_part(&directory.join(name), limit),
        }
    }

    /// The program for this computer, after the check of its signature.
    fn program(&self, release: &Release, version: &str) -> Result<Vec<u8>, String> {
        let sums = self.file(release, "SHA256SUMS", MAX_REPLY)?;
        let signature = self.file(release, "SHA256SUMS.sig", MAX_REPLY)?;
        UnparsedPublicKey::new(&ML_DSA_87, &self.key)
            .verify(&sums, &signature)
            .map_err(|_| format!("the signature of the release {version} is not valid"))?;
        // The name has the version, so the signature of an old release does not fit.
        let name = program_name(version, std::env::consts::ARCH);
        let hash = signed_hash(&sums, &name).ok_or_else(|| format!("{name} has no signed checksum"))?;
        let program = self.file(release, &name, MAX_PROGRAM)?;
        if peer::hash(&program) != hash {
            return Err(format!("the checksum of {name} is not correct"));
        }
        Ok(program)
    }
}

/// Read a file that a different user wrote. It must be a regular file with not more than `limit` bytes.
fn read_part(file: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let failed = |e: io::Error| format!("{}: {e}", file.display());
    // The writer could change the file after a check of the name. A pipe would block the open.
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let open = OpenOptions::new().read(true).custom_flags(flags).open(file).map_err(failed)?;
    if !open.metadata().map_err(failed)?.is_file() {
        return Err(format!("{}: not a regular file", file.display()));
    }
    let mut data = Vec::new();
    open.take(limit + 1).read_to_end(&mut data).map_err(failed)?;
    if data.len() as u64 > limit {
        return Err(format!("{}: too large", file.display()));
    }
    Ok(data)
}

/// The releases of the repository.
struct GitHub<'a> {
    agent: Agent,
    update: &'a Update,
    token: String,
}

impl<'a> GitHub<'a> {
    fn new(token: &Path, update: &'a Update) -> Result<GitHub<'a>, String> {
        let token = String::from_utf8_lossy(&read(token)?).trim().to_owned();
        let agent = Agent::config_builder()
            .timeout_global(Some(DOWNLOAD))
            .user_agent("namesieve")
            // The API has no post-quantum exchange. The signature protects the program.
            .tls_config(crate::tls::list_http().build())
            .build()
            .into();
        Ok(GitHub { agent, update, token })
    }

    /// GET a path of the repository. The token does not follow a redirect to another host.
    fn get(&self, path: &str, accept: &str, limit: u64) -> Result<Vec<u8>, String> {
        let url = format!("{}/repos/{}/{path}", self.update.api, self.update.repository);
        let request = self.agent.get(&url).config().https_only(url.starts_with("https://")).build();
        let request = request.header("Authorization", format!("Bearer {}", self.token));
        // Not the URL of a redirect, which can have a key.
        let failed = |e: ureq::Error| match e {
            ureq::Error::StatusCode(code) => format!("GitHub: {path}: status {code}"),
            e => format!("GitHub: {path}: {}", crate::download::public_text(&e)),
        };
        let mut response = request.header("Accept", accept).call().map_err(failed)?;
        response.body_mut().with_config().limit(limit).read_to_vec().map_err(failed)
    }

    fn release(&self, target: &Target) -> Result<Release, String> {
        let path = match target {
            Target::Newest => "releases/latest".to_owned(),
            Target::Version(version) => format!("releases/tags/v{version}"),
        };
        let reply = self.get(&path, "application/vnd.github+json", MAX_REPLY)?;
        let release: Release =
            serde_json::from_slice(&reply).map_err(|e| format!("GitHub: a wrong reply: {e}"))?;
        match target {
            Target::Version(version) if release.version()? != *version => {
                Err(format!("GitHub: a wrong release: {:?}", release.tag_name))
            }
            _ => Ok(release),
        }
    }

    fn asset(&self, release: &Release, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        let asset = release.assets.iter().find(|asset| asset.name == name);
        let id = asset.ok_or_else(|| format!("the release {} has no {name}", release.tag_name))?.id;
        self.get(&format!("releases/assets/{id}"), "application/octet-stream", limit)
    }
}

fn program_name(version: &str, arch: &str) -> String {
    format!("namesieve-{version}-{arch}-linux-gnu")
}

/// The version of the program for `arch` in the format of `sha256sum`.
fn version_for(sums: &[u8], arch: &str) -> Option<String> {
    let text = std::str::from_utf8(sums).ok()?;
    let end = program_name("", arch).strip_prefix("namesieve-")?.to_owned();
    text.lines().filter_map(|line| line.split_once("  ")).find_map(|(_, file)| {
        let version = file.strip_prefix("namesieve-")?.strip_suffix(&end)?;
        release_number(version).map(|_| version.to_owned())
    })
}

/// The checksum of a file in the format of `sha256sum`.
fn signed_hash(sums: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(sums).ok()?;
    let line = text.lines().filter_map(|line| line.split_once("  ")).find(|(_, file)| *file == name);
    line.map(|(hash, _)| hash.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_the_exact_name() {
        let sums = b"aa  namesieve-0.1.5-x\nbb  namesieve-0.1.50-x\n";
        assert_eq!(signed_hash(sums, "namesieve-0.1.50-x").unwrap(), "bb");
        assert_eq!(signed_hash(sums, "namesieve-0.1.51-x"), None);
        assert_eq!(signed_hash(sums, "0.1.5-x"), None);
    }

    #[test]
    fn finds_the_version_for_the_computer() {
        let sums = b"aa  namesieve-0.1.7-x-linux-gnu\nbb  namesieve-0.1.8-y-linux-gnu\ncc  namesieve-0.1.9.service\n";
        assert_eq!(version_for(sums, "y").unwrap(), "0.1.8");
        assert_eq!(version_for(sums, "z"), None);
        assert_eq!(version_for(b"aa  namesieve-../../x-y-linux-gnu\n", "y"), None);
    }

    #[test]
    fn a_damaged_state_has_no_good_run() {
        assert_eq!(State::load(Path::new("/does/not/exist")).checked, 0);
    }
}
