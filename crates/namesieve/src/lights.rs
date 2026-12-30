//! Lights out: the switch of each group, and the command that changes it at run time.

use crate::files;
use crate::handler::Current;
use crate::lists;
use crate::log;
use namesieve_core::config::{Config, GroupSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Notify;

/// Longest time for one command.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Longest command line, in bytes.
const MAX_LINE: u64 = 1024;

/// Longest reply, in bytes.
const MAX_REPLY: u64 = 1 << 20;

/// How far a version can be after our clock, in milliseconds: one year. A larger one is damage.
///
/// The limit is the same for the two sides. Thus a version that one side keeps also reaches the other.
const MAX_AHEAD: u64 = 366 * 24 * 60 * 60 * 1000;

/// Now, in milliseconds.
fn clock() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    u64::try_from(now).unwrap_or(0)
}

/// The switch of one group.
///
/// The order of the fields decides between two instances: the larger version wins, and with equal
/// versions `on` wins, because it is the stricter one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Switch {
    /// The time of the change in milliseconds, or one more than the last version, if this is larger.
    /// Thus a clock that goes back does not make a change old.
    version: u64,
    on: bool,
}

/// A switch in the file. Before the sync, a file had only the state.
#[derive(Deserialize)]
#[serde(untagged)]
enum Saved {
    Old(bool),
    New(Switch),
}

impl From<Saved> for Switch {
    fn from(saved: Saved) -> Switch {
        match saved {
            Saved::Old(on) => Switch { version: 0, on },
            Saved::New(switch) => switch,
        }
    }
}

/// The switches that the command set. They have priority over the config.
pub struct Switches {
    file: PathBuf,
    set: RwLock<BTreeMap<String, Switch>>,
    /// Held while the switches change, so that a command and the peer do not lose a change.
    writing: Mutex<()>,
    command: Notify,
}

/// The state of a switch as text.
pub fn word(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// The directory for the files that `serve` writes.
fn state_directory(config: &Config, config_path: &Path) -> PathBuf {
    config_path.parent().unwrap_or(Path::new("")).join(&config.downloads().directory)
}

fn socket_path(config: &Config, config_path: &Path) -> PathBuf {
    state_directory(config, config_path).join("control.sock")
}

impl Switches {
    /// Read the saved switches. A missing file has none.
    ///
    /// A damaged file has none too, so that DNS stays up. Then the config decides.
    pub fn load(config: &Config, config_path: &Path) -> Switches {
        let file = state_directory(config, config_path).join("lights-out.json");
        let read = match std::fs::read(&file) {
            Ok(data) => serde_json::from_slice::<BTreeMap<String, Saved>>(&data)
                .map(|saved| saved.into_iter().map(|(group, saved)| (group, saved.into())).collect())
                .map_err(|e| e.to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e.to_string()),
        };
        let set = read.unwrap_or_else(|error| {
            log::write(format!("warning: ignore the saved switches in {}: {error}", file.display()));
            BTreeMap::new()
        });
        Switches { file, set: RwLock::new(set), writing: Mutex::default(), command: Notify::new() }
    }

    /// If one of the groups is in lights out. The strictest group decides.
    pub fn is_on(&self, config: &Config, groups: &GroupSet) -> bool {
        let set = self.set.read().unwrap_or_else(PoisonError::into_inner);
        groups
            .iter()
            .any(|id| set.get(config.group_name(id)).map_or(config.lights_out(id), |switch| switch.on))
    }

    fn copy(&self) -> BTreeMap<String, Switch> {
        self.set.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// A copy in which a version that is too large is the time now. Without this, the peer would never take it.
    fn repaired(&self, now: u64) -> BTreeMap<String, Switch> {
        let mut set = self.copy();
        for switch in set.values_mut().filter(|switch| switch.version > now + MAX_AHEAD) {
            switch.version = now;
        }
        set
    }

    /// Change one group, save the change, and tell the peer task.
    fn change(&self, group: &str, on: bool) -> Result<(), String> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = clock();
        let mut new = self.repaired(now);
        let version = new.get(group).map_or(now, |last| now.max(last.version + 1));
        new.insert(group.to_owned(), Switch { version, on });
        self.replace(new)?;
        self.command.notify_one();
        Ok(())
    }

    /// Wait for a command that changed a switch. A change before the call also counts.
    pub async fn changed(&self) {
        self.command.notified().await;
    }

    /// The switches of the groups that the config has.
    pub fn known(&self, config: &Config) -> BTreeMap<String, Switch> {
        let mut set = self.copy();
        set.retain(|group, _| config.group_id(group).is_some());
        set
    }

    /// Take each switch of the peer that is newer, and save them. Return the groups that change.
    pub fn merge(
        &self,
        theirs: &BTreeMap<String, Switch>,
        config: &Config,
    ) -> Result<Vec<(String, bool)>, String> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.copy();
        let now = clock();
        let mut new = self.repaired(now);
        for (group, &switch) in theirs {
            let is_usable = config.group_id(group).is_some() && switch.version <= now + MAX_AHEAD;
            if is_usable && new.get(group).is_none_or(|ours| switch > *ours) {
                new.insert(group.clone(), switch);
            }
        }
        if new == old {
            return Ok(Vec::new());
        }
        self.replace(new.clone())?;
        let state = |set: &BTreeMap<String, Switch>, group: &str| set.get(group).map(|switch| switch.on);
        let changes = new.iter().filter(|(group, switch)| state(&old, group) != Some(switch.on));
        Ok(changes.map(|(group, switch)| (group.clone(), switch.on)).collect())
    }

    fn replace(&self, new: BTreeMap<String, Switch>) -> Result<(), String> {
        let data = serde_json::to_vec(&new).map_err(|e| e.to_string())?;
        // Queries do not wait for the storage.
        lists::save(&self.file, &data)?;
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = new;
        Ok(())
    }

    /// One line for each group.
    fn status(&self, config: &Config) -> String {
        let set = self.set.read().unwrap_or_else(PoisonError::into_inner);
        let line = |(id, name): (_, &str)| {
            let on = set.get(name).map_or(config.lights_out(id), |switch| switch.on);
            format!("{name}: {}\n", word(on))
        };
        config.groups().map(line).collect()
    }
}

/// Take commands on a Unix socket, which only the user of `serve` can open.
pub fn listen(config: &Config, config_path: &Path) -> io::Result<UnixListener> {
    let path = socket_path(config, config_path);
    files::create_directory(&state_directory(config, config_path))?;
    // A stop leaves the socket file.
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answer one command at a time.
pub async fn serve(listener: UnixListener, current: Arc<Current>, switches: Arc<Switches>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let answer = async {
            let mut line = String::new();
            let (read, mut write) = stream.split();
            BufReader::new(read.take(MAX_LINE)).read_line(&mut line).await?;
            let handler = Arc::clone(&current.read().unwrap_or_else(PoisonError::into_inner));
            let reply = run_line(line.trim(), handler.config(), &switches);
            write.write_all(reply.as_bytes()).await
        };
        // A client that does not send must not block the next one.
        let _ = tokio::time::timeout(TIMEOUT, answer).await;
    }
}

/// The reply to `status`, `peer`, `enable <group>` or `disable <group>`. An error starts with `error:`.
fn run_line(line: &str, config: &Config, switches: &Switches) -> String {
    let (action, group) = line.split_once(' ').unwrap_or((line, ""));
    let on = match action {
        "status" => return switches.status(config),
        "peer" => return crate::peer::status(),
        "enable" => true,
        "disable" => false,
        _ => return "error: unknown command\n".into(),
    };
    if !config.groups().any(|(_, name)| name == group) {
        return format!("error: unknown group {group:?}\n");
    }
    match switches.change(group, on) {
        Ok(()) => {
            let state = word(on);
            log::write(format!("lights out is {state} for {group}"));
            format!("lights out is {state} for {group}\n")
        }
        Err(error) => format!("error: {error}\n"),
    }
}

/// The `lights-out` command: send one line to the running server.
pub fn command(config_path: &Path, enable: Option<&str>, disable: Option<&str>) -> Result<String, String> {
    let config = crate::load_config(config_path)?;
    let line = match (enable, disable) {
        (Some(group), _) => format!("enable {group}\n"),
        (_, Some(group)) => format!("disable {group}\n"),
        _ => "status\n".into(),
    };
    ask(&config, config_path, &line)
}

/// Send one line to the running server and return its reply.
pub fn ask(config: &Config, config_path: &Path, line: &str) -> Result<String, String> {
    let path = socket_path(config, config_path);
    let send = || {
        let mut stream = UnixStream::connect(&path)?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        stream.write_all(line.as_bytes())?;
        // One limit for the full reply, and not for each part.
        let end = Instant::now() + TIMEOUT;
        let (mut reply, mut part) = (Vec::new(), [0; 4096]);
        while (reply.len() as u64) < MAX_REPLY {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stream.set_read_timeout(Some(left))?;
            match stream.read(&mut part)? {
                0 => break,
                length => reply.extend_from_slice(&part[..length]),
            }
        }
        String::from_utf8(reply).map_err(io::Error::other)
    };
    let reply = send().map_err(|e| format!("error: serve is not running ({}: {e})", path.display()))?;
    // The text goes to the terminal of root.
    let reply = reply.replace(|c: char| c.is_control() && c != '\n', "?");
    if reply.starts_with("error:") { Err(reply.trim_end().to_owned()) } else { Ok(reply) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn switches(directory: &Path) -> Switches {
        Switches {
            file: directory.join("lights-out.json"),
            set: RwLock::default(),
            writing: Mutex::default(),
            command: Notify::new(),
        }
    }

    #[test]
    fn two_sides_end_in_one_state() {
        let directory = std::env::temp_dir().join(format!("namesieve-lights-{}", std::process::id()));
        let config = Config::parse("[groups.default]\n[groups.kids]\n").unwrap();
        let (one, two) = (switches(&directory.join("1")), switches(&directory.join("2")));
        let set = |version, on| BTreeMap::from([("kids".to_owned(), Switch { version, on })]);

        // The larger version wins, in each order of the exchange.
        one.merge(&set(5, true), &config).unwrap();
        two.merge(&set(6, false), &config).unwrap();
        assert_eq!(two.merge(&one.known(&config), &config).unwrap(), []);
        assert_eq!(one.merge(&two.known(&config), &config).unwrap(), [("kids".to_owned(), false)]);
        assert_eq!(one.known(&config), two.known(&config));

        // With equal versions, `on` wins.
        one.merge(&set(6, true), &config).unwrap();
        assert_eq!(one.known(&config), set(6, true));
        one.merge(&set(6, false), &config).unwrap();
        assert_eq!(one.known(&config), set(6, true));

        // A change is newer than a version from a clock in the future, and it reaches a new peer.
        let future = clock() + MAX_AHEAD;
        one.merge(&set(future, true), &config).unwrap();
        one.change("kids", false).unwrap();
        assert_eq!(one.known(&config), set(future + 1, false));
        std::thread::sleep(Duration::from_millis(5));
        let three = switches(&directory.join("3"));
        three.merge(&one.known(&config), &config).unwrap();
        assert_eq!(three.known(&config), one.known(&config));

        // Damage and unknown groups have no effect.
        for version in [clock() + MAX_AHEAD + 60_000, 1 << 53, u64::MAX] {
            one.merge(&set(version, true), &config).unwrap();
        }
        one.merge(&BTreeMap::from([("x".to_owned(), Switch { version: 9, on: true })]), &config).unwrap();
        assert_eq!(one.known(&config), set(future + 1, false));

        // A saved version that is too large does not stay: this clock was wrong before.
        for saved in [1 << 53, u64::MAX] {
            *one.set.write().unwrap() = set(saved, true);
            *two.set.write().unwrap() = BTreeMap::new();
            one.merge(&two.known(&config), &config).unwrap();
            two.merge(&one.known(&config), &config).unwrap();
            assert!(two.known(&config)["kids"].on);
            assert_eq!(two.known(&config), one.known(&config));
            *one.set.write().unwrap() = set(saved, true);
            one.change("kids", false).unwrap();
            // The repair and the command can be in one millisecond.
            assert!(one.known(&config)["kids"].version <= clock() + 1);
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}
