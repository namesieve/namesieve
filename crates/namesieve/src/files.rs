//! The modes of the files that `serve` writes, and of the secrets that it reads.

use crate::log;
use namesieve_core::config::{Config, Source};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The files with devices of the home and with switches, without the extension.
const NAMES: [&str; 4] = ["pihole-leases", "pihole-dhcp", "pihole-dns", "lights-out"];

/// Make a directory that only the user of `serve` can open. An existing one does not change.
pub fn create_directory(directory: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(directory)
}

/// Make a file that only the user of `serve` can read.
pub fn create(file: &Path) -> io::Result<File> {
    // A file that a stop left can have a different mode.
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(file)
}

/// Correct the modes of the files that an older version wrote.
pub fn protect(config: &Config, config_path: &Path) {
    let directory = base(config_path).join(&config.downloads().directory);
    // Without a directory, there are no files.
    let Ok(entries) = std::fs::read_dir(directory) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        // The directory can also have files of the user.
        let ours = path.file_name().and_then(|name| name.to_str()).is_some_and(is_ours);
        let Ok(metadata) = entry.metadata() else { continue };
        if ours
            && metadata.is_file()
            && metadata.permissions().mode() & 0o077 != 0
            && let Err(error) = std::fs::set_permissions(&path, Permissions::from_mode(0o600))
        {
            log::write(format!("warning: cannot change the mode of {}: {error}", path.display()));
        }
    }
}

/// If a file name is one that `serve` uses. The copy of a list has 16 hex digits.
///
/// A stop during a write leaves a file that ends with `.new` and a number.
fn is_ours(name: &str) -> bool {
    let Some((stem, extension)) = name.split_once('.') else { return false };
    let is_list = stem.len() == 16 && stem.bytes().all(|b| b.is_ascii_hexdigit());
    let kind = if is_list { "list" } else { "json" };
    let number = extension.strip_prefix("new").unwrap_or("not a number");
    (is_list || NAMES.contains(&stem)) && (extension == kind || number.parse::<u64>().is_ok())
}

/// Write a warning for each secret that all local users can read.
///
/// This is not an error, because a secret mount can have fixed modes.
pub fn check_secrets(config: &Config, config_path: &Path) {
    let password = config.leases().and_then(|leases| leases.password_file.as_deref());
    let token = config.update().and_then(|update| match &update.source {
        Source::GitHub(file) => Some(file.as_path()),
        Source::Directory(_) => None,
    });
    let secrets = [
        ("dns.zone_key", config.zone_key()),
        ("dns.tls_key", config.tls().map(|tls| tls.key.as_path())),
        ("leases.password_file", password),
        ("update.token_file", token),
        ("peer.key", config.peer().map(|peer| peer.key.as_path())),
    ];
    for (key, file) in secrets {
        let Some(file) = file else { continue };
        let mode = std::fs::metadata(base(config_path).join(file)).map(|m| m.permissions().mode());
        if mode.is_ok_and(|mode| mode & 0o004 != 0) {
            log::write(format!("warning: {key}: each local user can read {}", file.display()));
        }
    }
}

/// Relative paths of a config start at its directory.
fn base(config_path: &Path) -> &Path {
    config_path.parent().unwrap_or(Path::new(""))
}

#[cfg(test)]
mod tests {
    use super::is_ours;

    #[test]
    fn only_the_files_of_serve_change() {
        for name in [
            "pihole-leases.json",
            "pihole-dhcp.new0",
            "pihole-dns.json",
            "lights-out.json",
            "0123456789abcdef.list",
        ] {
            assert!(is_ours(name), "{name}");
        }
        for name in ["config.json", "pihole-leases.bak", "0123456789abcdef.txt", "0123456789abcde.list", "x"]
        {
            assert!(!is_ours(name), "{name}");
        }
    }
}
