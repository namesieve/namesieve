//! Load the list files of a config.

use crate::files;
use crate::log;
use namesieve_core::config::{Config, ListSource};
use namesieve_core::index::{IndexBuilder, ListId, ListIndex, TooLarge, weight};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::ErrorKind;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Largest list, in bytes. The largest current lists are some tens of megabytes.
pub const MAX_SIZE: u64 = 64 << 20;

/// Read a list. `None` if it is larger than `MAX_SIZE`.
pub fn read(file: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    let size = File::open(file)?.take(MAX_SIZE + 1).read_to_end(&mut data)?;
    Ok((size as u64 <= MAX_SIZE).then_some(data))
}

/// Build the index from the list files and from the copies of the downloaded lists.
///
/// A list that is too large is not used. It must not stop the server at each start.
pub fn load(config: &Config, config_path: &Path) -> Result<ListIndex, String> {
    let mut order: Vec<usize> = (0..config.lists().len()).collect();
    let mut loaded = add_lists(config, config_path, &order)?;
    if loaded.full {
        // Free the memory of the first try.
        drop(loaded);
        // The largest lists come last, so that they cannot push out the others.
        order.sort_by_cached_key(|&number| {
            let list = &config.lists()[number];
            let data = read(&file(config, config_path, &list.source));
            data.ok().flatten().map(|data| weight(&data, list.action))
        });
        loaded = add_lists(config, config_path, &order)?;
    }
    for warning in loaded.warnings {
        log::write(format!("warning: {warning}"));
    }
    crate::metrics::lists_loaded(loaded.entries);
    crate::peer::lists_loaded(loaded.hashes);
    Ok(loaded.builder.build())
}

/// The lists that are in the index, and the text for the others.
#[derive(Default)]
struct Loaded {
    builder: IndexBuilder,
    entries: BTreeMap<String, usize>,
    /// For the peer, if there is one.
    hashes: BTreeMap<String, String>,
    warnings: Vec<String>,
    /// A list did not fit together with the lists before it.
    full: bool,
}

/// Add the lists with the given numbers, in this order.
fn add_lists(config: &Config, config_path: &Path, order: &[usize]) -> Result<Loaded, String> {
    let mut loaded = Loaded::default();
    for &number in order {
        let list = &config.lists()[number];
        let (full, name) = (file(config, config_path, &list.source), list.name.clone());
        let data = match read(&full) {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::NotFound && matches!(list.source, ListSource::Url(_)) => {
                loaded.warnings.push(format!("list not loaded: {name} (no copy yet)"));
                continue;
            }
            Err(e) => return Err(format!("error: cannot read {}: {e}", full.display())),
        };
        if let (Some(_), Some(data)) = (config.peer(), &data) {
            loaded.hashes.insert(name.clone(), crate::peer::hash(data));
        }
        // The config permits at most 65536 lists.
        let id = ListId(number as u16);
        let added = data.ok_or(TooLarge::List);
        let stats = match added.and_then(|data| loaded.builder.add_list(id, &data, list.action)) {
            Ok(stats) => stats,
            Err(error) => {
                loaded.full |= error == TooLarge::All;
                loaded.warnings.push(format!("list not loaded: {name} ({error})"));
                loaded.entries.insert(name, 0);
                continue;
            }
        };
        if stats.web_page {
            loaded.warnings.push(format!("no usable entries: {name} (it is a web page)"));
        } else if stats.exact + stats.subtree == 0 {
            loaded.warnings.push(format!("no usable entries: {name}"));
        }
        loaded.entries.insert(name, stats.exact + stats.subtree);
    }
    Ok(loaded)
}

/// The file of a list.
fn file(config: &Config, config_path: &Path, source: &ListSource) -> PathBuf {
    match source {
        ListSource::Path(path) => base(config_path).join(path),
        ListSource::Url(url) => copy_path(config, config_path, url),
    }
}

/// The file that keeps the last good copy of a downloaded list.
pub fn copy_path(config: &Config, config_path: &Path, url: &str) -> PathBuf {
    // FNV-1a. The name of a copy must not change with a new compiler.
    let hash = url.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    base(config_path).join(&config.downloads().directory).join(format!("{hash:016x}.list"))
}

/// Relative paths of a config start at its directory.
fn base(config_path: &Path) -> &Path {
    config_path.parent().unwrap_or(Path::new(""))
}

/// Replace the copy in one step, so that a stop cannot leave half a list.
pub fn save(copy: &Path, data: &[u8]) -> Result<(), String> {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    // After a reload, two threads can write one copy. Each needs its own file.
    let new = copy.with_extension(format!("new{}", WRITES.fetch_add(1, Ordering::Relaxed)));
    let write = || {
        if let Some(directory) = copy.parent() {
            files::create_directory(directory)?;
        }
        let mut file = files::create(&new)?;
        file.write_all(data)?;
        // A power loss after the rename must not leave an empty copy.
        file.sync_all()?;
        std::fs::rename(&new, copy)
    };
    write().map_err(|e| format!("cannot save the copy ({e})"))
}
