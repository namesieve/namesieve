//! The `check` command.

use std::path::Path;

/// Validate the config and return the counts.
pub fn run(path: &Path) -> Result<String, String> {
    let config = crate::load_config(path)?;
    crate::tls::load(&config, path)?;
    crate::zone::load(&config, path)?;
    if let Some(peer) = config.peer() {
        crate::tls::peer(peer, path)?;
    }
    crate::files::check_secrets(&config, path);
    Ok(format!(
        "config is valid: {} groups, {} clients, {} lists, {} rules\n",
        config.group_count(),
        config.clients().count(),
        config.lists().len(),
        config.rules().len(),
    ))
}
