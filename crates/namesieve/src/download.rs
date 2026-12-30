//! Download the lists that have a URL, and replace the index.

use crate::handler::SharedEngine;
use crate::lists;
use crate::log;
use crate::metrics;
use namesieve_core::config::{Config, ListSource};
use namesieve_core::engine::Engine;
use namesieve_core::index::measure;
use namesieve_core::list::{ListAction, ParseStats};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use ureq::Agent;

/// Longest time for one list.
const TIMEOUT: Duration = Duration::from_secs(120);
/// Time to the next try after a failure, if the interval is longer.
const RETRY: Duration = Duration::from_secs(300);
/// First time to the next try if a list has no copy. It doubles up to `RETRY`.
const FIRST_RETRY: Duration = Duration::from_secs(10);
/// A much smaller or much larger list does not replace a copy that is newer than this.
const KEEP_COPY: Duration = Duration::from_secs(7 * 86400);
/// A copy with fewer entries can shrink by any amount.
const SMALL_COPY: usize = 100;
/// A list with this number of entries or fewer can grow by any factor.
const SMALL_LIST: usize = 100_000;
/// Above this factor, a list is much larger than its copy.
const GROWTH: usize = 4;

/// Download now and then at each interval, until the sender of the result is dropped.
///
/// If a list has no copy, return after the first download or after `start_wait`.
/// Without this, a new host blocks nothing when it starts to answer.
#[must_use]
pub fn start(config: Arc<Config>, config_path: PathBuf, engine: SharedEngine) -> Option<Sender<()>> {
    if !config.lists().iter().any(|list| matches!(list.source, ListSource::Url(_))) {
        return None;
    }
    let (stop, stopped) = mpsc::channel();
    let wait = missing_copy(&config, &config_path).then(|| config.downloads().start_wait);
    let (done, first_pass) = mpsc::channel();
    // A thread, not a task: a download that waits must not delay the stop.
    std::thread::spawn(move || {
        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .tls_config(crate::tls::list_http().build())
            .build()
            .into();
        let mut early = FIRST_RETRY;
        loop {
            // A reload drops the sender. Then this pass has no user.
            let dropped = || stopped.try_recv() == Err(TryRecvError::Disconnected);
            // A panic must not stop the later passes.
            let pass = || fetch_all(&agent, &config, &config_path, &dropped);
            let (saved, failed) = guarded(pass).unwrap_or((0, 1));
            if dropped() {
                return;
            }
            if saved > 0 && guarded(|| replace(&config, &config_path, &engine)).is_none() {
                log::write("warning: the new lists are not in use".into());
            }
            // Only the first pass has a receiver.
            let _ = done.send(());
            let retry = if failed > 0 && missing_copy(&config, &config_path) {
                let retry = early;
                early = (early * 2).min(RETRY);
                retry
            } else {
                RETRY
            };
            let interval = config.downloads().interval;
            let pause = if failed > 0 { interval.min(retry) } else { interval };
            if stopped.recv_timeout(pause) != Err(RecvTimeoutError::Timeout) {
                return;
            }
        }
    });
    if let Some(wait) = wait {
        // After the wait, the download continues and the server starts.
        let _ = first_pass.recv_timeout(wait);
    }
    Some(stop)
}

/// If a list with a URL has no copy, and thus blocks nothing.
fn missing_copy(config: &Config, config_path: &Path) -> bool {
    config.lists().iter().any(|list| match &list.source {
        ListSource::Url(url) => !lists::copy_path(config, config_path, url).exists(),
        _ => false,
    })
}

/// Why a download does not replace the copy.
enum Refused {
    /// A later try can succeed.
    Failed(String),
    /// The size of the list is not usual. An early try gives the same result, and costs the server.
    Size(String),
}

/// Download each list. Return how many copies are new and how many downloads failed.
fn fetch_all(
    agent: &Agent,
    config: &Config,
    config_path: &Path,
    dropped: &dyn Fn() -> bool,
) -> (usize, usize) {
    let (mut saved, mut failed) = (0, 0);
    for list in config.lists() {
        let ListSource::Url(url) = &list.source else { continue };
        if dropped() {
            break;
        }
        let copy = lists::copy_path(config, config_path, url);
        let data = fetch(agent, url, list.action, &copy);
        match data.and_then(|data| lists::save(&copy, &data).map_err(Refused::Failed)) {
            Ok(()) => {
                metrics::downloaded(&list.name, true);
                saved += 1;
            }
            Err(refused) => {
                metrics::downloaded(&list.name, false);
                let (error, retry) = match refused {
                    Refused::Failed(error) => (error, 1),
                    Refused::Size(error) => (error, 0),
                };
                log::write(format!("warning: {error}: {}", list.name));
                failed += retry;
            }
        }
    }
    (saved, failed)
}

/// The data of a list that has usable entries. Other data does not replace a good copy.
fn fetch(agent: &Agent, url: &str, action: ListAction, copy: &Path) -> Result<Vec<u8>, Refused> {
    let failed = |e: ureq::Error| Refused::Failed(format!("download failed ({})", public_text(&e)));
    // A redirect must not take a list off TLS.
    let request = agent.get(url).config().https_only(is_https(url)).build();
    let mut response = request.call().map_err(failed)?;
    let data = response.body_mut().with_config().limit(lists::MAX_SIZE).read_to_vec();
    let data = data.map_err(|e| match e {
        ureq::Error::BodyExceedsLimit(_) => Refused::Size("the list is too large".into()),
        e => failed(e),
    })?;
    let new = entries(measure(&data, action).map_err(|e| Refused::Size(e.to_string()))?);
    if new == 0 {
        return Err(Refused::Failed("download has no usable entries".into()));
    }
    // A cut reply looks the same as a list that shrinks. Time tells them apart.
    if let Some(old) = recent_entries(copy, action)
        && (old >= SMALL_COPY && new < old / 2 || new > SMALL_LIST && new / GROWTH > old)
    {
        return Err(Refused::Size(format!("download has {new} entries, the copy has {old}")));
    }
    Ok(data)
}

/// The text of an error, without a URL. The URL of a list or of a redirect can have a password.
pub fn public_text(error: &ureq::Error) -> String {
    match error {
        ureq::Error::BadUri(_) => "a URL is not valid".into(),
        ureq::Error::RequireHttpsOnly(_) => "a redirect goes from https to http".into(),
        // This text has the location of the redirect. The scenario with a bad redirect checks it.
        ureq::Error::Protocol(error) if error.to_string().starts_with("location header") => {
            "the location of a redirect is not valid".into()
        }
        error => error.to_string(),
    }
}

fn is_https(url: &str) -> bool {
    url.get(..8).is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

fn entries(stats: ParseStats) -> usize {
    stats.exact + stats.subtree
}

/// The entries of a copy that is newer than `KEEP_COPY`. `None` if the copy is too large to use.
fn recent_entries(copy: &Path, action: ListAction) -> Option<usize> {
    let age = std::fs::metadata(copy).and_then(|m| m.modified()).ok()?.elapsed();
    // A time in the future means that the clock is wrong. Do not keep the copy for that.
    if age.map_or(true, |age| age > KEEP_COPY) {
        return None;
    }
    let data = lists::read(copy).ok()??;
    measure(&data, action).ok().map(entries)
}

/// Run one step. `None` if it panics: the panic hook writes the cause.
fn guarded<T>(step: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(step)).ok()
}

/// Build the new index, then use it. Queries continue during the build.
fn replace(config: &Arc<Config>, config_path: &Path, engine: &SharedEngine) {
    match lists::load(config, config_path) {
        Ok(index) => {
            let new = Arc::new(Engine::new(Arc::clone(config), index));
            let mut current = engine.write().unwrap_or_else(PoisonError::into_inner);
            let old = std::mem::replace(&mut *current, new);
            // To free the old index takes time. Queries must not wait for that.
            drop(current);
            drop(old);
            log::write("lists updated".into());
        }
        Err(error) => log::write(error),
    }
}

#[cfg(test)]
mod tests {
    use super::{guarded, is_https, public_text};

    #[test]
    fn only_an_https_url_must_stay_https() {
        assert!(is_https("https://lists.example/a") && is_https("HTTPS://lists.example/a"));
        assert!(!is_https("http://lists.example/a") && !is_https("https"));
    }

    #[test]
    fn an_error_text_has_no_url() {
        for error in [ureq::Error::BadUri("/a?token7".into()), ureq::Error::RequireHttpsOnly("token7".into())]
        {
            assert!(!public_text(&error).contains("token7"));
        }
        assert_eq!(public_text(&ureq::Error::StatusCode(500)), "http status: 500");
    }

    #[test]
    fn a_panic_does_not_end_the_caller() {
        assert_eq!(guarded(|| 1), Some(1));
        assert_eq!(guarded(|| -> u8 { panic!("test") }), None);
    }
}
