//! The `serve` command.

use crate::handler::{Current, Handler, Keys, LanServer, Servers};
use crate::lights::{self, Switches};
use crate::listen;
use crate::log;
use crate::metrics;
use crate::upstream::Upstreams;
use hickory_resolver::proto::dnssec::TrustAnchors;
use namesieve_core::config::{Config, Upstream};
use namesieve_core::engine::Engine;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::{JoinHandle, JoinSet};

/// Serve DNS until SIGTERM or SIGINT.
pub fn run(path: &Path) -> Result<String, String> {
    let config = load(path)?;
    log::start();
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("error: cannot start: {e}"))?;
    let switches = Arc::new(Switches::load(&config, path));
    // Before the lists: a reload during the start must not stop the process.
    let hangup = {
        let _context = runtime.enter();
        signal(SignalKind::hangup()).map_err(|e| format!("error: cannot wait for signals: {e}"))?
    };
    // Before the listeners, so that no query gets an answer from an empty new list.
    let handler = {
        let _context = runtime.enter();
        Arc::new(RwLock::new(Arc::new(handler(Arc::clone(&config), path, Arc::clone(&switches))?)))
    };
    let served = runtime.block_on(async {
        // Before the first `listening` line: a stop after it must not kill the process.
        let signals = Signals::new(hangup).map_err(|e| format!("error: cannot wait for signals: {e}"))?;
        // Separate places, so that clients of one kind cannot use those of the other.
        let places = || listen::Connections::new(config.tcp_connections());
        let (tcp_places, tls_places) = (places(), places());
        if let Some(address) = config.metrics_listen() {
            let listener = tokio::net::TcpListener::bind(address)
                .await
                .map_err(|e| format!("error: cannot listen on {address} for metrics: {e}"))?;
            let bound = listener.local_addr().map_err(|e| format!("error: {e}"))?;
            log::write(format!("metrics on http://{bound}/metrics"));
            tokio::spawn(metrics::serve(listener, Arc::clone(&handler), path.to_path_buf()));
        }
        let mut listeners = JoinSet::new();
        // Written when all is ready, so that a client or command after a `listening` line gets an answer.
        let mut ready = Vec::new();
        for &address in config.tls().iter().flat_map(|tls| &tls.listen) {
            let bound = listen::start_tls(&mut listeners, &handler, address, &tls_places)
                .map_err(|e| format!("error: cannot listen on {address} for TLS: {e}"))?;
            ready.push(format!("listening for TLS on {bound}"));
        }
        for &address in config.listen() {
            let bound = listen::start(&mut listeners, &handler, address, &tcp_places)
                .map_err(|e| format!("error: cannot listen on {address}: {e}"))?;
            ready.push(format!("listening on {bound}"));
        }
        // After the binds, so that a second server that cannot start does not take the socket of the first.
        // DNS is more important than the command, so an error here does not stop the server.
        match lights::listen(&config, path) {
            Ok(listener) => {
                tokio::spawn(lights::serve(listener, Arc::clone(&handler), Arc::clone(&switches)));
            }
            Err(error) => log::write(format!("warning: the lights-out command does not work: {error}")),
        }
        if let Some(peer) = config.peer().cloned() {
            let address = peer.listen;
            match crate::peer::start(peer, path, Arc::clone(&handler), Arc::clone(&switches)).await {
                Ok(()) => log::write(format!("sync with the peer on {address}")),
                Err(error) => {
                    metrics::peer_up(false);
                    log::write(format!("warning: the sync does not work: {error}"));
                }
            }
        }
        ready.into_iter().for_each(log::write);
        run_until_stop(listeners, wait_for_stop(signals, path, &config, &handler, &switches)).await?;
        Ok(String::new())
    });
    // Do not wait for a reload that still downloads.
    runtime.shutdown_background();
    served
}

/// A config that `serve` can use.
fn load(path: &Path) -> Result<Arc<Config>, String> {
    let config = crate::load_config(path)?;
    if config.listen().is_empty() {
        return Err("error: serve needs at least one address in dns.listen".into());
    }
    if config.upstreams().is_empty() {
        return Err("error: serve needs at least one server in dns.upstreams".into());
    }
    crate::files::protect(&config, path);
    crate::files::check_secrets(&config, path);
    Ok(Arc::new(config))
}

/// Build all that answers queries for a config. This can wait for the first downloads.
fn handler(config: Arc<Config>, path: &Path, switches: Arc<Switches>) -> Result<Handler, String> {
    let engine = Engine::new(Arc::clone(&config), crate::lists::load(&config, path)?);
    let engine = Arc::new(RwLock::new(Arc::new(engine)));
    let upstreams = Upstreams::new(
        config.upstreams(),
        trust_anchors(&config, path)?,
        config.negative_trust_anchors(),
        config.query_log(),
    )?;
    let lan = config
        .forwards()
        .iter()
        .map(|f| lan_server(f.server, config.query_log()))
        .collect::<Result<_, _>>()?;
    let downloads = crate::download::start(Arc::clone(&config), path.to_path_buf(), Arc::clone(&engine));
    let tls = crate::tls::load(&config, path)?;
    let zone = crate::zone::load(&config, path)?.map(Arc::new);
    let leases = crate::leases::Watch::start(&config, path);
    Ok(Handler::new(
        config,
        engine,
        Servers { upstreams, lan },
        leases,
        downloads,
        switches,
        Keys { tls, zone },
    ))
}

/// The DHCP server of a forward. No DNSSEC: the zones of the LAN are not signed.
/// No random case: a small server can change the case and have no TCP.
fn lan_server(address: std::net::SocketAddr, log_names: bool) -> Result<LanServer, String> {
    Upstreams::new(&[Upstream { address, tls: false }], None, &[], log_names)
        .map(|server| LanServer::new(server.without_random_case(), address))
}

/// Read the config again. After an error, the old config stays.
async fn reload(path: PathBuf, first: Arc<Config>, current: Arc<Current>, switches: Arc<Switches>) {
    // The old handler answers during this time.
    let built = tokio::task::spawn_blocking(move || {
        let config = load(&path)?;
        Ok((handler(Arc::clone(&config), &path, switches)?, config))
    });
    match built.await.unwrap_or_else(|e| Err(format!("error: {e}"))) {
        Ok((new, config)) => {
            let tls_listen = |c: &Config| c.tls().map(|tls| tls.listen.clone());
            if config.listen() != first.listen()
                || tls_listen(&config) != tls_listen(&first)
                || config.tcp_connections() != first.tcp_connections()
                || config.tcp_idle() != first.tcp_idle()
                || config.metrics_listen() != first.metrics_listen()
                || config.peer() != first.peer()
            {
                log::write(
                    "warning: a change of a listen address, dns.tcp_connections, dns.tcp_idle_seconds or [peer] needs a restart"
                        .into(),
                );
            }
            *current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
            metrics::reload(true);
            log::write("config reloaded".into());
        }
        Err(error) => {
            metrics::reload(false);
            log::write(format!("warning: reload failed, the old config stays\n{error}"));
        }
    }
}

/// Wait for the stop. A listener that ends is a failure, so that the supervisor restarts.
async fn run_until_stop(
    mut listeners: JoinSet<io::Result<()>>,
    stop: impl Future<Output = io::Result<()>>,
) -> Result<(), String> {
    tokio::select! {
        stopped = stop => stopped.map_err(|e| format!("error: cannot wait for signals: {e}")),
        ended = listeners.join_next() => Err(match ended {
            Some(Ok(Err(e))) => format!("error: a listener stopped: {e}"),
            _ => "error: a listener stopped".into(),
        }),
    }
}

/// The trusted keys, or `None` if DNSSEC is off.
fn trust_anchors(config: &Config, config_path: &Path) -> Result<Option<TrustAnchors>, String> {
    if !config.dnssec() {
        return Ok(None);
    }
    let Some(file) = config.trust_anchor() else {
        return Ok(Some(TrustAnchors::default()));
    };
    let full = config_path.parent().unwrap_or(Path::new("")).join(file);
    let error = |e| format!("error: cannot read trust anchor {}: {e}", full.display());
    TrustAnchors::from_file(&full).map(Some).map_err(error)
}

/// The signals that `serve` acts on.
struct Signals {
    terminate: Signal,
    interrupt: Signal,
    // Without a handler, SIGHUP stops the daemon.
    hangup: Signal,
}

impl Signals {
    fn new(hangup: Signal) -> io::Result<Signals> {
        Ok(Signals {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            hangup,
        })
    }
}

async fn wait_for_stop(
    signals: Signals,
    path: &Path,
    first: &Arc<Config>,
    current: &Arc<Current>,
    switches: &Arc<Switches>,
) -> io::Result<()> {
    let Signals { mut terminate, mut interrupt, mut hangup } = signals;
    let start_reload = || {
        tokio::spawn(reload(path.to_path_buf(), Arc::clone(first), Arc::clone(current), Arc::clone(switches)))
    };
    // The reload is a task, so that a stop does not wait for its downloads.
    let mut running: Option<JoinHandle<()>> = None;
    let mut again = false;
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = hangup.recv() => match running {
                // The file can be newer than the one that the reload read.
                Some(_) => again = true,
                None => running = Some(start_reload()),
            },
            _ = async { running.as_mut()?.await.ok() }, if running.is_some() => {
                running = std::mem::take(&mut again).then(&start_reload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_listener_that_stops_ends_the_server() {
        let mut listeners = JoinSet::new();
        listeners.spawn(async { Err(io::Error::other("socket closed")) });
        let result = run_until_stop(listeners, std::future::pending()).await;
        assert_eq!(result.unwrap_err(), "error: a listener stopped: socket closed");
    }
}
