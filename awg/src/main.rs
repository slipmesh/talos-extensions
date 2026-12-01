use awg::{gc, metrics};
use common::daemon::{AWG_CONFIG_PATH, AwgDaemonConfig, MetricsConfig};
use sliplib_awg::genl::AwgClient;
use sliplib_awg::handshake;
use sliplib_awg::interface;
use sliplib_config::awg as config;
use sliplib_net::route::RtClient;

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Inside the 10 s Talos waits after SIGTERM before it sends SIGKILL.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    sliplib_runtime::init_tracing();
    tracing::info!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
    // Nothing to wind down: the interfaces and peers stay as they are, so a restart does not take
    // the mesh down.
    sliplib_runtime::serve("awg", SHUTDOWN_TIMEOUT, async |shutdown| {
        tokio::select! {
            result = run() => result,
            () = shutdown.requested() => {
                tracing::info!("SIGTERM received, exiting with the mesh left up");
                Ok(())
            }
        }
    })
    .await
}

async fn run() -> Result<()> {
    let daemon = AwgDaemonConfig::read(Path::new(AWG_CONFIG_PATH))
        .context("failed to read the config file")?;
    daemon.validate().context("config validation failed")?;
    let cfg = Arc::new(daemon.mesh);

    tracing::info!(interfaces = cfg.interfaces.len(), "starting awg");

    let rt = RtClient::connect().context("failed to open rtnetlink socket")?;
    let mut awg = AwgClient::connect().context("failed to open genetlink socket")?;

    // GC first: an interface that is gone from the config may hold the port of the one replacing
    // it, which then fails to bind.
    let desired_names: HashSet<&str> = cfg.interfaces.iter().map(|i| i.name.as_str()).collect();
    gc::gc(&rt, cfg.interface_prefix.as_str(), &desired_names)
        .await
        .context("GC pass failed")?;

    let mut failed = Vec::new();
    for iface in &cfg.interfaces {
        if let Err(e) = interface::ensure_interface(&rt, &mut awg, iface)
            .await
            .map_err(anyhow::Error::from)
        {
            tracing::error!(
                iface = iface.name,
                error = %format_args!("{e:#}"),
                "failed to converge interface"
            );
            failed.push(iface.name.clone());
        }
    }

    if !failed.is_empty() {
        anyhow::bail!(
            "failed to converge {} of {} interfaces: {}",
            failed.len(),
            cfg.interfaces.len(),
            failed.join(", ")
        );
    }

    log_handshake_summary(&mut awg, &cfg).await;
    spawn_metrics(daemon.metrics.as_ref(), &cfg);

    // A config change restarts the service, so there is nothing more to converge until SIGTERM.
    tracing::info!("startup converged");
    std::future::pending().await
}

/// Starts the metrics endpoint, if this node is configured for one. A task of its own with its own
/// lifecycle: it gets its own `AwgClient` inside `metrics::run` rather than sharing the routing
/// loop's, so a diagnostic side channel can never wedge or slow the loop it exists to observe.
///
/// A failure here is logged and dropped rather than returned: the mesh must survive a listener that
/// could not bind; the scrape failing is itself the signal, which is the whole reason this serves
/// rather than writing a file.
fn spawn_metrics(metrics: Option<&MetricsConfig>, cfg: &Arc<config::AwgConfig>) {
    let Some(metrics) = metrics else {
        tracing::info!("no metrics section in the config - not listening");
        return;
    };
    let listen = metrics.listen;
    let cfg = Arc::clone(cfg);
    tokio::spawn(async move {
        if let Err(e) = metrics::run(listen, cfg).await {
            tracing::error!(error = %e, "metrics endpoint stopped - the mesh stays up");
        }
    });
}

/// One-time diagnostic dump of every peer's handshake state right after convergence. Best-effort: a
/// failed dump on one interface is logged and skipped, never fatal.
async fn log_handshake_summary(awg: &mut AwgClient, cfg: &config::AwgConfig) {
    for iface in &cfg.interfaces {
        match handshake::dump_peers(awg, &iface.name).await {
            Ok(peers) => {
                for peer in &iface.peers {
                    let last_handshake =
                        peers.get(&peer.public_key).map_or(0, |p| p.last_handshake);
                    tracing::info!(
                        iface = iface.name,
                        public_key = peer.public_key,
                        last_handshake_unix = last_handshake,
                        "peer handshake status at startup"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(iface = iface.name, error = %e, "failed to read handshake summary");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_metrics_endpoint_is_served_at_its_listen_address() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = free.local_addr().unwrap();
        drop(free);
        let cfg = Arc::new(config::AwgConfig {
            interface_prefix: "mesh-".to_owned().try_into().unwrap(),
            interfaces: vec![],
        });
        spawn_metrics(Some(&MetricsConfig { listen }), &cfg);
        for _ in 0..200 {
            if let Ok(mut stream) = tokio::net::TcpStream::connect(listen).await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                stream
                    .write_all(
                        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("nothing listens at {listen}");
    }
}
