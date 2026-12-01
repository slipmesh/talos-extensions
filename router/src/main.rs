use router::{bird, bird_conf, bird_process, exporter};

use anyhow::{Context, Result};
use common::daemon::{MetricsConfig, ROUTER_CONFIG_PATH, RouterDaemonConfig};
use sliplib_config::router as config;
use sliplib_net::route::RtClient;
use sliplib_runtime::Shutdown;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

/// Relative to this service's own entrypoint directory: the extension stages `bird` in
/// `/usr/local/lib/containers/router/` beside this binary, the same convention
/// `extension-services/awg.yaml`'s `container.entrypoint: ./awg` uses for itself.
const BIRD_BIN: &str = "./bird";

/// `/run` is writable regardless of `extension-services/router.yaml`'s `writeableRootfs: false`
/// (the same reason `bird::BIRD_CONTROL_SOCKET` already lives under `/run`) - `bird.conf` needs
/// to exist here before `bird` is even spawned (see `run()`), not just at reconcile time.
const BIRD_CONF_PATH: &str = "/run/bird/bird.conf";

/// How often `bird_health_watchdog` re-checks BIRD's live state - see `bird::protocols_healthy`'s
/// doc comment for what it's watching for.
const BIRD_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// Past `bird_process::STOP_TIMEOUT`, so that `bird` is stopped before the toplevel gives up, and
/// inside the 10 s Talos waits after SIGTERM before it sends SIGKILL.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(9);

#[tokio::main]
async fn main() -> Result<()> {
    // `bird` logs to its own stderr (`log stderr { ... };` in the rendered config), inherited by
    // this process's stdio, so both daemons' logs land in the same place.
    sliplib_runtime::init_tracing();
    tracing::info!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
    sliplib_runtime::serve("router", SHUTDOWN_TIMEOUT, run).await
}

async fn run(shutdown: Shutdown) -> Result<()> {
    let (cfg, metrics) = prepare().await?;

    let bird_child = Command::new(BIRD_BIN)
        .args(["-f", "-c", BIRD_CONF_PATH, "-s", bird::BIRD_CONTROL_SOCKET])
        .spawn()
        .with_context(|| format!("failed to spawn {BIRD_BIN}"))?;

    tokio::select! {
        ready = wait_for_control_socket() => ready?,
        () = shutdown.requested() => return bird_process::shut_down(bird_child).await,
    }

    tokio::spawn(bird_health_watchdog(cfg.ospf_interfaces));

    // After the control socket exists, since that is what the exporter reads - and after bird,
    // whose exit stays the only fatal one here.
    if let Some(cfg) = &metrics {
        tokio::spawn(exporter::supervise(
            bird::BIRD_CONTROL_SOCKET.to_string(),
            cfg.listen.to_string(),
        ));
    }

    // `router` treats "bird exited" as its own fatal condition, the same way `awg` treats any
    // exit from its handshake loop as fatal: `extension-services/router.yaml`'s `restart: always`
    // is what actually recovers from this, by restarting the whole container (both processes,
    // fresh) - there's no separate in-process supervision/restart-just-bird logic here on purpose.
    bird_process::supervise(bird_child, shutdown.requested()).await
}

/// Everything before `bird` is spawned: config, template, `router-lo`, and the `bird.conf` it
/// starts with. Nothing re-renders it: a config change restarts the whole container.
async fn prepare() -> Result<(config::RouterConfig, Option<MetricsConfig>)> {
    let daemon = RouterDaemonConfig::read(Path::new(ROUTER_CONFIG_PATH))
        .context("failed to read the config file")?;
    daemon.validate().context("config validation failed")?;
    let RouterDaemonConfig { mesh: cfg, metrics } = daemon;
    let values = common::template::Values::read(Path::new(ROUTER_CONFIG_PATH))
        .context("failed to read the template values of the config file")?;
    // Read before anything on the node is touched: without a template there is no bird.conf to
    // write, and nothing to fall back on - the template is the node's config, not this binary's.
    let template = common::template::load(bird_conf::TEMPLATE_PATH, bird_conf::compile).await?;

    tracing::info!(
        bgp_peers = cfg.bgp_peers.len(),
        ospf_interfaces = cfg.ospf_interfaces.len(),
        "starting router"
    );

    let rt = RtClient::connect().context("failed to open rtnetlink socket")?;
    let loopbacks = cfg.node.loopback_addresses;
    bird::ensure_loopback(&rt, loopbacks.ipv4.0.addr(), loopbacks.ipv6.0.addr())
        .await
        .with_context(|| format!("failed to converge {}", config::ROUTER_LOOPBACK))?;

    let conf = Path::new(BIRD_CONF_PATH);
    if let Some(parent) = conf.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let rendered = bird_conf::render_config(&template, &cfg, &values)?;
    sliplib_fs::write_if_changed(conf, &rendered)?;
    Ok((cfg, metrics))
}

/// Polls for `bird::BIRD_CONTROL_SOCKET` to appear after spawning `bird` - bounded (10s at
/// 100ms), rather than assuming it's instant: failing loudly here (causing this whole process to
/// exit, same as any other startup failure) is preferable to the background loops below silently
/// logging connection-refused warnings on every tick until bird eventually comes up.
async fn wait_for_control_socket() -> Result<()> {
    let path = Path::new(bird::BIRD_CONTROL_SOCKET);
    for _ in 0..100 {
        if tokio::fs::try_exists(path).await.unwrap_or(false) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!(
        "bird's control socket {} never appeared after spawning {BIRD_BIN}",
        path.display()
    )
}

/// Consecutive unhealthy detections (each `BIRD_HEALTH_CHECK_INTERVAL` apart) after which
/// `bird_health_watchdog` stops treating this as "still settling" and escalates to an `error`-level
/// log - a config typo (e.g. an `ospf_interfaces` entry naming an interface that will never exist)
/// produces exactly the same `Ok(false)` as a transient interface-notification race
/// `force_reconfigure`'s own doc comment describes, and this watchdog has no way to tell the two
/// apart from a single check. This many consecutive failures is well past what any real
/// notification race takes to settle, and worth surfacing loudly instead of an indefinite silent
/// `warn` every tick - other sessions/peers on this same `router` instance may still be healthy, so
/// this deliberately doesn't exit the process over one bad interface (that would tear down
/// everything, not just the unhealthy part).
const BIRD_HEALTH_ESCALATE_AFTER: u32 = 8;

/// Runs forever as its own background task - see `bird::protocols_healthy`'s and
/// `bird::force_reconfigure`'s doc comments for what this recovers from.
async fn bird_health_watchdog(ospf_interfaces: Vec<config::InterfacePattern>) -> ! {
    let exact_ifaces: Vec<String> = ospf_interfaces
        .iter()
        .filter_map(config::InterfacePattern::name)
        .map(str::to_owned)
        .collect();
    let mut tick = tokio::time::interval(BIRD_HEALTH_CHECK_INTERVAL);
    let mut consecutive_unhealthy: u32 = 0;
    loop {
        tick.tick().await;
        match bird::protocols_healthy(&exact_ifaces).await {
            Ok(true) => {
                consecutive_unhealthy = 0;
            }
            Ok(false) => {
                consecutive_unhealthy += 1;
                if consecutive_unhealthy >= BIRD_HEALTH_ESCALATE_AFTER {
                    tracing::error!(
                        ospf_interfaces = ?ospf_interfaces,
                        consecutive_unhealthy,
                        "BIRD still hasn't converged to the last-rendered OSPF interfaces/BGP \
                         peers after repeated re-nudges - likely a permanent misconfiguration \
                         (check ospf_interfaces/bgp_peers for a name that will never exist), not \
                         a transient race"
                    );
                } else {
                    tracing::warn!(
                        ospf_interfaces = ?ospf_interfaces,
                        "BIRD hasn't converged to the last-rendered OSPF interfaces/BGP peers, re-nudging"
                    );
                }
                if let Err(e) = bird::force_reconfigure().await {
                    tracing::warn!(error = %e, "BIRD health-watchdog re-configure nudge failed");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "BIRD health check failed")
            }
        }
    }
}
