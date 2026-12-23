use common::template::Values;
use firewall::template::{self, CONFIG_PATH, TEMPLATE_PATH};
use firewall::{follow, ruleset};

use anyhow::{Context, Result};
use sliplib_net::route::{self as rt, RtClient};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

/// Inside the 10 s Talos waits after SIGTERM before it sends SIGKILL.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

const MONITOR_RESPAWN_DELAY: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    sliplib_runtime::init_tracing();
    tracing::info!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
    // The ruleset stays loaded: a restart must not leave the node without its firewall.
    sliplib_runtime::serve("firewall", SHUTDOWN_TIMEOUT, async |shutdown| {
        tokio::select! {
            result = run() => result,
            () = shutdown.requested() => {
                tracing::info!("SIGTERM received, exiting with the ruleset left in place");
                Ok(())
            }
        }
    })
    .await?;
    Ok(())
}

async fn run() -> Result<()> {
    let values = Values::read(Path::new(CONFIG_PATH))?;
    let template = common::template::load(TEMPLATE_PATH, template::compile).await?;

    tracing::info!(variables = ?template.variables(), "starting nftables ruleset apply");

    let rt = RtClient::connect().context("failed to open rtnetlink socket")?;

    // Before the lookup, so that no change between the two goes unseen.
    let changes = rt::link_route_and_address_changes()?;
    let uplinks = follow::lookup(&rt).await?;
    tracing::info!(?uplinks, "uplinks");
    let rendered = template::render(&template, &uplinks, &values)?;
    ruleset::apply(&rendered).await?;

    let in_force = Mutex::new(rendered);
    let follow = follow::follow(
        changes,
        uplinks,
        || follow::lookup(&rt),
        |uplinks| {
            tracing::info!(?uplinks, "uplinks changed");
            let rendered = template::render(&template, uplinks, &values);
            let in_force = &in_force;
            async move { ruleset::replace(in_force, rendered?).await }
        },
    );
    tokio::select! {
        result = follow => result,
        result = watchdog(&in_force) => result,
    }
}

/// Reapplies the ruleset in force whenever its tables disappear; `ruleset.rs` says why they do.
///
/// Every line of `nft monitor` is only a wake-up to check our own tables: its text format is no
/// contract. A monitor that ends is started again and not fatal, as a restart of the daemon would
/// only repeat the apply.
async fn watchdog(in_force: &Mutex<String>) -> Result<()> {
    loop {
        let mut monitor = Command::new(ruleset::NFT_BIN);
        monitor.arg("monitor");
        if let Err(e) = watch(monitor, in_force).await {
            tracing::warn!(error = %format_args!("{e:#}"), "nft monitor failed, respawning");
        }
        tokio::time::sleep(MONITOR_RESPAWN_DELAY).await;
    }
}

/// Follows one `monitor` until it ends.
async fn watch(mut monitor: Command, in_force: &Mutex<String>) -> Result<()> {
    let mut monitor = monitor
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("failed to spawn it")?;
    let stdout = monitor.stdout.take().context("it has no stdout")?;
    // Tables lost while no monitor ran have no event left to come.
    restore_lost_tables(in_force).await;
    let mut lines = BufReader::new(stdout).lines();
    let ended = loop {
        match lines.next_line().await {
            Ok(Some(_)) => restore_lost_tables(in_force).await,
            Ok(None) => break Err(anyhow::anyhow!("it exited")),
            Err(e) => break Err(e).context("failed to read its output"),
        }
    };
    // It may still run with its output unread; one that exited has nothing left to stop.
    let _ = monitor.kill().await;
    ended
}

async fn restore_lost_tables(in_force: &Mutex<String>) {
    let rendered = in_force.lock().await;
    match ruleset::all_present(&rendered).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(
                "our nftables tables are missing (something else on this node reset the ruleset) \
                 - reapplying"
            );
            if let Err(e) = ruleset::apply(&rendered).await {
                tracing::warn!(error = %e, "reapply after table loss failed");
            }
        }
        Err(e) => tracing::warn!(error = %e, "failed to check nftables table state"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_monitor_whose_output_cannot_be_read_is_stopped() {
        let mut monitor = Command::new("sh");
        monitor.args(["-c", r"printf '\377\n'; exec sleep 30"]);
        let in_force = Mutex::default();
        let error = tokio::time::timeout(Duration::from_secs(5), watch(monitor, &in_force))
            .await
            .expect("still waiting for the monitor")
            .unwrap_err();
        assert!(error.to_string().contains("failed to read"), "{error}");
    }
}
