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

/// Watches for our own tables disappearing and reapplies the ruleset in force when they do - see
/// `ruleset.rs`'s own doc comment for *why* this exists (a real, confirmed-on-a-real-node boot
/// race with something else's first nftables/iptables-nft bootstrap, not a hypothetical). Runs
/// forever: `nft monitor` streams every nftables event on the node (table/chain/rule/set changes,
/// regardless of who made them - there's no way to subscribe to just "our tables" at the netlink
/// level), and each line is treated as nothing more than a wake-up signal to re-check our own
/// state via `ruleset::all_present` - not parsed for which specific table changed, since
/// `monitor`'s exact text format isn't a contract this binary should depend on (see that
/// function's doc comment).
///
/// `nft monitor` itself exiting (its own crash, or the node's nftables/netlink subsystem hiccuping)
/// is treated as a transient problem, not fatal: logged and respawned, not propagated as this
/// whole process's own exit - unlike `router`'s supervised `bird` child, there's no reason a
/// monitor hiccup should tear down and restart the *entire* container (an oneshot apply during
/// that restart is redundant work, not a reset of any state that needs it).
async fn watchdog(in_force: &Mutex<String>) -> Result<()> {
    loop {
        let mut monitor = match Command::new(ruleset::NFT_BIN)
            .arg("monitor")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                tracing::warn!(error = %e, "failed to spawn nft monitor, retrying in 5s");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let stdout = monitor.stdout.take().context("nft monitor has no stdout")?;
        let mut lines = BufReader::new(stdout).lines();

        loop {
            match lines.next_line().await {
                Ok(Some(_line)) => {
                    let rendered = in_force.lock().await;
                    match ruleset::all_present(&rendered).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                "our nftables tables are missing (something else on this node \
                                 reset the ruleset) - reapplying"
                            );
                            if let Err(e) = ruleset::apply(&rendered).await {
                                tracing::warn!(error = %e, "reapply after table loss failed");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to check nftables table state")
                        }
                    }
                }
                Ok(None) => {
                    tracing::warn!("nft monitor exited, respawning");
                    break;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to read nft monitor output, respawning");
                    break;
                }
            }
        }
        let _ = monitor.wait().await;
    }
}
