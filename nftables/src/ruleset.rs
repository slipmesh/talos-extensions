//! Applies the rendered ruleset through the extension's static `nft`, by `sliplib_net::nft`: raw
//! NFNETLINK (`rustables`) can't express the MSS-clamp statement the reference ruleset needs (`tcp
//! option maxseg size set rt mtu`).
//!
//! **Why this daemon watches for its own tables disappearing** (see `main.rs`'s watchdog loop):
//! something on a freshly-booted Talos+Kubernetes node (most likely the first
//! `iptables`/`ip6tables` invocation transitioning into iptables-nft mode, timed around
//! kubelet/kube-proxy's own first sync) does a one-time broad nftables reset that can catch tables
//! it doesn't recognize, including ours, if our own apply happens to run before that reset.
//! Apply-then-reset wipes us; apply-after-reset coexists indefinitely. Which side of that race we
//! land on depends on scheduling, not on anything in our control, so a bare "apply once and hope"
//! isn't reliable.

use anyhow::Result;
use sliplib_net::nft;
use std::path::Path;
use tokio::sync::Mutex;

/// Relative to this service's own entrypoint directory: the extension stages its static `nft` in
/// `/usr/local/lib/containers/nftables/` beside this binary, as `router/src/main.rs`'s `BIRD_BIN`
/// does for `bird`.
pub const NFT_BIN: &str = "./nft";

/// Applies `rendered` unless it is the ruleset in force, and makes it the one in force. Holds
/// `in_force` meanwhile, so that no one reapplies the ruleset `rendered` is replacing.
pub async fn replace(in_force: &Mutex<String>, rendered: String) -> Result<()> {
    let mut in_force = in_force.lock().await;
    if *in_force != rendered {
        apply(&rendered).await?;
        *in_force = rendered;
    }
    Ok(())
}

/// Each table `ruleset` declares replaces the loaded one; every other table on the node stays.
pub async fn apply(ruleset: &str) -> Result<()> {
    nft::apply(Path::new(NFT_BIN), ruleset).await?;
    tracing::info!("nftables ruleset applied");
    Ok(())
}

/// Whether every table `ruleset` declares is loaded.
pub async fn all_present(ruleset: &str) -> Result<bool> {
    Ok(nft::all_present(Path::new(NFT_BIN), ruleset).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_changed_rendering_is_applied_and_only_an_applied_one_is_in_force() {
        let in_force = Mutex::new("table inet t {\n}\n".to_owned());
        replace(&in_force, "table inet t {\n}\n".to_owned())
            .await
            .unwrap();
        // No `nft` beside the test, so an apply fails.
        assert!(
            replace(&in_force, "table inet u {\n}\n".to_owned())
                .await
                .is_err()
        );
        assert_eq!(*in_force.lock().await, "table inet t {\n}\n");
    }
}
