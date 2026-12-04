//! BIRD at runtime: `router-lo`, the health checks over `birdc`, and the reload that recovers from
//! what they find.

use anyhow::Result;
use sliplib_config::Prefix;
use sliplib_config::router::{InterfacePattern, ROUTER_LOOPBACK};
use sliplib_net::IpNet;
use sliplib_net::route::RtClient;
use std::collections::HashSet;
use std::path::Path;

/// This daemon spawns `bird` itself (see `main.rs`) and always launches it with `-s
/// BIRD_CONTROL_SOCKET`, so the two agree on this path by construction rather than by convention.
pub const BIRD_CONTROL_SOCKET: &str = "/run/bird.ctl";

async fn birdc(command: &str) -> Result<String> {
    let reply = crate::birdc::command(Path::new(BIRD_CONTROL_SOCKET), command).await?;
    anyhow::ensure!(!reply.is_error(), "birdc {command} failed: {}", reply.text);
    Ok(reply.text)
}

/// For a `strict bind yes` protocol whose local address doesn't exist yet at bind
/// time, `show protocols`' Info column reads exactly `Error: No
/// listening socket`, a terminal failure state distinct from the normal `Connect`/`Active`/
/// `OpenSent` states a still-negotiating-but-healthy session passes through - so matching this
/// substring anywhere in `show protocols` can't false-positive on a peer that's simply not up yet.
fn has_no_listening_socket(show_protocols_output: &str) -> bool {
    show_protocols_output.contains("No listening socket")
}

/// Every interface name BIRD's OSPF protocols have actually attached to, per a real
/// `birdc show ospf interface`: without a name it lists every OSPF protocol, each under its
/// `<proto>:` header, and each configured interface prints as a `Interface <name> (IID <n>)` line,
/// absent when nothing has been attached yet.
fn ospf_configured_interfaces(show_ospf_interface_output: &str) -> HashSet<&str> {
    show_ospf_interface_output
        .lines()
        .filter_map(|l| l.strip_prefix("Interface "))
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}

/// The interfaces `protocols_healthy` expects OSPF on: `router-lo`, whose clause the template writes
/// by name, and every `ospf_interfaces` entry that names one interface - a glob has no single name
/// to look for.
pub fn exact_ospf_interfaces(ospf_interfaces: &[InterfacePattern]) -> Vec<String> {
    std::iter::once(ROUTER_LOOPBACK)
        .chain(ospf_interfaces.iter().filter_map(InterfacePattern::name))
        .map(str::to_owned)
        .collect()
}

/// True if BIRD's live state (queried fresh via `birdc show ...`, never the rendered config text)
/// shows no protocol stuck in `Error: No listening socket`, and every name in
/// `exact_ospf_ifaces` has a working OSPF interface attached.
/// Both are symptoms of the same interface-notification race `force_reconfigure`'s doc comment
/// describes - a config that already lists an interface/peer doesn't mean BIRD's interface manager
/// actually caught up to it yet.
pub async fn protocols_healthy(exact_ospf_ifaces: &[String]) -> Result<bool> {
    let protocols = birdc("show protocols").await?;
    if has_no_listening_socket(&protocols) {
        return Ok(false);
    }
    let ospf = birdc("show ospf interface").await?;
    let configured = ospf_configured_interfaces(&ospf);
    Ok(exact_ospf_ifaces
        .iter()
        .all(|iface| configured.contains(iface.as_str())))
}

/// Reloads the unchanged config: `strict bind yes` BGP protocols and OSPF interfaces can both lose
/// a race against the kernel's own (asynchronous) interface/address-change notification reaching
/// BIRD's interface manager, landing in a permanent "No listening socket" / never-attaches state
/// even though the config text already lists them correctly. Nothing else would ever retry -
/// called by `main.rs`'s `bird_health_watchdog` whenever `protocols_healthy` reports a drift.
/// Cheap and safe even as a false-positive nudge: BIRD re-applying the same config doesn't tear
/// down any session already up.
pub async fn force_reconfigure() -> Result<()> {
    birdc("configure").await.map(drop)
}

/// Ensures the dedicated router loopback (`router-lo`, a dummy interface) exists and holds exactly
/// `addresses`: `ensure_addresses` removes every address it is not given, the kernel's own
/// link-local included, so the link-local OSPFv3 needs on it has to be in the list. The link goes
/// up first: the kernel adds its link-local when it does.
///
/// Deliberately does **not** attempt to write `net.ipv6.conf.router-lo.keep_addr_on_down` itself:
/// an extension-service container may not write `/proc/sys` on a real node, as `ext-mesh` found
/// for its own interfaces. The fix is the same one already required for `ext-mesh`, setting
/// `machine.sysctls: net.ipv6.conf.default.keep_addr_on_down: "1"` once in machine config, which
/// the kernel copies into every interface's own devconf at creation time (including `router-lo`,
/// created after that sysctl is applied) with no code needed here at all.
pub async fn ensure_loopback(rt: &RtClient, addresses: &[Prefix]) -> Result<()> {
    let (index, _created) = rt.ensure_link(ROUTER_LOOPBACK, "dummy").await?;
    rt.set_up(index).await?;
    let addresses: Vec<IpNet> = addresses.iter().map(|prefix| prefix.0).collect();
    rt.ensure_addresses(index, &addresses).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watchdog_checks_router_lo_and_every_interface_named_exactly() {
        let patterns: Vec<InterfacePattern> = ["mesh-*", "lan0"]
            .map(|p| InterfacePattern::try_from(p.to_owned()).unwrap())
            .into();
        assert_eq!(exact_ospf_interfaces(&patterns), [ROUTER_LOOPBACK, "lan0"]);
    }

    // Real `birdc` output of BIRD 3.4.0, from a container with the "strict bind yes local address
    // not present yet" state reproduced; trailing spaces trimmed, and each interface block cut
    // after its `State` line.
    const SHOW_PROTOCOLS_NO_LISTENING_SOCKET: &str = "\
BIRD 3.4.0+branch..no.branch..c3669497e394 ready.
Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-12-01 17:09:44
mesh6      OSPF       master6    up     2026-12-01 17:09:44  Alone
ibgp6_node_b BGP        ---        down   2026-12-01 17:09:44  Error: No listening socket
";

    const SHOW_PROTOCOLS_HEALTHY: &str = "\
BIRD 3.4.0+branch..no.branch..c3669497e394 ready.
Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-12-01 17:09:44
mesh6      OSPF       master6    up     2026-12-01 17:09:44  Alone
ibgp6_node_b BGP        ---        start  2026-12-01 17:09:48  Active
";

    const SHOW_OSPF_INTERFACE_THREE_CONFIGURED: &str = "\
BIRD 3.4.0+branch..no.branch..c3669497e394 ready.
mesh6:
Interface router-lo (IID 0)
\tType: broadcast
\tArea: 0.0.0.0 (0)
\tState: Waiting (stub)
Interface mesh-a (IID 0)
\tType: ptp
\tArea: 0.0.0.0 (0)
\tState: PtP (stub)
Interface mesh-b (IID 0)
\tType: ptp
\tArea: 0.0.0.0 (0)
\tState: PtP (stub)
";

    #[test]
    fn a_protocol_without_a_listening_socket_is_told_from_a_healthy_list() {
        assert!(has_no_listening_socket(SHOW_PROTOCOLS_NO_LISTENING_SOCKET));
        assert!(!has_no_listening_socket(SHOW_PROTOCOLS_HEALTHY));
    }

    #[test]
    fn parses_configured_ospf_interfaces() {
        let configured = ospf_configured_interfaces(SHOW_OSPF_INTERFACE_THREE_CONFIGURED);
        assert_eq!(configured, HashSet::from(["router-lo", "mesh-a", "mesh-b"]));
    }
}
