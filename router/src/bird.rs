//! BIRD at runtime: `router-lo`, the health checks over `birdc`, and the reload that recovers from
//! what they find. The reference template runs OSPFv3 over the mesh links (IPv6 link-local
//! neighbors, carrying only IPv6 loopbacks) and an iBGP full mesh over those loopbacks using
//! `multihop` + RFC 8950 (`extended next hop on`) to carry the IPv4 payload prefixes - ANNOUNCE
//! statics, kernel routes inside `learn`, the roadwarrior client routes, learned by their protocol
//! number, and the egress routes the node exits itself - with an IPv6 next-hop, and IPv6 prefixes in
//! an `ipv6` channel beside it. Still out of scope: eBGP peers. What it renders from is
//! `router.yaml`, `sliplib_config::router`'s shape.

use anyhow::Result;
use sliplib_config::router::ROUTER_LOOPBACK;
use sliplib_net::Ipv6Net;
use sliplib_net::route::RtClient;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// This daemon spawns `bird` itself (see `main.rs`) and always launches it with `-s
/// BIRD_CONTROL_SOCKET`, so the two agree on this path by construction rather than by convention.
pub const BIRD_CONTROL_SOCKET: &str = "/run/bird.ctl";

/// Name of this daemon's rendered OSPFv3 protocol block - see `render()`.
const OSPF_PROTOCOL: &str = "mesh6";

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

/// Every interface name BIRD's OSPF instance has actually attached to, per a real
/// `birdc show ospf interface <proto>`: each configured interface
/// prints as a `Interface <name> (IID <n>)` line, in a block that's entirely absent (just the
/// `<proto>:` header) when nothing has been attached yet.
fn ospf_configured_interfaces(show_ospf_interface_output: &str) -> HashSet<&str> {
    show_ospf_interface_output
        .lines()
        .filter_map(|l| l.strip_prefix("Interface "))
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}

/// True if BIRD's live state (queried fresh via `birdc show ...`, never the rendered config text)
/// shows no protocol stuck in `Error: No listening socket`, and every name in
/// `exact_ospf_ifaces` (the patterns' `name()`s: a glob has no single expected name to diff against
/// here) has a working OSPF interface attached.
/// Both are symptoms of the same interface-notification race `force_reconfigure`'s doc comment
/// describes - a config that already lists an interface/peer doesn't mean BIRD's interface manager
/// actually caught up to it yet.
pub async fn protocols_healthy(exact_ospf_ifaces: &[String]) -> Result<bool> {
    let protocols = birdc("show protocols").await?;
    if has_no_listening_socket(&protocols) {
        return Ok(false);
    }
    if exact_ospf_ifaces.is_empty() {
        return Ok(true);
    }
    let ospf = birdc(&format!("show ospf interface {OSPF_PROTOCOL}")).await?;
    let configured = ospf_configured_interfaces(&ospf);
    Ok(exact_ospf_ifaces
        .iter()
        .all(|iface| configured.contains(iface.as_str())))
}

/// Reloads the unchanged config: `strict bind yes` BGP protocols and OSPF interfaces can both lose
/// a race against the kernel's own (asynchronous) interface/address-change notification reaching
/// BIRD's interface manager, landing in a permanent "No listening socket" / never-attaches state
/// even though the config text already lists them correctly. Nothing else would ever retry -
/// called by `main.rs`'s `bird_health_watchdog` whenever `protocols_healthy` reports a drift. Cheap and safe even as a false-positive nudge: BIRD re-applying the same
/// config doesn't tear down any session already up.
pub async fn force_reconfigure() -> Result<()> {
    birdc("configure").await.map(drop)
}

/// Ensures the dedicated router loopback (`router-lo`, a dummy interface) exists and carries this
/// node's IPv4 loopback /32, IPv6 loopback /128, and a deterministic IPv6 link-local - all three
/// in one `ensure_addresses` call, which removes every address it is not given.
///
/// The link-local is not optional: OSPFv3 (RFC 5340) sources every packet it sends from an
/// interface's link-local address, even on a `stub yes` interface that never sends Hello, so
/// without one BIRD never registers `router-lo` as an OSPF interface at all - silently, with no
/// log line - and never originates this node's stub network. A dummy interface normally gets one
/// for free from the kernel's own EUI-64 autoconfiguration, but passing only the global /128 in
/// `ensure_addresses`'s desired set would delete that autoconfigured address as "stale" (every
/// address of a given family not in the desired set gets removed) - deriving one explicitly here
/// keeps a link-local present instead of depending on the kernel to generate and then keep one.
///
/// Deliberately does **not** attempt to write `net.ipv6.conf.router-lo.keep_addr_on_down` itself:
/// an extension-service container may not write `/proc/sys` on a real node, as `ext-awg` found
/// for its own interfaces. The fix is the same one already required for `ext-awg`, setting
/// `machine.sysctls: net.ipv6.conf.default.keep_addr_on_down: "1"` once in machine config, which
/// the kernel copies into every interface's own devconf at creation time (including `router-lo`,
/// created after that sysctl is applied) with no code needed here at all.
pub async fn ensure_loopback(
    rt: &RtClient,
    loopback: Ipv4Addr,
    ipv6_loopback: Ipv6Addr,
) -> Result<()> {
    let (index, _created) = rt.ensure_link(ROUTER_LOOPBACK, "dummy").await?;
    let link_local = sliplib_mesh::addressing::link_local_from_loopback(ipv6_loopback);
    rt.ensure_addresses(
        index,
        &[
            IpAddr::V4(loopback).into(),
            IpAddr::V6(ipv6_loopback).into(),
            Ipv6Net::new(link_local, 64)?.into(),
        ],
    )
    .await?;
    rt.set_up(index).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
