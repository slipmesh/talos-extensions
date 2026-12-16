//! Renders `bird.conf` from a template given to the daemon at runtime, and the context that
//! template reads. Pure, with no netlink or BIRD process behind it, so that `taloscfg` renders a
//! node's template the same way the node will and refuses one that does not render.

use anyhow::Result;
use common::template::{Template, VALUES, Values, ValuesContext};
use serde::Serialize;
use sliplib_config::Prefix4;
use sliplib_config::router::{
    BgpPeerEntry, InterfacePattern, OspfSettings, ROUTER_LOOPBACK, RouterConfig,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// This node's own OSPF/BGP-standard IPv4 loopback plus its IPv6 loopback (the OSPFv3/RFC 8950
/// underlay's session-source address) - grouped into one param rather than two loose ones purely
/// to keep `render` under this workspace's `too-many-arguments-threshold`, not because
/// the two are used together for any other reason. Both come straight from
/// `config::NodeIdentity::loopback_addresses`.
#[derive(Clone, Copy)]
pub struct RouterIdentity {
    pub loopback: Ipv4Addr,
    pub ipv6_loopback: Ipv6Addr,
}

/// A BIRD protocol identifier (`ibgp6_<id>`) must be alphanumeric-plus-underscore and not start
/// with a digit - `config::BgpPeerEntry::name` is a free-form config string, unlike the k8s
/// original's `short_id` (hex digits only by construction from a `node_id`), so it needs
/// sanitizing here instead of being usable verbatim. Conservative by construction (only the
/// characters BIRD's identifier grammar is known to accept survive unchanged) rather than an
/// exhaustive validator - **verify against the pinned BIRD version's actual grammar before relying
/// on an edge case not covered by this workspace's own tests**, same "verify before writing it
/// down" rule this codebase applies to every other assumption about BIRD's syntax/output.
fn sanitize_protocol_id(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let starts_with_digit = out.chars().next().is_none_or(|c| c.is_ascii_digit());
    if starts_with_digit {
        out.insert(0, '_');
    }
    out
}

/// A statically-declared range (`router.yaml`'s `announce`) to redistribute into the iBGP mesh,
/// from one shared `ANNOUNCE` protocol.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct AnnounceRoute {
    pub net: String,
}

/// BIRD's `interface` clause takes a name or a glob quoted; the pattern holds no `"` to break out.
fn render_iface_pattern(pattern: &InterfacePattern) -> String {
    format!("\"{}\"", pattern.as_str())
}

/// The desired-state inputs that vary independently of `identity`/`as_number` - one struct
/// rather than five loose slice params, to stay under the workspace's `too-many-arguments`
/// clippy threshold.
pub struct RenderInputs<'a> {
    /// OSPFv3 runs over the mesh links plus the loopback stub, and never re-exports
    /// kernel or BGP routes back into the IGP (`export none`).
    pub ospf_interfaces: &'a [InterfacePattern],
    /// iBGP over the loopbacks (`multihop` + RFC 8950), reflected to the peers that are this
    /// node's clients. It carries this node's own IPv4 loopback (`source = RTS_DEVICE`), its
    /// ANNOUNCE statics (`RTS_STATIC`), any kernel route inside a `learn` range (`RTS_INHERIT`)
    /// and the egress routes it exits itself, for both families - but never OSPF-learned routes,
    /// which would put the two protocols in a preference fight over the same prefix.
    ///
    /// BGP is the only possible carrier for the IPv4 loopbacks: OSPFv3 is IPv6-only by design.
    /// The IPv4 kernel protocol's export filter therefore sets `krt_prefsrc` to this node's own
    /// loopback on every exported route - mesh links carry no IPv4 address, so a BGP-learned
    /// route's next-hop interface offers Linux no source address to pick, and without the hint a
    /// reply leaves with whatever address route selection chose and is dropped by the peer as a
    /// bogon.
    pub bgp_peers: &'a [BgpPeerEntry],
    /// Installed locally as well as exported. A local route matters here: with no encapsulation on
    /// the mesh, a host-network process connecting to a ClusterIP picks its source address at
    /// connect time, in a route lookup against the pre-DNAT destination - earlier than
    /// kube-proxy's rewrite. Without a local route covering the service subnet that lookup falls
    /// through to the default route and the connection leaves with the node's public address.
    /// Installing it locally is safe precisely because the service subnet is never a real
    /// Internet destination.
    pub announce: &'a [AnnounceRoute],
    /// IPv4 CIDR *ranges*. Each is rendered with a trailing `+`
    /// (`net ~ [ 203.0.113.128/26+ ]`) - the network and everything more specific inside it, not
    /// an exact-match list of individual `/32`s. The routes of the `roadwarriors` route class are
    /// learned whatever this holds, by their protocol number rather than by range.
    ///
    /// Rendered as `learn all`, not a bare `learn`: a bare `learn` is `KRT_LEARN_ALIEN` and picks
    /// up only routes installed by other daemons, while `learn all` is `KRT_LEARN_ALL` and also
    /// takes `KRT_SRC_KERNEL` - what the kernel stamps on a connected route derived from an
    /// interface address (`sysdep/unix/krt.h`'s `KRT_LEARN_*`, the `case KRT_SRC_KERNEL` guard in
    /// `krt.c`, and `krt.Y`'s `kern_learn` grammar, in BIRD 3.4.0). A node's own podCIDR route
    /// is exactly that under every CNI, so a bare `learn` silently learns nothing and the node
    /// stops announcing its pods. `all` widens the *source* of learnable routes, not
    /// the scope: the import filter still rejects everything outside these prefixes.
    pub learn: &'a [Prefix4],
    /// Extra interfaces (exact name or glob, as `ospf_interfaces`) to treat
    /// as `protocol direct` sources, each exported over iBGP by the existing `RTS_DEVICE` clause
    /// (the same one that already carries `router-lo`'s own loopback) - no separate wiring needed
    /// per entry. Not specific to any one purpose: a pod-network bridge (`cni0`, written by a
    /// separate component - see `slipmesh/cni-config`) is the motivating case, but this field
    /// doesn't know or care what the interface is for.
    pub direct_interfaces: &'a [InterfacePattern],
    /// Requests BFD sessions on every OSPF link, with the intervals the mesh chose. A WireGuard
    /// interface stays up whether or not packets still cross it, so without BFD a dead path is
    /// only noticed when OSPF's dead timer expires; the cost is constant control traffic through
    /// every tunnel, which is why this is a `mesh.yaml` switch rather than always on.
    pub bfd: Option<&'a sliplib_config::router::BfdSettings>,
    /// Hello, dead and cost of every mesh interface.
    pub ospf: OspfSettings,
}

/// Where the template reaches the daemon - a `configFiles` entry of its `ExtensionServiceConfig`,
/// next to `router.yaml`.
pub const TEMPLATE_PATH: &str = "/etc/talos-extensions/router.conf.j2";

/// The template `taloscfg` writes into the patch of a node no `template` document reaches.
pub const REFERENCE_TEMPLATE: &str = include_str!("../templates/router.conf.j2");

/// Every variable `render` supplies - the fields of `BirdConfigContext`.
pub const VARIABLES: [&str; 13] = [
    "loopback",
    "ipv6_loopback",
    "as_number",
    "router_loopback_iface",
    "ospf_interfaces",
    "bgp_peers",
    "announce",
    "learn",
    "direct_interfaces",
    "bfd",
    "ospf",
    VALUES[0],
    VALUES[1],
];

/// Compiles a `bird.conf` template, refusing one that reads anything outside `VARIABLES`.
pub fn compile(source: impl Into<String>) -> Result<Template> {
    Template::new(source, &VARIABLES)
}

pub fn render(
    template: &Template,
    identity: RouterIdentity,
    as_number: u32,
    inputs: &RenderInputs,
    values: &Values,
) -> Result<String> {
    template.render(BirdConfigContext::new(identity, as_number, inputs, values))
}

/// `cfg`, what `router.yaml` fixes for the life of the process.
pub fn render_config(template: &Template, cfg: &RouterConfig, values: &Values) -> Result<String> {
    let loopbacks = cfg.node.loopback_addresses;
    let identity = RouterIdentity {
        loopback: loopbacks.ipv4.0.addr(),
        ipv6_loopback: loopbacks.ipv6.0.addr(),
    };
    let announce: Vec<AnnounceRoute> = cfg
        .announce
        .iter()
        .map(|a| AnnounceRoute {
            net: a.net.0.to_string(),
        })
        .collect();
    let inputs = RenderInputs {
        ospf_interfaces: &cfg.ospf_interfaces,
        bgp_peers: &cfg.bgp_peers,
        announce: &announce,
        learn: &cfg.learn,
        direct_interfaces: &cfg.direct_interfaces,
        bfd: cfg.bfd.as_ref(),
        ospf: cfg.ospf,
    };
    render(template, identity, cfg.bgp_as, &inputs, values)
}

#[derive(Serialize)]
struct RenderedBgpPeer {
    protocol_id: String,
    address: Ipv6Addr,
    rr_client: bool,
}

#[derive(Serialize)]
struct RenderedDirectIface {
    protocol_id: String,
    pattern: String,
}

/// One `ospf_interfaces` entry, rendered.
#[derive(Serialize)]
struct RenderedOspfIface {
    pattern: String,
}

/// What a template sees. Every value that came from config is already sanitized here, so the
/// template is formatting alone and has no string safety of its own to get wrong.
#[derive(Serialize)]
struct BirdConfigContext<'a> {
    loopback: Ipv4Addr,
    ipv6_loopback: Ipv6Addr,
    as_number: u32,
    router_loopback_iface: &'static str,
    ospf_interfaces: Vec<RenderedOspfIface>,
    bgp_peers: Vec<RenderedBgpPeer>,
    announce: Vec<AnnounceRoute>,
    learn: Vec<String>,
    direct_interfaces: Vec<RenderedDirectIface>,
    bfd: Option<sliplib_config::router::BfdSettings>,
    ospf: OspfSettings,
    #[serde(flatten)]
    values: ValuesContext<'a>,
}

impl<'a> BirdConfigContext<'a> {
    fn new(
        identity: RouterIdentity,
        as_number: u32,
        inputs: &RenderInputs,
        values: &'a Values,
    ) -> Self {
        let rendered_peers: Vec<RenderedBgpPeer> = inputs
            .bgp_peers
            .iter()
            .map(|p| RenderedBgpPeer {
                protocol_id: sanitize_protocol_id(&p.name),
                address: p.address,
                rr_client: p.rr_client,
            })
            .collect();
        let learn_patterns: Vec<String> = inputs
            .learn
            .iter()
            .map(|cidr| format!("{}+", cidr.0))
            .collect();
        let direct_interfaces: Vec<RenderedDirectIface> = inputs
            .direct_interfaces
            .iter()
            .map(|s| RenderedDirectIface {
                protocol_id: sanitize_protocol_id(s.as_str()),
                pattern: render_iface_pattern(s),
            })
            .collect();

        Self {
            loopback: identity.loopback,
            ipv6_loopback: identity.ipv6_loopback,
            as_number,
            router_loopback_iface: ROUTER_LOOPBACK,
            ospf_interfaces: inputs
                .ospf_interfaces
                .iter()
                .map(|s| RenderedOspfIface {
                    pattern: render_iface_pattern(s),
                })
                .collect(),
            bgp_peers: rendered_peers,
            announce: inputs.announce.to_vec(),
            learn: learn_patterns,
            bfd: inputs.bfd.cloned(),
            ospf: inputs.ospf,
            direct_interfaces,
            values: values.context(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(identity: RouterIdentity, as_number: u32, inputs: &RenderInputs) -> Result<String> {
        super::render(
            &compile(REFERENCE_TEMPLATE)?,
            identity,
            as_number,
            inputs,
            &Values::default(),
        )
    }

    #[test]
    fn the_classes_and_vars_of_router_yaml_reach_the_template() {
        let text = "node:\n  loopback_addresses: [\"198.51.100.1/32\", \"3fff::1/128\"]\n\
                    bgp_as: 64496\nrouter_loopback_addresses: [198.51.100.1/32]\nospf: {hello_s: 10, dead_s: 40, cost: 10}\nbgp_peers: []\nospf_interfaces: []\ndirect_interfaces: []\nlearn: []\n\
                    announce: []\nclasses: {egress: {protocol: 152, table: 152}}\n\
                    vars: {source: 203.0.113.0/26}\n";
        let cfg: RouterConfig = sliplib_yaml::from_str(text).unwrap();
        let values: Values = sliplib_yaml::from_str(text).unwrap();
        let template = compile("{{ classes.egress.table }} {{ vars.source }}").unwrap();
        assert_eq!(
            render_config(&template, &cfg, &values).unwrap(),
            "152 203.0.113.0/26"
        );
    }

    #[test]
    fn a_config_renders_what_router_yaml_declares() {
        let cfg: RouterConfig = sliplib_yaml::from_str(
            r#"
node:
  loopback_addresses: ["198.51.100.1/32", "3fff::1/128"]
bgp_as: 64496
router_loopback_addresses: [198.51.100.1/32]
bgp_peers:
  - {name: node-b, address: "3fff::2", rr_client: false}
bfd: {min_rx_ms: 300, min_tx_ms: 300, multiplier: 5}
ospf: {hello_s: 7, dead_s: 28, cost: 30}
ospf_interfaces: [mesh-*]
direct_interfaces: [lan0, mesh-*, eth0.100]
announce:
  - {net: 203.0.113.192/26}
  - {net: 198.51.100.128/25}
learn: [203.0.113.128/26]
"#,
        )
        .unwrap();
        let out = render_config(
            &compile(REFERENCE_TEMPLATE).unwrap(),
            &cfg,
            &Values::default(),
        )
        .unwrap();
        assert!(out.contains("router id 198.51.100.1;"));
        assert!(out.contains("local 3fff::1 as 64496;"));
        assert!(out.contains("protocol bgp ibgp6_node_b {"));
        assert!(out.contains("neighbor 3fff::2 as 64496;"));
        assert!(out.contains("route 203.0.113.192/26 via \"router-lo\";\n"));
        assert!(out.contains("route 198.51.100.128/25 via \"router-lo\";\n"));
        assert!(out.contains("if net ~ [ 203.0.113.128/26+ ] then accept;"));
        assert!(
            out.contains("interface \"mesh-*\" { type ptp; hello 7; dead 28; cost 30; bfd on; };")
        );
        assert!(out.contains("min rx interval 300 ms;"));
        assert!(out.contains("timeformat protocol iso long;"));
        assert!(out.contains(
            "protocol direct direct1 {\n    interface \"router-lo\";\n    ipv4 { import all; };\n}"
        ));
        assert!(out.contains(
            "protocol direct direct_lan0 {\n    interface \"lan0\";\n    ipv4 { import all; };\n}"
        ));
        assert!(out.contains("protocol direct direct_mesh__ {"));
        assert!(out.contains("protocol direct direct_eth0_100 {"));
    }

    /// The reference render: one iBGP peer, `values`.
    fn reference_with(values: &str) -> String {
        let cfg: RouterConfig = sliplib_yaml::from_str(
            "node:\n  loopback_addresses: [\"198.51.100.1/32\", \"3fff::1/128\"]\n\
             bgp_as: 64496\nbgp_peers:\n  - {name: node-b, address: \"3fff::2\", rr_client: false}\n\
             router_loopback_addresses: [198.51.100.1/32]\nospf: {hello_s: 10, dead_s: 40, cost: 10}\nospf_interfaces: []\ndirect_interfaces: []\nlearn: []\nannounce: []\n",
        )
        .unwrap();
        render_config(
            &compile(REFERENCE_TEMPLATE).unwrap(),
            &cfg,
            &sliplib_yaml::from_str(values).unwrap(),
        )
        .unwrap()
    }

    const EGRESS: &str = "classes: {egress: {protocol: 150, table: 152, rules: {}}}";

    /// Lines an `egress` class with a table adds.
    const EGRESS_PARTS: [&str; 9] = [
        "ipv4 table egress4;\nipv6 table egress6;\n",
        "protocol pipe {\n    table master4;\n    peer table egress4;\n    import filter {\n        \
         if source = RTS_INHERIT then accept;\n        reject;\n    };\n    \
         export filter {\n        if source = RTS_BGP && (64496, 152, 0) ~ bgp_large_community then \
         accept;\n        reject;\n    };\n}\n",
        "protocol pipe {\n    table master6;\n    peer table egress6;\n    import filter {\n        \
         if source = RTS_INHERIT then accept;\n        reject;\n    };\n    \
         export filter {\n        if source = RTS_BGP && (64496, 152, 0) ~ bgp_large_community then \
         accept;\n        reject;\n    };\n}\n",
        "protocol kernel kernel_egress4 {\n    kernel table 152;\n    learn;\n    ipv4 {\n        \
         table egress4;\n        import filter {\n            \
         if krt_source = 150 then {\n                preference = 200;\n                \
         accept;\n            }\n            reject;\n        };\n        \
         export filter {\n            krt_prefsrc = 198.51.100.1;\n            accept;\n        \
         };\n    };\n}\n",
        "protocol kernel kernel_egress6 {\n    kernel table 152;\n    learn;\n    ipv6 {\n        \
         table egress6;\n        import filter {\n            \
         if krt_source = 150 then {\n                preference = 200;\n                \
         accept;\n            }\n            reject;\n        };\n        \
         export filter {\n            krt_prefsrc = 3fff::1;\n            accept;\n        \
         };\n    };\n}\n",
        "            if source = RTS_BGP then {\n                \
         if (64496, 152, 0) ~ bgp_large_community then reject;\n",
        "            if proto = \"kernel_egress4\" then {\n                \
         bgp_large_community.add((64496, 152, 0));\n                accept;\n            }\n",
        // Before the general static and learned accepts.
        "accept;\n            }\n            if source = RTS_STATIC then accept;\n            \
         if source = RTS_INHERIT then accept;",
        "    ipv6 {\n        import all;\n        export filter {\n            \
         if source = RTS_BGP then accept;\n            bgp_next_hop = 3fff::1;\n            \
         if proto = \"kernel_egress6\" then {\n                \
         bgp_large_community.add((64496, 152, 0));\n                accept;\n            }\n            \
         reject;\n        };\n    };\n",
    ];

    #[test]
    fn an_egress_class_with_a_table_routes_its_community_into_that_table_for_both_families() {
        let out = reference_with(EGRESS);
        for part in EGRESS_PARTS {
            assert!(out.contains(part), "{part}\n---\n{out}");
        }
    }

    #[test]
    fn without_an_egress_class_that_has_a_table_nothing_of_it_is_rendered() {
        for values in ["{}", "classes: {egress: {protocol: 152, rules: {}}}"] {
            let out = reference_with(values);
            for absent in [
                "egress4",
                "egress6",
                "bgp_large_community",
                "kernel table",
                "preference",
            ] {
                assert!(!out.contains(absent), "{values}: {absent}\n---\n{out}");
            }
        }
    }

    #[test]
    fn the_kernel_import_takes_the_routes_of_the_roadwarriors_class_by_its_protocol() {
        let out = reference_with("classes: {roadwarriors: {protocol: 153}}");
        assert!(
            out.contains(
                "        import filter {\n            \
                 if krt_source = 153 then accept;\n            reject;\n"
            ),
            "{out}"
        );
        let out = reference_with("{}");
        assert!(!out.contains("krt_source"), "{out}");
    }

    #[test]
    fn every_ibgp_session_carries_ipv6_beside_ipv4() {
        let out = reference_with("{}");
        assert!(
            out.contains(
                "    ipv6 {\n        import all;\n        export filter {\n            \
                 if source = RTS_BGP then accept;\n            reject;\n        };\n    };\n}"
            ),
            "{out}"
        );
    }

    #[test]
    fn only_a_peer_that_is_this_nodes_client_is_reflected_to() {
        let peers = [("east", true), ("west", false)].map(|(name, rr_client)| BgpPeerEntry {
            name: name.to_owned(),
            address: "3fff::2".parse().unwrap(),
            rr_client,
        });
        let conf = render(identity(), 64496, &inputs(&[], &peers, &[], &[])).unwrap();
        let protocol = |name: &str| {
            let start = format!("protocol bgp ibgp6_{name} {{");
            let block = conf.split(&start).nth(1).unwrap();
            block.split("\n}").next().unwrap()
        };
        assert!(protocol("east").contains("\n    rr client;\n"), "{conf}");
        assert!(!protocol("west").contains("rr client"), "{conf}");
    }

    /// `VARIABLES` is what a template is checked against, the context is what it gets - a field
    /// added to one and not the other would refuse a template that renders, or pass one that
    /// does not.
    #[test]
    fn variables_are_the_fields_of_the_context() {
        let bfd = sliplib_config::router::BfdSettings {
            min_rx_ms: 300,
            min_tx_ms: 300,
            multiplier: 5,
        };
        let mut inputs = RenderInputs {
            ospf_interfaces: &[],
            bgp_peers: &[],
            announce: &[],
            learn: &[],
            direct_interfaces: &[],
            bfd: None,
            ospf: OSPF,
        };
        inputs.bfd = Some(&bfd);
        let values = Values::default();
        let context =
            serde_json::to_value(BirdConfigContext::new(identity(), 64496, &inputs, &values))
                .unwrap();
        let mut fields: Vec<&str> = context
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut variables = VARIABLES.to_vec();
        fields.sort();
        variables.sort();
        assert_eq!(fields, variables);
    }

    fn identity() -> RouterIdentity {
        RouterIdentity {
            loopback: "198.51.100.1".parse().unwrap(),
            ipv6_loopback: "3fff::1".parse().unwrap(),
        }
    }

    fn patterns(list: &[&str]) -> Vec<InterfacePattern> {
        list.iter()
            .map(|p| InterfacePattern::try_from((*p).to_owned()).unwrap())
            .collect()
    }

    /// `RenderInputs` from positional slices, without BFD, so each test case only names the
    /// slices it varies.
    fn inputs<'a>(
        ospf_interfaces: &'a [InterfacePattern],
        bgp_peers: &'a [BgpPeerEntry],
        announce: &'a [AnnounceRoute],
        learn: &'a [Prefix4],
    ) -> RenderInputs<'a> {
        inputs_with_direct(ospf_interfaces, bgp_peers, announce, learn, &[])
    }

    fn inputs_with_direct<'a>(
        ospf_interfaces: &'a [InterfacePattern],
        bgp_peers: &'a [BgpPeerEntry],
        announce: &'a [AnnounceRoute],
        learn: &'a [Prefix4],
        direct_interfaces: &'a [InterfacePattern],
    ) -> RenderInputs<'a> {
        RenderInputs {
            ospf_interfaces,
            bgp_peers,
            announce,
            learn,
            direct_interfaces,
            bfd: None,
            ospf: OSPF,
        }
    }

    const OSPF: OspfSettings = OspfSettings {
        hello_s: 10,
        dead_s: 40,
        cost: 10,
    };

    /// BFD is what makes a dead mesh link detectable in seconds rather than at OSPF's 40s dead
    /// timer: the tunnels are WireGuard, so the interface never goes down and there is no
    /// link-state event to react to - only a timer. Both halves are asserted together because
    /// either alone is inert: a `protocol bfd` nothing requests sessions from, or `bfd on` with
    /// no protocol to serve it. Both states of the switch are asserted because leaving it on
    /// unconditionally would put control traffic through every tunnel of every mesh.
    #[test]
    fn bfd_is_configured_and_requested_only_when_the_mesh_asks_for_it() {
        let ifaces = patterns(&["mesh-*"]);
        let settings = sliplib_config::router::BfdSettings {
            min_rx_ms: 500,
            min_tx_ms: 300,
            multiplier: 5,
        };
        let mut with = inputs(&ifaces, &[], &[], &[]);
        with.bfd = Some(&settings);
        let on = render(identity(), 64496, &with).unwrap();

        assert!(on.contains("\nprotocol bfd {\n"), "{on}");
        // The chosen interval reaches the file, rather than a constant baked into the template.
        assert!(on.contains("min rx interval 500 ms"));
        assert!(on.contains("min tx interval 300 ms"));
        assert!(on.contains("multiplier 5;"));
        assert!(
            on.contains("interface \"mesh-*\" { type ptp; hello 10; dead 40; cost 10; bfd on; };")
        );
        // The template's own router-lo clause: one, stub, and outside the BFD block.
        assert_eq!(on.matches("interface \"router-lo\" {").count(), 1, "{on}");
        assert!(on.contains("interface \"router-lo\" { stub yes; };"));
        let bfd_block = on.split("protocol bfd {").nth(1).unwrap();
        let bfd_block = bfd_block
            .split(
                "
}",
            )
            .next()
            .unwrap();
        assert!(bfd_block.contains("interface \"mesh-*\""));
        assert!(!bfd_block.contains("router-lo"));

        let off = render(identity(), 64496, &inputs(&ifaces, &[], &[], &[])).unwrap();
        assert!(!off.contains("bfd"));
    }

    #[test]
    fn render_kernel_export_filter_installs_announce_locally() {
        let announce = vec![AnnounceRoute {
            net: "203.0.113.192/26".to_string(),
        }];
        let out = render(identity(), 64496, &inputs(&[], &[], &announce, &[])).unwrap();
        let kernel_block = out
            .split("protocol kernel {")
            .nth(1)
            .expect("an ipv4 protocol kernel block must be present")
            .split("ipv6 {")
            .next()
            .unwrap();
        // ANNOUNCE is named explicitly, gets krt_prefsrc, gets installed locally.
        let announce_clause = kernel_block
            .split("if proto = \"ANNOUNCE\" then {")
            .nth(1)
            .expect("kernel export filter must single out proto = \"ANNOUNCE\"")
            .split('}')
            .next()
            .unwrap();
        assert!(announce_clause.contains("krt_prefsrc = 198.51.100.1;"));
        assert!(announce_clause.contains("accept;"));
    }

    #[test]
    fn render_direct_interfaces_get_distinct_sanitized_protocol_ids() {
        let direct_interfaces = patterns(&["cni0", "my-bridge"]);
        let out = render(
            identity(),
            64496,
            &inputs_with_direct(&[], &[], &[], &[], &direct_interfaces),
        )
        .unwrap();
        assert!(out.contains("protocol direct direct_cni0 {"));
        assert!(out.contains("protocol direct direct_my_bridge {"));
        assert!(out.contains("interface \"my-bridge\";"));
    }

    #[test]
    fn empty_learn_still_learns_and_announces_the_routes_of_other_daemons() {
        let peers = vec![BgpPeerEntry {
            name: "peer1".to_string(),
            address: "3fff::2".parse().unwrap(),
            rr_client: false,
        }];
        let conf = render(identity(), 64496, &inputs(&[], &peers, &[], &[])).unwrap();
        // A bare `learn` takes only routes other daemons installed - the roadwarriors' are exactly
        // that.
        assert!(conf.contains("    learn;\n"), "{conf}");
        assert!(!conf.contains("if net ~"), "{conf}");
        assert!(
            conf.contains("if source = RTS_INHERIT then accept;"),
            "{conf}"
        );
        assert!(!conf.contains("learn no;"), "{conf}");
    }

    #[test]
    fn nonempty_learn_scopes_kernel_import_with_plus_modifier_and_exports_rts_inherit() {
        let peers = vec![BgpPeerEntry {
            name: "peer1".to_string(),
            address: "3fff::2".parse().unwrap(),
            rr_client: false,
        }];
        let learn = vec![Prefix4::try_from("203.0.113.128/26".to_owned()).unwrap()];
        let conf = render(identity(), 64496, &inputs(&[], &peers, &[], &learn)).unwrap();
        // `all`, not a bare `learn` - see `RenderInputs`'s doc comment: without it BIRD skips
        // KRT_SRC_KERNEL routes, which is the only kind a node's own podCIDR route ever is.
        assert!(conf.contains("    learn all;\n"));
        assert!(!conf.contains("    learn;\n"));
        assert!(conf.contains("if net ~ [ 203.0.113.128/26+ ] then accept;"));
        assert!(conf.contains("if source = RTS_INHERIT then accept;"));
        assert!(!conf.contains("learn no;"));
    }

    #[test]
    fn sanitize_protocol_id_prefixes_a_leading_digit() {
        assert_eq!(sanitize_protocol_id("1fra"), "_1fra");
    }
}
