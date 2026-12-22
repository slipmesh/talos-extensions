//! Renders `bird.conf` from a template given to the daemon at runtime, and the context that
//! template reads. Pure, with no netlink or BIRD process behind it, so that `slipmesh-talos` renders
//! a node's template the same way the node will and refuses one that does not render.

use anyhow::Result;
use common::template::{Template, VALUES, Values, ValuesContext};
use serde::Serialize;
use sliplib_config::router::{
    AnnounceEntry, BfdSettings, InterfacePattern, OspfSettings, ROUTER_LOOPBACK, RouterConfig,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;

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

/// BIRD's `interface` clause takes a name or a glob quoted; the pattern holds no `"` to break out.
fn render_iface_pattern(pattern: &InterfacePattern) -> String {
    format!("\"{}\"", pattern.as_str())
}

/// Where the template reaches the daemon - a `configFiles` entry of its `ExtensionServiceConfig`,
/// next to `router.yaml`.
pub const TEMPLATE_PATH: &str = "/etc/talos-extensions/router.conf.j2";

/// The template `slipmesh-talos` writes into the patch of a node no `template` document reaches.
pub const REFERENCE_TEMPLATE: &str = include_str!("../templates/router.conf.j2");

/// Every variable `render_config` supplies - the fields of `BirdConfigContext`.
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

/// `cfg`, what `router.yaml` fixes for the life of the process.
pub fn render_config(template: &Template, cfg: &RouterConfig, values: &Values) -> Result<String> {
    template.render(BirdConfigContext::new(cfg, values))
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
    /// Also the `krt_prefsrc` of every IPv4 route BIRD installs: a mesh link has no IPv4 address,
    /// so without it a reply leaves with a source the peer drops as a bogon.
    loopback: Ipv4Addr,
    /// The source of the iBGP sessions, which carry the IPv4 loopbacks: OSPFv3 is IPv6-only. They
    /// never carry a route learned from OSPF, or the two would compete by preference over one prefix.
    ipv6_loopback: Ipv6Addr,
    as_number: NonZeroU32,
    router_loopback_iface: &'static str,
    ospf_interfaces: Vec<RenderedOspfIface>,
    bgp_peers: Vec<RenderedBgpPeer>,
    /// Installed locally as well as exported. A process on the host network that connects to a
    /// ClusterIP picks its source address before kube-proxy rewrites the destination, so without a
    /// local route to the service subnet it leaves with the node's public address. Safe only because
    /// such a range is never a real destination on the Internet.
    announce: &'a [AnnounceEntry],
    /// Each with a trailing `+`: the network and everything more specific. A template that takes
    /// them says `learn all`: a bare `learn` passes over what the kernel itself derived from an
    /// interface address, and a node's own podCIDR route is that.
    learn: Vec<String>,
    direct_interfaces: Vec<RenderedDirectIface>,
    /// A WireGuard interface stays up whether or not packets cross it, so without BFD a dead path
    /// shows only once OSPF's dead timer expires.
    bfd: Option<&'a BfdSettings>,
    ospf: OspfSettings,
    #[serde(flatten)]
    values: ValuesContext<'a>,
}

impl<'a> BirdConfigContext<'a> {
    fn new(cfg: &'a RouterConfig, values: &'a Values) -> Self {
        let loopbacks = cfg.node.loopback_addresses;
        Self {
            loopback: loopbacks.ipv4.0.addr(),
            ipv6_loopback: loopbacks.ipv6.0.addr(),
            as_number: cfg.bgp_as,
            router_loopback_iface: ROUTER_LOOPBACK,
            ospf_interfaces: cfg
                .ospf_interfaces
                .iter()
                .map(|s| RenderedOspfIface {
                    pattern: render_iface_pattern(s),
                })
                .collect(),
            bgp_peers: cfg
                .bgp_peers
                .iter()
                .map(|p| RenderedBgpPeer {
                    protocol_id: sanitize_protocol_id(&p.name),
                    address: p.address,
                    rr_client: p.rr_client,
                })
                .collect(),
            announce: &cfg.announce,
            learn: cfg
                .learn
                .iter()
                .map(|cidr| format!("{}+", cidr.0))
                .collect(),
            direct_interfaces: cfg
                .direct_interfaces
                .iter()
                .map(|s| RenderedDirectIface {
                    protocol_id: sanitize_protocol_id(s.as_str()),
                    pattern: render_iface_pattern(s),
                })
                .collect(),
            bfd: cfg.bfd.as_ref(),
            ospf: cfg.ospf,
            values: values.context(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::Prefix4;
    use sliplib_config::router::BgpPeerEntry;

    /// No links, peers or ranges: each test adds what it is about.
    fn config() -> RouterConfig {
        sliplib_yaml::from_str(
            "node:\n  loopback_addresses: [\"198.51.100.1/32\", \"3fff::1/128\"]\n\
             bgp_as: 64496\nrouter_loopback_addresses: [198.51.100.1/32]\n\
             ospf: {hello_s: 10, dead_s: 40, cost: 10}\nbgp_peers: []\nospf_interfaces: []\n\
             direct_interfaces: []\nlearn: []\nannounce: []\n",
        )
        .unwrap()
    }

    fn peer(name: &str, rr_client: bool) -> BgpPeerEntry {
        BgpPeerEntry {
            name: name.to_owned(),
            address: "3fff::2".parse().unwrap(),
            rr_client,
        }
    }

    fn patterns(list: &[&str]) -> Vec<InterfacePattern> {
        list.iter()
            .map(|p| InterfacePattern::try_from((*p).to_owned()).unwrap())
            .collect()
    }

    fn prefix(text: &str) -> Prefix4 {
        Prefix4::try_from(text.to_owned()).unwrap()
    }

    /// The reference render of `cfg`, without classes or vars.
    fn reference(cfg: &RouterConfig) -> String {
        render_config(
            &compile(REFERENCE_TEMPLATE).unwrap(),
            cfg,
            &Values::default(),
        )
        .unwrap()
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
        let out = reference(&cfg);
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
        let cfg = RouterConfig {
            bgp_peers: vec![peer("node-b", false)],
            ..config()
        };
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
        let conf = reference(&RouterConfig {
            bgp_peers: vec![peer("east", true), peer("west", false)],
            ..config()
        });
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
        let cfg = config();
        let values = Values::default();
        let context = serde_json::to_value(BirdConfigContext::new(&cfg, &values)).unwrap();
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

    /// BFD is what makes a dead mesh link detectable in seconds rather than at OSPF's 40s dead
    /// timer: the tunnels are WireGuard, so the interface never goes down and there is no
    /// link-state event to react to - only a timer. Both halves are asserted together because
    /// either alone is inert: a `protocol bfd` nothing requests sessions from, or `bfd on` with
    /// no protocol to serve it. Both states of the switch are asserted because leaving it on
    /// unconditionally would put control traffic through every tunnel of every mesh.
    #[test]
    fn bfd_is_configured_and_requested_only_when_the_mesh_asks_for_it() {
        let without = RouterConfig {
            ospf_interfaces: patterns(&["mesh-*"]),
            ..config()
        };
        let off = reference(&without);
        let on = reference(&RouterConfig {
            bfd: Some(
                sliplib_yaml::from_str("{min_rx_ms: 500, min_tx_ms: 300, multiplier: 5}").unwrap(),
            ),
            ..without
        });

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

        assert!(!off.contains("bfd"));
    }

    #[test]
    fn render_kernel_export_filter_installs_announce_locally() {
        let out = reference(&RouterConfig {
            announce: vec![AnnounceEntry {
                net: prefix("203.0.113.192/26"),
            }],
            ..config()
        });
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
        let out = reference(&RouterConfig {
            direct_interfaces: patterns(&["cni0", "my-bridge"]),
            ..config()
        });
        assert!(out.contains("protocol direct direct_cni0 {"));
        assert!(out.contains("protocol direct direct_my_bridge {"));
        assert!(out.contains("interface \"my-bridge\";"));
    }

    #[test]
    fn empty_learn_still_learns_and_announces_the_routes_of_other_daemons() {
        let conf = reference(&RouterConfig {
            bgp_peers: vec![peer("peer1", false)],
            ..config()
        });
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
        let conf = reference(&RouterConfig {
            bgp_peers: vec![peer("peer1", false)],
            learn: vec![prefix("203.0.113.128/26")],
            ..config()
        });
        // `all`, not a bare `learn` - without it BIRD skips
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
