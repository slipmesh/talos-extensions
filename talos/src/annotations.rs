//! What every node publishes about the mesh as annotations on its Node object, for whatever runs in
//! the cluster and needs the same facts: one source, `slipmesh.yaml`, and nothing entered twice.
//!
//! The names are those the specification of `slipmesh.yaml` lists, each with the value it carries.
//! Talos keeps the annotations it sets in step with the config: a changed value is rewritten, a
//! value no longer given is taken off the Node.

use crate::talos::table_name;
use sliplib_config::annotations::{
    INTERFACE_PREFIX_MESH, MESH_MTU, UPLINK_MARK, route_proto_id, route_table,
};
use sliplib_config::v2::network::uplink_mark;
use sliplib_mesh::Mesh;
use sliplib_yaml::Mapping;
use std::borrow::Borrow;

pub use sliplib_config::annotations::NAMESPACE;

/// The annotations of a node of `network`, by name: the prefix of every mesh interface's name, the
/// protocol number and table of each route class in the order written, `mesh_mtu`, the one MTU of
/// every mesh interface, and the uplink mark.
pub fn for_node(network: &Mesh<'_>, mesh_mtu: Option<u32>) -> Mapping {
    let classes = &network.network().routing.classes;
    let prefix = (
        INTERFACE_PREFIX_MESH.to_owned(),
        Some(network.interface_prefix().to_owned()),
    );
    let by_class = classes.iter().flat_map(|(name, class)| {
        [
            (
                route_proto_id(name.borrow()),
                Some(class.protocol.to_string()),
            ),
            (route_table(name.borrow()), Some(table_name(class.table))),
        ]
    });
    let mtu = (MESH_MTU.to_owned(), mesh_mtu.map(|mtu| mtu.to_string()));
    let uplink = (
        UPLINK_MARK.to_owned(),
        uplink_mark(classes).map(|mark| mark.to_string()),
    );
    std::iter::once(prefix)
        .chain(by_class)
        .chain([mtu, uplink])
        .filter_map(|(key, value)| Some((key.into(), value?.into())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::v2::File;
    use sliplib_yaml::Value;

    /// What a node of a network without links publishes.
    fn published(prefix: &str, classes: &str, mesh_mtu: Option<u32>) -> Vec<(String, String)> {
        let files = File::parse(&format!(
            "slipmesh: {{kind: network, version: 2, revision: 1}}\n\
             addressing: {{loopback: {{ipv4: 198.51.100.0/25, ipv6: \"3fff::/64\"}}}}\n\
             routing: {{bgp: {{as: 64496}}, classes: {classes}}}\n\
             mesh: {{interface_prefix: {prefix}, links: {{}}}}\n\
             nodes: {{a: {{platform: talos, node_id: 0.0.0.1, underlay: {{wan: {{}}}}}}}}\n"
        ))
        .unwrap();
        for_node(&Mesh::of(&files).unwrap(), mesh_mtu)
            .iter()
            .map(|(key, value)| {
                let text = |value: &Value| value.as_str().unwrap().to_owned();
                (text(key), text(value))
            })
            .collect()
    }

    #[test]
    fn the_uplink_mark_is_published_in_decimal_and_left_out_without_a_mark() {
        let uplink_mark = |mark: &str| {
            let classes = format!(
                "{{egress: {{protocol: 152, rules: {{uplink-replies: {{priority: 1000{mark}}}}}}}}}"
            );
            published("mesh-", &classes, None)
                .into_iter()
                .find(|(name, _)| name == "slipmesh.net/uplink_mark")
                .map(|(_, mark)| mark)
        };
        assert_eq!(
            uplink_mark(", mark: \"0x100000/0x100000\"").as_deref(),
            Some("1048576")
        );
        assert_eq!(uplink_mark(""), None);
    }

    #[test]
    fn a_node_publishes_each_value_it_has_under_the_namespace_in_order() {
        let owned = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
            expected
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                .collect()
        };
        // Neither sorted by name nor by number: the order they are given in.
        assert_eq!(
            published(
                "wg-",
                "{transit: {protocol: 153}, egress: {protocol: 152, table: 152}}",
                Some(1420)
            ),
            owned(&[
                ("slipmesh.net/interface_prefix.mesh", "wg-"),
                ("slipmesh.net/route_proto_id.transit", "153"),
                ("slipmesh.net/route_table.transit", "main"),
                ("slipmesh.net/route_proto_id.egress", "152"),
                ("slipmesh.net/route_table.egress", "152"),
                ("slipmesh.net/mesh_mtu", "1420"),
            ])
        );
        assert_eq!(
            published("mesh-", "{}", None),
            owned(&[("slipmesh.net/interface_prefix.mesh", "mesh-")])
        );
    }
}
