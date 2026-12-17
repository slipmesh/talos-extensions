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
use sliplib_config::v2::{ClassName, Map, network::Class};
use sliplib_yaml::Mapping;
use std::borrow::Borrow;

pub use sliplib_config::annotations::NAMESPACE;

/// What a node publishes about the mesh.
pub struct Values<'a> {
    /// What the name of every interface of a link starts with.
    pub interface_prefix: &'a str,
    /// Each route class by its name, with its protocol number and table, in the order written.
    pub classes: &'a Map<ClassName, Class>,
    /// The one MTU of every mesh interface: the largest at which a full-size packet crosses every
    /// link's underlay unfragmented.
    pub mesh_mtu: Option<u32>,
}

/// The mark of the rule `uplink-replies` of the class `egress`, without its mask.
fn uplink_mark(classes: &Map<ClassName, Class>) -> Option<u32> {
    let rule = classes.get("egress")?.rules.get("uplink-replies")?;
    Some(rule.mark?.value.get())
}

/// The annotations of a node with `values`, by name, in the order of `values`.
pub fn for_node(values: &Values) -> Mapping {
    let prefix = (
        INTERFACE_PREFIX_MESH.to_owned(),
        Some(values.interface_prefix.to_owned()),
    );
    let classes = values.classes.iter().flat_map(|(name, class)| {
        [
            (
                route_proto_id(name.borrow()),
                Some(class.protocol.to_string()),
            ),
            (route_table(name.borrow()), Some(table_name(class.table))),
        ]
    });
    let mtu = (
        MESH_MTU.to_owned(),
        values.mesh_mtu.map(|mtu| mtu.to_string()),
    );
    let uplink = (
        UPLINK_MARK.to_owned(),
        uplink_mark(values.classes).map(|mark| mark.to_string()),
    );
    std::iter::once(prefix)
        .chain(classes)
        .chain([mtu, uplink])
        .filter_map(|(key, value)| Some((key.into(), value?.into())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names_and_values(annotations: &Mapping) -> Vec<(&str, &str)> {
        annotations
            .iter()
            .map(|(key, value)| (key.as_str().unwrap(), value.as_str().unwrap()))
            .collect()
    }

    fn uplink_mark_of(classes: &str) -> Option<String> {
        let classes = sliplib_yaml::from_str(classes).unwrap();
        let published = for_node(&Values {
            interface_prefix: "mesh-",
            classes: &classes,
            mesh_mtu: None,
        });
        published
            .get("slipmesh.net/uplink_mark")
            .map(|mark| mark.as_str().unwrap().to_owned())
    }

    #[test]
    fn the_uplink_mark_is_the_one_of_the_uplink_replies_rule_of_egress_in_decimal_without_its_mask()
    {
        let rule = |mark: &str| {
            format!(
                "{{egress: {{protocol: 152, rules: {{uplink-replies: {{priority: 1000, mark: \"{mark}\"}}}}}}}}"
            )
        };
        assert_eq!(
            uplink_mark_of(&rule("0x100000/0x100000")).as_deref(),
            Some("1048576")
        );
        assert_eq!(
            uplink_mark_of(&rule("0x100000")).as_deref(),
            Some("1048576")
        );
    }

    #[test]
    fn there_is_no_uplink_mark_without_the_class_the_rule_or_its_mark() {
        for classes in [
            "{}",
            "{transit: {protocol: 153, rules: {uplink-replies: {priority: 1000, mark: \"0x100000\"}}}}",
            "{egress: {protocol: 152}}",
            "{egress: {protocol: 152, rules: {other: {priority: 1000, mark: \"0x100000\"}}}}",
            "{egress: {protocol: 152, rules: {uplink-replies: {priority: 1000}}}}",
        ] {
            assert_eq!(uplink_mark_of(classes), None, "{classes}");
        }
    }

    #[test]
    fn a_node_publishes_each_value_it_has_under_the_namespace_in_order() {
        // Neither sorted by name nor by number: the order they are given in.
        let classes = sliplib_yaml::from_str(
            "{transit: {protocol: 153}, egress: {protocol: 152, table: 152}}",
        )
        .unwrap();
        let none = Map::new();
        for (values, published) in [
            (
                Values {
                    interface_prefix: "wg-",
                    classes: &classes,
                    mesh_mtu: Some(1420),
                },
                vec![
                    ("slipmesh.net/interface_prefix.mesh", "wg-"),
                    ("slipmesh.net/route_proto_id.transit", "153"),
                    ("slipmesh.net/route_table.transit", "main"),
                    ("slipmesh.net/route_proto_id.egress", "152"),
                    ("slipmesh.net/route_table.egress", "152"),
                    ("slipmesh.net/mesh_mtu", "1420"),
                ],
            ),
            (
                Values {
                    interface_prefix: "mesh-",
                    classes: &none,
                    mesh_mtu: None,
                },
                vec![("slipmesh.net/interface_prefix.mesh", "mesh-")],
            ),
        ] {
            assert_eq!(names_and_values(&for_node(&values)), published);
        }
    }
}
