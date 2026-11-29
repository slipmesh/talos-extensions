//! Removes the `amneziawg`-kind interfaces of the links' prefix that the config does not name. An
//! interface of another prefix belongs to someone else on the node and stays.

use anyhow::Result;
use common::netlink::rt::RtClient;
use std::collections::HashSet;

pub async fn gc(rt: &RtClient, prefix: &str, desired_names: &HashSet<&str>) -> Result<()> {
    let links = rt.list_links_by_kind("amneziawg").await?;
    for (name, index) in stale(&links, prefix, desired_names) {
        tracing::info!(iface = name, "removing interface no longer in config");
        rt.delete_link(*index).await?;
    }
    Ok(())
}

fn stale<'a>(
    links: &'a [(String, u32)],
    prefix: &str,
    desired_names: &HashSet<&str>,
) -> impl Iterator<Item = &'a (String, u32)> {
    links
        .iter()
        .filter(move |(name, _)| name.starts_with(prefix) && !desired_names.contains(name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_interface_of_the_prefix_the_config_does_not_name_is_stale() {
        let links = [
            ("mesh-a".to_owned(), 1),
            ("mesh-gone".to_owned(), 2),
            ("rw-north".to_owned(), 3),
        ];
        let removed: Vec<_> = stale(&links, "mesh-", &HashSet::from(["mesh-a"])).collect();
        assert_eq!(removed, [&("mesh-gone".to_owned(), 2)]);
    }
}
