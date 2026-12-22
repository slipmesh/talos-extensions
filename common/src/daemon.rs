//! A daemon's config: what every platform shares, and where it serves its metrics.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sliplib_config::awg::AwgConfig;
use sliplib_config::router::RouterConfig;
use std::net::SocketAddr;
use std::path::Path;

/// Where Talos mounts the config `slipmesh-talos` writes for `mesh`, and the only place `mesh` reads
/// one.
pub const MESH_CONFIG_PATH: &str = "/etc/talos-extensions/mesh.yaml";
/// Where Talos mounts the config `slipmesh-talos` writes for `router`, and the only place `router`
/// reads one.
pub const ROUTER_CONFIG_PATH: &str = "/etc/talos-extensions/router.yaml";

/// Where a daemon serves its Prometheus endpoint.
#[derive(Deserialize, Serialize, Debug, PartialEq, Clone)]
pub struct MetricsConfig {
    /// On the node's IPv4 loopback: inside the overlay alone, and kubelet's `InternalIP`, by which
    /// Prometheus finds the node.
    pub listen: SocketAddr,
}

/// A daemon's own keys, beside the shared ones.
#[derive(Deserialize)]
struct OwnKeys {
    metrics: Option<MetricsConfig>,
}

/// What the generator writes: [`DaemonConfig::read`] reads it back.
#[derive(Serialize, Debug, PartialEq)]
pub struct DaemonConfig<Shared> {
    #[serde(flatten)]
    pub shared: Shared,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<MetricsConfig>,
}

pub type MeshDaemonConfig = DaemonConfig<AwgConfig>;
pub type RouterDaemonConfig = DaemonConfig<RouterConfig>;

impl<Shared: DeserializeOwned> DaemonConfig<Shared> {
    /// Read twice, the shared keys and the daemon's own, each from the text.
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            shared: sliplib_yaml::read::<Shared>(path)?,
            metrics: sliplib_yaml::read::<OwnKeys>(path)?.metrics,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: &str = "node:\n  loopback_addresses: [\"198.51.100.1/32\", \"3fff::1/128\"]\nbgp_as: 64496\n\
                          router_loopback_addresses: [198.51.100.1/32]\nospf: {hello_s: 10, dead_s: 40, cost: 10}\nbgp_peers: []\nospf_interfaces: []\ndirect_interfaces: []\nlearn: []\nannounce: []\n";

    fn metrics(listen: &str) -> Option<MetricsConfig> {
        Some(MetricsConfig {
            listen: listen.parse().unwrap(),
        })
    }

    /// `text` as a daemon's file.
    fn file(text: &str) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        file
    }

    #[test]
    fn what_the_generator_writes_for_each_daemon_reads_back_the_same() {
        let mesh = MeshDaemonConfig {
            shared: sliplib_yaml::from_str(
                "interface_prefix: mesh-\ninterfaces:\n  - {name: mesh-a, listen_port: 51820, addresses: [\"fe80::1/64\"], \
                 private_key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\", obfuscation: {}, peers: []}\n",
            )
            .unwrap(),
            metrics: metrics("198.51.100.1:9586"),
        };
        let written = file(&sliplib_yaml::to_string(&mesh).unwrap());
        assert_eq!(MeshDaemonConfig::read(written.path()).unwrap(), mesh);
        let router = RouterDaemonConfig {
            shared: sliplib_yaml::from_str(ROUTER).unwrap(),
            metrics: metrics("198.51.100.1:9324"),
        };
        let written = file(&sliplib_yaml::to_string(&router).unwrap());
        assert_eq!(RouterDaemonConfig::read(written.path()).unwrap(), router);
    }

    #[test]
    fn a_config_without_a_metrics_section_has_none() {
        let cfg =
            MeshDaemonConfig::read(file("interface_prefix: mesh-\ninterfaces: []").path()).unwrap();
        assert_eq!(cfg.metrics, None);
    }
}
