//! Route reflectors between real BIRDs, each node in a network namespace of its own, their configs
//! rendered from one `slipmesh.yaml`. Run as the README's Development section says.

use common::template::Values;
use router::{bird_conf, birdc};
use sliplib_config::router::OspfSettings;
use sliplib_config::v2::File;
use sliplib_mesh::Mesh;
use sliplib_mesh::render::{NodeConfigs, node_configs};
use sliplib_net::testing::own_network_namespace;
use sliplib_secrets::wireguard::PrivateKey;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Two regions of two reflectors and two clients each, and two nodes between them.
const NODES: [&str; 10] = ["e1", "e2", "a", "b", "w1", "w2", "c", "d", "t1", "t2"];

/// The nodes of `STOPPED` are on no shortest path, so stopping them changes no IGP route, and no two
/// shortest paths are equal.
const LINKS: &str = "a-b a-e1 b-e1 a-e2 b-e2 e1-e2 c-d c-w1 d-w1 c-w2 d-w2 w1-w2 \
                     e1-w1 e1-t1 w1-t1 e1-t2 w1-t2 t1-t2";

const STOPPED: [&str; 3] = ["e2", "w2", "t2"];

/// Announced by a client of each region.
const SHARED: &str = "203.0.113.0/26";
const EGRESS_V4: &str = "198.18.0.0/24";
const EGRESS_V6: &str = "2001:db8:1::/64";
const CLASSES: &str = "classes: {egress: {protocol: 152, table: 152, rules: {}}}";

const REGIONS: &str = "east: {reflectors: [e1, e2], clients: [a, b]}, \
                       west: {reflectors: [w1, w2], clients: [c, d]}";
const BACKBONE: &str = "backbone: {reflectors: [t1, t2], clients: [e1, e2, w1, w2]}";

struct Layout {
    name: &'static str,
    sessions: String,
    /// Whom each node holds a session with.
    peers: [(&'static str, &'static str); 10],
}

fn layouts() -> [Layout; 3] {
    [
        Layout {
            name: "full mesh",
            sessions: String::new(),
            peers: NODES.map(|node| (node, "all")),
        },
        Layout {
            name: "two regions",
            sessions: REGIONS.to_owned(),
            peers: [
                ("e1", "e2 a b w1 w2 t1 t2"),
                ("e2", "e1 a b w1 w2 t1 t2"),
                ("a", "e1 e2"),
                ("b", "e1 e2"),
                ("w1", "e1 e2 w2 c d t1 t2"),
                ("w2", "e1 e2 w1 c d t1 t2"),
                ("c", "w1 w2"),
                ("d", "w1 w2"),
                ("t1", "e1 e2 w1 w2 t2"),
                ("t2", "e1 e2 w1 w2 t1"),
            ],
        },
        Layout {
            name: "two regions under a backbone",
            sessions: format!("{BACKBONE}, {REGIONS}"),
            peers: [
                ("e1", "a b t1 t2"),
                ("e2", "a b t1 t2"),
                ("a", "e1 e2"),
                ("b", "e1 e2"),
                ("w1", "c d t1 t2"),
                ("w2", "c d t1 t2"),
                ("c", "w1 w2"),
                ("d", "w1 w2"),
                ("t1", "e1 e2 w1 w2 t2"),
                ("t2", "e1 e2 w1 w2 t1"),
            ],
        },
    ]
}

fn mesh_files(sessions: &str) -> File {
    let nodes: String = NODES
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let announce = if ["a", "c"].contains(name) {
                SHARED
            } else {
                ""
            };
            format!(
                "  {name}: {{platform: talos, node_id: 0.0.0.{id}, \
                 underlay: {{wan: {{endpoint: {{ipv4: 192.0.2.{id}}}}}}}, \
                 wireguard: {{private_key: {}}}, routing: {{announce: [{announce}]}}}}\n",
                PrivateKey::generate().expose(),
                id = index + 1,
            )
        })
        .collect();
    let links: String = LINKS
        .split_whitespace()
        .enumerate()
        .map(|(index, link)| {
            let (a, b) = link.split_once('-').unwrap();
            format!(
                "    {link}: {{type: wireguard, ends: {{{a}: {{}}, {b}: {{}}}}, \
                 wireguard: {{port: {}}}}}\n",
                51000 + index
            )
        })
        .collect();
    File::parse(&format!(
        "slipmesh: {{kind: network, version: 2, revision: 1}}\n\
         addressing: {{loopback: {{ipv4: 198.51.100.0/25, ipv6: \"3fff:0:0:1::/64\"}}}}\n\
         routing: {{bgp: {{as: 64496, sessions: {{{sessions}}}}}}}\n\
         mesh:\n  interface_prefix: mesh-\n  links:\n{links}nodes:\n{nodes}"
    ))
    .unwrap()
}

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// By table and prefix.
type Routes = BTreeMap<(&'static str, String), String>;

struct Node {
    name: &'static str,
    /// Holds the node's network namespace open.
    netns: Child,
    bird: Option<Child>,
    socket: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        for child in self.bird.iter_mut().chain([&mut self.netns]) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Node {
    fn start_netns(name: &'static str, directory: &Path) -> Self {
        let mut netns = Command::new("unshare")
            .args(["-n", "sh", "-c", "echo ready; exec sleep infinity"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(netns.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        Self {
            name,
            netns,
            bird: None,
            socket: directory.join(format!("{name}.ctl")),
        }
    }

    fn exec(&self, program: &str, args: &str) -> String {
        run(Command::new("nsenter")
            .args(["-t", &self.netns.id().to_string(), "-n", program])
            .args(args.split_whitespace()))
    }

    fn ip(&self, args: &str) -> String {
        self.exec("ip", args)
    }

    fn start_bird(&mut self, directory: &Path, config: &str) {
        let path = directory.join(format!("{}.conf", self.name));
        std::fs::write(&path, config).unwrap();
        let log = std::fs::File::create(directory.join(format!("{}.log", self.name))).unwrap();
        let bird = std::env::var_os("BIRD").expect("BIRD names the bird binary to test against");
        self.bird = Some(
            Command::new("nsenter")
                .args(["-t", &self.netns.id().to_string(), "-n"])
                .arg(bird)
                .arg("-f")
                .arg("-c")
                .arg(&path)
                .arg("-s")
                .arg(&self.socket)
                .stderr(log)
                .spawn()
                .unwrap(),
        );
    }

    async fn birdc(&self, command: &str) -> String {
        let reply = birdc::command(&self.socket, command).await.unwrap();
        assert!(
            !reply.is_error(),
            "{}: {command}: {}",
            self.name,
            reply.text
        );
        reply.text
    }

    /// Its sessions by the peer's name, one not established marked so.
    async fn peers(&self) -> BTreeSet<String> {
        self.birdc("show protocols")
            .await
            .lines()
            .filter_map(|line| {
                let peer = line.split_whitespace().next()?.strip_prefix("ibgp6_")?;
                let down = if line.contains("Established") {
                    ""
                } else {
                    " (down)"
                };
                Some(format!("{peer}{down}"))
            })
            .collect()
    }

    /// What BIRD installed: the next hop, the interface and the source.
    fn routes(&self) -> Routes {
        // By `all`: a table nothing was ever written to is an error to `ip`.
        let v4 = self.ip("-4 route show table all proto bird");
        let v6 = self.ip("-6 route show table all proto bird");
        let egress = |line: &&str| line.contains(" table 152 ");
        v4.lines()
            // `main`'s IPv6 routes are OSPF's.
            .chain(v6.lines().filter(egress))
            .map(|line| {
                let table = if egress(&line) { "152" } else { "main" };
                let (prefix, rest) = line.split_once(' ').unwrap();
                ((table, prefix.to_owned()), rest.trim().to_owned())
            })
            .collect()
    }

    /// Down as on SIGTERM: its sessions closed and its routes withdrawn.
    async fn stop(&mut self) {
        self.birdc("down").await;
        self.bird.take().unwrap().wait().unwrap();
    }
}

struct Net {
    nodes: Vec<Node>,
    directory: PathBuf,
}

impl Net {
    fn start(name: &str, files: &File) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "reflectors-{}-{}",
            std::process::id(),
            name.replace(' ', "-")
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mesh = Mesh::of(files).unwrap();
        let configs: Vec<NodeConfigs> = NODES
            .iter()
            .map(|name| node_configs(&mesh, name).unwrap())
            .collect();
        let mut nodes: Vec<Node> = NODES
            .iter()
            .map(|name| Node::start_netns(name, &directory))
            .collect();
        for link in LINKS.split_whitespace() {
            let (a, b) = link.split_once('-').unwrap();
            let pid = |name: &str| nodes.iter().find(|n| n.name == name).unwrap().netns.id();
            sliplib_net::testing::ip(&format!(
                "link add mesh-{b} netns {} type veth peer name mesh-{a} netns {}",
                pid(a),
                pid(b)
            ));
        }
        for (node, config) in nodes.iter().zip(&configs) {
            node.exec(
                "sysctl",
                "-qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
            );
            node.ip("link set lo up");
            node.ip("link add router-lo type dummy");
            let lo = config
                .router
                .router_loopback_addresses
                .iter()
                .map(|address| ("router-lo", address));
            let links = config.awg.interfaces.iter().flat_map(|interface| {
                interface
                    .addresses
                    .iter()
                    .map(|address| (interface.name.as_str(), address))
            });
            for interface in ["router-lo"]
                .into_iter()
                .chain(config.awg.interfaces.iter().map(|i| i.name.as_str()))
            {
                // Its own link-local only: OSPF would name a random one as the next hop.
                node.ip(&format!("link set {interface} addrgenmode none"));
                node.ip(&format!("link set {interface} up"));
            }
            for (interface, address) in lo.chain(links) {
                node.ip(&format!("addr add {} dev {interface} nodad", address.0));
            }
        }
        let template = bird_conf::compile(bird_conf::REFERENCE_TEMPLATE).unwrap();
        let values: Values = sliplib_yaml::from_str(CLASSES).unwrap();
        for (node, config) in nodes.iter_mut().zip(configs) {
            let mut router = config.router;
            router.ospf = OspfSettings {
                hello_s: 1,
                dead_s: 4,
                ..router.ospf
            };
            let rendered = bird_conf::render_config(&template, &router, &values).unwrap();
            node.start_bird(&directory, &rendered);
        }
        Self { nodes, directory }
    }

    fn node(&mut self, name: &str) -> &mut Node {
        self.nodes
            .iter_mut()
            .find(|node| node.name == name)
            .unwrap()
    }

    fn running(&self) -> impl Iterator<Item = &Node> {
        self.nodes.iter().filter(|node| node.bird.is_some())
    }

    fn routes(&self) -> BTreeMap<&'static str, Routes> {
        self.running()
            .map(|node| (node.name, node.routes()))
            .collect()
    }

    /// The nodes a packet for the shared prefix goes through from `name`, up to one that
    /// announces it.
    fn way(&self, name: &str) -> Vec<String> {
        let mut way = vec![name.to_owned()];
        loop {
            let at = self
                .running()
                .find(|n| n.name == way.last().unwrap())
                .unwrap();
            let routes = at.routes();
            let Some(route) = routes.get(&("main", SHARED.to_owned())) else {
                way.push("no route".to_owned());
                return way;
            };
            let device = route
                .split_whitespace()
                .skip_while(|word| *word != "dev")
                .nth(1)
                .unwrap();
            let Some(next) = device.strip_prefix("mesh-") else {
                return way;
            };
            let looped = way.iter().any(|passed| passed == next);
            way.push(next.to_owned());
            if looped {
                return way;
            }
        }
    }

    /// The node each running node's way to the shared prefix ends at.
    fn exits(&self) -> BTreeMap<&'static str, String> {
        self.running()
            .map(|node| (node.name, self.way(node.name).pop().unwrap()))
            .collect()
    }
}

/// Until `read` gives what `wanted` accepts.
async fn settle<T: Debug + PartialEq>(
    what: &str,
    mut read: impl AsyncFnMut() -> T,
    wanted: impl Fn(&T) -> bool,
) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let found = read().await;
        if wanted(&found) {
            return found;
        }
        assert!(Instant::now() < deadline, "{what}: {found:#?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn expected_peers(layout: &Layout) -> BTreeMap<&'static str, BTreeSet<String>> {
    layout
        .peers
        .into_iter()
        .map(|(node, peers)| {
            let peers = match peers {
                "all" => NODES
                    .iter()
                    .filter(|peer| **peer != node)
                    .map(|p| p.to_string())
                    .collect(),
                listed => listed.split_whitespace().map(str::to_owned).collect(),
            };
            (node, peers)
        })
        .collect()
}

/// The node's IPv4 loopback, as `ip` lists it.
fn loopback(node: &str) -> String {
    let index = NODES.iter().position(|name| *name == node).unwrap();
    format!("198.51.100.{}", index + 1)
}

/// Every other node's loopback, the shared prefix, and on every node but `a`, which is the exit,
/// the egress routes of both families.
fn complete(node: &str, routes: &Routes) -> bool {
    let loopbacks = NODES
        .iter()
        .filter(|other| **other != node)
        .all(|other| routes.contains_key(&("main", loopback(other))));
    let egress = [EGRESS_V4, EGRESS_V6]
        .iter()
        .all(|prefix| routes.contains_key(&("152", prefix.to_string())));
    loopbacks && routes.contains_key(&("main", SHARED.to_owned())) && (egress || node == "a")
}

#[tokio::test]
#[ignore = "needs its own network namespace"]
async fn reflectors_route_as_the_full_mesh_does() {
    own_network_namespace();
    let mut one_origin = Vec::new();
    for layout in layouts() {
        let name = layout.name;
        let mut net = Net::start(name, &mesh_files(&layout.sessions));
        for (prefix, family) in [(EGRESS_V4, "-4"), (EGRESS_V6, "-6")] {
            net.node("a").ip(&format!(
                "{family} route add {prefix} dev router-lo table 152 proto 152"
            ));
        }
        // A session that found no route at its start would wait BIRD's two minutes to retry.
        settle(
            &format!("{name}: OSPF"),
            async || {
                net.running()
                    .map(|node| {
                        node.ip("-6 route show root 3fff:0:0:1::/64 proto bird")
                            .lines()
                            .count()
                    })
                    .collect::<Vec<_>>()
            },
            |routes| routes.iter().all(|count| *count == NODES.len()),
        )
        .await;
        for node in net.running() {
            node.birdc("restart \"ibgp6*\"").await;
        }
        let expected = expected_peers(&layout);
        settle(
            &format!("{name}: sessions"),
            async || {
                let mut held = BTreeMap::new();
                for node in net.running() {
                    held.insert(node.name, node.peers().await);
                }
                held
            },
            |held| *held == expected,
        )
        .await;

        let routes = settle(
            &format!("{name}: routes"),
            async || net.routes(),
            |routes| routes.iter().all(|(node, routes)| complete(node, routes)),
        )
        .await;
        for node in NODES {
            let way = net.way(node);
            let exit = way.last().unwrap();
            assert!(exit == "a" || exit == "c", "{name}: {way:?}");
        }
        let own: BTreeMap<_, _> = routes
            .into_iter()
            .map(|(node, mut routes)| {
                routes.remove(&("main", SHARED.to_owned()));
                (node, routes)
            })
            .collect();

        for stopped in STOPPED {
            net.node(stopped).stop().await;
        }
        let without_the_stopped: BTreeMap<_, _> = own
            .iter()
            .filter(|(node, _)| !STOPPED.contains(node))
            .map(|(node, routes)| {
                let mut routes = routes.clone();
                for stopped in STOPPED {
                    routes.remove(&("main", loopback(stopped)));
                }
                (*node, routes)
            })
            .collect();
        settle(
            &format!("{name}: one reflector of each group stopped"),
            async || {
                let mut routes = net.routes();
                for routes in routes.values_mut() {
                    routes.remove(&("main", SHARED.to_owned()));
                }
                routes
            },
            |routes| *routes == without_the_stopped,
        )
        .await;

        for (withdrawing, other) in [("a", "c"), ("c", "a")] {
            net.node(withdrawing).birdc("disable ANNOUNCE").await;
            settle(
                &format!("{name}: {withdrawing} withdraws"),
                async || net.exits(),
                |exits| exits.values().all(|exit| exit == other),
            )
            .await;
            net.node(withdrawing).birdc("enable ANNOUNCE").await;
            settle(
                &format!("{name}: {withdrawing} announces again"),
                async || net.exits(),
                |exits| {
                    exits
                        .get(withdrawing)
                        .is_some_and(|exit| exit == withdrawing)
                },
            )
            .await;
        }
        one_origin.push((name, own));
        std::fs::remove_dir_all(&net.directory).unwrap();
    }

    let (_, mesh) = &one_origin[0];
    for (name, routes) in &one_origin[1..] {
        for node in NODES {
            assert_eq!(routes[node], mesh[node], "{name}: {node}");
        }
    }
}
