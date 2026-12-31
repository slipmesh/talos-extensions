# talos-extensions

The Rust workspace behind the slipmesh Talos system extensions: three daemons that bring up a
node's mesh networking with no Kubernetes API involved, plus the offline generator that writes
their config.

| crate | binary | runs | what it does |
| --- | --- | --- | --- |
| `mesh` | `mesh` | on the node, as `ext-mesh` | brings up AmneziaWG interfaces and peers over netlink |
| `router` | `router` | on the node, as `ext-router` | renders BIRD config (OSPFv3 + iBGP), supervises `bird` |
| `firewall` | `firewall` | on the node, as `ext-firewall` | applies an nftables ruleset and keeps it applied |
| `slipmesh-talos` | `slipmesh-talos` | on your workstation | renders every `talos` node's patch from the files of `slipmesh.yaml` |
| `common` | — | — | the daemons' config files and template loading |

This repository produces plain binaries and nothing else. They ship in the
`ghcr.io/slipmesh/talos-extensions` image with their `extension-services/` specs, and
[talos-installer](https://github.com/slipmesh/talos-installer) takes that image by digest,
packages each daemon into a Talos system extension and bakes the extensions into an installer.

Every daemon here is driven by a static file placed in the machine config, read once at startup —
no API client, no CRDs, no cluster membership required.

---

## `mesh`: AmneziaWG interfaces from a static file

### One interface shape

Every interface is the same shape: a name, addresses, a private key, and a list of peers. A mesh
peer's `allowed_ips` are `0.0.0.0/0` and `::/0`: what goes into a link is decided by routing, not by
the tunnel. `mesh` installs no routes. An interface
with a `fwmark` puts it on its own outer packets, which is how the routing rule of the mark keeps
them out of the `egress` table; without one, `mesh` sends none, and the mark the interface has
stays.

### Config

Read from a fixed path (`/etc/talos-extensions/mesh.yaml` inside the container) - never an
environment variable or CLI flag. The whole file is rendered into the node's machine config as an
`ExtensionServiceConfig` document's `configFiles[].content`. See talos-installer's
[docs/mesh.md](https://github.com/slipmesh/talos-installer/blob/main/docs/mesh.md) for a full
machine config example.

```yaml
interface_prefix: mesh-                # the links' interfaces; required
interfaces:
  - name: mesh-a1b2c3d4
    listen_port: 51820
    addresses: ["fe80::a1b2:c3d4/64"]
    private_key: "...base64, this node's own..."
    obfuscation: {jc: 4, jmin: 40, jmax: 70, h1: 1, h2: 2, h3: 3, h4: 4}
    mtu: 1420                          # unset leaves the kernel's default
    peers:
      - public_key: "...peer's base64 public key..."
        name: node-b                   # for display only
        endpoint: {ipv4: 192.0.2.7, port: 51820}   # resolved in this family only
        allowed_ips: ["0.0.0.0/0", "::/0"]
  - name: mesh-e5f6a7b8
    listen_port: 51821
    addresses: ["fe80::a1b2:c3d4/64"]
    private_key: "...base64, this node's own..."
    peers:
      - public_key: "...peer's base64 public key..."
        name: node-c
        # no endpoint -> waited for, not dialed
        allowed_ips: ["0.0.0.0/0", "::/0"]
    obfuscation:
      jc: 4
      jmin: 40
      jmax: 70
      s1: 50
      s2: 100
      h1: 5-1000                       # a header is one number or a range lo-hi
      h2: 1001
      h3: 1002
      h4: 1003
      s3: 60                           # junk size, cookie-reply packets
      s4: 20                           # junk size, transport (data) packets; lowers the MTU that fits
      i1: "<b 0xabcd><r 16>"           # decoy/cover packet header spec
      header_protection_key: "...base64, same wire format as private_key..."  # every peer needs it
      content_padding_addition: 0-128  # bytes; a number or a range, ends up to 65535
      rekey_after_time: 100-140        # seconds
      max_handshake_attempts: 90
      random_trailers: true            # 3.1: pad outgoing packets to a varying length; both ends
      disable_cookies: true            # 3.1: never send cookie replies
metrics:
  listen: "198.51.100.4:9586"           # omit the whole section to serve nothing
```

**Private keys always come from the config - this binary never generates or persists one.** Give a
node its own per-interface key, or the same key in every node's config where one shared identity is
needed. The same applies to `header_protection_key`.

A peer with an `endpoint` is one this node dials, and after a time of silence it is sent a packet,
so that a NAT on the way keeps the tunnel's mapping. `persistent_keepalive` on the peer sets that
time in seconds: a number, or a range `lo-hi` that starts at 1 or above, from which the kernel
module draws at every timer; `0`, or leaving it out, sends none. `slipmesh-talos` writes one for every
peer with an `endpoint`, and none for a peer without one, which is only waited for.

**Every AmneziaWG obfuscation parameter is exposed**, through 3.1. See
`sliplib_config::Obfuscation`'s doc comment for the full field list and what each one does.
`header_protection_key` belongs to the interface: every peer of that interface needs the same key
and the same `s1`..`s4`, and there is no per-peer switch. The module has no way to take a key off an
interface, so a key removed from the config stays in force until the interface is created anew, at
the next boot; until then a config that drops the key and takes any of `s1`..`s4` below 12 is
refused by the module on every start. `mesh` refuses an interface whose obfuscation the module would
refuse (`sliplib_config::Obfuscation::validate`) without touching it, brings up the others, then
exits and is restarted, so metrics wait until the config is fixed. `slipmesh-talos`
refuses to render it.

`h1`..`h4` and the six values `content_padding_addition`, `rekey_after_time`, `rekey_timeout`,
`reject_after_time`, `keepalive_timeout` and `max_handshake_attempts` are each a number or a range
written `lo-hi`, with ends up to 65535. Both ends of a tunnel carry the same four header ranges. The
six values need not be equal on the two ends, but an end that sends without hearing back starts a
new handshake after its own `keepalive_timeout` plus `rekey_timeout`, so a `keepalive_timeout` above
that sum on the other end makes one-way traffic re-handshake. Zero or an unset one leaves a timing
value to the module's own constants. All six are sent on every start, so a value taken out of
the config is taken off the interface, and so is a decoy, `i1`..`i5`. A non-zero
`content_padding_addition` replaces the padding of a data packet, `random_trailers`' included.
`rekey_after_time` has to end below 180: the module stops using a key 180 seconds after its
handshake. Keep it well below; the module's own value is 120.

Of the two 3.1 switches, `random_trailers` has to be the same on both ends: an end without it drops
what an end with it sends. `disable_cookies` is each end's own.

Both are sent explicitly on every start, set or not: an omitted attribute leaves the
kernel's current value alone. A module older than 3.1 refuses them, and with them the whole
`SetDevice`, so the interface stays unconfigured: `mesh` needs AmneziaWG 3.1 or later.

### Ownership: the `amneziawg` interfaces of the links' prefix

On every start, `mesh` deletes each interface whose netlink link-kind (`IFLA_INFO_KIND`, what
`ip -d link show` reports as `type amneziawg`) is `amneziawg`, whose name starts with the config's
`interface_prefix`, and which the config does not name. An `amneziawg` interface of
another prefix is someone else's on the node, and `mesh` leaves it alone.

### Metrics

With a `metrics` section in the config, `mesh` serves `GET /metrics` on that address; without one it
opens nothing. `slipmesh-talos` (below) renders the section from the `talos` `platform` document's
`metrics.mesh.port`, binding it to the node's own v4 mesh loopback - the address kubelet reports as
`InternalIP`, so Prometheus reaches it through node discovery plus a port relabel. That address
belongs to `ext-router`, so until it appears the scrape fails.

| metric | type | meaning |
| --- | --- | --- |
| `slipmesh_mesh_peer_last_handshake_seconds` | gauge | unix time; no series at all if the peer never handshook |
| `slipmesh_mesh_peer_rx_bytes_total` / `..._tx_bytes_total` | counter | per-peer traffic |
| `slipmesh_mesh_interface_peers` | gauge | peers *configured*, by `interface` |
| `slipmesh_mesh_interface_dump_ok` | gauge | 1/0 per interface, this scrape |
| `slipmesh_build_info` | gauge | `component="mesh"`, `version` |

Peer series carry `interface`, `peer` (the base64 public key) and `peer_name` (the config's own
name for it, empty when it has none).

A peer removed from the config disappears on the next scrape, and a peer the kernel still has but
the config no longer names is not reported at all.

### Restarts are the reload mechanism

Talos restarts an extension service's container whenever its `ExtensionServiceConfig` changes,
regardless of the service's own `restart:` policy, so `mesh` never watches its config file: a config
edit always means a fresh process. Startup converges on what the kernel already has - links,
addresses and peers - rather than assuming nothing exists.
`extension-services/mesh.yaml` sets `restart: always`.

The stop itself changes nothing: on SIGTERM, which is how Talos stops a service, `mesh` exits and
leaves its interfaces and peers as they are, so a restart does not take the mesh down.

---

## `router`: BIRD-based OSPF/iBGP routing, also driven by a static file

`router` reads two files at startup - `/etc/talos-extensions/router.yaml`, the facts, and
`/etc/talos-extensions/router.conf.j2`, BIRD's config as a template of them - renders the one with
the other, and spawns `bird` as a supervised child process, staged into the same
`rootfs/usr/local/lib/containers/router/` directory as the `router` binary itself. It talks to BIRD
over BIRD's own control socket protocol directly, so no `birdc` binary is shipped.

On SIGTERM `router` passes the signal on to `bird`, whose own shutdown closes the BGP sessions with a
NOTIFICATION and withdraws the routes it exported to the kernel, and exits once `bird` has. A `bird`
still running 8 s later is killed, ahead of Talos's own SIGKILL at 10 s.

`router.yaml` declares the whole topology:

- `node.loopback_addresses` - this node's own IPv4+IPv6 loopback identity;
- `router_loopback_addresses` - every address of `router-lo`, the dummy interface `router` creates,
  applied as written; any other address there is removed;
- `bgp_peers` - the name + IPv6 loopback of every node it holds an iBGP session with, and whether
  that peer is its route reflector client (`rr_client`);
- `ospf` - `hello_s`, `dead_s` and `cost` of the mesh interfaces;
- `ospf_interfaces` - interface names, or a prefix and `*` like `"mesh-*"` - fed straight into
  BIRD's own `interface` clause;
- `direct_interfaces` - interfaces whose own addresses should be announced (`protocol direct`);
- `learn` - IPv4 CIDRs: any kernel route equal to or inside one is picked up and re-announced over
  iBGP, whoever installed it. This is how a node's pod subnet gets announced without naming the
  CNI's interface;
- `announce` - static routes to redistribute;
- `classes` and `vars` (optional) - the route classes of `slipmesh.yaml`, in its shape, and those of
  this node's `vars` that the template reads, given to it in the shape below and read by nothing
  else.

See the doc comments of `sliplib_config::router::RouterConfig` for the full schema, with
`metrics` from `common/src/daemon.rs`, `classes` and `vars` from `common/src/template.rs`, and the
template below for how each field becomes BIRD config.

### The `bird.conf` template

`router.conf.j2` is a [minijinja](https://docs.rs/minijinja) template, rendered once, at start. It
sees these variables, every value from `router.yaml` already sanitized for where BIRD syntax puts
it:

| variable | value |
| --- | --- |
| `loopback`, `ipv6_loopback` | this node's loopbacks |
| `as_number` | `bgp_as` |
| `router_loopback_iface` | the dummy interface carrying the loopbacks, `router-lo` |
| `ospf_interfaces` | `{pattern}` each: the entry as an `interface` clause takes it |
| `bgp_peers` | `{protocol_id, address, rr_client}` each |
| `direct_interfaces` | `{protocol_id, pattern}` each |
| `announce` | `{net}` each |
| `learn` | the `learn` CIDRs, each with BIRD's `+` |
| `bfd` | `{min_rx_ms, min_tx_ms, multiplier}`, or none |
| `ospf` | `{hello_s, dead_s, cost}` |
| `classes` | the route classes by name: `protocol`; `table`, or none; `rules` by name, each `{priority, mark, lookup}`, `mark` as `{value, mask}` in `0x` form, or none, and `lookup` `main`, or none for the class's table. Empty without `classes` |
| `vars` | `vars` as YAML reads it, empty without it |

A template reads a class, a rule or a value that a node may lack behind `is defined`, the outer
name first: `{% if classes.egress is defined and classes.egress.table %}`. Read without it, a
missing one fails the rendering. A value that is none, such as a class's `table` or a rule's
`lookup` left out, is no error: it prints `None`, and a template tests it with `is none` or by its
truth. A mapping iterates by name, not in the order written.

A template that reads any other variable is refused when it is compiled - in any branch, not only
the ones a given node takes - and `router` exits without one rather than fall back on anything.
The reference template, [`router/templates/router.conf.j2`](router/templates/router.conf.j2), runs
OSPFv3 over the mesh links and iBGP over the loopbacks, and learns the routes of the roadwarrior
clients a node holds by the `protocol` of the `roadwarriors` route class (`krt_source`), whatever
`learn` says; without that class, by none. iBGP carries IPv4 and IPv6; a peer that offers
only IPv4 keeps its session.

Who holds a session with whom is `routing.bgp.sessions` of `slipmesh.yaml`. A node reflects routes
to the peers that are its clients. A node announces its own routes with its IPv6 loopback as their
next hop, and a reflected route keeps the one it came with, so a packet does not detour through the
reflector. A template that writes `next hop self` breaks that.

Where the `egress` route class has a `table`, the reference template exports the egress routes of
an exit node to iBGP with the large community `(<as_number>, <table>, 0)`. A node puts the iBGP
routes that carry it into that kernel table, for both families, and not into `main`.

On an exit node, the egress agent puts its route for the class straight into that table, under
the class's `protocol` and with any metric but BIRD's 32: at that one the kernel refuses the route
while BIRD's path is in the table. BIRD learns it at preference 200, above BGP's 100, so another
exit node's path to the same prefix stays out of the table while it is there and takes its place
once it goes. BIRD announces it with the community.

### BIRD metrics

The `talos` `platform` document's `metrics.router.port` makes `ext-router` run
[`bird_exporter`] beside BIRD, reading the same control socket for protocol state - session
up/down, uptime, prefix counts, BFD sessions. The address is derived the same way `mesh`'s is, from
the node's own v4 loopback; unset means no node runs it. An exporter that exits is restarted in
place; `bird` exiting stops the daemon.

[`bird_exporter`]: https://github.com/czerwonk/bird_exporter

## `firewall`: ruleset loader with a table-loss watchdog

Applies the ruleset template `/etc/talos-extensions/firewall.conf.j2` at startup, and again
whenever the node's uplinks change - unlike a true oneshot, it doesn't exit afterward.

Something else's first `iptables`/`ip6tables` invocation in iptables-nft mode can reset nftables
tables it doesn't recognize, ours included. An `nft monitor`-driven watchdog re-checks its own tables
on every nftables event on the node and whenever the monitor starts, 5 s after one that failed, and
reapplies if any are missing; `extension-services/firewall.yaml` sets `restart: always`. On SIGTERM it exits with the ruleset
still loaded.

The template is the actual nftables syntax, fed to a vendored static `nft -f` almost unmodified.
This binary only does two things to it:

1. **Rendering** (`template.rs`, a minijinja template like `router`'s) with `uplink`, the values
   that can't be known when the ruleset is written, and with `classes` and `vars` from
   `/etc/talos-extensions/firewall.yaml`, given as `router` gives them. A missing file, or one that
   does not read, stops the daemon. A template reading any other variable is refused before
   anything is applied.

   `uplink` is always given, and nothing waits for it:

   ```yaml
   uplink:
     ipv4: {interface: eth0, addresses: [203.0.113.5]}   # none without an IPv4 default route
     ipv6: {interface: eth0, addresses: ["2001:db8::5"]} # none without an IPv6 default route
   ```

   `interface` is that of the family's default route in the main table. `addresses` are the
   addresses of that family on it that a packet can leave from, in the kernel's order: of scope
   global, neither tentative nor failed in duplicate address detection, deprecated ones included,
   and on a point-to-point link the local address, not the peer's. `addresses` may be empty, for
   instance while duplicate address detection runs. The daemon follows rtnetlink's link, route and
   address events: one second after the first of a burst it looks the uplinks up again, and where
   they differ it renders the ruleset again and applies it unless the rendering is the one in
   force. A render or an apply that fails then stops the daemon, with the ruleset in place, and
   Talos restarts it. `generate` renders a firewall template with each family in each of its
   states - `none`, as at boot, set, and set with no addresses - so a template that fails in any
   of the nine is refused there.
2. **Own-table identification by scanning** (`ruleset.rs`): it finds every `table <family> <name>`
   the rendered ruleset declares and replaces each of those tables, and only those, in the same
   `nft -f` transaction: if the ruleset does not load, the old tables stay in force. Tables of
   kube-proxy, Talos or anything else survive. Renaming a table between two config versions
   orphans the old one, and a table one rendering declares and the next does not stays loaded, so a
   template declares every table on every rendering, empty where there is nothing to put in it.

No rule content is baked into this binary at all - MSS clamping, NAT, or anything else is just
whatever the template says. [`firewall/templates/firewall.conf.j2`](firewall/templates/firewall.conf.j2)
is the reference one. It reads `uplink`, `classes` and `vars`, and declares one table,
`inet slipmesh`, whose set `uplinks` holds the interfaces of both uplinks, each once, and nothing
while there is none. The rules on an uplink match that set, so with none they match nothing.
IPv4 sources in RFC 1918 and `100.64.0.0/10` and IPv6 sources in `fc00::/7` are masqueraded out of
an uplink, and the MSS clamp is on every forwarded connection. A firewall template declares no
table named `talos`, in any family: Talos owns that name and deletes every chain of such a table
that is not its own.

`vars.internal_ports` lists the ports that serve only the cluster and the mesh, which the reference
ruleset rejects on the uplinks, TCP with a reset:

```yaml
vars:
  internal_ports: {tcp: [179, 6443], udp: [4789]}   # either protocol may be left out
```

Without it there is no `input` chain.

Where the `egress` route class has a rule `uplink-replies` with a mark, the reference ruleset also
gives that mark to the replies to a connection that came in on an uplink, of either family. Only
the bits of the mark's mask are set; the others stay as they are. The `RoutingRuleConfig` that
`generate` makes of that rule then sends those replies out through `main` rather than the class's
table.

The packaging of `nft` is in talos-installer's
[docs/firewall.md](https://github.com/slipmesh/talos-installer/blob/main/docs/firewall.md).

---

## `slipmesh-talos`: the files of one network, every node's patch

`slipmesh-talos` is the only crate here that doesn't run on a node. It reads the files of
`slipmesh.yaml` given with `--in`, which takes several values and may be repeated, in [format
version 2](https://github.com/slipmesh/sliplib/blob/main/docs/slipmesh-yaml.md), laid over each
other as [several files](https://github.com/slipmesh/sliplib/blob/main/docs/slipmesh-yaml.md#several-files)
are. It writes `patches/<node>.yaml` for every node of `platform: talos`, each holding the node's
Talos documents followed by the `mesh`, `router` and `firewall` `ExtensionServiceConfig` documents
and the [routing rules](#routing-rules) it generates, which `talosctl apply-config -p` then ships to
that node. A patch file is output only: edit `slipmesh.yaml` and regenerate rather than editing the
patch.

It only reads `slipmesh.yaml`. What writes into the file - its keys, its obfuscation,
`mesh.interface_prefix` - is [`slipmesh`](https://github.com/slipmesh/sliplib#slipmesh), installed
as [its README](https://github.com/slipmesh/sliplib#install) says. Where the file lacks
something `generate` needs, the refusal names the `slipmesh` command that writes it. A file of
another format version is refused, naming its version.

### Install

A release carries the tool built for Linux, statically linked, as `slipmesh-talos-linux-amd64` and
`slipmesh-talos-linux-arm64`, with their checksums in `SHA256SUMS`:

```bash
gh release download <tag> --repo slipmesh/talos-extensions --pattern slipmesh-talos-linux-amd64 --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
install -D -m 0755 slipmesh-talos-linux-amd64 "$HOME/.local/bin/slipmesh-talos"
```

On arm64, `arm64` takes the place of `amd64`; the tags are listed on the Releases page. To build
the tool for the host instead:

```bash
cargo install --locked --git https://github.com/slipmesh/talos-extensions --tag <tag> slipmesh-talos
```

### What it reads of `slipmesh.yaml`

The format is the specification's. Of it, the generator serves the nodes of `talos`, and on them:

- the network, as every tool reads it;
- the `template` documents: of those that reach a node, the last by rank for each daemon,
  `router` and `firewall`;
- the `patch` documents of `talos`, merged for each node.

A node of another platform gets no patch file.

`patch` documents of one Talos identity - `apiVersion`, `kind`, `name` - are merged for each node in
the order of their rank, so the narrower one wins wherever it sits. Mappings merge key by key, an
explicit `null` deletes a key, and a sequence replaces the one before it whole, unlike Talos' own
strategic merge, which appends to a list. Every document goes into the patch file serialized; its
comments stay in `slipmesh.yaml`.

A file a `patch` document carries in `configFiles[].content` may be written as YAML - a mapping or
a list - rather than as a string. Talos takes only a string there, so the patch file gets that
YAML's text:

```yaml
slipmesh:
  kind: patch
  platform: talos
  include: [node-b]
apiVersion: v1alpha1
kind: ExtensionServiceConfig
name: example
configFiles:
  - mountPath: /usr/local/etc/example/example.yaml
    content:
      listen: 198.51.100.2
```

Of a `patch` document the generator reads only its `apiVersion`, `kind` and `name`, a
`KubeNodeConfig`'s `annotations`, and the keys set on a generated document; every other key goes to
Talos as written.

A `patch` document may also name a generated `ExtensionServiceConfig`, `mesh`, `router` or
`firewall`, to add files to it: the files follow the generated ones in that same document, since
Talos takes one document per name. It may set `configFiles` and nothing else, and no entry at a path
the generator writes.

### Templates

The `router` document carries the node's router template as `/etc/talos-extensions/router.conf.j2`,
and the `firewall` document the firewall template as `/etc/talos-extensions/firewall.conf.j2`. A
node gets the last by rank of the `template` documents of a daemon that reach it, or, where none
does, that daemon's reference template of the `slipmesh-talos` release that runs `generate`. A
daemon on the node takes the file it is given and has no template of its own. The template a node
gets, the reference included, is checked as that daemon will check it and rendered with the node's
values, so one that would fail on a node fails `generate` instead. A template overridden on every
node it reaches is not checked.

The values are the route classes of the network and the `vars` that reach the node, laid by rank.
`router.yaml` carries them as `classes` and `vars`, and the `firewall` document as
`/etc/talos-extensions/firewall.yaml`, beside the template. Each `vars` holds only the keys its own
daemon's template reads as `vars.<key>`, so a change to a value restarts no daemon that does not
read it. A template that reads `vars` in another way, such as `vars['<key>']` or a loop over
`vars`, gets all of them. Neither key is written when it is empty, so `firewall.yaml` holds `{}`
when both are.

The text in the files is the one in force, and a newer reference does not replace it. `template`
prints the `template` document that gives every node of `talos` a daemon's reference template,
`base` included, to add to the file and edit there:

```sh
slipmesh-talos template router    # or: firewall
```

It prints the document alone, without a leading `---`:

```sh
{ echo ---; slipmesh-talos template firewall; } >> slipmesh.yaml
```

A template whose `base` is not the hash of its daemon's current reference is warned about, with
the diff from its text to that reference; the warning stops nothing.

### Mesh MTU

Every mesh interface gets one MTU, the largest at which a full-size packet still crosses every
link unfragmented. `sliplib-mesh` computes it, as the specification's "The MTU of the mesh" says,
from the underlay MTU of each node, the family each link is dialed over and the `s4` of each link of
type `amneziawg`; `mesh.mtu` may lower it, and `generate` refuses one above the least link limit.

A change of the mesh MTU has to reach both ends of every link at once: OSPF refuses a neighbor whose
MTU is larger than its own, and BIRD cannot skip the check. Apply every node's patch in one pass;
adjacencies across ends that still differ are down for that pass.

### Node annotations

Every node publishes what the cluster needs to know about the mesh as annotations on its Node
object: `generate` puts them into the node's `KubeNodeConfig`, merged with the one a `patch`
document gives, since Talos takes one document of that kind. The names are those the
specification lists:

| from | annotation | |
| --- | --- | --- |
| `mesh.interface_prefix` | `slipmesh.net/interface_prefix.mesh` | what every mesh interface's name starts with |
| `routing.classes.<name>.protocol` | `slipmesh.net/route_proto_id.<name>` | one for each route class |
| `routing.classes.<name>.table` | `slipmesh.net/route_table.<name>` | one for each route class; `main` without a `table` |
| the mesh MTU | `slipmesh.net/mesh_mtu` | see [Mesh MTU](#mesh-mtu); none without links |
| `routing.classes.egress.rules.uplink-replies.mark` | `slipmesh.net/uplink_mark` | the mark's value in decimal, without the mask; none without the class, the rule or its mark |

Talos keeps the annotations it sets in step with the config: a changed value is rewritten on the
Node, and one no longer given is taken off it. A `patch` document may set annotations of its own,
but none under `slipmesh.net/`.

### Routing rules

Each rule of a route class, `routing.classes.<name>.rules`, becomes a `RoutingRuleConfig` document
on every `talos` node, after the generated `ExtensionServiceConfig` documents, in the order the
classes and their rules are written:

```yaml
apiVersion: v1alpha1
kind: RoutingRuleConfig
name: '1000'
fwMark: 1048576
fwMask: 1048576
table: main
```

`name` is the rule's `priority`. `table` is `main` for `lookup: main`, and otherwise the class's
`table`, or `main` for a class without one. A rule with a `mark` gets `fwMark` and `fwMask` both,
in decimal, and `fwMask` is `4294967295` where the mark has no mask. A rule names no `dst`, so
Talos makes it for IPv4 and IPv6 both.

A `patch` that is a `RoutingRuleConfig` named by a generated rule's priority is refused; one of any
other name goes to Talos as written.

### Secrets

Keys stand in `slipmesh.yaml`, in `nodes.<name>.wireguard.private_key` of every node on a link, and
the `obfuscation` of every link of type `amneziawg`. `slipmesh mint` creates the ones the file lacks
and writes them there; `generate` creates none and refuses a node whose config needs one that is
missing. So `slipmesh.yaml` holds private keys in the clear, as the patch files it renders do -
keep it where those are kept.

```sh
slipmesh-talos generate --in mesh.yaml secrets.yaml talos.yaml              # every node of talos, into ./patches
slipmesh-talos generate --in cfg/*.yaml --node node-a --node node-b --diff  # two nodes, writes and prints what changed
slipmesh-talos generate --in cfg/*.yaml --check --diff                      # print what would change, write nothing
```

The patch files go to `patches/` in the working directory. `--node` may be repeated; without it,
every node of `talos`. Every run renders and validates every node it was asked for before it
writes any patch file, and none writes `slipmesh.yaml`. With `--node`, only the secrets those
nodes' configs need have to be there: each one's own key, and for each of its links the peer's key
and the link's obfuscation. `--check` writes no patch file; `--diff` prints each node's diff under
a `<node>:` line to stdout, and with `--check` what would change. A run logs to stderr a
`converge complete` line for each node: `added=1` for a new patch file, `updated=1` for a changed
one. A failure is one `slipmesh-talos failed` line there with every cause and exit code 1.

`--diff` masks the value of every `private_key`, `header_protection_key` or `password` line in the
current or the generated patch file wherever it stands, under any field: as `<redacted>` where it
is on both sides, and as `<redacted, old>` or `<redacted, new>` where it is on one. Any other
value, a `vars` one included, is printed as written.

In every mode a run prints a `warning:` line on standard error for each way a link of the nodes it
was asked for loses data packets it should deliver, and for each template whose `base` is not the
current reference, and fails for none of them.

---

## Development

```sh
cargo test
# the tests that need a network namespace each; a user namespace cannot load `dummy`, and
# `router`'s run the `bird` that `BIRD` names, such as the one of a built router extension (below)
sudo modprobe dummy
BIRD=$PWD/bird cargo test --tests --config "target.'cfg(target_os = \"linux\")'.runner = 'unshare -r'" -- --ignored
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
# the build slipmesh-talos uses: features unify across the workspace, so only these packages alone show it
cargo clippy -p common -p router -p firewall -p slipmesh-talos --all-targets --no-default-features -- -D warnings
cargo deny --locked check licenses bans sources
```

The code follows [docs/CODESTYLE.md](docs/CODESTYLE.md).

Exercising a daemon end to end needs a Linux host with `CAP_NET_ADMIN`, and for `mesh` the
`amneziawg` kernel module loaded. Each daemon reads its config from the fixed path its
`extension-services/` spec mounts, so a smoke test puts a hand-written config there:

```sh
cargo build -p mesh
sudo mkdir -p /etc/talos-extensions
sudo cp mesh.yaml /etc/talos-extensions/mesh.yaml
sudo ./target/debug/mesh
# in another shell:
ip -d link show type amneziawg
```

`router` also needs `router.conf.j2` (start from `router/templates/router.conf.j2`) and a `bird`
in its working directory, such as the static one copied out of a built router extension:
`docker create ghcr.io/slipmesh/router:<tag> /unused`, then
`docker cp <id>:/rootfs/usr/local/lib/containers/router/bird .`.

### Releasing

`[workspace.package] version` and the tag are the same number, and the release commit moves both.
The Release PR workflow (Actions, then Release PR) opens that commit as a PR with `CHANGELOG.md`
regenerated, and merging it tags the release. Release lines, versions and the steps are in
[docs/RELEASING.md](docs/RELEASING.md).

The image `ghcr.io/slipmesh/talos-extensions` holds the four musl binaries in `/usr/local/bin/`, the
`extension-services/` specs of the three daemons in `/usr/local/etc/containers/`, and the license
notices of what is linked into the binaries in `/usr/share/licenses/talos-extensions/`. Only a
released image is one talos-installer can pin, so a daemon change reaches it through a release.

To reproduce one binary locally, build on a Linux host of that arch with `musl-tools` installed:

```sh
cargo build --release --target x86_64-unknown-linux-musl -p mesh
```
