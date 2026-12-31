# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and follows [Semantic Versioning](https://semver.org/).

## [1.15.0+sm.2] - 2026-12-31

### Build system 🛠️

- Update non-major (release-1.15) (patch) (#264)

### CI/CD ⚙️

- Require the version in the Release PR workflow (#260)

### Fixed 🐛

- Give each daemon only the vars its template reads (#267)

## [1.15.0+sm.1] - 2026-12-23

### Build system 🛠️

- Update rust crate thiserror to 2.0.24 (main) (#253)
- Update sliplib to v0.45.0 (main) (#246)

### Documentation 📚

- List the 1.15 and 1.16 release lines (#255)

### Fixed 🐛

- Restart the nft monitor after a read error, and pause before each restart (#252)

### Tests ✅

- Keep one test per break and pin what none caught (#254)

## [1.15.0-rc.0+sm.5] - 2026-12-22

### Breaking changes 💥

- Take sliplib v0.44.0's peer endpoint by family and explicit allowed ips (#250)

### Documentation 📚

- Install slipmesh-talos from a release (#248)

### Fixed 🐛

- Mask generate's diff by value (#249)

## [1.15.0-rc.0+sm.4] - 2026-12-22

### Breaking changes 💥

- Rename the generator to slipmesh-talos and give it the shared command line (#245)

### Build system 🛠️

- Update rust crate tokio to 1.55.0 (main) (#239)
- Update pin-project-lite to 0.2.19 (#240)
- Update sliplib to v0.41.0 (#241)
- Update sliplib to v0.42.1 (main) (#242)

### CI/CD ⚙️

- Call the shared workflows from SvarogLab/.github v4.1.1 (#244)

## [1.15.0-rc.0+sm.3] - 2026-12-18

### Build system 🛠️

- Update non-major (main) (#234)

### Changed 🔧

- Simplify the daemons and the patch generator (#236)

### Fixed 🐛

- Take decoys removed from the config off the interface (#237)

## [1.15.0-rc.0+sm.2] - 2026-12-17

### Added ✨

- Mark the mesh links, and publish the uplink mark as a node annotation (#232)

## [1.15.0-rc.0+sm.1] - 2026-12-16

### Breaking changes 💥

- Reflect iBGP routes to a node's clients (#229)

### Build system 🛠️

- Update non-major (main) (#228)

### CI/CD ⚙️

- Update dtolnay/rust-toolchain digest to e3de266 (main) (#225)

## [1.15.0-beta.0+sm.14] - 2026-12-09

### Added ✨

- Masquerade unique local IPv6 and 100.64.0.0/10 out of an uplink (#223)

### Build system 🛠️

- Update sliplib to v0.36.1 (main) (#221)

## [1.15.0-beta.0+sm.13] - 2026-12-07

### Build system 🛠️

- Update rust crate serde_json to 1.0.157 (main) (#216)

### CI/CD ⚙️

- Move the shared workflows to v4.0.3 (#218)

## [1.15.0-beta.0+sm.12] - 2026-12-04

### Breaking changes 💥

- Render the ospf timers and cost from router.yaml (#208)
- Render router-lo's ospf clause once, the stub one (#210)
- Give router-lo the addresses router.yaml lists (#211)
- Take sliplib v0.35.0 (#212)

### Build system 🛠️

- Update non-major (main) (#204)
- Take sliplib v0.36.0 (#214)

### Changed 🔧

- Ask birdc for the interfaces of every ospf protocol (#207)
- Key a host's documents by their talos identity (#213)

## [1.15.0-beta.0+sm.11] - 2026-12-03

### Breaking changes 💥

- Write only the mesh and firewall documents, no longer awg and nftables (#203)

## [1.15.0-beta.0+sm.10] - 2026-12-03

### Breaking changes 💥

- Rename the awg daemon to mesh (#200)
- Rename the nftables daemon to firewall (#201)

## [1.15.0-beta.0+sm.9] - 2026-12-03

### Breaking changes 💥

- Remove the bypass resolver (#192)
- Learn roadwarrior routes by the roadwarriors class (#193)
- Remove the route tracking of roadwarrior peers (#194)
- Stop publishing the endpoint annotation (#195)
- Refuse to start without firewall.yaml (#196)
- Drop the defaultroute_interface variables (#197)
- Update sliplib to v0.32.0 (#198)

### Build system 🛠️

- Update sliplib to v0.31.0 (main) (#120)

## [1.15.0-beta.0+sm.8] - 2026-11-30

### Breaking changes 💥

- Update sliplib to v0.29.0 (#185)
- Remove only the amneziawg interfaces of the links' prefix (#186)

### Added ✨

- Put the reference firewall in one table that follows the uplinks (#178)
- Publish each route class's table (#182)
- Log protocol tracing turned on at runtime (#183)

### Build system 🛠️

- Take sliplib v0.27.0 for explicit keepalive and obfuscation in the patches (#180)
- Update non-major (main) (#152)

### Changed 🔧

- Take routes, the metrics server and annotation keys from sliplib v0.28.0 (#181)
- Read the changes through sliplib (#184)
- Build the daemons on sliplib v0.30.0's netlink, AmneziaWG and nft (#189)

### Documentation 📚

- Shorten the README (#188)

### Fixed 🐛

- Update curve25519-dalek to 5.1.0 (#187)

## [1.15.0-beta.0+sm.7] - 2026-11-26

### Breaking changes 💥

- Stop writing the pre-template nftables.yaml (#169)

### Added ✨

- Give the template the route classes and vars (#166)
- Give the template the route classes and vars (#167)
- Give both daemons the route classes and vars (#168)
- Mark uplink replies in the reference ruleset (#170)
- Route egress routes into their table in the reference template (#171)
- Learn an exit node's own egress routes in the reference template (#172)
- Write the reference template where no template document reaches a node (#174)
- Give the template the uplinks and follow their changes (#176)

### Fixed 🐛

- Take the default route from the main table (#175)
- Read the change events as they come instead of queueing a burst (#177)

## [1.15.0-beta.0+sm.6] - 2026-11-26

### Breaking changes 💥

- Generate the patch files of a file of format version 2 (#150)
- Build on sliplib v0.23.0, reading the bodies and writing the daemons' own keys here (#151)
- Read `$patch` as any other key (#158)
- Read the files of slipmesh.yaml with --in (#162)

### Added ✨

- Write the routing rules of route classes (#164)

### Build system 🛠️

- Move to sliplib v0.24.1 (#163)

### Changed 🔧

- Publish the annotations from the values they carry (#146)
- Build an nftables document from its ruleset template (#147)
- Give each reference template its base and its differences (#148)
- Check only the template a node gets, and simplify the rest (#159)
- Share the daemons' code in common, and retry nftables' netlink errors at start (#160)

### Documentation 📚

- Add the code style (#157)

### Fixed 🐛

- Update url to 2.5.9 (RUSTSEC-2026-0592) (#149)
- Read a peer the dump splits over several messages as one (#154)

### Tests ✅

- Delete the duplicate tests and the taloscfg golden, merge the rest into tables (#156)

## [1.15.0-beta.0+sm.5] - 2026-11-21

### Breaking changes 💥

- Take a peer's keepalive from its config entry (#138)

### Added ✨

- Warn about a link that loses data packets to random trailers (#137)

### Build system 🛠️

- Update rust crate nix to 0.32.0 (main) (#116)
- Update non-major (main) (#117)
- Raise the minor version for a breaking change before 1.0 (#139)
- Update rust crate clap to 4.6.9 (main) (#143)

### CI/CD ⚙️

- Open the release PR as the organisation's ci app (#133)
- Move the shared workflows to v4.0.2 (#140)

### Changed 🔧

- Take over the Talos documents from sliplib (#136)
- Move the netlink module into netlink.rs (#142)

### Tests ✅

- Pin the patch files of a version 1 file (#135)

## [1.15.0-beta.0+sm.4] - 2026-11-17

### Breaking changes 💥

- Take the tuning values and magic headers as ranges and always send them (#130)

### Fixed 🐛

- Send the persistent keepalive and the tuning values as ranges of one value (#126)

### Miscellaneous 🧹

- Put breaking changes in a changelog section of their own (#125)

## [1.15.0-beta.0+sm.3] - 2026-11-15

### Breaking changes 💥

- Read slipmesh.yaml and never write it (#123)

## [1.15.0-beta.0+sm.2] - 2026-11-15

### Build system 🛠️

- Update rust crate prometheus-client to 0.26.0 (main) (#115)

### Changed 🔧

- Read slipmesh.yaml through sliplib-config (#119)
- Compute node configs through sliplib-mesh (#121)

## [1.15.0-beta.0+sm.1] - 2026-11-11

### Added ✨

- Publish the mesh mtu as a node annotation (#113)

## [1.15.0-alpha.2+sm.6] - 2026-11-11

### Added ✨

- Publish the mesh facts as node annotations (#110)

### Documentation 📚

- Say that a mesh mtu change reaches every link end at once (#107)
- Clarify the order of a mesh mtu change (#109)

### Tests ✅

- Tidy up fixtures (#111)

## [1.15.0-alpha.2+sm.5] - 2026-11-10

### Added ✨

- Give every mesh interface the mtu that fits its links (#105)

## [1.15.0-alpha.2+sm.4] - 2026-11-10

### Breaking changes 💥

- Read and write every YAML file through sliplib-yaml (#99)

### Changed 🔧

- Take cidr parsing and exclusion from sliplib-net (#98)
- Take the patch format from sliplib-config (#103)

### Fixed 🐛

- Log the daemons' info lines on talos, where rust_log is unset (#97)

### Tests ✅

- Pin each daemon's failed start: exit status and error chain in the log (#96)

## [1.15.0-alpha.2+sm.3] - 2026-11-09

### CI/CD ⚙️

- Check the image in pull requests and let shared ci add its notices (#90)
- Ship the image's license notices as plain files, not executables (#91)

### Changed 🔧

- Stop on sigterm and log through sliplib-runtime (#93)

### Miscellaneous 🧹

- Name slipmesh contributors as the copyright holder in LICENSE-MIT (#92)

## [1.15.0-alpha.2+sm.2] - 2026-11-08

### Build system 🛠️

- Update rust crate minijinja to 3.1.0 (main) (#85)

### CI/CD ⚙️

- Check licenses and ship third-party notices through slipmesh/.github@v3.1.0 (#87)

### Fixed 🐛

- Keep secrets out of generate --diff output (#84)
- Keep keys out of debug output through the sliplib-secrets types (#86)

## [1.15.0-alpha.2+sm.1] - 2026-11-07

### Build system 🛠️

- Commit Cargo.lock (#51)
- Update rust crate genetlink to v0.3.1 (main) (#59)
- Take the amneziawg netlink packets from netlink-packet-amneziawg v0.1.0 (#69)
- Update rust crate genetlink to 0.3.1 (main) (#72)
- Update rust crate minijinja to 3.0.5 (main) (#73)
- Update rust crate prometheus-client to 0.25.2 (main) (#74)
- Update rust crate yaml_serde to 0.10.7 (main) (#75)
- Update rust crate rtnetlink to 0.24.0 (main) (#63)

### CI/CD ⚙️

- Mark the newest stable release latest, through slipmesh/.github@v2.1 (#47)
- Promote before tagging, through slipmesh/.github@v2.2 (#53)
- Call the shared workflows at slipmesh/.github@v2.3 (#54)
- Call the shared workflows at slipmesh/.github@v2.4 (#61)

### Documentation 📚

- Tag alpha.0 when branching a line, and how to withdraw a broken release (#52)
- Note that renovate opens patch updates on each release branch (#57)

### Fixed 🐛

- Refuse AmneziaWG obfuscation the kernel module rejects (#67)
- Exit on sigterm instead of waiting to be killed

### Miscellaneous 🧹

- Hand dependency updates to renovate (#56)

## [1.15.0-alpha.0] - 2026-10-30

### Added ✨

- Ship the extension-service specs in the daemons image (#42)
- Render one rw endpoint, any host or address (#45)

### Build system 🛠️

- Require tokio 1.54.1, minijinja 3.0.4 and similar 3.2.1 (#39)

### CI/CD ⚙️

- Build natively through the shared workflows and publish the binaries as an image (#38)
- Open release PRs from a workflow and release on their merge (#40)
- Take the release notes from git-cliff through slipmesh/.github@v1.2 (#41)
- Build only the merged release PR, through the v2 shared workflows (#44)

### Documentation 📚

- State why bird.conf comes first and which bird the fixtures match
- Point at talos-installer for the extension packaging (#43)
- Release per Talos line from release-1.X branches (#46)

## [0.4.0] - 2026-10-19

### Breaking changes 💥

- Read the bird.conf template from the node's config
- Apply a ruleset template given as its own file

### Added ✨

- Add templates compiled from text at runtime
- Let slipmesh.yaml add files to the generated documents
- Write the reference templates into slipmesh.yaml when it has none
- Hand the ruleset to the previous nftables daemon too

### Build system 🛠️

- Update dependencies

### Changed 🔧

- Render bird.conf with minijinja
- Build the render inputs from router.yaml in the library

### Documentation 📚

- Describe the router and nftables templates in slipmesh.yaml
- Say the ruleset template has placeholders for node values

### Fixed 🐛

- Announce the roadwarrior routes awg installs over ibgp
- Drop the runs of spaces from three error messages
- Refuse a node no router template reaches

### Tests ✅

- Pin the rendered bird.conf byte for byte
- Drop the tests other tests already cover

## [0.3.3] - 2026-10-01

### Build system 🛠️

- Stop tracking Cargo.lock
- Take the latest releases

### Fixed 🐛

- Report each binary's own name and version

## [0.3.2] - 2026-10-01

### Added ✨

- Keep a road-warrior client's private key with rw-add --keep-private

## [0.3.1] - 2026-09-29

### Fixed 🐛

- Report the binary's own name in --version and --help

## [0.3.0] - 2026-09-28

### Breaking changes 💥

- Generate patch files from slipmesh.yaml

### Fixed 🐛

- Take rustls 0.23.45 for RUSTSEC-2026-0285

## [0.2.2] - 2026-09-11

### Build system 🛠️

- Move the netlink stack onto our own amneziawg fork

### Documentation 📚

- Name the file that emits the packed H1..H4 attributes

## [0.2.1] - 2026-09-11

### Fixed 🐛

- Set the timeformat bird_exporter needs for uptime

### Miscellaneous 🧹

- Take the dependency updates that hold, and record why the rest cannot

## [0.2.0] - 2026-09-07

### Added ✨

- Detect a dead mesh link with BFD instead of OSPF's dead timer
- Put BFD behind a mesh.yaml switch
- Let the mesh set the BFD intervals
- Run bird_exporter beside bird, on the node's own loopback

### Changed 🔧

- Build the generator without netlink, and name it taloscfg
- Cut markers by their node range, not by rules about text
- Ask the tree which marker terminates a directive
- Name a metrics port by whose it is, not by what serves it

### Documentation 📚

- Finish the rename in the manifests
- Say what the cut guarantees, not what it does not
- Say what the rename breaks, and put the BIRD metrics with the router

### Fixed 🐛

- Import parse_cidr where it is still called
- Import parse_cidr in the last place that took it from rt
- Validate mesh.yaml once, not twice
- Split patch files by the YAML grammar, not by a text scan
- Read existing keys eagerly, and strip only a real end marker
- Keep a file the grammar finds no document in
- Strip only a line that is a document marker
- Take the marker's span from the tree, and read the crate's contract
- Read the patch files of nodes, not of the directory
- Keep the marker that terminates a directive
- Keep BFD off the loopback, which has no neighbour to check
- Validate the metrics listener, and log through the daemon's own logger

### Miscellaneous 🧹

- Raise the workspace version to 0.2.0

### Tests ✅

- Drop the three that only exercised the parser
- Drop the one no mutation could kill
- Cover the read failing loudly, and stop reusing a dirty temp dir

## [0.1.6] - 2026-09-04

### Documentation 📚

- Name the BIRD the extension actually ships
- Say what the fixtures were captured on, and how 3.3.2 failed

## [0.1.5] - 2026-09-04

### Documentation 📚

- State what BIRD 3.3.2 changes for this daemon, which is nothing

## [0.1.4] - 2026-09-03

### Added ✨

- Read full peer stats and publish the reconcile verdict
- Render an awg metrics listener from cluster.metrics_port
- Serve per-peer metrics over HTTP
- Label peer metrics with the name from the config

### Fixed 🐛

- Refuse a wildcard or portless metrics address, connect once per scrape

## [0.1.3] - 2026-08-27

### Added ✨

- Expose AmneziaWG 3.1's random trailers and cookie suppression

### CI/CD ⚙️

- Check this workspace on its own, not only through the repositories that ship it

### Fixed 🐛

- Let a dropped 3.1 switch turn off, and survive an older module

### Miscellaneous 🧹

- Move markdownlint config to the cli2 file

## [0.1.2] - 2026-08-26

### Added ✨

- Router: learn kernel-proto routes, drop the implicit direct_interfaces defaults

### Documentation 📚

- Drop deployment-specific names from comments and metadata
- Describe the whole workspace, not just awg
- State the facts instead of pointing at an unpublished file
- State the facts, drop how they were found
- Keep the provenance, drop links to repositories that no longer exist
- Document each field where it is, not in one block above the struct

### Fixed 🐛

- Router: export every OSPF route source to the kernel, not just RTS_OSPF

### Miscellaneous 🧹

- Add the standard markdownlint and clippy config

### Reverts ⏪

- Router: export every OSPF route source to the kernel, not just RTS_OSPF

### Style 🎨

- Satisfy rustfmt and clippy as of Rust 1.98

## [0.1.1] - 2026-08-19

### Added ✨

- Patches: rw-add/rw-inspect: --invert for QR polarity

## [0.1.0] - 2026-08-19

### Added ✨

- Initial commit: awg daemon converging AmneziaWG interfaces from a static config
- Expose the full AmneziaWG 3.0 obfuscation/security parameter set
- Add router: BIRD-based OSPF/iBGP daemon, ported from operators/router
- Add nftables: ruleset loader with a table-loss watchdog
- Add patches: offline generator for awg/router/nftables machine-config patches
- Router: add generic direct_interfaces for exporting any connected route over iBGP
- Patches: wire mesh.yaml's cluster.direct_interfaces into router.yaml
- Patches: add plain: true for mesh links that can't speak AmneziaWG
- Patches: announce the k8s service CIDR over iBGP (cluster.service_subnet)
- Patches: give mesh-* tunnel interfaces real addresses via cluster.tunnel_networks
- Patches: add plain roadwarrior pools, derive iface name from pool name
- Patches: add rw-add/rw-del/rw-inspect for roadwarrior clients
- Patches: rw-add/rw-inspect: --endpoint override, --private-key for rw-inspect

### Changed 🔧

- Regroup Obfuscation fields by function, not by AmneziaWG version history
- Add lib targets to awg/router/nftables for cross-crate config reuse
- Router: bind-mount the Talos host's own CA store instead of vendoring one

### Fixed 🐛

- Fix H1-H4/PersistentKeepalive wire format bugs, drop in-process keep_addr_on_down write
- Awg: fix 3 code-review findings (peer sync isolation, route leak, validation)
- Router: fix 3 code-review findings (birdc timeout, bypass retry, watchdog cap)
- Awg: fix 2 more code-review findings (DNS timeout, advanced_security check)
- Router: reject bgp_as == 0 (RFC 7607 reserved AS)
- Router: make RIPEstat client construction fallible, not panic-on-init
- Router: embed a CA bundle instead of trusting the rootfs to have one
- Awg: always send explicit obfuscation values, never omit-to-preserve-stale
- Router: install ANNOUNCE routes into the local kernel table, not just export them
- Rename patches binary to slipmesh-patches
- Awg: run GC before converging interfaces, not after

### Miscellaneous 🧹

- Add dual MIT/Apache-2.0 license files
- Add cliff.toml for changelog generation
