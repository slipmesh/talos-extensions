//! `generate`: reads the files of `slipmesh.yaml`, computes every target node's `mesh`/`router`
//! config through `sliplib-mesh`, which checks each the way the daemon would, and writes
//! `patches/<node>.yaml`: the `patch` documents aimed at that node, then the generated
//! `ExtensionServiceConfig` documents and routing rules. It only reads the files: what they lack is
//! refused, with the command that writes it. A patch file is output only - nothing in it is read
//! back.
//! `--check` writes nothing; `--diff` prints what changes, and with `--check` what would.
//!
//! `validate`/`diff`/`apply` are deliberately not separate subcommands: `generate`'s own
//! `--check`/`--diff` flags already cover them.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sliplib_config::v2::{File, Platform};
use sliplib_mesh::Mesh;
use slipmesh_talos::documents::{TalosSettings, Template};
use slipmesh_talos::{defaults, patch_file, patches};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = env!("CARGO_BIN_NAME"),
    bin_name = env!("CARGO_BIN_NAME"),
    version,
    about = "Generates Talos machine-config patches for mesh/router/firewall from the files of slipmesh.yaml"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compute and write `patches/<node>.yaml` for the nodes of `talos` in the files.
    Generate {
        /// The files of slipmesh.yaml as plain text, laid over each other; may be repeated. A
        /// wrapper that decrypts them passes their paths here.
        #[arg(long = "in", num_args = 1.., required = true)]
        inputs: Vec<PathBuf>,
        /// A node to generate the patch file of, of `talos`; may be repeated. Without one, every
        /// node of `talos`. Only the secrets these nodes' configs need have to be in the files.
        #[arg(long = "node")]
        nodes: Vec<String>,
        /// Write nothing.
        #[arg(long)]
        check: bool,
        /// Print what changes, secrets hidden; with --check, what would.
        #[arg(long)]
        diff: bool,
        #[arg(long, default_value = "patches")]
        patches_dir: PathBuf,
    },
    /// Print the `template` document holding a daemon's reference template, to add to the files.
    Template { daemon: defaults::Service },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Generate {
            inputs,
            nodes,
            check,
            diff,
            patches_dir,
        } => generate(&nodes, check, diff, &inputs, &patches_dir),
        Command::Template { daemon } => {
            print!("{}", defaults::document(daemon));
            Ok(())
        }
    }
}

/// Checked as far as this generator reads them.
fn read_slipmesh(inputs: &[PathBuf]) -> Result<File> {
    let files = File::open(inputs)?;
    // Each refusal names its document, and with it the file.
    patches::check(&files)?;
    Ok(files)
}

/// A warning for every `template` document reaching one of `targets` whose `base` is not the hash
/// of its daemon's current reference template, with how its text differs from that reference.
fn base_warnings(files: &File, targets: &[&str]) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for document in files.templates() {
        if !targets.iter().any(|target| document.aim().reaches(target)) {
            continue;
        }
        let template: Template = document.read()?;
        let service = template.daemon;
        if template.base.digest() == service.digest() {
            continue;
        }
        warnings.push(match service.differences_from_reference(&template.content) {
            Some(differences) => format!(
                "{}: its `base` is not the hash of the current reference {service} template, \
                 which its text differs from as follows - once it is brought up to it, set `base` \
                 to {}\n{}",
                document.aim(),
                service.base(),
                differences.trim_end()
            ),
            None => format!(
                "{}: its text is the current reference {service} template, and its `base` is not \
                 that template's hash - set `base` to {}",
                document.aim(),
                service.base(),
            ),
        });
    }
    Ok(warnings)
}

/// One host's patch file: what is on disk now, and what it would become.
struct HostFile {
    host: String,
    path: PathBuf,
    before: String,
    after: String,
}

fn generate(
    nodes: &[String],
    check: bool,
    diff: bool,
    inputs: &[PathBuf],
    patches_dir: &Path,
) -> Result<()> {
    let files = read_slipmesh(inputs)?;
    let network = Mesh::of(&files)?;
    let settings = TalosSettings::of(&files)?;
    let targets = network.nodes_on(nodes, Platform::Talos)?;
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();

    // Every host is rendered and validated before anything is written, so a host that fails
    // leaves the patch files as they were rather than half of them new.
    let hosts = render_hosts(&files, &network, &settings, &targets, patches_dir)?;

    // Told in every mode, and failing none: the files are valid, and their writer should still
    // know.
    for warning in sliplib_mesh::warnings::warnings(&network)
        .iter()
        .filter(|warning| targets.iter().any(|target| warning.concerns(target)))
    {
        eprintln!("warning: {warning}");
    }
    for warning in base_warnings(&files, &targets)? {
        eprintln!("warning: {warning}");
    }

    if diff {
        for host in &hosts {
            sliplib_tool::print_diff(shown(&host.host, &host.before, &host.after));
        }
    }
    if check {
        return Ok(());
    }

    std::fs::create_dir_all(patches_dir)
        .with_context(|| format!("creating {}", patches_dir.display()))?;
    for host in &hosts {
        sliplib_fs::write_if_changed(&host.path, &host.after)?;
    }
    Ok(())
}

/// Every target host's patch file, rendered and validated in memory.
fn render_hosts(
    files: &File,
    network: &Mesh<'_>,
    settings: &TalosSettings,
    targets: &[&str],
    patches_dir: &Path,
) -> Result<Vec<HostFile>> {
    targets
        .iter()
        .map(|&host| {
            // One line: `main`'s `{:?}` would print the chain over several.
            let after = patch_file::render(files, network, settings, host)
                .map_err(|refusal| anyhow::anyhow!("{refusal:#}"))?;
            let path = patches_dir.join(format!("{host}.yaml"));
            // A missing file is the from-scratch case; anything else must not read as "there was
            // nothing here", or the diff would show a whole file where one line changed.
            let before = sliplib_fs::read_or_empty(&path)?;
            Ok(HostFile {
                host: host.to_owned(),
                path,
                before,
                after,
            })
        })
        .collect()
}

/// A unified diff of one host's patch file with its secrets masked, `None` when nothing would
/// change. A file whose only change is a secret still has a diff: the masked line says it changed.
fn diff_text(host: &str, before: &str, after: &str) -> Option<String> {
    if before == after {
        return None;
    }
    let (before, after) = slipmesh_talos::redact::mask_pair(before, after);
    Some(slipmesh_talos::text::unified_diff(
        &before,
        &after,
        &format!("{host} (current)"),
        &format!("{host} (generated)"),
    ))
}

/// A host's diff under a line that names it; only that line when nothing would change.
fn shown(host: &str, before: &str, after: &str) -> Vec<String> {
    std::iter::once(format!("{host}:"))
        .chain(
            diff_text(host, before, after)
                .iter()
                .flat_map(|text| text.lines())
                .map(str::to_owned),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_secrets::wireguard::PrivateKey;
    use std::sync::LazyLock;

    #[test]
    fn a_diff_shows_that_a_key_changed_and_never_a_key() {
        let (old, new, kept) = (
            "b2xkLWtleS1vbGQta2V5LW9sZC1rZXktb2xkLWtleQ==",
            "bmV3LWtleS1uZXcta2V5LW5ldy1rZXktbmV3LWtleQ==",
            "a2VwdC1rZXkta2VwdC1rZXkta2VwdC1rZXkta2VwdA==",
        );
        let before =
            format!("- name: mesh-b\n  private_key: {old}\n- name: rw-a\n  private_key: {kept}\n");
        let after =
            format!("- name: mesh-b\n  private_key: {new}\n- name: rw-a\n  private_key: {kept}\n");
        let text = diff_text("node-a", &before, &after).unwrap();
        for key in [old, new, kept] {
            assert!(!text.contains(key), "{text}");
        }
        assert!(text.contains("-  private_key: <redacted, old>"), "{text}");
        assert!(text.contains("+  private_key: <redacted, new>"), "{text}");
        assert!(text.contains("   private_key: <redacted>"), "{text}");
    }

    /// The obfuscation of `a-b`, every field `slipmesh mint` writes.
    const OBFUSCATION: &str = "\n        obfuscation: {jc: 4, jmin: 10, jmax: 50, s1: 15, s2: 16, h1: 5, h2: 6, h3: 7, h4: 8}";

    /// A key generated for these tests alone.
    fn key() -> String {
        PrivateKey::generate().expose().to_owned()
    }

    /// The key of node `a` in `SLIPMESH`.
    static KEY_OF_A: LazyLock<String> = LazyLock::new(key);

    /// Files with everything `slipmesh mint` writes: four nodes of `talos`, `a-b` and `c-d`
    /// between them, `router1` of `routeros` on a link to `a`, and a `patch` for `a`.
    static SLIPMESH: LazyLock<String> = LazyLock::new(|| {
        format!(
            r#"slipmesh: {{kind: network, version: 2, revision: 1}}
addressing: {{loopback: {{ipv4: 198.51.100.0/25, ipv6: "3fff::/64"}}}}
routing:
  bgp: {{as: 64496}}
  classes: {{egress: {{protocol: 152}}}}
mesh:
  interface_prefix: mesh-
  links:
    a-b:
      type: amneziawg
      ends: {{a: {{}}, b: {{}}}}
      amneziawg:
        port: 51820{OBFUSCATION}
    c-d:
      type: wireguard
      ends: {{c: {{}}, d: {{}}}}
      wireguard: {{port: 51821}}
    a-r1:
      type: wireguard
      ends: {{a: {{}}, router1: {{}}}}
      wireguard: {{port: 51822}}
nodes:
  a: {{platform: talos, node_id: 0.0.0.1, underlay: {{wan: {{endpoint: {{ipv4: 192.0.2.10}}}}}}, wireguard: {{private_key: "{a}"}}}}
  b: {{platform: talos, node_id: 0.0.0.2, underlay: {{wan: {{endpoint: {{ipv4: 192.0.2.11}}}}}}, wireguard: {{private_key: "{b}"}}}}
  c: {{platform: talos, node_id: 0.0.0.3, underlay: {{wan: {{endpoint: {{ipv4: 192.0.2.12}}}}}}, wireguard: {{private_key: "{c}"}}}}
  d: {{platform: talos, node_id: 0.0.0.4, underlay: {{wan: {{}}}}, wireguard: {{private_key: "{d}"}}}}
  router1:
    platform: routeros
    node_id: 0.0.0.5
    underlay: {{wan: {{}}}}
    wireguard: {{private_key: "{r}"}}
    routing: {{learn: [], announce: []}}
---
slipmesh: {{kind: patch, platform: talos, include: [a]}}
apiVersion: v1alpha1
kind: UnattendedInstallConfig
installer:
    disk: /dev/vda
"#,
            a = *KEY_OF_A,
            b = key(),
            c = key(),
            d = key(),
            r = key(),
        )
    });

    struct Paths {
        config: PathBuf,
        patches: PathBuf,
        _dir: tempfile::TempDir,
    }

    impl Paths {
        fn generate(&self, nodes: &[&str], check: bool, diff: bool) -> Result<()> {
            let nodes: Vec<String> = nodes.iter().map(|n| (*n).to_owned()).collect();
            generate(
                &nodes,
                check,
                diff,
                std::slice::from_ref(&self.config),
                &self.patches,
            )
        }

        fn patch(&self, host: &str) -> Option<String> {
            std::fs::read_to_string(self.patches.join(format!("{host}.yaml"))).ok()
        }

        /// Every file a run could have written, with what it holds.
        fn snapshot(&self) -> Vec<(PathBuf, Option<String>)> {
            let mut paths = vec![self.config.clone()];
            paths.extend(
                ["a", "b", "c", "d", "router1"].map(|h| self.patches.join(format!("{h}.yaml"))),
            );
            paths
                .into_iter()
                .map(|p| {
                    let content = std::fs::read_to_string(&p).ok();
                    (p, content)
                })
                .collect()
        }
    }

    /// A file holding `content`, with where its patch files go.
    fn holding(content: &str) -> Paths {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("slipmesh.yaml");
        std::fs::write(&config, content).unwrap();
        Paths {
            config,
            patches: dir.path().join("patches"),
            _dir: dir,
        }
    }

    /// `network`, which is `SLIPMESH` or an edit of it, with both reference templates for every
    /// host and then `extra_documents`.
    fn setup_from(network: &str, extra_documents: &str) -> Paths {
        let router = defaults::document(defaults::Service::Router);
        let firewall = defaults::document(defaults::Service::Firewall);
        holding(&format!(
            "{network}---\n{router}---\n{firewall}{extra_documents}"
        ))
    }

    fn setup(extra_documents: &str) -> Paths {
        setup_from(&SLIPMESH, extra_documents)
    }

    const MODES: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

    #[test]
    fn a_refused_file_is_refused_in_every_mode_naming_what_cures_it_and_nothing_is_written() {
        let without = |part: &str, put: &str| {
            assert!(SLIPMESH.contains(part), "{part}");
            SLIPMESH.replace(part, put)
        };
        let key_of_a = format!("wireguard: {{private_key: \"{}\"}}", *KEY_OF_A);
        let key_of_a_is_not_set = "node \"a\": wireguard.private_key is not set";
        /// What a refusal holds besides its name of the defect.
        enum Also {
            /// One line, ending in the command that cures it.
            Minted,
            /// The file it read, once.
            Named,
        }
        // The file, the node asked for, what the refusal names, and what else it holds.
        let cases = [
            (
                setup_from(&without(&key_of_a, "wireguard: null"), ""),
                Some("a"),
                key_of_a_is_not_set.to_owned(),
                Also::Minted,
            ),
            (
                setup_from(&without(&key_of_a, "wireguard: null"), ""),
                Some("b"),
                key_of_a_is_not_set.to_owned(),
                Also::Minted,
            ),
            (
                setup_from(&without(OBFUSCATION, ""), ""),
                Some("a"),
                "mesh link a-b: obfuscation lacks".to_owned(),
                Also::Minted,
            ),
            (
                setup(
                    "---\nslipmesh:\n  kind: patch\n  platform: talos\nmachine:\n  install: \
                     {disk: /dev/vda}\n",
                ),
                None,
                "has no Talos `kind`".to_owned(),
                Also::Named,
            ),
            (
                setup(
                    "---\nslipmesh: {kind: platform, platform: talos}\nmetrics: {mesh: {port: 0}}\n",
                ),
                None,
                "metrics.mesh.port: invalid value".to_owned(),
                Also::Named,
            ),
            (
                setup(
                    "---\nslipmesh: {kind: patch, platform: talos, include: [nogroup]}\nkind: \
                     Example\n",
                ),
                None,
                "\"nogroup\", which is neither a node nor a group".to_owned(),
                Also::Named,
            ),
        ];
        for (paths, node, named, also) in cases {
            let before = paths.snapshot();
            for (check, diff) in MODES {
                let err = paths.generate(node.as_slice(), check, diff).unwrap_err();
                let shown = format!("{err:#}");
                assert!(shown.contains(&named), "{named}: {shown}");
                match also {
                    Also::Minted => {
                        // `main` prints it with `{:?}`, on one line only without causes.
                        assert_eq!(err.chain().count(), 1, "{named}: {err:?}");
                        assert!(
                            shown.ends_with(" - `slipmesh mint` creates it"),
                            "{named}: {shown}"
                        );
                    }
                    Also::Named => assert_eq!(
                        shown.matches(&paths.config.display().to_string()).count(),
                        1,
                        "{named}: {shown}"
                    ),
                }
                assert_eq!(paths.snapshot(), before, "{named}");
            }
        }
    }

    #[test]
    fn a_node_of_another_platform_is_refused_by_name_and_skipped_for_all() {
        let paths = setup("");
        let err = format!(
            "{:#}",
            paths.generate(&["router1"], true, false).unwrap_err()
        );
        assert!(err.contains("router1") && err.contains("routeros"), "{err}");
        paths.generate(&[], false, false).unwrap();
        assert!(paths.patch("a").is_some());
        assert!(paths.patch("router1").is_none());
    }

    #[test]
    fn files_without_a_template_document_give_every_host_its_patch_file() {
        let paths = holding(&SLIPMESH);
        paths.generate(&[], false, false).unwrap();
        for host in ["a", "b", "c", "d"] {
            assert!(paths.patch(host).is_some(), "{host}");
        }
    }

    #[test]
    fn a_dry_run_writes_no_patch_file() {
        for (check, diff) in [(true, false), (true, true)] {
            let paths = setup("");
            paths.generate(&[], check, diff).unwrap();
            assert!(!paths.patches.exists());
        }
    }

    #[test]
    fn a_run_for_one_host_writes_that_hosts_file_only() {
        let paths = setup("");
        paths.generate(&["a"], false, false).unwrap();
        assert!(paths.patch("a").is_some());
        assert!(paths.patch("b").is_none());
    }

    #[test]
    fn generate_takes_several_nodes_and_check_with_diff() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from([
            "slipmesh-talos",
            "generate",
            "--in",
            "a.yaml",
            "b.yaml",
            "--node",
            "a",
            "--node",
            "b",
            "--check",
            "--diff",
        ])
        .unwrap();
        let Command::Generate {
            inputs,
            nodes,
            check,
            diff,
            ..
        } = cli.command
        else {
            panic!("not generate");
        };
        assert_eq!(inputs, [PathBuf::from("a.yaml"), PathBuf::from("b.yaml")]);
        assert_eq!(nodes, ["a", "b"]);
        assert!(check && diff);
    }

    #[test]
    fn a_run_for_several_nodes_writes_those_nodes_files_only() {
        let paths = setup("");
        paths.generate(&["a", "c"], false, false).unwrap();
        assert!(paths.patch("a").is_some() && paths.patch("c").is_some());
        assert!(paths.patch("b").is_none() && paths.patch("d").is_none());
    }

    #[test]
    fn a_node_of_another_platform_among_several_is_refused_by_name_and_nothing_is_written() {
        let paths = setup("");
        let err = format!(
            "{:#}",
            paths.generate(&["a", "router1"], false, false).unwrap_err()
        );
        assert!(err.contains("router1") && err.contains("routeros"), "{err}");
        assert!(paths.patch("a").is_none());
    }

    #[test]
    fn a_diff_without_check_writes_what_it_shows() {
        let paths = setup("");
        paths.generate(&[], false, true).unwrap();
        for host in ["a", "b", "c", "d"] {
            assert!(paths.patch(host).is_some(), "{host}");
        }
    }

    #[test]
    fn a_nodes_diff_is_shown_under_its_name_and_an_unchanged_node_by_its_name_alone() {
        let lines = shown("node-a", "mtu: 1400\n", "mtu: 1420\n");
        assert_eq!(lines[0], "node-a:");
        assert!(
            lines.iter().any(|l| l == "-mtu: 1400") && lines.iter().any(|l| l == "+mtu: 1420"),
            "{lines:?}"
        );
        assert_eq!(shown("node-a", "same\n", "same\n"), ["node-a:"]);
    }

    #[test]
    fn a_host_that_fails_validation_leaves_every_file_unwritten() {
        let paths = setup(
            "---\nslipmesh: {kind: template, platform: talos, include: [d]}\ndaemon: firewall\nbase: \
             sha256:0000000000000000000000000000000000000000000000000000000000000000\ncontent: |\n  \
             table inet t { {{ bogus }} }\n",
        );
        let err = paths.generate(&[], false, false).unwrap_err();
        assert!(format!("{err:#}").contains("\"d\""), "{err:#}");
        for host in ["a", "b", "c", "d", "router1"] {
            assert!(paths.patch(host).is_none(), "{host} was written");
        }
    }
}
