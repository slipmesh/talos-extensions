//! `generate`: reads the files of `slipmesh.yaml`, computes every target node's `mesh`/`router`
//! config through `sliplib-mesh`, which checks each the way the daemon would, and writes
//! `patches/<node>.yaml`: the `patch` documents aimed at that node, then the generated
//! `ExtensionServiceConfig` documents and routing rules. It only reads the files: what they lack is
//! refused, with the command that writes it. A patch file is output only - nothing in it is read
//! back. The command line, the two passes and the output are `sliplib-tool`'s.

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use sliplib_config::v2::{File, Platform};
use sliplib_mesh::render::node_configs;
use sliplib_secrets::mask::Masker;
use sliplib_tool::{Converged, Counts, Planned, Run, Spec, Tool};
use slipmesh_talos::documents::{TalosSettings, Template};
use slipmesh_talos::{defaults, patch_file, patches};
use std::path::PathBuf;
use std::process::ExitCode;

const SPEC: Spec = Spec {
    platform: Platform::Talos,
    command: "generate",
    about: "Compute and write `patches/<node>.yaml` for the nodes of `talos` in the files",
    ssh: false,
};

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

/// The commands besides `generate`, which `sliplib-tool` adds.
#[derive(Subcommand)]
enum Command {
    /// Print the `template` document holding a daemon's reference template, to add to the files.
    Template { daemon: defaults::Service },
}

fn main() -> ExitCode {
    sliplib_runtime::init_tool_tracing();
    let matches = sliplib_tool::command(Cli::command(), &SPEC).get_matches();
    if let Some(targets) = sliplib_tool::targets(&matches, &SPEC) {
        let talos = Talos {
            patches: PathBuf::from("patches"),
        };
        return sliplib_tool::finish(
            env!("CARGO_BIN_NAME"),
            sliplib_tool::run(&targets, SPEC.platform, &talos),
        );
    }
    let Command::Template { daemon } = Cli::from_arg_matches(&matches)
        .unwrap_or_else(|e| e.exit())
        .command;
    print!("{}", defaults::document(daemon));
    ExitCode::SUCCESS
}

/// The patch files of a run, in `patches`.
struct Talos {
    patches: PathBuf,
}

impl Tool for Talos {
    type Prepared = TalosSettings;
    /// The patch file and its text.
    type Write = (PathBuf, String);

    /// Told in every mode, and failing none: the files are valid, and their writer should still
    /// know.
    fn prepare(&self, run: &Run<'_>) -> Result<TalosSettings> {
        // Each refusal names its document, and with it the file.
        patches::check(run.files)?;
        let settings = TalosSettings::of(run.files)?;
        let targets: Vec<&str> = run.nodes.iter().map(String::as_str).collect();
        for warning in sliplib_mesh::warnings::warnings(run.mesh)
            .iter()
            .filter(|warning| targets.iter().any(|target| warning.concerns(target)))
        {
            eprintln!("warning: {warning}");
        }
        for warning in base_warnings(run.files, &targets)? {
            eprintln!("warning: {warning}");
        }
        Ok(settings)
    }

    fn plan(
        &self,
        run: &Run<'_>,
        settings: &TalosSettings,
        node: &str,
    ) -> Result<Planned<Self::Write>> {
        let configs = node_configs(run.mesh, node)?;
        let secrets: Vec<String> = configs
            .awg
            .secrets()
            .into_iter()
            .map(str::to_owned)
            .collect();
        // One line: a refusal's causes read as one sentence.
        let after = patch_file::render(run.files, run.mesh, settings, node, configs).map_err(
            |refusal| anyhow::anyhow!(Masker::new(&secrets).mask(&format!("{refusal:#}"))),
        )?;
        let path = self.patches.join(format!("{node}.yaml"));
        // A missing file is the from-scratch case; anything else must not read as "there was
        // nothing here", or the diff would show a whole file where one line changed.
        let before = sliplib_fs::read_or_empty(&path)?;
        Ok(Planned {
            converged: Converged {
                diff_lines: diff_lines(node, &before, &after, &secrets),
                counts: counts_of(&before, &after),
            },
            write: (path, after),
        })
    }

    fn write(
        &self,
        _run: &Run<'_>,
        _settings: &TalosSettings,
        _node: &str,
        (path, text): Self::Write,
    ) -> Result<()> {
        std::fs::create_dir_all(&self.patches)
            .with_context(|| format!("creating {}", self.patches.display()))?;
        sliplib_fs::write_if_changed(&path, &text)?;
        Ok(())
    }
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

/// A unified diff of one host's patch file with `secrets` and every value under a secret field of
/// either side masked, `None` when nothing would change. A file whose only change is a secret still
/// has a diff: the masked line says it changed.
fn diff_text(host: &str, before: &str, after: &str, secrets: &[String]) -> Option<String> {
    if before == after {
        return None;
    }
    let written = [before, after].into_iter().flat_map(secret_field_values);
    let masker = Masker::new(secrets.iter().map(String::as_str).chain(written));
    let (before, after) = masker.mask_pair(before, after);
    Some(slipmesh_talos::text::unified_diff(
        &before,
        &after,
        &format!("{host} (current)"),
        &format!("{host} (generated)"),
    ))
}

/// The value of every line of `text` that sets a secret field: a key rotated out of the files is
/// known only from the patch file still holding it, and a password only from its `patch` document.
fn secret_field_values(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|line| {
        let (field, value) = line.trim_start_matches([' ', '-']).split_once(':')?;
        let value = value.trim().trim_matches(['\'', '"']);
        let secret = ["private_key", "header_protection_key", "password"].contains(&field.trim());
        (secret && !value.is_empty()).then_some(value)
    })
}

/// The lines of `diff_text`, none when nothing would change.
fn diff_lines(host: &str, before: &str, after: &str, secrets: &[String]) -> Vec<String> {
    diff_text(host, before, after, secrets)
        .iter()
        .flat_map(|text| text.lines())
        .map(str::to_owned)
        .collect()
}

/// A patch file is one row: added where there was none, updated where its text changes.
fn counts_of(before: &str, after: &str) -> Counts {
    Counts {
        added: usize::from(before.is_empty()),
        updated: usize::from(!before.is_empty() && before != after),
        removed: 0,
    }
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
        let text = diff_text("node-a", &before, &after, &[]).unwrap();
        for key in [old, new, kept] {
            assert!(!text.contains(key), "{text}");
        }
        assert!(text.contains("-  private_key: <redacted, old>"), "{text}");
        assert!(text.contains("+  private_key: <redacted, new>"), "{text}");
        assert!(text.contains("   private_key: <redacted>"), "{text}");
    }

    #[test]
    fn a_key_the_tool_knows_or_a_patch_file_held_reaches_no_diff_under_any_field() {
        let paths = setup("");
        let old = key();
        std::fs::create_dir_all(&paths.patches).unwrap();
        std::fs::write(
            paths.patches.join("a.yaml"),
            format!("private_key: {old}\nnote: {}\n", *KEY_OF_A),
        )
        .unwrap();
        let targets = sliplib_tool::Targets {
            inputs: vec![paths.config.clone()],
            nodes: Vec::new(),
            check: true,
            diff: true,
            user: None,
        };
        let files = File::open(&targets.inputs).unwrap();
        let mesh = sliplib_mesh::network::Mesh::of(&files).unwrap();
        let run = Run {
            targets: &targets,
            files: &files,
            mesh: &mesh,
            nodes: &["a".to_owned()],
        };
        let talos = Talos {
            patches: paths.patches.clone(),
        };
        let settings = talos.prepare(&run).unwrap();
        let diff = talos
            .plan(&run, &settings, "a")
            .unwrap()
            .converged
            .diff_lines
            .join("\n");
        assert!(diff.contains("-note: <redacted>"), "{diff}");
        for secret in [KEY_OF_A.as_str(), &old] {
            assert!(!diff.contains(secret), "{diff}");
        }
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
            let targets = sliplib_tool::Targets {
                inputs: vec![self.config.clone()],
                nodes: nodes.iter().map(|n| (*n).to_owned()).collect(),
                check,
                diff,
                user: None,
            };
            let talos = Talos {
                patches: self.patches.clone(),
            };
            sliplib_tool::run(&targets, SPEC.platform, &talos)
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
        let paths = setup("");
        paths.generate(&[], true, false).unwrap();
        assert!(!paths.patches.exists());
    }

    #[test]
    fn a_run_for_one_host_writes_that_hosts_file_only() {
        let paths = setup("");
        paths.generate(&["a"], false, false).unwrap();
        assert!(paths.patch("a").is_some());
        assert!(paths.patch("b").is_none());
    }

    #[test]
    fn template_takes_the_daemon_it_prints() {
        let matches = sliplib_tool::command(Cli::command(), &SPEC)
            .try_get_matches_from(["slipmesh-talos", "template", "router"])
            .unwrap();
        assert!(matches!(
            Cli::from_arg_matches(&matches).unwrap().command,
            Command::Template {
                daemon: defaults::Service::Router
            }
        ));
    }

    #[test]
    fn a_run_for_several_nodes_writes_those_nodes_files_only() {
        let paths = setup("");
        paths.generate(&["a", "c"], false, false).unwrap();
        assert!(paths.patch("a").is_some() && paths.patch("c").is_some());
        assert!(paths.patch("b").is_none() && paths.patch("d").is_none());
    }

    #[test]
    fn a_changed_patch_file_has_diff_lines_and_an_unchanged_one_none() {
        let lines = diff_lines("node-a", "mtu: 1400\n", "mtu: 1420\n", &[]);
        assert!(
            lines.iter().any(|l| l == "-mtu: 1400") && lines.iter().any(|l| l == "+mtu: 1420"),
            "{lines:?}"
        );
        assert_eq!(
            diff_lines("node-a", "same\n", "same\n", &[]),
            [] as [String; 0]
        );
    }

    #[test]
    fn a_new_patch_file_counts_as_added_and_a_changed_one_as_updated() {
        let counts = |added, updated| Counts {
            added,
            updated,
            removed: 0,
        };
        assert_eq!(counts_of("", "mtu: 1420\n"), counts(1, 0));
        assert_eq!(counts_of("mtu: 1400\n", "mtu: 1420\n"), counts(0, 1));
        assert_eq!(counts_of("mtu: 1420\n", "mtu: 1420\n"), counts(0, 0));
    }

    #[test]
    fn a_host_that_fails_validation_leaves_every_file_unwritten() {
        let paths = setup(
            "---\nslipmesh: {kind: template, platform: talos, include: [d]}\ndaemon: firewall\nbase: \
             sha256:0000000000000000000000000000000000000000000000000000000000000000\ncontent: |\n  \
             table inet t { {{ bogus }} }\n",
        );
        let err = paths.generate(&[], false, false).unwrap_err();
        assert!(format!("{err:#}").starts_with("d: "), "{err:#}");
        for host in ["a", "b", "c", "d", "router1"] {
            assert!(paths.patch(host).is_none(), "{host} was written");
        }
    }
}
