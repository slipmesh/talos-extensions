//! Where `slipmesh-talos generate` writes what: the diff to stdout, the log to stderr.

#[allow(dead_code, reason = "each test crate reads the part it needs")]
mod common;

use common::{generate, network};

/// `network()` with no key for `d`, so `c`, its peer, fails after `a` and `b` are planned.
fn without_the_key_of_d() -> String {
    network()
        .lines()
        .map(|line| match line.strip_prefix("  d: ") {
            Some(node) => format!("  d: {}}}", &node[..node.find(", wireguard:").unwrap()]),
            None => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_failing_run_logs_its_failure_to_stderr_and_leaves_stdout_to_the_diff() {
    let dir = tempfile::tempdir().unwrap();
    let run = generate(
        dir.path(),
        &[("slipmesh.yaml", &without_the_key_of_d())],
        &["--check", "--diff"],
    );
    assert!(!run.success);
    assert!(
        run.stderr.contains("slipmesh-talos failed error=\"c: "),
        "{}",
        run.stderr
    );
    assert!(
        run.stdout.lines().any(|line| line == "a:")
            && run.stdout.lines().any(|line| line.starts_with("@@")),
        "{}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("failed") && !run.stdout.contains("converge complete"),
        "{}",
        run.stdout
    );
}
