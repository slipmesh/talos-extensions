//! `slipmesh-talos generate` on the files of one network, however they are split.

#[allow(dead_code, reason = "each test crate reads the part it needs")]
mod common;

use common::{generate, network};
use std::path::Path;

/// By name.
fn patches(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.join("patches"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

const PATCH: &str = "slipmesh: {kind: patch, platform: talos}\napiVersion: v1alpha1\nkind: \
                     HostnameConfig\nhostname: node-a\n";

#[test]
fn one_file_and_the_same_documents_in_two_give_the_same_patch_files() {
    let text = network();
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let joined = format!("{text}---\n{PATCH}");
    let run = generate(one.path(), &[("slipmesh.yaml", &joined)], &[]);
    assert!(run.success, "{}", run.stderr);
    let run = generate(
        two.path(),
        &[("mesh.yaml", &text), ("patch.yaml", PATCH)],
        &[],
    );
    assert!(run.success, "{}", run.stderr);
    let (from_one, from_two) = (patches(one.path()), patches(two.path()));
    assert_eq!(from_one.len(), 4);
    assert_eq!(from_one, from_two);
}
