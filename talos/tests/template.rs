//! `slipmesh-talos template`, run the way a caller runs it.

use slipmesh_talos::defaults::{Service, document};
use std::process::Command;

fn template(service: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_slipmesh-talos"))
        .args(["template", service])
        .output()
        .unwrap()
}

#[test]
fn template_prints_the_template_document_of_the_daemon_asked_for() {
    for (name, service) in [("router", Service::Router), ("firewall", Service::Firewall)] {
        let output = template(name);
        assert!(output.status.success(), "{name}: {:?}", output.status);
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            document(service),
            "{name}"
        );
    }
}
