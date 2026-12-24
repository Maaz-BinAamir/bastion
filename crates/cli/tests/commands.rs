#![allow(clippy::unwrap_used)]
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bastion"));
    c.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    c
}
#[test]
fn validated_and_unsupported_policies() {
    let ok = command()
        .args([
            "--config",
            "examples/bastion.json",
            "validate",
            "examples/policies/m1.json",
        ])
        .output()
        .unwrap();
    assert!(ok.status.success());
    let workstation = command()
        .args(["validate", "examples/policies/workstation.json"])
        .output()
        .unwrap();
    assert!(workstation.status.success());
    assert!(String::from_utf8_lossy(&workstation.stdout).contains("assertion"));
}
#[test]
fn replay_in_order() {
    let mut c = command()
        .args(["replay", "examples/policies/m1.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(include_bytes!("../../../examples/packets.jsonl"))
        .unwrap();
    let result = c.wait_with_output().unwrap();
    assert!(result.status.success());
    let rows: Vec<serde_json::Value> = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["rule"], "trusted-udp");
    assert_eq!(rows[1]["reason"], "tracked_reply");
    assert_eq!(rows[2]["action"], "drop");
    assert_eq!(rows[2]["applied"], "allow");
}
#[test]
fn explicit_enforcement_required() {
    let failed = command()
        .args(["run", "examples/policies/m1.json", "--enforce=false"])
        .output()
        .unwrap();
    assert!(!failed.status.success());
}
