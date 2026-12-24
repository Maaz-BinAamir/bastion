#![allow(clippy::unwrap_used)]
use serde_json::Value;
use std::process::Command;
const BASE: &str = "examples/m3/base.json";
const P: &str = "examples/m3/candidate.json";
const H: &str = "examples/m3/history.jsonl";
fn cli(args: &[&str], success: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_bastion"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.success(),
        success,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if out.stdout.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&out.stdout).unwrap()
    }
}
#[test]
fn review_and_regression() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.db");
    let db = db.to_str().unwrap();
    let args = ["suggest", P, "--previous", BASE, "--history", H, "--db", db];
    let s = cli(&args, true);
    assert_eq!(s, cli(&args, true));
    assert_eq!(s["history"]["status"], "complete");
    assert_eq!(s["history"]["events"][0]["changed"], false);
    let list = s["suggestions"].as_array().unwrap();
    assert_eq!(
        list.iter()
            .filter(|v| v["review"]["sources"]["history"][0] == 1)
            .count(),
        1
    );
    let edge = list
        .iter()
        .filter(|v| v["review"]["input"]["dport"] == 8010 && v["review"]["input"]["state"] == "new")
        .collect::<Vec<_>>();
    assert_eq!(edge.len(), 1);
    let sources = &edge[0]["review"]["sources"];
    assert_eq!(sources["boundary"], true);
    assert_eq!(sources["change"], true);
    assert_eq!(sources["assertions"]["service-new"], "allow");
    let id = edge[0]["id"].as_str().unwrap();
    let test = ["test", P, "--previous", BASE, "--db", db];
    assert_eq!(cli(&test, true)["coverage"]["rules"]["covered"], 0);
    cli(&["approve", "unknown", "allow", "--db", db], false);
    cli(&["approve", id, "allow", "--db", db], true);
    cli(&["approve", id, "drop", "--db", db], false);
    let r = cli(&test, true);
    for metric in ["rules", "boundaries", "changes", "assertions"] {
        assert_eq!(r["coverage"][metric]["covered"], 1);
        assert!(r["coverage"][metric]["total"].as_u64().unwrap() >= 1);
    }
    let later = "examples/m3/later.json";
    cli(&["coverage", later, "--db", db], false);
    let fail = cli(&["test", later, "--db", db], false);
    assert_eq!(fail["regressions"], 1);
    assert_eq!(fail["results"][0]["actual"]["action"], "drop");
    assert_eq!(cli(&["coverage", P, "--db", db], true), r);
    assert_eq!(cli(&["coverage", later, "--db", db], true), fail);
}
#[test]
fn gaps() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events");
    let data = include_str!("../../../examples/m3/history.jsonl");
    for bad in [
        data.replace("\"action\": \"allow\"", "\"action\": \"drop\""),
        data.replace("\"direction\": \"outbound\"", "\"direction\": \"inbound\""),
        data.lines().take(2).collect::<Vec<_>>().join("\n"),
        data.replace("\"seq\": 1", "\"seq\": 2"),
        data.replace("\"lost\": 0", "\"lost\": 1"),
        data.replace("\"applied\": \"allow\"", "\"applied\": \"drop\""),
    ] {
        std::fs::write(&file, bad).unwrap();
        assert_eq!(
            cli(&["history", P, file.to_str().unwrap()], true)["status"],
            "inconclusive"
        );
    }
}
