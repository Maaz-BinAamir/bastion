#![allow(clippy::unwrap_used)]
use bastion_core::{
    Policy,
    analysis::{Evidence, inspect},
};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
const RAW: &str = include_str!("../../../examples/m2/candidate.json");
const HISTORY: &str = include_str!("../../../examples/m2/evidence.json");
fn cli() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bastion"));
    c.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    c
}
#[test]
fn labeled_report() {
    let output = cli()
        .args([
            "analyze",
            "examples/m2/candidate.json",
            "--previous",
            "examples/policies/workstation.json",
            "--evidence",
            "examples/m2/evidence.json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let r: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut actual = json!({});
    for f in r["findings"].as_array().unwrap() {
        let key = f["class"].as_str().unwrap();
        let label = match key {
            "excessive_access" => &f["failure"]["assertion"],
            "regression" => &f["test"],
            "partial_overlap" | "opposing_actions" => &f["rules"],
            _ => &f["rule"],
        };
        if actual[key].is_null() {
            actual[key] = json!([])
        }
        actual[key].as_array_mut().unwrap().push(label.clone());
    }
    assert_eq!(
        actual,
        serde_json::from_str::<Value>(include_str!("../../../examples/m2/labels.json")).unwrap()
    );
    assert_eq!(r["complete_grid"], true);
    assert!(r["disable_previews"][3]["wins"].as_u64().unwrap() > 0);
    assert_eq!(
        r["disable_previews"][0]["example"]["after_disable"]["action"],
        "drop"
    );
    assert!(r["comparison"]["changed_samples"].as_u64().unwrap() > 0);
    assert_eq!(r["assertions"]["status"], "failed");
}
#[test]
fn evidence_gaps_and_stale_policy() {
    let p = Policy::parse(RAW).unwrap();
    let mut v: Value = serde_json::from_str(HISTORY).unwrap();
    v["history"]["complete"] = json!(false);
    v["approved"] = json!([]);
    let e = Evidence::parse(&v.to_string(), RAW, &p).unwrap();
    for evidence in [e, Evidence::default()] {
        let r = inspect(&p, None, &evidence);
        assert_eq!(r["unused"], "inconclusive");
        assert_eq!(r["regressions"], "inconclusive");
        assert!(
            !r["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| matches!(v["class"].as_str(), Some("unused" | "regression")))
        );
    }
    v["history"]["policy"]["name"] = json!("stale");
    assert!(Evidence::parse(&v.to_string(), RAW, &p).is_err());
}
#[test]
fn validation_precedes_override() {
    let failed = cli()
        .args(["validate", "examples/m2/candidate.json"])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("no-ssh"));
    let preview = cli()
        .args([
            "validate",
            "examples/m2/candidate.json",
            "--override-reason",
            "lab",
        ])
        .output()
        .unwrap();
    assert!(preview.status.success());
    let invalid = cli()
        .args([
            "validate",
            "examples/m2/invalid.json",
            "--override-reason",
            "lab",
        ])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    let msg = String::from_utf8_lossy(&invalid.stderr);
    assert!(
        msg.contains("rules[0]") && msg.contains("acton") && msg.contains("Fix"),
        "{msg}"
    );
    for bad in [
        RAW.replace("\"new\"", "null"),
        RAW.replace("\"new\"", "\"related\""),
        RAW.replace("\"expected\"", "\"action\""),
        RAW.replace("\"tcp\"", "\"icmp\""),
        RAW.replace(
            "\"expected\"",
            "\"interface_group\":\"missing\",\"expected\"",
        ),
    ] {
        assert!(Policy::parse(&bad).is_err());
    }
}
fn packets(args: &[&str]) -> Vec<Value> {
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(include_bytes!("../../../examples/packets.jsonl"))
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
#[test]
fn explanations_follow_real_engine() {
    let m1 = "examples/policies/m1.json";
    let old = "examples/policies/workstation.json";
    let rows = packets(&["explain", m1, "--previous", old]);
    let baseline = packets(&["replay", m1]);
    let previous = packets(&["replay", old]);
    assert_eq!(rows.len(), 3);
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(r["decision"], baseline[i]);
        assert_eq!(r["comparison"]["previous"], previous[i]);
        assert_ne!(
            r["counterfactual"]["result_for_example"],
            baseline[i]["action"]
        );
        assert!(!r["summary"].as_str().unwrap().is_empty());
        let last = r["trace"].as_array().unwrap().last().unwrap();
        assert_eq!(
            last["stage"],
            ["general", "automatic response", "directional default"][i]
        );
        assert_eq!(last["rule"], baseline[i]["rule"]);
    }
    let mut modified: Value =
        serde_json::from_str(include_str!("../../../examples/policies/m1.json")).unwrap();
    modified["rules"]
        .as_array_mut()
        .unwrap()
        .insert(0, rows[1]["counterfactual"]["prepend_state_rule"].clone());
    let mut engine = bastion_engine::Engine::new(
        Policy::parse(&modified.to_string()).unwrap(),
        Default::default(),
        bastion_core::Mode::Enforce,
    );
    for (i, line) in include_str!("../../../examples/packets.jsonl")
        .lines()
        .take(2)
        .enumerate()
    {
        let v: Value = serde_json::from_str(line).unwrap();
        let hex = v["hex"].as_str().unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|j| u8::from_str_radix(&hex[j..j + 2], 16).unwrap())
            .collect();
        let decision = engine.inspect(
            &bytes,
            serde_json::from_value(v["direction"].clone()).unwrap(),
            "lab1",
            i as u64,
        );
        if i == 1 {
            assert_eq!(decision.rule.as_deref(), Some("review-exception"));
            assert_eq!(decision.action, bastion_core::Action::Drop);
        }
    }
}
#[test]
fn bounded_analysis_withholds_negative_conclusions() {
    let mut doc: Value = serde_json::from_str(RAW).unwrap();
    doc["rules"]=json!((0..100).map(|i|json!({"id":i.to_string(),"protocol":"tcp","direction":"inbound","action":"drop"})).collect::<Vec<_>>());
    let p = Policy::parse(&doc.to_string()).unwrap();
    let r = inspect(&p, None, &Evidence::default());
    assert_eq!(r["complete_grid"], false);
    assert_eq!(r["assertions"]["status"], "inconclusive");
    assert_eq!(r["findings"], json!([]));
}
