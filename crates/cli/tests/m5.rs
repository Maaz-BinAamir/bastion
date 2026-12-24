use anyhow::Result;
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(cmd: &str, doc: &Value) -> Result<Vec<Value>> {
    let file = tempfile::NamedTempFile::new()?;
    std::fs::write(file.path(), doc.to_string())?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_bastion"))
        .arg(cmd)
        .arg(file.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut packet: Value = serde_json::from_str(
        include_str!("../../../examples/packets.jsonl")
            .lines()
            .nth(1)
            .unwrap_or_default(),
    )?;
    let mut app = doc["application_groups"]["clients"][0].clone();
    let known = json!({"application":app,"pid":100});
    app["sha256"] = json!("b".repeat(64));
    for identity in [known, json!({"application":app,"pid":100}), Value::Null] {
        packet["identity"] = identity;
        if let Some(stdin) = child.stdin.as_mut() {
            writeln!(stdin, "{packet}")?;
        }
    }
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    String::from_utf8(out.stdout)?
        .lines()
        .map(|s| Ok(serde_json::from_str(s)?))
        .collect()
}
#[test]
fn identity_never_inherited_from_allowed_udp_flow() -> Result<()> {
    let mut doc: Value = serde_json::from_str(include_str!("../../../examples/m5/policy.json"))?;
    let rows = run("replay", &doc)?;
    assert_eq!(rows[0]["rule"], "client");
    let p = bastion_core::Policy::parse(&doc.to_string())?;
    let report = bastion_core::analysis::inspect(&p, None, &Default::default());
    assert!(!report.to_string().contains("redundancy"));
    assert_eq!(rows[1]["reason"], "changed_identity");
    assert_eq!(rows[2]["reason"], "unknown_identity");
    for row in &rows[1..] {
        assert_eq!(row["action"], "drop");
        assert!(row["rule"].is_null());
    }
    doc["defaults"]["unknown_identity"] = json!("allow");
    let rows = run("replay", &doc)?;
    assert_eq!(rows[2]["action"], "allow");
    assert!(rows[2]["rule"].is_null());
    doc["application_groups"]["clients"][0]["sha256"] = json!("bad");
    assert!(bastion_core::Policy::parse(&doc.to_string()).is_err());
    Ok(())
}
