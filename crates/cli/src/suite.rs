//! Local review and execution of post-transition examples.
use super::*;
use bastion_core::{Action, Facts, analysis};
use rusqlite::{Connection, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct History {
    pub report: Value,
    inputs: Vec<(String, u64)>,
    observed: BTreeSet<String>,
}

fn input(f: &Facts, reply: bool) -> String {
    json!([f, reply]).to_string()
}

pub fn history(path: &Path, file: &Path, settings: &Settings) -> Result<History> {
    let snapshot = policy(path)?;
    let version = snapshot.version.clone();
    let mut engine = Engine::new(
        snapshot,
        settings.connection_tracking.clone(),
        Mode::Enforce,
    );
    let mut h = History::default();
    let data = load(file)?;
    let mut lines = data.lines();
    let head: Value = serde_json::from_str(lines.next().unwrap_or("null")).unwrap_or_default();
    let mut gaps = vec![];
    if head["complete_start"] != true
        || !head["version"]
            .as_str()
            .is_some_and(|v| v.len() == 64 && v.bytes().all(|x| x.is_ascii_hexdigit()))
        || !matches!(head["mode"].as_str(), Some("monitor" | "enforce"))
        || head["limits"] != json!(settings.connection_tracking)
    {
        gaps.push("missing start, version or incompatible tracking settings")
    }
    let mut rows = vec![];
    let mut last = 0;
    let mut end = false;
    for line in lines {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            gaps.push("damaged event");
            break;
        };
        if end {
            gaps.push("unexpected data after end");
            break;
        }
        if v.get("end").is_some() {
            end = true;
            if v["end"] != rows.len() || v["lost"] != 0 || v["overruns"] != 0 {
                gaps.push("event loss or queue overrun")
            }
            continue;
        }
        let seq = rows.len() as u64 + 1;
        let (Some(at), Some(label), Ok(packet), Ok(action), Ok(applied)) = (
            v["elapsed"].as_u64(),
            v["interface"].as_str(),
            serde_json::from_value(v["observation"].clone()),
            serde_json::from_value::<Action>(v["decision"]["action"].clone()),
            serde_json::from_value::<Action>(v["decision"]["applied"].clone()),
        ) else {
            gaps.push("missing packet or verdict evidence");
            break;
        };
        if v["seq"] != seq || at < last || label.is_empty() {
            gaps.push("sequence, time or interface gap");
            break;
        }
        if (head["mode"] == "enforce" && action != applied)
            || (head["mode"] == "monitor" && applied != Action::Allow)
            || (v["observation"]["Ok"].is_object()
                && v["direction"] != v["observation"]["Ok"]["flow"]["dir"])
        {
            gaps.push("inconsistent direction or applied verdict");
            break;
        }
        last = at;
        let mut sample = None;
        let d = engine.attributed(
            packet,
            serde_json::from_value(v["identity"].clone())?,
            label,
            at,
            |_, f, r| sample = Some(input(f, r)),
        );
        if matches!(d.reason, "unknown_identity" | "changed_identity")
            && v.get("identity").is_none()
        {
            gaps.push("missing identity evidence");
        }
        if d.state.is_some()
            && let Some(key) = sample
        {
            h.inputs.push((key, seq))
        }
        if let Some(rule) = v["decision"]["rule"].as_str() {
            h.observed.insert(rule.to_owned());
        }
        if applied == Action::Drop && d.action == Action::Allow {
            gaps.push("unobserved continuation after live drop")
        }
        rows.push(
            json!({"seq":seq,"observed":v["decision"],"replayed":d,"changed":action!=d.action}),
        );
    }
    if !end || rows.is_empty() {
        gaps.push("missing end or empty capture")
    }
    if !gaps.is_empty() {
        h.inputs.clear();
    }
    h.report = json!({"status":if gaps.is_empty(){"complete"}else{"inconclusive"},"gaps":gaps,"observed_version":head["version"],"mode":head["mode"],"version":version,"events":rows,"observed_rules":h.observed,"capture":digest(&data)});
    Ok(h)
}
fn digest(s: &str) -> String {
    format!("{:x}", Sha256::digest(s))
}

pub(super) fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS suggestions(id TEXT PRIMARY KEY,input TEXT NOT NULL,review TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS approved(input TEXT PRIMARY KEY,id TEXT NOT NULL REFERENCES suggestions(id),expected TEXT NOT NULL,approved_at INTEGER DEFAULT(unixepoch()));
 CREATE TABLE IF NOT EXISTS runs(version TEXT NOT NULL,report TEXT NOT NULL,created INTEGER DEFAULT(unixepoch()));
 CREATE INDEX IF NOT EXISTS runs_version ON runs(version);")?;
    Ok(db)
}
pub fn approve(path: &Path, id: &str, expected: &str) -> Result<()> {
    let _: Action = serde_json::from_value(json!(expected))?;
    let db = open(path)?;
    ensure!(db.execute("INSERT INTO approved(input,id,expected) SELECT input,id,?2 FROM suggestions WHERE id=?1",params![id,expected])?==1,"unknown suggestion");
    println!("{}", json!({"approved":id,"expected":expected}));
    Ok(())
}
pub fn coverage(path: &Path, version: &str) -> Result<()> {
    let report: String = open(path)?
        .query_row(
            "SELECT report FROM runs WHERE version=? ORDER BY rowid DESC LIMIT 1",
            [version],
            |r| r.get(0),
        )
        .context("no saved run for this version")?;
    println!("{report}");
    Ok(())
}

#[derive(Default)]
struct Sources {
    boundary: bool,
    change: bool,
    assertions: BTreeMap<String, Action>,
    history: Vec<u64>,
    outcome: Option<(Action, Option<Action>)>,
}
type Set = BTreeSet<String>;
fn metric(all: &Set, hits: &Set) -> Value {
    json!({"covered":all.intersection(hits).count(),"total":all.len(),"missing":all.difference(hits).collect::<Vec<_>>()})
}
pub fn run(
    path: &Path,
    previous: Option<&Path>,
    events: Option<&Path>,
    db: &Path,
    settings: &Settings,
    test: bool,
) -> Result<()> {
    let p = policy(path)?;
    let old = previous.map(policy).transpose()?;
    let h = events
        .map(|e| history(path, e, settings))
        .transpose()?
        .unwrap_or_default();
    ensure!(
        events.is_none() || h.report["version"] == p.version,
        "policy changed during review"
    );
    let report = review(&p, old.as_ref(), h, db, test)?;
    println!("{report}");
    ensure!(
        !test || report["passed"] == true,
        "regression, failed assertion or incomplete evidence/analysis"
    );
    Ok(())
}
pub(super) fn review(
    p: &Policy,
    old: Option<&Policy>,
    h: History,
    db: &Path,
    test: bool,
) -> Result<Value> {
    let mut cases = BTreeMap::<String, Sources>::new();
    let mut boundaries = Set::new();
    let mut changes = Set::new();
    let mut work = analysis::Work::new(5_000_000);
    let mut index = analysis::PolicyIndex::new(p);
    let mut previous = old.map(analysis::PolicyIndex::new);
    let complete = analysis::visit(p, old, true, |f, reply, boundary| {
        if !work.spend(1) || cases.len() >= 10000 {
            return false;
        }
        // With no previous policy, coverage only needs the boundary hashes.
        let mut prior = None;
        let mut current = None;
        if let Some(o) = &mut previous {
            let Some((before, _, _)) = o.evaluate(f, reply, &mut work) else {
                return false;
            };
            prior = Some(before.action);
        }
        if prior.is_some() || (!test && boundary) {
            let Some((after, _, _)) = index.evaluate(f, reply, &mut work) else {
                return false;
            };
            current = Some(after.action);
        }
        let change = prior.is_some() && prior != current;
        if !boundary && !change {
            return true;
        }
        let key = input(f, reply);
        // Account for serialization, hashing and coverage/report entries.
        if !work.spend(24 + key.len().div_ceil(16)) {
            return false;
        }
        if test {
            let hash = digest(&key);
            if boundary {
                boundaries.insert(hash.clone());
            }
            if change {
                changes.insert(hash);
            }
        } else {
            let Some(required) = index.requirements(f, &mut work) else {
                return false;
            };
            let assertions = required.iter().map(|a| (a.id.clone(), a.action)).collect();
            cases.insert(
                key,
                Sources {
                    boundary,
                    change,
                    assertions,
                    outcome: current.map(|action| (action, prior)),
                    ..Default::default()
                },
            );
        }
        true
    });
    if !test {
        for (key, seq) in h.inputs {
            cases.entry(key).or_default().history.push(seq);
        }
    }
    let mut conn = open(db)?;
    let tx = conn.transaction()?;
    let base = old.map(|o| &o.version);
    let mut proposals = vec![];
    let mut insert = tx.prepare_cached("INSERT OR IGNORE INTO suggestions VALUES(?,?,?)")?;
    for (key, s) in &cases {
        let (f, r): (Facts, bool) = serde_json::from_str(key)?;
        let (proposed, before) = s.outcome.unwrap_or_else(|| {
            (
                p.resolve(&f, r, None).action,
                old.map(|o| o.resolve(&f, r, None).action),
            )
        });
        let review = json!({"version":p.version,"previous":base,"input":f,"reply":r,"proposed":proposed,"before":before,"sources":{"boundary":s.boundary,"change":s.change,"assertions":s.assertions,"history":s.history,"capture":h.report["capture"],"observed_version":h.report["observed_version"]}});
        let raw = review.to_string();
        let id = digest(&raw);
        insert.execute(params![id, key, raw])?;
        proposals.push(json!({"id":id,"case":digest(key),"review":review}));
    }
    drop(insert);
    if !test {
        tx.commit()?;
        return Ok(
            json!({"version":p.version,"previous":base,"complete":complete,"history":h.report,"suggestions":proposals}),
        );
    }
    let mut hits = Set::new();
    let mut exercised = Set::new();
    let mut checked = Set::new();
    let mut results = vec![];
    let mut failures = 0;
    {
        let mut stmt = tx.prepare("SELECT input,id,expected FROM approved ORDER BY id")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let key: String = row.get(0)?;
            let id: String = row.get(1)?;
            let expected: Action = serde_json::from_value(json!(row.get::<_, String>(2)?))?;
            let (f, r): (Facts, bool) = serde_json::from_str(&key)?;
            ensure!(analysis::valid(&f, r), "invalid approved input");
            let outcome = p.resolve(&f, r, None);
            if let Some(rule) = outcome.rule {
                hits.insert(rule.into());
            }
            exercised.insert(digest(&key));
            for a in &p.requirements {
                if a.matches(&f) {
                    checked.insert(a.id.clone());
                }
            }
            let pass = outcome.action == expected;
            failures += usize::from(!pass);
            results.push(json!({"id":id,"expected":expected,"actual":outcome,"pass":pass}));
        }
    }
    let rules = p
        .rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.clone())
        .collect();
    let assertions = p.requirements.iter().map(|r| r.id.clone()).collect();
    let checks = analysis::inspect(p, None, &Default::default())["assertions"].take();
    let passed = failures == 0
        && h.report["status"] != "inconclusive"
        && complete
        && !matches!(checks["status"].as_str(), Some("failed" | "inconclusive"));
    let mut summary = h.report;
    if let Some(obj) = summary.as_object_mut() {
        obj.remove("events");
    }
    let report = json!({"version":p.version,"previous":base,"passed":passed,"regressions":failures,"results":results,"assertion_checks":checks,"history":summary,"coverage":{"grid_complete":complete,"rules":metric(&rules,&hits),"boundaries":metric(&boundaries,&exercised),"assertions":metric(&assertions,&checked),"changes":metric(&changes,&exercised)}});
    tx.execute(
        "INSERT INTO runs(version,report) VALUES(?,?)",
        params![p.version, report.to_string()],
    )?;
    tx.commit()?;
    Ok(report)
}
