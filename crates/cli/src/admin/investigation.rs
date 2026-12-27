use super::*;
use std::collections::BTreeMap;

const LIMIT: usize = 4096;
fn events(db: &Connection, start: u64, end: u64) -> Result<(Vec<V>, V)> {
    ensure!(
        end >= start && end - start <= 86400,
        "Select an ordered interval up to 24 hours"
    );
    let mut stmt = db.prepare(
        "SELECT body FROM traffic WHERE at BETWEEN ? AND ? ORDER BY at DESC,rowid DESC LIMIT ?",
    )?;
    let mut rows = stmt.query(params![start, end, LIMIT + 1])?;
    let mut list = vec![];
    let mut bytes = 0;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        let raw: String = row.get(0)?;
        bytes += raw.len();
        if list.len() == LIMIT || bytes > 8 * 1024 * 1024 {
            truncated = true;
            break;
        }
        list.push(serde_json::from_str(&raw)?);
    }
    let oldest: Option<u64> = db.query_row("SELECT min(at) FROM traffic", [], |r| r.get(0))?;
    Ok((
        list,
        json!({"start":start,"end":end,"limit":LIMIT,"byte_limit":8388608,"truncated":truncated,"oldest":oldest,"partial":oldest.is_none_or(|t|t>start)||truncated}),
    ))
}

fn evidence(e: &V) -> Option<(Facts<'_>, bool)> {
    let fact: Facts = serde::Deserialize::deserialize(&e["evidence"]["input"]).ok()?;
    let reply = e["evidence"]["reply"].as_bool()?;
    analysis::valid(&fact, reply).then_some((fact, reply))
}
fn target(f: &Facts) -> V {
    json!({"remote":if f.direction==Direction::Inbound{f.src}else{f.dst},"direction":f.direction,"protocol":f.protocol,"port":f.dport})
}

pub fn investigate(db: &Connection, alert: &V) -> Result<V> {
    let at = alert["at"].as_u64().context("Missing alert time")?;
    let scope = field(alert, "scope")?;
    let (list, mut summary) = events(db, at.saturating_sub(60), at.saturating_add(60).min(now()))?;
    let mut timeline = BTreeMap::<u64, usize>::new();
    let mut groups = BTreeMap::<String, V>::new();
    let mut missing = 0;
    let mut found = false;
    for e in list {
        found |= e["alerts"].as_array().is_some_and(|a| a.contains(alert));
        let Some((f, _)) = evidence(&e) else {
            missing += 1;
            continue;
        };
        if !intelligence::scopes(&e).iter().any(|s| s == scope) {
            continue;
        }
        *timeline
            .entry(e["at"].as_u64().context("missing time")?)
            .or_default() += 1;
        let key = target(&f);
        let rule = &e["decision"]["rule"];
        let app = &e["evidence"]["input"]["identity"]["application"];
        let group=groups.entry(json!([key,rule,app]).to_string()).or_insert_with(||json!({"target":key,"rule":rule,"application":app,"allow":0,"drop":0,"unknown":0}));
        let action = match e["decision"]["applied"].as_str() {
            Some("allow") => "allow",
            Some("drop") => "drop",
            _ => "unknown",
        };
        group[action] = json!(group[action].as_u64().unwrap_or(0) + 1);
    }
    summary["missing"] = json!(missing);
    summary["alert_retained"] = json!(found);
    summary["group_count"] = json!(groups.len());
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by_key(|g| {
        std::cmp::Reverse(g["allow"].as_u64().unwrap_or(0) + g["drop"].as_u64().unwrap_or(0))
    });
    groups.truncate(100);
    Ok(json!({"alert":alert,"timeline":timeline,"groups":groups,"window":summary}))
}

pub fn impact(db: &Connection, old: &Policy, p: &Policy, q: &V) -> Result<V> {
    let end = q["end"].as_u64().unwrap_or_else(now);
    let start = q["start"]
        .as_u64()
        .unwrap_or_else(|| end.saturating_sub(900));
    let (list, mut sample) = events(db, start, end)?;
    let origin = &q["origin"];
    if !origin.is_null() {
        let investigation = investigate(db, &origin["alert"])?;
        ensure!(
            investigation["window"]["alert_retained"] == true
                && investigation["groups"]
                    .as_array()
                    .is_some_and(|groups| groups.iter().any(|g| g["target"] == origin["target"])),
            "Selected alert or traffic no longer retained. Refresh investigation."
        );
        sample["origin"] = json!({"alert":origin["alert"],"target":origin["target"]});
    }
    let mut affected = vec![];
    let mut evaluated = 0;
    let mut targeted = 0;
    let mut blocked = 0;
    let mut opened = 0;
    let mut breakdown = BTreeMap::<String, usize>::new();
    sample["observations"] = json!(list.len());
    for e in list {
        let Some((f, reply)) = evidence(&e) else {
            continue;
        };
        let before = old.resolve(&f, reply, None);
        let after = p.resolve(&f, reply, None);
        evaluated += 1;
        if before.action != after.action {
            let key = target(&f);
            let matched = key == origin["target"];
            if matched {
                targeted += 1
            }
            if after.action == Action::Drop {
                blocked += 1
            } else {
                opened += 1
            }
            *breakdown
                .entry(format!(
                    "{:?} {} → {:?} ({})",
                    f.protocol,
                    f.dport,
                    after.action,
                    after.rule.unwrap_or(after.reason)
                ))
                .or_default() += 1;
            if affected.len() < 100 {
                affected.push(json!({"input":f,"reply":reply,"before":before,"after":after,"targeted":matched}));
            }
        }
    }
    sample["evaluated"] = json!(evaluated);
    sample["missing"] = json!(sample["observations"].as_u64().unwrap_or(0) - evaluated);
    sample["affected"] = json!(affected);
    sample["blocked"] = json!(blocked);
    sample["opened"] = json!(opened);
    sample["targeted"] = json!(targeted);
    sample["other"] = json!(opened + blocked - targeted);
    sample["breakdown"] = json!(breakdown);
    Ok(sample)
}
