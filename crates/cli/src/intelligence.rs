//! Advisory packet counts per active second. No policy or engine dependency.
use super::*;
use rand::{Rng, SeedableRng, rngs::StdRng, seq::SliceRandom};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, time::Instant};

#[derive(Default, Serialize, Deserialize)]
pub struct Profiles(BTreeMap<String, Profile>);
#[derive(Default, Serialize, Deserialize)]
struct Profile {
    start: u64,
    end: u64,
    samples: Vec<u32>,
    second: u64,
    count: u32,
}
pub(crate) fn scopes(e: &Value) -> Vec<String> {
    let f = &e["evidence"]["input"];
    if f.is_null() {
        return vec![];
    }
    let mut keys = vec![
        "host".to_string(),
        format!(
            "remote {}",
            f[if f["direction"] == "inbound" {
                "src"
            } else {
                "dst"
            }]
        ),
    ];
    if let Some(app) = f["identity"].get("application") {
        keys.push(format!("application {app}"))
    }
    keys
}
fn stats(x: &[u32]) -> (f64, f64) {
    let n = x.len() as f64;
    let mean = x.iter().map(|&a| a as f64).sum::<f64>() / n;
    (
        mean,
        (x.iter().map(|&a| (a as f64 - mean).powi(2)).sum::<f64>() / n).sqrt(),
    )
}
impl Profiles {
    pub fn load(db: &Connection) -> Result<Self> {
        let raw: Option<String> = db
            .query_row("SELECT value FROM metadata WHERE key='profiles'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(serde_json::from_str(raw.as_deref().unwrap_or("{}"))?)
    }
    pub fn save(&self, db: &Connection) -> Result<()> {
        db.execute(
            "INSERT OR REPLACE INTO metadata VALUES('profiles',?)",
            [serde_json::to_string(self)?],
        )?;
        Ok(())
    }
    pub fn review(&self) -> Value {
        Value::Array(self.0.iter().map(|(scope,p)|{let (mean,sd)=stats(&p.samples);json!({"scope":scope,"start":p.start,"end":p.end,"active_seconds":p.samples.len(),"mean":mean,"standard_deviation":sd,"alert_at":(mean+3.*sd.max(1.)).ceil()})}).collect())
    }
    pub fn learn(&mut self, events: &[Value], start: u64, end: u64) -> Result<()> {
        ensure!(
            start <= end && end < bastion_core::unix_time(),
            "select completed seconds"
        );
        let mut bins = BTreeMap::<String, BTreeMap<u64, u32>>::new();
        for e in events {
            let at = e["at"].as_u64().context("event time")?;
            for k in scopes(e) {
                *bins.entry(k).or_default().entry(at).or_default() += 1;
            }
        }
        ensure!(
            bins.get("host").is_some_and(|x| x.len() >= 8),
            "need eight active seconds"
        );
        for (k, b) in bins {
            if b.len() < 8 {
                continue;
            }
            let p = self.0.entry(k).or_default();
            ensure!(start > p.end, "training windows must advance");
            let n = if p.samples.is_empty() {
                p.start = start;
                128
            } else {
                p.samples.len().div_ceil(4)
            };
            p.samples.extend(b.values().skip(b.len().saturating_sub(n)));
            p.samples.drain(..p.samples.len().saturating_sub(128));
            p.end = end;
        }
        ensure!(self.0.len() <= 128, "profile limit reached");
        Ok(())
    }
    pub fn observe(&mut self, e: &mut Value) {
        let mut alerts = vec![];
        let at = e["at"].as_u64().unwrap_or_default();
        for k in scopes(e) {
            let Some(p) = self.0.get_mut(&k) else {
                continue;
            };
            if at <= p.end || at < p.second {
                continue;
            }
            if p.second != at {
                p.second = at;
                p.count = 0
            }
            p.count = p.count.saturating_add(1);
            let (mean, sd) = stats(&p.samples);
            let z = (p.count as f64 - mean) / sd.max(1.);
            if p.count as f64 == (mean + 3. * sd.max(1.)).ceil() {
                alerts.push(json!({"scope":k,"at":at,"detector":"rate-v1","training":[p.start,p.end],"packets_this_second":p.count,"expected":mean,"standard_deviation":sd,"score":z,"reason":"Packet count reached three deviations above the trusted mean (one packet minimum scale). Advisory only."}));
            }
        }
        if !alerts.is_empty() {
            e["alerts"] = json!(alerts)
        }
    }
}

// One-dimensional Isolation Forest. Expected residual path for a non-singleton leaf.
fn c(n: usize) -> f64 {
    if n <= 1 {
        0.
    } else {
        2. * (1..=n).map(|i| 1. / i as f64).sum::<f64>() - 2.
    }
}
enum Tree {
    Leaf(f64),
    Split(f64, Box<Tree>, Box<Tree>),
}
impl Tree {
    fn fit(x: &[u32], depth: u32, rng: &mut StdRng) -> Self {
        if depth == 0 || x.first() == x.last() {
            return Self::Leaf(c(x.len()));
        }
        let cut = rng.gen_range(x[0] as f64..x[x.len() - 1] as f64);
        let (a, b) = x.split_at(x.partition_point(|&v| v as f64 <= cut));
        Self::Split(
            cut,
            Box::new(Self::fit(a, depth - 1, rng)),
            Box::new(Self::fit(b, depth - 1, rng)),
        )
    }
    fn path(&self, x: f64) -> f64 {
        match self {
            Self::Leaf(d) => *d,
            Self::Split(t, l, r) => 1. + if x <= *t { l } else { r }.path(x),
        }
    }
    fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Leaf(_) => 0,
                Self::Split(_, l, r) => l.bytes() + r.bytes(),
            }
    }
}
#[derive(Deserialize)]
struct Row {
    at: u64,
    packets: u32,
    anomaly: bool,
}
fn metrics(rows: &[Row], threshold: f64, score: &impl Fn(f64) -> f64) -> Value {
    let (mut tp, mut fp, mut tn, mut missed) = (0u64, 0u64, 0u64, 0u64);
    let start = Instant::now();
    for r in rows {
        match (r.anomaly, score(r.packets as f64) >= threshold) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (false, false) => tn += 1,
            _ => missed += 1,
        }
    }
    let ns = start.elapsed().as_nanos() as f64 / rows.len() as f64;
    let ratio = |a, b| if b == 0 { 0. } else { a as f64 / b as f64 };
    json!({"threshold":threshold,"tp":tp,"fp":fp,"tn":tn,"fn":missed,"precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+missed),"f1":ratio(2*tp,2*tp+fp+missed),"false_positive_rate":ratio(fp,fp+tn),"ns_per_observation":ns,"window_seconds":1})
}
pub fn compare(data: &Value) -> Result<Value> {
    let rows: Vec<Row> = serde_json::from_value(data.clone())?;
    let n = rows.len();
    ensure!(
        (40..=20000).contains(&n) && rows.windows(2).all(|p| p[0].at < p[1].at),
        "need 40..20000 ordered active seconds"
    );
    let (train, rest) = rows.split_at(n * 6 / 10);
    let (tune, test) = rest.split_at(n * 2 / 10);
    ensure!(
        train.iter().all(|r| !r.anomaly)
            && [tune, test]
                .iter()
                .all(|x| x.iter().any(|r| r.anomaly) && x.iter().any(|r| !r.anomaly)),
        "require clean training and both labels in tuning and test"
    );
    let x: Vec<_> = train.iter().map(|r| r.packets).collect();
    let (mean, sd) = stats(&x);
    let mut rng = StdRng::seed_from_u64(54242);
    let size = x.len().min(128);
    let forest: Vec<_> = (0..64)
        .map(|_| {
            let mut a: Vec<_> = x.choose_multiple(&mut rng, size).copied().collect();
            a.sort_unstable();
            Tree::fit(&a, size.next_power_of_two().ilog2(), &mut rng)
        })
        .collect();
    let norm = 64. * c(size);
    let evaluate = |score: &dyn Fn(f64) -> f64, grid: &[f64], bytes: usize| {
        let mut best = (-1., 0.);
        for &t in grid {
            let f = metrics(tune, t, &score)["f1"].as_f64().unwrap_or_default();
            if f > best.0 {
                best = (f, t)
            }
        }
        let mut m = metrics(test, best.1, &score);
        m["model_bytes"] = json!(bytes);
        m
    };
    Ok(
        json!({"seed":54242,"split":[train.len(),tune.len(),test.len()],"statistical":evaluate(&|v|(v-mean)/sd.max(1.),&[3.,2.,4.,5.],16),"isolation_forest":evaluate(&|v|2f64.powf(-forest.iter().map(|t|t.path(v)).sum::<f64>()/norm),&[0.6,0.5,0.55,0.65,0.7,0.75],forest.iter().map(Tree::bytes).sum())}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_models_ignore_test_labels() -> Result<()> {
        let mut rows: Value =
            serde_json::from_str(include_str!("../../../examples/m5/counts.json"))?;
        let a = compare(&rows)?;
        rows[33]["anomaly"] = json!(false);
        let b = compare(&rows)?;
        for key in ["statistical", "isolation_forest"] {
            assert_eq!(a[key]["threshold"], b[key]["threshold"]);
            assert_eq!(a[key]["tp"], 2);
            assert_eq!(b[key]["fp"], a[key]["fp"].as_u64().unwrap_or_default() + 1);
        }
        rows[0]["anomaly"] = json!(true);
        assert!(compare(&rows).is_err());
        Ok(())
    }
    #[test]
    fn reviewed_windows_only_and_no_verdict_changes() -> Result<()> {
        let mut p = Profiles::default();
        let events: Vec<_> = (1..=8)
            .map(|i| json!({"at":i,"evidence":{"input":{"direction":"outbound","dst":"10.0.0.1"}}}))
            .collect();
        p.learn(&events, 1, 8)?;
        assert!(p.learn(&events, 1, 8).is_err());
        let old = p.review();
        for i in 1..=5 {
            let mut e = events[0].clone();
            e["at"] = json!(9);
            e["decision"] = json!({"action":"allow"});
            p.observe(&mut e);
            assert_eq!(e["decision"], json!({"action":"allow"}));
            assert_eq!(e["alerts"].is_array(), i == 4);
        }
        assert_eq!(old, p.review());
        Ok(())
    }
}

#[test]
fn profile_bounds_and_recovery() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT)")?;
    let mut p = Profiles::default();
    let events = |n: u32| {
        (0..n)
            .flat_map(|i| (1..=8).map(move |at| json!({"at":at,"evidence":{"input":{"dst":i}}})))
            .collect::<Vec<_>>()
    };
    p.learn(&events(127), 1, 8)?;
    p.save(&db)?;
    let mut over = Profiles::default();
    assert!(over.learn(&events(128), 1, 8).is_err());
    assert_eq!(Profiles::load(&db)?.review(), p.review());
    let mut bounded = Profiles::default();
    bounded.learn(
        &(1..=4096)
            .map(|at| json!({"at":at,"evidence":{"input":{"dst":1}}}))
            .collect::<Vec<_>>(),
        1,
        4096,
    )?;
    assert_eq!(bounded.review()[0]["active_seconds"], 128);
    Ok(())
}

#[test]
fn scoring_overhead() -> Result<()> {
    let mut trained = Profiles::default();
    let event = |at: u64| json!({"at":at,"evidence":{"input":{"dst":"fixture"}}});
    trained.learn(&(1..=128).map(event).collect::<Vec<_>>(), 1, 128)?;
    for trial in 0..2 {
        for (label, mut profiles) in [
            ("off", None),
            ("empty", Some(Profiles::default())),
            (
                "trained",
                Some(serde_json::from_value(serde_json::to_value(&trained)?)?),
            ),
        ] {
            let mut events = (0..10000).map(|i| event(200 + i / 10)).collect::<Vec<_>>();
            let start = Instant::now();
            for e in &mut events {
                if let Some(p) = &mut profiles {
                    p.observe(e);
                }
                std::hint::black_box(e);
            }
            println!(
                "trial {trial} observe {label} ns/event {}",
                start.elapsed().as_nanos() / 10000
            );
            assert_eq!(
                events.iter().filter(|e| e.get("alerts").is_some()).count(),
                if label == "trained" { 1000 } else { 0 }
            );
        }
    }
    Ok(())
}
