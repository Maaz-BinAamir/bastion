//! Advisory packet counts per active second. No policy or engine dependency.
use super::*;
use rand::{Rng, SeedableRng, rngs::StdRng, seq::SliceRandom};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest;

#[cfg(test)]
mod evaluation;
use std::{cell::OnceCell, collections::BTreeMap, time::Instant};

#[derive(Default, Serialize, Deserialize)]
pub struct Profiles(BTreeMap<String, Profile>);
#[derive(Serialize, Deserialize)]
struct Profile {
    start: u64,
    end: u64,
    samples: Vec<u32>,
    second: u64,
    count: u32,
    #[serde(default)]
    alerted: bool,
    #[serde(default)]
    sensitivity: Sensitivity,
    #[serde(default)]
    deviation: Deviation,
    #[serde(skip)]
    moments: OnceCell<(f64, f64)>,
}

const SAMPLES: usize = 128;
const MIN_ACTIVE: usize = 8;
const DEVIATION_SECONDS: u32 = 16;
const DEVIATION_GAP: u64 = 60;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
enum Sensitivity {
    Two = 2,
    #[default]
    Three = 3,
    Four = 4,
    Five = 5,
}

impl TryFrom<u8> for Sensitivity {
    type Error = &'static str;

    fn try_from(value: u8) -> std::result::Result<Self, Self::Error> {
        match value {
            2 => Ok(Self::Two),
            3 => Ok(Self::Three),
            4 => Ok(Self::Four),
            5 => Ok(Self::Five),
            _ => Err("sensitivity must be 2, 3, 4 or 5"),
        }
    }
}

impl From<Sensitivity> for u8 {
    fn from(value: Sensitivity) -> Self {
        value as u8
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Deviation {
    n: u32,
    sum: u64,
    previous: Option<bool>,
    warning: Option<Warning>,
}

#[derive(Serialize, Deserialize)]
struct Warning {
    at: u64,
    higher: bool,
    recent_mean: f64,
}

impl Deviation {
    fn observe(&mut self, at: u64, count: u32, mean: f64, sd: f64) {
        if self.warning.is_some() {
            return;
        }
        self.n += 1;
        self.sum += u64::from(count);
        if self.n != DEVIATION_SECONDS {
            return;
        }
        let recent_mean = self.sum as f64 / f64::from(self.n);
        let shift = recent_mean - mean;
        let direction = (shift.abs() > sd.max(1.)).then_some(shift.is_sign_positive());
        if let Some(higher) = direction
            && self.previous == direction
        {
            self.warning = Some(Warning {
                at,
                higher,
                recent_mean,
            });
        }
        self.previous = direction;
        self.n = 0;
        self.sum = 0;
    }

    fn gap(&mut self) {
        self.n = 0;
        self.sum = 0;
        self.previous = None;
    }
}

impl Profile {
    fn new(start: u64, end: u64, samples: Vec<u32>, sensitivity: Sensitivity) -> Self {
        Self {
            start,
            end,
            samples,
            sensitivity,
            second: 0,
            count: 0,
            alerted: false,
            deviation: Deviation::default(),
            moments: OnceCell::new(),
        }
    }

    fn moments(&self) -> (f64, f64) {
        *self.moments.get_or_init(|| stats(&self.samples))
    }

    fn threshold(&self, mean: f64, sd: f64) -> f64 {
        (mean + f64::from(u8::from(self.sensitivity)) * sd.max(1.)).ceil()
    }

    fn review(&self, scope: &str) -> Value {
        let (mean, sd) = self.moments();
        json!({"scope":scope,"start":self.start,"end":self.end,"active_seconds":self.samples.len(),
            "mean":mean,"standard_deviation":sd,"alert_at":self.threshold(mean,sd),
            "sensitivity":self.sensitivity,"baseline_deviation":self.deviation.warning})
    }
}

fn training_window(start: u64, end: u64) -> Result<()> {
    ensure!(
        start <= end && end - start <= 86400 && end < bastion_core::unix_time(),
        "select completed seconds within a 24-hour interval"
    );
    Ok(())
}

fn training_bins(events: &[Value]) -> Result<BTreeMap<String, BTreeMap<u64, u32>>> {
    let mut bins = BTreeMap::<String, BTreeMap<u64, u32>>::new();
    for e in events {
        let at = e["at"].as_u64().context("event time")?;
        for k in scopes(e) {
            *bins.entry(k).or_default().entry(at).or_default() += 1;
        }
    }
    Ok(bins)
}

fn latest(bins: &BTreeMap<u64, u32>) -> Vec<u32> {
    bins.values()
        .skip(bins.len().saturating_sub(SAMPLES))
        .copied()
        .collect()
}

pub struct Refresh {
    scope: String,
    profile: Profile,
    pub review: Value,
}

impl Refresh {
    pub fn apply(mut self, profiles: &mut Profiles) {
        if let Some(current) = profiles.0.get(&self.scope)
            && current.second > self.profile.end
        {
            self.profile.second = current.second;
            self.profile.count = current.count;
            self.profile.alerted = current.alerted;
        }
        profiles.0.insert(self.scope, self.profile);
    }
}

struct AlertGroup {
    first: u64,
    last: u64,
    alerts: Vec<Value>,
}

pub fn group_alerts(rows: impl IntoIterator<Item = Value>, offset: usize) -> Value {
    // Fixed minute buckets keep grouping stable across reads and retention.
    // The original event JSON remains the source for each investigation.
    let mut groups = BTreeMap::<_, AlertGroup>::new();
    for alert in rows {
        let Some(at) = alert["at"].as_u64() else {
            continue;
        };
        let key = (
            at / 60,
            alert["scope"].to_string(),
            alert["detector"].to_string(),
            alert["training"].to_string(),
            alert["sensitivity"].as_u64().unwrap_or(3),
        );
        let group = groups.entry(key).or_insert_with(|| AlertGroup {
            first: at,
            last: at,
            alerts: Vec::new(),
        });
        group.first = group.first.min(at);
        group.last = group.last.max(at);
        group.alerts.push(alert);
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_unstable_by(|(ka, a), (kb, b)| b.last.cmp(&a.last).then_with(|| ka.cmp(kb)));
    json!(
        groups
            .into_iter()
            .skip(offset)
            .take(50)
            .map(|(id, group)| {
                json!({"id":id,"first":group.first,"last":group.last,"alerts":group.alerts})
            })
            .collect::<Vec<_>>()
    )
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
        Value::Array(
            self.0
                .iter()
                .map(|(scope, profile)| profile.review(scope))
                .collect(),
        )
    }

    pub fn set_sensitivity(&mut self, scope: &str, value: u8) -> Result<(u8, Value)> {
        let p = self.0.get_mut(scope).context("unknown profile")?;
        let previous = p.sensitivity.into();
        p.sensitivity = Sensitivity::try_from(value).map_err(anyhow::Error::msg)?;
        Ok((previous, p.review(scope)))
    }

    pub fn learn(&mut self, events: &[Value], start: u64, end: u64) -> Result<()> {
        training_window(start, end)?;
        let bins = training_bins(events)?;
        ensure!(
            bins.get("host").is_some_and(|x| x.len() >= MIN_ACTIVE),
            "need eight active seconds"
        );
        let new_profiles: Vec<_> = bins
            .into_iter()
            .filter(|(k, b)| b.len() >= MIN_ACTIVE && !self.0.contains_key(k))
            .collect();
        ensure!(
            !new_profiles.is_empty(),
            "Existing profiles require an approved baseline refresh"
        );
        ensure!(
            self.0.len() + new_profiles.len() <= 128,
            "profile limit reached"
        );
        for (scope, bins) in new_profiles {
            self.0.insert(
                scope,
                Profile::new(start, end, latest(&bins), Sensitivity::default()),
            );
        }
        Ok(())
    }

    pub fn review_refresh(
        &self,
        scope: &str,
        events: &[Value],
        start: u64,
        end: u64,
    ) -> Result<Refresh> {
        training_window(start, end)?;
        let current = self.0.get(scope).context("unknown profile")?;
        ensure!(start > current.end, "training windows must advance");
        let bins = training_bins(events)?;
        let counts = bins
            .get(scope)
            .filter(|b| b.len() >= MIN_ACTIVE)
            .context("need eight active seconds for this profile")?;
        let profile = Profile::new(start, end, latest(counts), current.sensitivity);
        let id = format!(
            "{:x}",
            sha2::Sha256::digest(serde_json::to_vec(&json!([
                scope,
                current.start,
                current.end,
                current.sensitivity,
                current.samples,
                start,
                end,
                counts
            ]))?)
        );
        Ok(Refresh {
            scope: scope.into(),
            review: json!({"id":id,"scope":scope,"current":current.review(scope),
                "proposed":profile.review(scope),"observed_active_seconds":counts.len()}),
            profile,
        })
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
            let (mean, sd) = p.moments();
            if p.second != at {
                if p.second > p.end {
                    p.deviation.observe(p.second, p.count, mean, sd);
                    if at - p.second > DEVIATION_GAP {
                        p.deviation.gap();
                    }
                }
                p.second = at;
                p.count = 0;
                p.alerted = false;
            }
            p.count = p.count.saturating_add(1);
            let z = (p.count as f64 - mean) / sd.max(1.);
            if !p.alerted && f64::from(p.count) == p.threshold(mean, sd) {
                p.alerted = true;
                alerts.push(json!({"scope":k,"at":at,"detector":"rate-v1","training":[p.start,p.end],
                    "packets_this_second":p.count,"expected":mean,"standard_deviation":sd,"score":z,
                    "sensitivity":p.sensitivity,"reason":format!("Packet count reached {} deviations above the trusted mean (one packet minimum scale). Advisory only.", u8::from(p.sensitivity))}));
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
    fn legacy_profile_scoring_persistent_warning_and_refresh() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT)")?;
        let training: Vec<_> = (1..=150)
            .map(|at| json!({"at":at,"evidence":{"input":{"dst":"fixture"}}}))
            .collect();
        let mut trained = Profiles::default();
        trained.learn(&training, 1, 150)?;
        assert_eq!(trained.review()[0]["active_seconds"], 128);
        assert_eq!(trained.review()[0]["sensitivity"], 3);
        let mut legacy = serde_json::to_value(&trained)?;
        for profile in legacy.as_object_mut().context("profile map")?.values_mut() {
            let object = profile.as_object_mut().context("profile")?;
            object.remove("alerted");
            object.remove("sensitivity");
            object.remove("deviation");
        }
        db.execute(
            "INSERT INTO metadata VALUES('profiles',?)",
            [legacy.to_string()],
        )?;
        let mut profiles = Profiles::load(&db)?;
        assert_eq!(profiles.review()[0]["sensitivity"], 3);
        assert!(profiles.set_sensitivity("host", 6).is_err());
        profiles.set_sensitivity("host", 5)?;
        let mut raw = vec![];
        for at in 181..214 {
            for count in 1..=8 {
                let mut event = json!({"at":at,"evidence":{"input":{"dst":"fixture"}},"decision":{"action":"drop"}});
                profiles.observe(&mut event);
                assert_eq!(event["decision"]["action"], "drop");
                if let Some(rows) = event["alerts"].as_array() {
                    for alert in rows {
                        if alert["scope"] == "host" {
                            assert_eq!(count, 6);
                            raw.push(alert.clone());
                        }
                    }
                }
            }
        }
        assert_eq!(raw.len(), 33);
        let groups = group_alerts(raw, 0);
        assert_eq!(groups[0]["alerts"].as_array().map(Vec::len), Some(33));
        assert_eq!(profiles.review()[0]["baseline_deviation"]["higher"], true);
        assert_eq!(profiles.review()[0]["alert_at"], 6.0);
        profiles.save(&db)?;
        let mut profiles = Profiles::load(&db)?;
        assert_eq!(profiles.review()[0]["baseline_deviation"]["higher"], true);
        let trusted = (240..390)
            .flat_map(|at| {
                (0..8).map(move |_| json!({"at":at,"evidence":{"input":{"dst":"fixture"}}}))
            })
            .collect::<Vec<_>>();
        let refresh = profiles.review_refresh("host", &trusted, 240, 389)?;
        assert_eq!(refresh.review["proposed"]["active_seconds"], 128);
        assert_eq!(refresh.review["proposed"]["sensitivity"], 5);
        assert_eq!(refresh.review["proposed"]["alert_at"], 13.0);
        assert_eq!(profiles.review()[0]["alert_at"], 6.0);
        refresh.apply(&mut profiles);
        assert!(profiles.review()[0]["baseline_deviation"].is_null());
        assert_eq!(profiles.review()[0]["alert_at"], 13.0);
        assert!(profiles.review_refresh("host", &trusted, 240, 389).is_err());
        assert_eq!(profiles.review()[1]["end"], 150);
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
        p.set_sensitivity("host", 5)?;
        let mut same_second = events[0].clone();
        same_second["at"] = json!(9);
        p.observe(&mut same_second);
        assert!(same_second["alerts"].is_null());
        p.set_sensitivity("host", 3)?;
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
