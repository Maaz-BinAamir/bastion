use super::*;
use bastion_linux::Supervisor;
use serde::Deserialize;
use std::collections::VecDeque;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status,
    Drain,
    Checkpoint {
        record: V,
    },
    Apply {
        base: String,
        id: String,
        policy: V,
        preserve: bool,
        seconds: u32,
        override_checks: bool,
    },
    Confirm {
        id: String,
    },
    Rollback {
        id: String,
    },
}
struct Pending {
    id: String,
    until: Instant,
    deadline: u64,
    restore: Policy,
}
#[derive(Default)]
struct Live {
    pending: Option<Pending>,
    switch: Option<(Policy, bool)>,
    outcome: String,
    events: VecDeque<V>,
    lost: u64,
    overruns: u64,
    tracked: usize,
}
impl Live {
    fn timeout(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.until)
        {
            self.restore("timeout")
        }
    }
    fn restore(&mut self, reason: &str) {
        if let Some(p) = self.pending.take() {
            self.switch = Some((p.restore, false));
            self.outcome = reason.into();
        }
    }
}
type Shared = Arc<Mutex<Live>>;
struct Hook(Shared);
impl Supervisor for Hook {
    fn ready(&mut self) -> Result<()> {
        // NFQUEUE verdict messages also require CAP_NET_ADMIN.
        let net = [caps::Capability::CAP_NET_ADMIN].into_iter().collect();
        caps::set(None, caps::CapSet::Effective, &net)?;
        caps::set(None, caps::CapSet::Permitted, &net)?;
        caps::clear(None, caps::CapSet::Inheritable)?;
        Ok(())
    }
    fn tick(&mut self, engine: &mut Engine, _: u64, overruns: u64) {
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        l.timeout();
        if let Some((p, keep)) = l.switch.take() {
            engine.publish(p, keep);
        }
        l.tracked = engine.tracked();
        l.overruns = overruns;
    }
    fn record(&mut self, e: V) {
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if l.events.len() == 2048 {
            l.events.pop_front();
            l.lost += 1
        }
        l.events.push_back(e);
    }
}
fn save(dir: &Path, v: &V) -> Result<()> {
    let tmp = dir.join("next");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(v.to_string().as_bytes())?;
    f.sync_all()?;
    fs::rename(tmp, dir.join("snapshot"))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
struct Guard {
    dir: PathBuf,
    disk: V,
    active: V,
    live: Shared,
    settings: V,
    epoch: String,
}
impl Guard {
    fn run(&mut self, c: Command) -> Result<V> {
        let intent = &self.disk["intent"];
        let lock = || self.live.lock().map_err(|_| anyhow!("runtime unavailable"));
        let mut l = lock()?;
        l.timeout();
        if matches!(l.outcome.as_str(), "timeout" | "rollback" | "restart") {
            self.active = self.disk["confirmed"].clone();
        }
        match c {
            Command::Status => {}
            Command::Drain => {
                let events = std::mem::take(&mut l.events);
                drop(l);
                return Ok(json!({"events":events}));
            }
            Command::Checkpoint { record } => {
                ensure!(
                    self.disk["checkpoint"] == record["previous"]
                        && record["seq"].as_u64()
                            == self.disk["seq"].as_u64().and_then(|n| n.checked_add(1)),
                    "checkpoint mismatch"
                );
                drop(l);
                let mut d = self.disk.clone();
                d["checkpoint"] = json!(hash(&record));
                d["seq"] = record["seq"].clone();
                if let Some(items) = record["event"].get("protections") {
                    d["registry_revision"] = record["seq"].clone();
                    d["registry_digest"] = json!(hash(items));
                }
                d["intent"] = record["event"].clone();
                save(&self.dir, &d)?;
                self.disk = d;
                return Ok(json!({"saved":true}));
            }
            Command::Apply {
                base,
                id,
                policy,
                preserve,
                seconds,
                override_checks,
            } => {
                ensure!(
                    l.pending.is_none() && self.epoch == base && id.len() == 64,
                    "stale preview"
                );
                drop(l);
                ensure!(
                    intent["intent"] == "activate"
                        && intent["id"] == id
                        && intent["version"] == hash(&policy)
                        && intent["base"] == hash(&self.active)
                        && intent["seconds"] == seconds
                        && intent["preserve"] == preserve
                        && (!override_checks
                            || intent["reason"]
                                .as_str()
                                .is_some_and(|r| !r.trim().is_empty())),
                    "missing activation audit"
                );
                ensure!(
                    intent["revision"].as_u64()
                        == Some(self.disk["registry_revision"].as_u64().unwrap_or(0))
                        && (if self.disk["registry_digest"].is_null() {
                            intent["requirements"] == json!([])
                        } else {
                            self.disk["registry_digest"] == hash(&intent["requirements"])
                        }),
                    "stale protection evidence"
                );
                let items = serde_json::from_value::<Vec<bastion_core::protection::Protection>>(
                    intent["requirements"].clone(),
                )?;
                let mut checked = parse(&policy)?;
                let inline = checked.requirements.len();
                bastion_core::protection::attach(&mut checked, &items)?;
                let restore = parse(&self.disk["confirmed"])?;
                let checks = analysis::inspect(&checked, None, &Default::default());
                ensure!(
                    checks["complete_grid"] == true && (!override_checks || seconds > 0),
                    "Incomplete analysis or unsafe override"
                );
                ensure!(
                    override_checks
                        || !matches!(
                            checks["assertions"]["status"].as_str(),
                            Some("failed" | "inconclusive")
                        ),
                    "assertion failure"
                );
                checked.requirements.truncate(inline);
                let p = checked;
                let mut d = self.disk.clone();
                d["id"] = json!(id);
                d["pending"] = json!(seconds > 0);
                if seconds == 0 {
                    d["confirmed"] = policy.clone();
                }
                save(&self.dir, &d)?;
                self.disk = d;
                l = lock()?;
                if seconds > 0 {
                    l.pending = Some(Pending {
                        id,
                        until: Instant::now() + Duration::from_secs(seconds.into()),
                        deadline: now() + u64::from(seconds),
                        restore,
                    });
                }
                l.outcome = if seconds > 0 { "pending" } else { "confirmed" }.into();
                self.active = policy;
                self.epoch = token();
                l.switch = Some((p, preserve));
            }
            Command::Confirm { id } => {
                ensure!(
                    intent["intent"] == "confirm" && intent["id"] == id,
                    "missing confirmation audit"
                );
                ensure!(
                    l.pending.as_ref().is_some_and(|p| p.id == id),
                    "stale activation"
                );
                let mut d = self.disk.clone();
                d["confirmed"] = self.active.clone();
                d["pending"] = json!(false);
                drop(l);
                let tmp = self.dir.join("next");
                let mut file = fs::File::create(&tmp)?;
                file.write_all(d.to_string().as_bytes())?;
                file.sync_all()?;
                l = lock()?;
                l.timeout();
                ensure!(l.pending.is_some(), "deadline passed");
                fs::rename(tmp, self.dir.join("snapshot"))?;
                l.pending = None;
                l.outcome = "confirmed".into();
                self.disk = d;
                drop(l);
                fs::File::open(&self.dir)?.sync_all()?;
                l = lock()?;
            }
            Command::Rollback { id } => {
                ensure!(
                    intent["intent"] == "rollback" && intent["id"] == id,
                    "missing rollback audit"
                );
                ensure!(
                    l.pending.as_ref().is_some_and(|p| p.id == id),
                    "stale activation"
                );
                l.restore("rollback");
                self.active = self.disk["confirmed"].clone();
            }
        }
        // Only the packet thread can acknowledge a live publication. Release
        // the mutex while it wakes from poll and installs the snapshot.
        if self.settings["queue"].is_null() {
            l.switch = None;
        } else {
            let started = Instant::now();
            while l.switch.is_some() {
                ensure!(
                    started.elapsed() < Duration::from_secs(2),
                    "policy publication unconfirmed; check guard status"
                );
                drop(l);
                thread::sleep(Duration::from_millis(1));
                l = lock()?;
                l.timeout();
            }
            if l.outcome == "timeout" {
                self.active = self.disk["confirmed"].clone();
            }
        }
        let pending = l
            .pending
            .as_ref()
            .map(|p| json!({"id":p.id,"deadline":p.deadline}));
        let (tracked, lost, overruns) = (l.tracked, l.lost, l.overruns);
        let outcome = l.outcome.clone();
        drop(l);
        Ok(
            json!({"active":self.active,"version":hash(&self.active),"confirmed":hash(&self.disk["confirmed"]),"epoch":self.epoch,"pending":pending,"outcome":outcome,"id":self.disk["id"],"checkpoint":self.disk["checkpoint"],"settings":self.settings,"tracked":tracked,"lost":lost,"overruns":overruns,"scope":"Linux IPv4 only · excludes IPv6 and Windows"}),
        )
    }
}
pub fn guard(
    dir: PathBuf,
    init: Option<PathBuf>,
    uid: u32,
    queue: Option<u16>,
    settings: Settings,
) -> Result<()> {
    if uid != geteuid().as_raw() && dir.exists() {
        let m = dir.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o066 == 0,
            "unsafe state directory"
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let _lock = private(&dir)?;
    let file = dir.join("snapshot");
    if let Some(path) = init {
        ensure!(!file.exists(), "already initialized");
        let p = super::super::eligible(&path, None)?.0;
        let raw: V = serde_json::from_str(&load(&path)?)?;
        ensure!(p.version == hash(&raw), "input changed");
        save(
            &dir,
            &json!({"confirmed":raw,"checkpoint":"","seq":0,"pending":false,"id":""}),
        )?;
    }
    let disk: V =
        serde_json::from_reader(fs::File::open(file).context("missing recovery snapshot")?)?;
    let active = disk["confirmed"].clone();
    let p = parse(&active)?;
    let live = Shared::default();
    live.lock()
        .map_err(|_| anyhow!("runtime unavailable"))?
        .outcome = if disk["pending"] == true {
        "restart"
    } else {
        "confirmed"
    }
    .into();
    let socket = listen(&dir.join("guard.sock"), uid)?;
    if uid != geteuid().as_raw() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o711))?;
    }
    let mode = settings.mode;
    let config = json!({"queue":queue,"mode":if queue.is_none(){"offline".into()}else{json!(mode)},"fail_open":settings.fail_open,"tracking":settings.connection_tracking,"seconds":settings.activation.as_ref().map_or(60,|a|a.confirmation_timeout_seconds)});
    let mut g = Guard {
        dir,
        disk,
        active,
        live: live.clone(),
        settings: config,
        epoch: token(),
    };
    let mut serve = move || {
        for s in socket.incoming().flatten() {
            let _ = incoming(s, uid, |v| g.run(serde_json::from_value(v)?));
        }
    };
    if let Some(q) = queue {
        thread::spawn(move || {
            for set in [
                caps::CapSet::Effective,
                caps::CapSet::Permitted,
                caps::CapSet::Inheritable,
            ] {
                if caps::clear(None, set).is_err() {
                    return;
                }
            }
            serve()
        });
        bastion_linux::run_managed(
            p,
            settings,
            mode,
            q,
            false,
            None,
            Some(Box::new(Hook(live))),
            false,
        )
    } else {
        serve();
        Ok(())
    }
}
