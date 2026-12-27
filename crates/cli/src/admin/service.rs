use super::*;
use crate::intelligence::Profiles;
use rusqlite::OptionalExtension;

pub(super) struct Service {
    pub db: PathBuf,
    pub socket: PathBuf,
    pub settings: Settings,
    pub password: String,
    pub gap: bool,
    pub unwritten: usize,
    pub session: Option<(String, String, Instant)>,
    pub retry: Option<Instant>,
}
fn rows(db: &Connection, sql: &str, offset: u64) -> Result<V> {
    let mut st = db.prepare(sql)?;
    let mut result = vec![];
    for row in st.query_map([offset], |r| r.get::<_, String>(0))? {
        result.push(serde_json::from_str::<V>(&row?)?)
    }
    Ok(json!(result))
}
fn training_events(db: &Connection, q: &V) -> Result<(u64, u64, Vec<V>)> {
    let start = q["start"].as_u64().context("start")?;
    let end = q["end"].as_u64().context("end")?;
    ensure!(
        start <= end && end - start <= 86400 && end < now(),
        "select completed seconds within a 24-hour interval"
    );
    let mut stmt = db.prepare(
        "SELECT body FROM traffic WHERE at BETWEEN ? AND ? ORDER BY at,rowid LIMIT 4097",
    )?;
    let mut rows = stmt.query(params![start, end])?;
    let mut events = vec![];
    let mut bytes = 0;
    while let Some(row) = rows.next()? {
        let raw: String = row.get(0)?;
        bytes += raw.len();
        ensure!(
            events.len() < 4096 && bytes <= 8 * 1024 * 1024,
            "select a smaller interval"
        );
        events.push(serde_json::from_str(&raw)?);
    }
    Ok((start, end, events))
}

fn chain(db: &Connection, checkpoint: &str) -> Result<(i64, String)> {
    let mut prev = String::new();
    let mut seq = 0;
    let mut stmt = db.prepare("SELECT seq,body,digest FROM audit ORDER BY seq")?;
    let mut r = stmt.query([])?;
    while let Some(row) = r.next()? {
        let v: V = serde_json::from_str(&row.get::<_, String>(1)?)?;
        seq += 1;
        ensure!(
            row.get::<_, i64>(0)? == seq
                && v["previous"] == prev
                && v["seq"] == seq
                && hash(&v) == row.get::<_, String>(2)?,
            "audit integrity failure at {seq}"
        );
        prev = hash(&v);
    }
    ensure!(prev == checkpoint, "audit checkpoint mismatch after {seq}");
    Ok((seq, prev))
}
fn changed_session(old: &Policy, new: &Policy, port: u16) -> Result<bool> {
    use std::net::Ipv4Addr;
    fn endpoint(s: &str) -> Option<(Ipv4Addr, u16)> {
        let (a, p) = s.split_once(':')?;
        Some((
            Ipv4Addr::from(u32::from_str_radix(a, 16).ok()?.to_le_bytes()),
            u16::from_str_radix(p, 16).ok()?,
        ))
    }
    for line in fs::read_to_string("/proc/net/tcp")?.lines().skip(1) {
        let mut fields = line.split_whitespace().skip(1);
        let Some((local, lp)) = fields.next().and_then(endpoint) else {
            continue;
        };
        let Some((remote, rp)) = fields.next().and_then(endpoint) else {
            continue;
        };
        if fields.next() != Some("01") || !(lp == 22 || lp == port) {
            continue;
        }
        for (src, dst, sport, dport, direction, reply) in [
            (remote, local, rp, lp, Direction::Inbound, false),
            (local, remote, lp, rp, Direction::Outbound, true),
        ] {
            let f = Facts {
                src,
                dst,
                sport,
                dport,
                direction,
                protocol: bastion_core::Protocol::Tcp,
                identity: None,
                interface: if local.is_loopback() { "lo" } else { "" },
                state: bastion_core::State::Established,
                icmp_type: 0,
                icmp_code: 0,
            };
            if old.resolve(&f, reply, None).action != new.resolve(&f, reply, None).action {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn risks(old: &Policy, p: &Policy, failed: bool, port: u16) -> Result<Vec<&'static str>> {
    let mut reasons = vec![];
    if p.defaults.inbound != old.defaults.inbound || p.defaults.outbound != old.defaults.outbound {
        reasons.push("directional default")
    }
    let mut removed = false;
    let mut expansion = p.defaults.unsupported != old.defaults.unsupported
        && p.defaults.unsupported == Action::Allow;
    let mut drop_added = false;
    let mut work = analysis::Work::new(5_000_000);
    let mut prior = analysis::PolicyIndex::new(old);
    let mut draft = analysis::PolicyIndex::new(p);
    let complete = analysis::visit(p, Some(old), true, |f, r, _| {
        if !work.spend(1) {
            return false;
        }
        let Some((before, _, _)) = prior.evaluate(f, r, &mut work) else {
            return false;
        };
        let Some((after, _, _)) = draft.evaluate(f, r, &mut work) else {
            return false;
        };
        let (before, after) = (before.action, after.action);
        if before != after {
            expansion |= after == Action::Allow;
            drop_added |= after == Action::Drop;
        }
        // The boundary grid need not include the actual administrative ports.
        if !removed && f.protocol == bastion_core::Protocol::Tcp {
            for n in [22, port].into_iter().filter(|n| *n > 0) {
                let mut probe = f.clone();
                if f.direction == Direction::Inbound {
                    probe.dport = n;
                } else {
                    probe.sport = n;
                }
                let Some((before, _, _)) = prior.evaluate(&probe, r, &mut work) else {
                    return false;
                };
                if before.action == Action::Allow {
                    let Some((after, _, _)) = draft.evaluate(&probe, r, &mut work) else {
                        return false;
                    };
                    removed |= after.action == Action::Drop;
                }
            }
        }
        true
    });
    if removed || !complete {
        reasons.push("possible loss of administrative access")
    }
    if drop_added
        || !complete
        || p.defaults.unsupported != old.defaults.unsupported
            && p.defaults.unsupported == Action::Drop
    {
        reasons.push("possible broad drop")
    }
    if expansion || !complete {
        reasons.push("permission expansion")
    }
    if failed {
        reasons.push("assertion override")
    }
    if changed_session(old, p, port)? {
        reasons.push("active administrative connection")
    }
    Ok(reasons)
}
impl Service {
    pub fn init(&self) -> Result<()> {
        let db = suite::open(&self.db)?;
        db.execute_batch(
            "BEGIN;
 CREATE TABLE audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
 CREATE TABLE versions(version TEXT PRIMARY KEY,body TEXT NOT NULL);
 CREATE TABLE traffic(at INTEGER,flow TEXT,body TEXT);
 CREATE INDEX traffic_time ON traffic(at);
 CREATE INDEX traffic_flow ON traffic(flow);
 CREATE TABLE migrations(kind TEXT,previous INTEGER,target INTEGER,backup TEXT,outcome TEXT);
 INSERT INTO migrations VALUES('management',0,1,NULL,'initialized');
 CREATE TABLE previews(id TEXT PRIMARY KEY,body TEXT);
 CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT);
 PRAGMA user_version=1;COMMIT;",
        )?;
        Ok(())
    }
    fn guard(&self, v: V) -> Result<V> {
        let r = rpc(&self.socket, v)?;
        if let Some(e) = r["error"].as_str() {
            bail!("{e}")
        }
        Ok(r)
    }
    fn connect(&self) -> Result<Connection> {
        let db =
            Connection::open_with_flags(&self.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_millis(200))?;
        protections::migrate(&db)?;
        // Never let review initialize an empty suite over lost approvals.
        db.prepare("SELECT input,id,expected,approved_at FROM approved LIMIT 0")?;
        db.prepare("SELECT id,input,review FROM suggestions LIMIT 0")?;
        db.prepare("SELECT version,report,created FROM runs LIMIT 0")?;
        Ok(db)
    }
    fn audit(&self, db: &Connection, s: &mut V, actor: &str, event: V) -> Result<()> {
        let (n, prev) = chain(db, field(s, "checkpoint")?)?;
        let body = json!({"seq":n+1,"previous":prev,"at":now(),"actor":actor,"event":event});
        let digest = hash(&body);
        db.execute(
            "INSERT INTO audit VALUES(?,?,?)",
            params![n + 1, body.to_string(), digest],
        )?;
        self.guard(json!({"op":"checkpoint","record":body}))?;
        s["verified"] = json!(n + 1);
        s["checkpoint"] = json!(digest);
        Ok(())
    }
    fn sync(&mut self, db: &Connection, s: &mut V) -> Result<()> {
        s["unwritten"] = json!(self.unwritten);
        let (n, _) = chain(db, field(s, "checkpoint")?)?;
        s["verified"] = json!(n);
        let mut expired = vec![];
        for r in s["active"]["rules"].as_array().context("missing rules")? {
            if r["expires_at"].as_u64().is_some_and(|t| t <= now()) {
                expired.push(r["id"].clone());
            }
        }
        let state =
            json!({"id":s["id"],"outcome":s["outcome"],"version":s["version"],"expired":expired});
        let last: Option<String> = db
            .query_row("SELECT value FROM metadata WHERE key='last'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if self.gap || last.as_deref() != Some(&state.to_string()) {
            self.audit(
                db,
                s,
                "guard",
                json!({"state":state,"audit_gap":self.gap,"unwritten":self.unwritten}),
            )?;
            db.execute(
                "INSERT OR REPLACE INTO metadata VALUES('last',?)",
                [state.to_string()],
            )?;
            self.gap = false;
        }
        s["expired"] = json!(expired);
        s["settings"]["retention_days"] = json!(
            self.settings
                .storage
                .as_ref()
                .map_or(7, |x| x.retention_days)
        );
        s["settings"]["max_traffic_storage_mb"] = json!(
            self.settings
                .storage
                .as_ref()
                .map_or(500, |x| x.max_traffic_storage_mb)
        );
        s["storage"] = json!("healthy");
        Ok(())
    }
    pub fn collect(&mut self) -> Result<()> {
        let mut db = self.connect()?;
        let mut s = self.guard(json!({"op":"status"}))?;
        self.sync(&db, &mut s)?;
        let r = self.guard(json!({"op":"drain"}))?;
        let count = r["events"].as_array().context("missing events")?.len();
        self.unwritten += count;
        let tx = db.transaction()?;
        let mut profiles = Profiles::load(&tx)?;
        for mut e in r["events"]
            .as_array()
            .context("missing events")?
            .iter()
            .cloned()
        {
            profiles.observe(&mut e);
            tx.execute(
                "INSERT INTO traffic VALUES(?,?,?)",
                params![
                    e["at"].as_u64(),
                    hash(&e["observation"]["Ok"]["flow"]),
                    e.to_string()
                ],
            )?;
        }
        if count > 0 {
            profiles.save(&tx)?;
        }
        let (days, mb) = self
            .settings
            .storage
            .as_ref()
            .map_or((7, 500), |v| (v.retention_days, v.max_traffic_storage_mb));
        tx.execute(
            "DELETE FROM traffic WHERE at<?",
            [now().saturating_sub(u64::from(days) * 86400)],
        )?;
        tx.execute("DELETE FROM traffic WHERE rowid IN (SELECT id FROM (SELECT rowid id,sum(length(CAST(body AS BLOB))) OVER (ORDER BY rowid DESC) total FROM traffic) WHERE total>?)",[u64::from(mb)*1_000_000])?;
        tx.commit()?;
        self.unwritten -= count;
        Ok(())
    }
    fn preview(&self, db: &Connection, s: &V, raw: &V) -> Result<V> {
        let (revision, items) = protections::registry(db)?;
        let old = protections::checked(&s["active"], &items)?;
        let p = protections::checked(raw, &items)?;
        let report = analysis::inspect(&p, Some(&old), &Default::default());
        let tests = suite::review(&p, Some(&old), Default::default(), &self.db, true)?;
        let risk = risks(
            &old,
            &p,
            report["assertions"]["status"] == "failed",
            self.settings.dashboard.as_ref().map_or(0, |d| d.port),
        )?;
        let current = protections::assess(&old, &items);
        let mut services = bastion_core::protection::results(&items, &report);
        for (service, before) in services.iter_mut().zip(current) {
            service["before"] = before["status"].clone();
        }
        Ok(
            json!({"epoch":s["epoch"],"base":old.version,"version":p.version,"policy":raw,"risks":risk,"analysis":report,"tests":tests,"next_expiry":[p.next_expiry(),old.next_expiry()],"tracked":s["tracked"],"services":services,"revision":revision,"expiry":protections::expiry(raw,&items)?,"history":"Recorded states only. Unseen traffic and missing continuations remain uncertain."}),
        )
    }
    pub fn handle(&mut self, actor: &str, q: &V) -> Result<V> {
        let op = field(q, "op")?;
        let mut s = self.guard(json!({"op":"status"}))?;

        let mut db = match self.connect().and_then(|db| {
            self.sync(&db, &mut s)?;
            Ok(db)
        }) {
            Ok(db) => db,
            Err(e) => {
                self.gap = true;
                if op == "status" {
                    s["storage"] = json!(format!("degraded: {e}"));
                    return Ok(s);
                }
                bail!("storage failure: {e}")
            }
        };
        let offset = q["offset"].as_u64().unwrap_or(0);
        match op {
            "status" => {
                s["revision"] = json!(protections::registry(&db)?.0);
                Ok(s)
            }
            "protections" => protections::current(&db, &s),
            "save_protection" | "delete_protection" => {
                let event = protections::change(&db, q)?;
                let items = serde_json::from_value::<Vec<bastion_core::protection::Protection>>(
                    event["protections"].clone(),
                )?;
                protections::checked(&s["active"], &items)?;
                self.audit(&db, &mut s, actor, event)?;
                protections::current(&db, &s)
            }
            "investigate" => investigation::investigate(&db, &q["alert"]),
            "responses" => rows(
                &db,
                "SELECT json_set(body,
                    '$.outcome', coalesce((
                        SELECT json_extract(a.body,'$.event.state.outcome')
                        FROM audit a WHERE json_extract(a.body,'$.event.state.id')=reviews.id
                        ORDER BY json_extract(a.body,'$.event.state.outcome')='pending', seq ASC LIMIT 1
                    ),'reviewed'),
                    '$.activation',json((
                        SELECT json_extract(a.body,'$.event') FROM audit a
                        WHERE json_extract(a.body,'$.event.intent')='activate'
                        AND json_extract(a.body,'$.event.id')=reviews.id LIMIT 1
                    ))) FROM reviews ORDER BY rowid DESC LIMIT 20 OFFSET ?",
                offset,
            ),
            "audit" => Ok(
                json!({"verified":s["verified"],"checkpoint":s["checkpoint"],"records":rows(&db,"SELECT body FROM audit ORDER BY seq DESC LIMIT 50 OFFSET ?",offset)?}),
            ),
            "compare" => intelligence::compare(&q["dataset"]),
            "intelligence" => {
                let profiles = Profiles::load(&db)?;
                if q["grouped"] == true {
                    let mut recent = rows(&db,"SELECT json_extract(body,'$.alerts') FROM traffic WHERE json_type(body,'$.alerts')='array' ORDER BY rowid DESC LIMIT 1025 OFFSET ?",0)?;
                    let rows = recent.as_array_mut().context("expected alert rows")?;
                    let partial = rows.len() > 1024;
                    rows.truncate(1024);
                    Ok(json!({"version":s["version"],"detector":"rate-v1","profiles":profiles.review(),
                        "alert_groups":intelligence::group_alerts(rows.drain(..).flat_map(|v| v.as_array().cloned().unwrap_or_default()),offset as usize),
                        "alert_groups_partial":partial}))
                } else {
                    Ok(json!({"version":s["version"],"detector":"rate-v1","profiles":profiles.review(),"alerts":rows(&db,"SELECT json_extract(body,'$.alerts') FROM traffic WHERE json_type(body,'$.alerts')='array' ORDER BY rowid DESC LIMIT 50 OFFSET ?",offset)?}))
                }
            }
            "train" => {
                ensure!(q["approve"] == true, "approve trusted interval");
                let tx = db.transaction()?;
                let (start, end, events) = training_events(&tx, q)?;
                let mut profiles = Profiles::load(&tx)?;
                profiles.learn(&events, start, end)?;
                profiles.save(&tx)?;
                self.audit(&tx, &mut s, actor, json!({
                    "intent":"train","start":start,"end":end,"events":events.len()
                }))?;
                tx.commit()?;
                Ok(json!({"version":s["version"],"detector":"rate-v1","profiles":profiles.review(),
                    "alerts":rows(&db,"SELECT json_extract(body,'$.alerts') FROM traffic WHERE json_type(body,'$.alerts')='array' ORDER BY rowid DESC LIMIT 50 OFFSET ?",offset)?}))
            }
            "set_sensitivity" => {
                let scope = field(q, "scope")?;
                let value = q["sensitivity"].as_u64().and_then(|n| u8::try_from(n).ok()).context("sensitivity must be 2, 3, 4 or 5")?;
                let tx = db.transaction()?;
                let mut profiles = Profiles::load(&tx)?;
                let (previous, profile) = profiles.set_sensitivity(scope, value)?;
                profiles.save(&tx)?;
                self.audit(&tx, &mut s, actor, json!({
                    "intent":op,"scope":scope,"previous":previous,"sensitivity":value
                }))?;
                tx.commit()?;
                Ok(profile)
            }
            "review_baseline" | "refresh_baseline" => {
                let scope = field(q, "scope")?;
                let tx = db.transaction()?;
                let mut profiles = Profiles::load(&tx)?;
                let (start, end, events) = training_events(&tx, q)?;
                let refresh = profiles.review_refresh(scope, &events, start, end)?;
                if op == "review_baseline" {
                    return Ok(refresh.review);
                }
                ensure!(q["approve"] == true && q["id"] == refresh.review["id"], "approve the current baseline review");
                ensure!(self.authenticate(field(q, "password")?), "invalid administrator password");
                let review = refresh.review.clone();
                refresh.apply(&mut profiles);
                profiles.save(&tx)?;
                self.audit(&tx, &mut s, actor, json!({
                    "intent":op,"scope":scope,"start":start,"end":end,"events":events.len(),
                    "review":review
                }))?;
                tx.commit()?;
                Ok(review["proposed"].clone())
            }
            "traffic" => rows(
                &db,
                "SELECT body FROM traffic ORDER BY rowid DESC LIMIT 100 OFFSET ?",
                offset,
            ),
            "snapshot" => {
                let body:String=db.query_row("SELECT body FROM versions WHERE version=?",[field(q,"version")?],|row|row.get(0)).context("Unknown snapshot")?;
                Ok(serde_json::from_str(&body)?)
            }
            "versions" => rows(
                &db,
                "SELECT body FROM versions ORDER BY rowid DESC LIMIT 20 OFFSET ?",
                offset,
            ),
            "coverage" => {
                let raw: String = db
                    .query_row(
                        "SELECT report FROM runs WHERE version=? ORDER BY rowid DESC LIMIT 1",
                        [field(q, "version")?],
                        |r| r.get(0),
                    )
                    .context("no saved coverage")?;
                Ok(serde_json::from_str(&raw)?)
            }
            "simulate" => {
                let raw = q["input"].to_string();
                let f: Facts = serde_json::from_str(&raw)?;
                let reply = q["reply"] == true;
                ensure!(analysis::valid(&f, reply), "invalid facts");
                let p = parse(&s["active"])?;
                Ok(
                    json!({"version":p.version,"decision":p.resolve(&f,reply,None),"trace":analysis::trace(&p,&f,reply)}),
                )
            }
            "suggest" => {
                let (_, items) = protections::registry(&db)?;
                let p = protections::checked(&q["policy"], &items)?;
                let mut v = suite::review(
                    &p,
                    Some(&parse(&s["active"])?),
                    Default::default(),
                    &self.db,
                    false,
                )?;
                if let Some(a) = v["suggestions"].as_array_mut() {
                    *a = a.iter().skip(offset as usize).take(50).cloned().collect();
                }
                Ok(v)
            }
            "approve" => {
                let id = field(q, "id")?;
                let expected = field(q, "expected")?;
                let _: Action = serde_json::from_value(json!(expected))?;
                self.audit(
                    &db,
                    &mut s,
                    actor,
                    json!({"intent":op,"id":id,"expected":expected}),
                )?;
                ensure!(db.execute("INSERT INTO approved(input,id,expected) SELECT input,id,? FROM suggestions WHERE id=?",params![expected,id])?==1,"unknown suggestion");
                self.audit(
                    &db,
                    &mut s,
                    actor,
                    json!({"approved":id,"expected":expected}),
                )?;
                Ok(json!({"approved":id}))
            }
            "preview" => {
                ensure!(q["base"] == s["version"], "stale base");
                let mut v = self.preview(&db, &s, &q["policy"])?;
                let id = token();
                v["sample"] =
                    investigation::impact(&db, &parse(&s["active"])?, &parse(&q["policy"])?, q)?;
                v["sample"]["lost"] = s["lost"].clone();
                v["sample"]["overruns"] = s["overruns"].clone();
                let mut summary = v["sample"].clone();
                summary
                    .as_object_mut()
                    .context("Invalid impact summary")?
                    .remove("affected");
                let review = json!({"id":id,"actor":actor,"at":now(),"base":s["version"],"version":v["version"],"revision":v["revision"],"services":v["services"],"sample":summary,"regressions":v["tests"]["regressions"]});
                let tx=db.unchecked_transaction()?;
                tx.execute(
                    "INSERT INTO reviews VALUES(?,?)",
                    params![id, review.to_string()],
                )?;
                tx.execute(
                    "INSERT INTO previews VALUES(?,?)",
                    params![id, v.to_string()],
                )?;
                for raw in [&s["active"], &q["policy"]] {
                    let doc = json!({"version":hash(raw),"policy":raw,"parent":s["version"],"actor":actor,"at":now()});
                    tx.execute(
                        "INSERT OR IGNORE INTO versions VALUES(?,?)",
                        params![hash(raw), doc.to_string()],
                    )?;
                }
                tx.commit()?;
                v["id"] = json!(id);
                Ok(v)
            }
            "activate" => {
                ensure!(
                    q["approve"] == true && s["pending"].is_null(),
                    "explicit approval required and no pending change allowed"
                );
                let id = field(q, "id")?;
                let body: String = db
                    .query_row("SELECT body FROM previews WHERE id=?", [id], |r| r.get(0))
                    .context("stale preview")?;
                let v: V = serde_json::from_str(&body)?;
                let mut check = self.preview(&db, &s, &v["policy"])?;
                check["tracked"] = v["tracked"].clone();
                // Observations can arrive between review and approval.
                check["sample"] = v["sample"].clone();
                ensure!(
                    check == v && v["base"] == s["version"] && v["epoch"] == s["epoch"],
                    "stale preview"
                );
                ensure!(
                    v["tests"]["regressions"] == 0
                        && v["tests"]["coverage"]["grid_complete"] == true
                        && v["analysis"]["complete_grid"] == true
                        && v["analysis"]["assertions"]["status"] != "inconclusive",
                    "regression or incomplete analysis"
                );
                let failed = v["analysis"]["assertions"]["status"] == "failed";
                let reason = if failed {
                    let reason = field(q, "reason")?.trim();
                    ensure!(
                        !reason.is_empty()
                            && reason.len() <= 512
                            && self.authenticate(field(q, "password")?),
                        "assertion override requires password and justification"
                    );
                    reason
                } else {
                    ""
                };
                let seconds = if v["risks"] == json!([]) && q["immediate"] == true {
                    0
                } else {
                    s["settings"]["seconds"].as_u64().context("timeout")?
                };
                let preserve = q["preserve"] == true && v["next_expiry"] == json!([null, null]);
                let (_, items) = protections::registry(&db)?;
                let conflicts: Vec<_> = v["services"]
                    .as_array()
                    .context("Invalid services")?
                    .iter()
                    .filter(|x| x["status"] == "Conflict")
                    .map(|x| &x["service"]["id"])
                    .collect();
                let event = json!({"intent":op,"id":id,"revision":v["revision"],"requirements":items,"conflicts":conflicts,"base":v["base"],"version":v["version"],"risks":v["risks"],"reason":reason,"seconds":seconds,"preserve":preserve});
                self.audit(&db, &mut s, actor, event)?;
                ensure!(
                    db.execute("DELETE FROM previews WHERE id=?", [id])? == 1,
                    "stale preview"
                );
                let mut result=self.guard(json!({"op":"apply","id":id,"base":v["epoch"],"policy":v["policy"],"override_checks":failed,"seconds":seconds,"preserve":preserve}))?;
                self.sync(&db, &mut result)?;
                Ok(result)
            }
            "confirm" | "rollback" => {
                let id = field(q, "id")?;
                ensure!(s["pending"]["id"] == id, "stale activation");
                self.audit(&db, &mut s, actor, json!({"intent":op,"id":id}))?;
                let mut result = self.guard(json!({"op":op,"id":id}))?;
                self.sync(&db, &mut result)?;
                Ok(result)
            }
            _ => bail!("unknown operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn narrow_drop_is_distinct_from_admin_loss() -> Result<()> {
        let old = parse(
            &json!({"name":"test","schema_version":1,"defaults":{"inbound":"allow","outbound":"allow"},"rules":[]}),
        )?;
        for port in [22, 8000] {
            let policy = parse(
                &json!({"name":"test","schema_version":1,"defaults":{"inbound":"allow","outbound":"allow"},"rules":[{"id":"deny","direction":"inbound","protocol":"tcp","destination":{"ports":[port]},"action":"drop"}]}),
            )?;
            let reasons = risks(&old, &policy, false, 8080)?;
            assert_eq!(
                reasons.contains(&"possible loss of administrative access"),
                port == 22
            );
        }
        Ok(())
    }
    #[test]
    fn reject_missing_or_truncated_audit_suffix() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE audit(seq INTEGER PRIMARY KEY,body TEXT,digest TEXT)")?;
        let v = json!({"seq":1,"previous":"","actor":"guard"});
        let checkpoint = hash(&v);
        db.execute(
            "INSERT INTO audit VALUES(1,?,?)",
            params![v.to_string(), checkpoint],
        )?;
        assert_eq!(chain(&db, &checkpoint)?.0, 1);
        db.execute("DELETE FROM audit", [])?;
        assert!(chain(&db, &checkpoint).is_err());
        Ok(())
    }
}
