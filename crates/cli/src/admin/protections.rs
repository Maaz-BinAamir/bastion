use super::*;
use bastion_core::protection::{self, Protection};
use rusqlite::OptionalExtension;

// The verified audit log is the append-only registry. Its sequence number is
// the revision. One write records both the intent and the complete new state.
pub fn migrate(db: &Connection) -> Result<()> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version == 1 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
        CREATE TABLE reviews(id TEXT PRIMARY KEY, body TEXT NOT NULL);
        INSERT INTO migrations VALUES('management',1,2,NULL,'added response history');
        PRAGMA user_version=2;COMMIT;",
        )?;
    } else {
        ensure!(version == 2, "storage schema unavailable");
    }
    db.prepare("SELECT id,body FROM reviews LIMIT 0")?;
    Ok(())
}

pub fn registry(db: &Connection) -> Result<(i64, Vec<Protection>)> {
    let row=db.query_row("SELECT seq,json_extract(body,'$.event.protections') FROM audit WHERE json_type(body,'$.event.protections')='array' ORDER BY seq DESC LIMIT 1",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).optional()?;
    if let Some((seq, raw)) = row {
        Ok((seq, serde_json::from_str(&raw)?))
    } else {
        Ok((0, vec![]))
    }
}

pub fn change(db: &Connection, q: &V) -> Result<V> {
    let (rev, mut items) = registry(db)?;
    ensure!(
        q["revision"] == rev,
        "stale protection revision, refresh before editing"
    );
    let id = q["id"].as_str().unwrap_or("");
    let removing = q["op"] == "delete_protection";
    let index = if id.is_empty() {
        ensure!(!removing, "Missing service ID");
        items.len()
    } else {
        ensure!(
            q["confirm"] == true,
            "Confirm changing or removing an existing requirement"
        );
        items
            .iter()
            .position(|p| p.id == id)
            .context("Unknown service")?
    };
    if removing {
        items.remove(index);
    } else {
        let mut v = q["service"].clone();
        ensure!(v.is_object(), "Missing service");
        v["id"] = if id.is_empty() {
            json!(token())
        } else {
            json!(id)
        };
        let next: Protection = serde_json::from_value(v)?;
        if index == items.len() {
            items.push(next)
        } else {
            items[index] = next
        }
    }
    protection::validate(&items)?;
    Ok(json!({"intent":q["op"],"previous_revision":rev,"protections":items}))
}

pub fn checked(raw: &V, items: &[Protection]) -> Result<Policy> {
    let mut p = parse(raw)?;
    protection::attach(&mut p, items)?;
    Ok(p)
}

pub fn assess(p: &Policy, items: &[Protection]) -> Vec<V> {
    if items.is_empty() {
        return vec![];
    }
    protection::results(items, &analysis::inspect(p, None, &Default::default()))
}

pub fn expiry(raw: &V, items: &[Protection]) -> Result<V> {
    if items.is_empty() {
        return Ok(V::Null);
    }
    let mut p = checked(raw, items)?;
    if let Some(at) = p.next_expiry() {
        let rules = p.expire_rules(at);
        return Ok(json!({"at":at,"rules":rules,"results":assess(&p,items)}));
    }
    Ok(V::Null)
}

pub fn current(db: &Connection, s: &V) -> Result<V> {
    let (rev, items) = registry(db)?;
    let p = checked(&s["active"], &items)?;
    Ok(
        json!({"revision":rev,"warnings":protection::validate(&items)?,"results":assess(&p,&items),"expiry":expiry(&s["active"],&items)?}),
    )
}

#[test]
fn migrate_once_preserving_data() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE migrations(kind,previous,target,backup,outcome);CREATE TABLE audit(seq,body);INSERT INTO audit VALUES(4,'{}');PRAGMA user_version=1;")?;
    migrate(&db)?;
    migrate(&db)?;
    assert_eq!(
        db.query_row("SELECT seq FROM audit", [], |r| r.get::<_, i64>(0))?,
        4
    );
    assert_eq!(registry(&db)?.0, 0);
    Ok(())
}
