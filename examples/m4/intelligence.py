"""Disposable management and browser checks for reviewed baselines."""

import json
import os
import sqlite3
import subprocess
import time


def run(cli, admin, password, origin, browser, restart):
    epoch = (int(time.time()) - 600) // 60 * 60
    db = admin / "admin.sqlite"
    scope = 'remote "192.0.2.10"'
    facts = dict(src="192.0.2.10", dst="10.1.0.1", sport=10101, dport=22,
                 direction="inbound", protocol="tcp", interface="eth0", state="new",
                 icmp_type=0, icmp_code=0, identity=None)

    def event(at):
        return dict(at=at, evidence=dict(input=facts, reply=False),
                    decision=dict(action="allow", applied="allow", rule="fixture"))

    with sqlite3.connect(db) as conn:
        rows = [event(t) for t in range(epoch, epoch + 150)]
        rows += [event(t) for t in range(epoch + 180, epoch + 330) for _ in range(8)]
        raw = []
        for at in (epoch + 361, epoch + 362):
            raw.append(dict(scope=scope, at=at, packets_this_second=4, expected=1,
                            reason="Synthetic browser fixture", detector="rate-v1",
                            training=[epoch, epoch + 149], sensitivity=3))
            rows.append(dict(event(at), alerts=[raw[-1]]))
        conn.executemany("INSERT INTO traffic VALUES(?,?,?)",
                         [(row["at"], "intelligence-fixture", json.dumps(row)) for row in rows])

    initial = cli()
    report = cli("train", approve=True, start=epoch, end=epoch + 149)
    assert all(p["sensitivity"] == 3 and p["active_seconds"] == 128 for p in report["profiles"])
    grouped = cli("intelligence", grouped=True)["alert_groups"]
    assert grouped[0]["alerts"] == raw[::-1]
    assert [alert for row in report["alerts"] for alert in row] == raw[::-1]
    assert cli("investigate", alert=raw[0])["window"]["alert_retained"]
    window = dict(scope="host", start=epoch + 180, end=epoch + 329)
    review = cli("review_baseline", **window)
    assert review["proposed"]["mean"] == 8 and review["proposed"]["active_seconds"] == 128
    assert cli("train", False, approve=True, start=window["start"], end=window["end"])["error"]
    cli("refresh_baseline", False, id=review["id"], password=password, **window)
    cli("refresh_baseline", False, id="stale", password=password, approve=True, **window)
    cli("set_sensitivity", False, scope="host", sensitivity=6)
    cli("set_sensitivity", scope="host", sensitivity=5)
    cli("refresh_baseline", False, id=review["id"], password=password, approve=True, **window)
    review = cli("review_baseline", **window)
    cli("refresh_baseline", False, id=review["id"], password="incorrect", approve=True, **window)
    assert cli("intelligence")["profiles"][0]["mean"] == 1
    time.sleep(1.1)
    if browser:
        subprocess.run(["node.exe" if os.getenv("WSL_DISTRO_NAME") else "node",
                        "dashboard/intelligence.mjs", origin, str(window["start"]), str(window["end"])],
                       check=True)
    else:
        approved = cli("refresh_baseline", id=review["id"], password=password, approve=True, **window)
        assert approved["sensitivity"] == 5 and approved["alert_at"] == 13
    restart()
    report = cli("intelligence")
    assert report["profiles"][0]["mean"] == 8
    assert report["profiles"][0]["sensitivity"] == (4 if browser else 5)
    assert report["profiles"][1]["mean"] == 1
    assert cli()["version"] == initial["version"]
    audit = cli("audit")["records"]
    actor = "dashboard" if browser else audit[0]["actor"]
    assert any(r["event"].get("intent") == "refresh_baseline" and r["actor"] == actor for r in audit)
    assert any(r["event"].get("intent") == "set_sensitivity" for r in audit)
    assert [alert for row in report["alerts"] for alert in row] == raw[::-1]
    print("PASS baseline review, approval and authentication gates, sensitivity, persistence, audit and retained grouped alerts")
