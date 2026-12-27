"""Isolated mixed client test, entered via managed.py --expanded only."""

import csv
import json
import sqlite3
import subprocess as sp
import sys
import time
from pathlib import Path
from response import SERVER

# Submit all ports for a round together. Log even failed attempts and keep
# client clocks on the same WSL monotonic timebase as the activation events.
CLIENT = """
import sys,json,socket,time,concurrent.futures
address,ports,rounds,period=sys.argv[1:]
def probe(port):
    t=time.monotonic()
    try:
        with socket.create_connection((address,port),timeout=.16) as s:
            ok=s.recv(2)==b'ok'
        result='ok' if ok else 'bad_ack'
    except OSError as exc:
        result=type(exc).__name__
    return [port,t,time.monotonic(),result]
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    for i in range(int(rounds)):
        start=time.monotonic()
        for result in pool.map(probe,json.loads(ports)):
            print(json.dumps([i,*result]),flush=True)
        time.sleep(max(0,start+float(period)-time.monotonic()))
"""


def exercise(cli, host, password, out, admin):
    out = Path(out)
    out.mkdir(exist_ok=False)
    handles = []

    def writer(name, fields):
        f = (out / (name + ".csv")).open("x", newline="", buffering=1)
        handles.append(f)
        w = csv.writer(f)
        w.writerow(fields.split())
        return w.writerow

    attempt = writer(
        "connections", "trial stage client round port start_s finish_s result"
    )
    event = writer("events", "trial event monotonic_s epoch_s policy")
    recovery = writer(
        "recovery", "trial activation_s first_web_ok_s recovery_ms outcome"
    )
    records = writer(
        "observations",
        "trial epoch_s src dst sport dport protocol direction state reply actual",
    )
    summary = writer(
        "impact",
        "trial scenario start end observations evaluated missing truncated partial blocked opened targeted other conflicts",
    )
    reviews = (out / "reviews.jsonl").open("x", buffering=1)
    handles.append(reviews)

    def mark(label, version=""):
        t = time.monotonic()
        event([trial, label, t, time.time(), version])
        return t

    def clients(stage, rounds, period, ports):
        jobs = {}
        for net, pp in ports.items():
            name = "external" if net == 2 else "trusted"
            jobs[name] = sp.Popen(
                [
                    "ip",
                    "netns",
                    "exec",
                    "bst-m1-" + name,
                    sys.executable,
                    "-c",
                    CLIENT,
                    f"10.10.{net}.1",
                    json.dumps(pp),
                    str(rounds),
                    str(period),
                ],
                text=True,
                stdout=sp.PIPE,
            )
        rows = []
        for name, p in jobs.items():
            stdout, _ = p.communicate(timeout=15)
            assert p.returncode == 0
            for line in stdout.splitlines():
                r = json.loads(line)
                attempt([trial, stage, name, *r])
                rows.append((name, *r))
        assert len(rows) == rounds * sum(map(len, ports.values()))
        return rows

    def rule(name, port, remote=None, action="allow"):
        r = dict(id=name, direction="inbound", protocol="tcp", action=action)
        if port:
            r["destination"] = dict(ports=[port])
        if remote:
            r["source"] = dict(addresses=[remote])
        return r

    trusted, external = "10.10.1.2", "10.10.2.2"
    base = [
        rule("ssh", 22),
        rule("web", 443),
        rule("db", 5432, trusted),
        rule("backup", 873, trusted),
    ]
    broad = [rule("address", None, external, "drop"), *base]
    narrow = [rule("ssh-only", 22, external, "drop"), *base]

    def review(name, rules, **options):
        v = cli(
            "preview",
            base=cli()["version"],
            policy=dict(
                schema_version=1,
                name="mixed",
                defaults=dict(inbound="drop", outbound="allow"),
                rules=rules,
            ),
            **options,
        )
        s = v["sample"]
        conflicts = [
            x["service"]["name"] for x in v["services"] if x["status"] == "Conflict"
        ]
        print(
            json.dumps(
                dict(
                    trial=trial,
                    scenario=name,
                    id=v["id"],
                    services=v["services"],
                    complete=v["analysis"]["complete_grid"],
                    sample={k: x for k, x in s.items() if k != "affected"},
                )
            ),
            file=reviews,
        )
        if options:
            summary(
                [
                    trial,
                    name,
                    *[
                        s[k]
                        for k in "start end observations evaluated missing truncated partial blocked opened targeted other".split()
                    ],
                    ",".join(conflicts),
                ]
            )
        return v

    def activate(name, v, override=False):
        opts = (
            dict(password=password, reason="Controlled isolated service impact trial")
            if override
            else {}
        )
        start = mark(name + "_request", v["version"])
        cli("activate", approve=True, id=v["id"], **opts)
        mark(name + "_applied", v["version"])
        if not override:
            cli("confirm", id=v["id"])
            mark(name + "_confirmed", v["version"])
        return start

    trial = 0
    activate("base", review("base", base))
    for name, port, remote in [
        ("web", 443, "any"),
        ("management", 22, trusted),
        ("db", 5432, trusted),
        ("backup", 873, trusted),
    ]:
        reg = cli(
            "save_protection",
            revision=cli()["revision"],
            service=dict(
                name=name,
                direction="inbound",
                protocol="tcp",
                port=port,
                expected="allow",
                remote=remote,
                exclusive=name == "db",
            ),
        )
        assert all(r["status"] == "Passing" for r in reg["results"])
    server = sp.Popen(
        [*host, sys.executable, "-c", SERVER.replace("443,5432", "443,5432,873")],
        text=True,
        stdout=sp.PIPE,
    )
    try:
        assert server.stdout.readline().strip() == "ready"
        start = int(time.time())
        clients("train", 11, 1.0, {2: [443]})
        end = int(time.time())
        time.sleep(1.1)
        cli("train", approve=True, start=start, end=end)
        db = sqlite3.connect(f"file:{admin}/admin.sqlite?mode=ro", uri=True)
        first = None
        for trial in range(1, 17):
            time.sleep(1.03 - time.time() % 1)
            start = int(time.time())
            if first is None:
                first = start
            mark("window_start")
            clients("original", 60, 0.034, {2: [443, 22], 1: [443, 22, 5432]})
            end = int(time.time())
            time.sleep(1.1)
            for at, body in db.execute(
                "SELECT at,body FROM traffic WHERE at BETWEEN ? AND ? ORDER BY rowid",
                (start, end),
            ):
                e = json.loads(body)
                ev = e.get("evidence") or {}
                x = ev.get("input") or {}
                records(
                    [
                        trial,
                        at,
                        *[
                            x.get(k)
                            for k in "src dst sport dport protocol direction state".split()
                        ],
                        ev.get("reply"),
                        e["decision"]["applied"],
                    ]
                )
            alerts = [
                a
                for group in cli("intelligence")["alerts"]
                for a in group
                if start <= a["at"] <= end and external in a["scope"]
            ]
            assert alerts, "no external alert in window"
            opts = dict(
                start=start,
                end=end,
                origin=dict(
                    alert=alerts[0],
                    target=dict(
                        remote=external, direction="inbound", protocol="tcp", port=22
                    ),
                ),
            )
            wide = review("broad", broad, **opts)
            scope = review("narrow", narrow, **opts)
            assert wide["sample"]["evaluated"] == scope["sample"]["evaluated"]
            if trial == 16:
                review("bounded-history", narrow, start=first, end=end)
            t = activate("broad", wide, True)
            rows = clients("timeout", 23, 0.19, {2: [443, 22], 1: [443, 22, 5432]})
            ok = [
                finish
                for name, i, port, begin, finish, result in rows
                if name == "external" and port == 443 and result == "ok"
            ]
            status = cli()["outcome"]
            recovery(
                [
                    trial,
                    t,
                    min(ok) if ok else "",
                    (min(ok) - t) * 1000 if ok else "",
                    status,
                ]
            )
            mark("timeout_checked", status)
            assert status == "timeout"
            # Guard generation changed. Re-preview before activation.
            activate("narrow", review("deploy-narrow", narrow))
            clients("narrow", 12, 0.18, {2: [443, 22, 5432], 1: [443, 22, 5432]})
            activate("base", review("reset", base))
            print("finished trial", trial, flush=True)

        trial = 17
        time.sleep(1.05 - time.time() % 1)
        start = int(time.time())
        clients("control", 20, 0.18, {1: [443, 5432], 2: [443, 5432]})
        end = int(time.time())
        time.sleep(1.1)
        for name, rules in [
            ("exposure", [rule("public-db", 5432), *base]),
            ("dormant", base[:-1]),
        ]:
            v = review(name, rules, start=start, end=end)
            activate(name, v, True)
            clients(name, 10, 0.18, {1: [443, 5432, 873], 2: [443, 5432]})
            cli("rollback", id=v["id"])
            mark(name + "_rollback")
            clients(name + "-restored", 10, 0.18, {1: [443, 5432, 873], 2: [443, 5432]})
        db.close()
        status = cli()
        (out / "counters.json").write_text(
            json.dumps(
                {k: status.get(k) for k in ["lost", "unwritten", "overruns", "storage"]}
            )
        )
    finally:
        server.terminate()
        server.wait(timeout=5)
        for f in handles:
            f.close()
