"""Disposable management acceptance checks. Run via demo.py --protected OUTPUT."""
import csv
import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path


def run(cli, admin, password, origin, out, browser, restart):
    out = Path(out)
    out.mkdir(exist_ok=False)
    def save(name, port, expected="allow", remote="any", **kw):
        service = dict(name=name, port=port, expected=expected, remote=remote,
                       direction="inbound", protocol="tcp", **kw)
        return cli("save_protection", service=service, revision=cli()["revision"])

    def rule(name, action, port=None, source=None, **kw):
        r = dict(id=name, direction="inbound", protocol="tcp", action=action, **kw)
        if port:
            r["destination"] = dict(ports=[port])
        if source:
            r["source"] = dict(addresses=[source])
        return r

    base = cli()["active"]
    def preview(policy, **opts):
        return cli("preview", policy=policy, base=cli()["version"], **opts)

    def activate(v, **opts):
        return cli("activate", id=v["id"], approve=True, **opts)

    def confirm(v):
        assert activate(v)["pending"]
        cli("confirm", id=v["id"])

    remote = "203.0.113.42"
    web = rule("web","allow",443)
    ssh = rule("ssh","allow",22)
    db = rule("database","allow",5432,"10.0.1.15")
    working = dict(base, rules=[web, ssh, db])
    confirm(preview(working))
    version = cli()["version"]
    stale = preview(working)
    website = save("Website",443)["results"][0]["service"]
    assert "stale" in activate(stale,ok=False)["error"]
    for change in [dict(name="duplicate"),dict(expected="drop",remote=remote),
                   dict(remote="10.1.2.3/8"),dict(port=0),dict(protocol="icmp")]:
        cli("save_protection",False,revision=cli()["revision"],service={**website,**change})
    cli("delete_protection",False,id=website["id"],revision=cli()["revision"])
    overlap=save("Faculty HTTPS",443,remote="10.0.0.0/24")
    assert overlap["warnings"]
    cli("delete_protection",revision=overlap["revision"],id=overlap["results"][-1]["service"]["id"],confirm=True)
    save("Office SSH",22,remote="10.0.0.0/24")
    save("Private database",5432,remote="10.0.1.15",exclusive=True)
    saved = save("No Telnet",23,"drop")
    assert all(r["status"]=="Passing" for r in saved["results"]),saved
    if not browser:
        restart()
    assert cli("protections")==saved and cli()["version"]==version
    assert preview(base)["services"][0]["status"]=="Conflict"
    dormant = preview(dict(working,rules=[web,ssh,rule("leak","allow",5432)]))
    assert dormant["services"][2]["status"]=="Conflict" and not dormant["sample"]["evaluated"]
    activate(dormant,ok=False)
    assert dormant["services"][2]["failure"]["example"]["decision"]["rule"]=="leak"
    assert cli("snapshot",version=dormant["version"])["policy"]["rules"][-1]["id"]=="leak"
    if not browser:
        activate(dormant,ok=False,password="incorrect",reason="Exercise reauthentication")
        time.sleep(1.1)
        activate(dormant,password=password,reason="Temporary controlled exception")
        cli("confirm",id=dormant["id"])
        assert cli("protections")["results"][2]["status"]=="Conflict"
        repair=preview(working)
        assert (repair["services"][2]["before"],repair["services"][2]["status"])==("Conflict","Passing")
        confirm(repair)
        print("PASS authenticated override remains visible until repair")
    print("PASS protections, stale preview, dormant exposure, snapshot and restart")

    start = int(time.time())-30
    alert = dict(scope='remote "'+remote+'"',at=start+1,packets_this_second=11,
                 expected=2,reason="Synthetic browser fixture")
    with sqlite3.connect(admin/"admin.sqlite") as conn:
        for i,port in enumerate([22]*11+[443]*3):
            facts = dict(src=remote,dst="10.1.0.1",sport=10000+i,dport=port,
                         direction="inbound",protocol="tcp",interface="eth0",state="new",
                         icmp_type=0,icmp_code=0)
            event = dict(at=start+i//10,seq=i,direction="inbound",evidence=dict(input=facts,reply=False),
                         decision=dict(action="allow",applied="allow",rule="ssh" if port==22 else "web"))
            if i==10:
                event["alerts"]=[alert]
            conn.execute("INSERT INTO traffic VALUES(?,?,?)",(event["at"],"fixture",json.dumps(event)))
    found=cli("investigate",alert=cli("intelligence")["alerts"][0][0])
    assert [g["allow"] for g in found["groups"]]==[11,3],found
    source=dict(alert=alert,target=found["groups"][0]["target"])
    broad=dict(working,rules=[rule("all","drop",source=remote),web,ssh,db])
    narrow=dict(working,rules=[rule("only-ssh","drop",22,remote),web,ssh,db])
    with (out/"impact.csv").open("x",newline="") as f:
        w=csv.writer(f)
        w.writerow(["scope","evaluated","blocked","targeted","other","website","grid_complete","preview_ms"])
        for scope,policy,other in [("broad",broad,3),("narrow",narrow,0)]:
            before=time.perf_counter()
            v=preview(policy,origin=source,start=start,end=start+5)
            duration=(time.perf_counter()-before)*1000
            s=v["sample"]
            assert (s["evaluated"],s["blocked"],s["targeted"],s["other"])==(14,11+other,11,other),s
            assert v["services"][0]["status"]==("Conflict" if other else "Passing")
            w.writerow([scope,14,s["blocked"],s["targeted"],s["other"],v["services"][0]["status"],v["tests"]["coverage"]["grid_complete"],duration])
            if other:
                activate(v,ok=False)
                p=activate(v,password=password,reason="Controlled recovery test",immediate=True)
                assert p["pending"] and cli("protections")["results"][0]["status"]=="Conflict"
                cli("rollback",id=v["id"])
                assert cli()["version"]==version
            else:
                confirm(v)
    history=cli("responses")
    assert history[0]["sample"]["origin"]==source and history[0]["outcome"]=="confirmed",history[0]
    assert history[1]["activation"]["conflicts"]==[website["id"]] and history[1]["outcome"]=="rollback"
    assert preview(working)["sample"]["opened"]==11
    confirm(preview(working))
    print("PASS targeted and collateral impact, overrides, rollback, confirmation and linked history")
    if browser:
        subprocess.run(["node.exe" if os.getenv("WSL_DISTRO_NAME") else "node",
                        "dashboard/protected.mjs",origin,str(out)],check=True)
    temp=dict(working,rules=[dict(web,expires_at=int(time.time())+2),ssh,db])
    v=preview(temp)
    assert v["expiry"]["results"][0]["status"]=="Conflict"
    confirm(v)
    time.sleep(2.2)
    assert cli("protections")["results"][0]["status"]=="Conflict"
    confirm(preview(working))
    p=activate(preview(narrow))
    save("New requirement",8080)
    time.sleep(3.2 if not browser else 30.3)
    assert cli()["version"]==version and cli()["outcome"]=="timeout"
    assert cli("protections")["results"][-1]["status"]=="Conflict"
    print("PASS expiry and automatic recovery despite conflicting protection")
    service=cli("protections")["results"][-1]["service"]
    cli("save_protection",revision=cli()["revision"],id=service["id"],confirm=True,service=dict(service,expected="drop"))
    cli("delete_protection",revision=cli()["revision"],id=service["id"],confirm=True)
    # Fail closed even when a bounded grid finds a counterexample first.
    complex_rules=[rule(f"block-{i}", "drop", 1000+i, f"10.20.1.{i}") for i in range(1,181)]
    incomplete=preview(dict(working,rules=complex_rules))
    assert not incomplete["analysis"]["complete_grid"]
    assert all(x["status"]!="Passing" for x in incomplete["services"])
    activate(incomplete,ok=False,password=password,reason="Incomplete must never be overridden")
    print("PASS incomplete analysis gate")
    suggestions=cli("suggest",policy=working)["suggestions"]
    test=suggestions[0]
    cli("approve",id=test["id"],expected="drop" if test["review"]["proposed"]=="allow" else "allow")
    rejected=preview(working)
    assert rejected["tests"]["regressions"]==1
    activate(rejected,ok=False,password=password,reason="must not bypass")
    print("PASS edit, deletion and mandatory regression gate")
    with sqlite3.connect(admin/"admin.sqlite") as conn:
        conn.execute("DELETE FROM traffic WHERE flow='fixture'")
    assert not cli("investigate",alert=alert)["window"]["alert_retained"]
    assert any(r["sample"].get("origin")==source for r in cli("responses"))
    assert any(r["revision"]==saved["revision"] and r["services"][0]["service"]==website for r in cli("responses") if r["sample"].get("origin")==source)
    print("PASS response evidence retained after pruning")

    # Vary stored volume independently of protection count. Measure complete
    # end-to-end local admin calls, including process startup and SQLite writes.
    t=int(time.time())-100
    event["at"]=t
    with sqlite3.connect(admin/"admin.sqlite") as conn:
        conn.executemany("INSERT INTO traffic VALUES(?,?,?)",[(t,"scale",json.dumps(event))]*4097)
        conn.execute("INSERT INTO traffic VALUES(?,?,?)",(t+5,"missing","{}"))
    with (out/"scale.csv").open("x",newline="") as f:
        w=csv.writer(f)
        w.writerow(["protections","exclusive","observations","evaluated","missing","truncated","preview_ms","grid_complete"])
        for count in (4,8,16):
            while len(cli("protections")["results"])<count:
                index=len(cli("protections")["results"])
                save(f"Blocked port {index}",3000+index,"drop")
            for start,n in [(t+1,1),(t,4096)]:
                before=time.perf_counter()
                v=preview(working,start=start,end=t+6)
                ms=(time.perf_counter()-before)*1000
                s=v["sample"]
                assert s["observations"]==n and s["missing"]==1 and s["truncated"]==(n==4096)
                assert s["evaluated"]==n-1
                w.writerow([count,1,n,s["evaluated"],s["missing"],s["truncated"],round(ms,2),v["tests"]["coverage"]["grid_complete"]])
    print("PASS bounded preview, unusable evidence and scaling checks")
