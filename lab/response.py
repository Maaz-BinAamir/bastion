"""End-to-end service probes inside the disposable managed namespace lab only."""
import csv
import json
import subprocess as sp
import sys
import time
from pathlib import Path

SERVER = """
import selectors,socket
sel=selectors.DefaultSelector()
for port in [22,443,5432]:
    s=socket.socket()
    s.bind(('',port))
    s.listen()
    sel.register(s,selectors.EVENT_READ)
print('ready',flush=True)
while True:
    for key,_ in sel.select():
        peer,_=key.fileobj.accept()
        peer.sendall(b'ok')
        peer.close()
"""
CLIENT = """
import json,socket,sys
for port in json.loads(sys.argv[2]):
    try:
        with socket.create_connection((sys.argv[1],port),timeout=.18) as s:
            ok=s.recv(2)==b'ok'
    except OSError:
        ok=False
    print(int(ok))
"""


def exercise(cli, host, password, out):
    out = Path(out)
    out.mkdir(exist_ok=False)
    def probe(network, ports):
        name = "trusted" if network == 1 else "external"
        data = sp.check_output(["ip","netns","exec","bst-m1-"+name,sys.executable,
                                "-c",CLIENT,f"10.10.{network}.1",json.dumps(ports)],text=True)
        return list(map(int,data.splitlines()))

    def rule(name, port, source=None, action="allow"):
        r=dict(id=name,direction="inbound",protocol="tcp",action=action)
        if port:
            r["destination"]=dict(ports=[port])
        if source:
            r["source"]=dict(addresses=[source])
        return r

    def preview(rules, **opts):
        policy=dict(schema_version=1,name="lab",rules=rules,
                    defaults=dict(inbound="drop",outbound="allow"))
        return cli("preview",policy=policy,base=cli()["version"],**opts)

    def confirm(v):
        cli("activate",approve=True,id=v["id"])
        cli("confirm",id=v["id"])

    base=[rule("ssh",22),rule("web",443),rule("db",5432,"10.10.1.2")]
    confirm(preview(base))
    for name,port,remote in [("web",443,"any"),("management",22,"10.10.1.2"),("db",5432,"10.10.1.2")]:
        reg=cli("save_protection",revision=cli()["revision"],service=dict(
            name=name,direction="inbound",protocol="tcp",port=port,expected="allow",
            remote=remote,exclusive=name=="db"))
        assert all(r["status"]=="Passing" for r in reg["results"])
    assert preview(base[1:])["services"][1]["status"]=="Conflict"
    with sp.Popen([*host,sys.executable,"-c",SERVER],stdout=sp.PIPE,text=True) as server:
        try:
            assert server.stdout.readline().strip()=="ready"
            begin=int(time.time())
            for _ in range(9):
                assert probe(2,[443])==[1]
                time.sleep(1)
            end=int(time.time())
            time.sleep(1.1)
            cli("train",approve=True,start=begin,end=end)
            version=cli()["version"]
            with (out/"alerts.csv").open("x",newline="") as f:
                w=csv.writer(f)
                w.writerow(["scenario","target_burst","observed_alert","successful_connections","first_observed_ms"])
                for scenario,ports,target in [("normal",[443],False),("busy-web",[443]*10,False),("ssh-burst",[22]*10,True)]:
                    time.sleep(1.05-time.time()%1)
                    start=time.time()
                    assert all(probe(2,ports))
                    alerts=[]
                    for _ in range(14):
                        time.sleep(.08)
                        alerts=[a for row in cli("intelligence")["alerts"] for a in row
                                if a["at"]>=int(start) and a["scope"].startswith("remote ")]
                        if alerts:
                            break
                    w.writerow([scenario,target,bool(alerts),len(ports),round(1000*(time.time()-start),2) if alerts else ""])
                    assert cli()["version"]==version
            assert alerts,"No live remote alert"
            alert=alerts[0]
            investigation=cli("investigate",alert=alert)
            selected=next(g["target"] for g in investigation["groups"] if g["target"]["port"]==22 and g["target"]["direction"]=="inbound")
            origin=dict(alert=alert,target=selected)
            def measure(stage):
                external=probe(2,[22,443,5432])
                trusted=probe(1,[22,443,5432])
                writer.writerow([stage,*external,*trusted])
                return external+trusted
            with (out/"connections.csv").open("x",newline="") as f:
                writer=csv.writer(f)
                writer.writerow(["stage","external_ssh","external_web","external_db","trusted_ssh","trusted_web","trusted_db"])
                assert measure("original")==[1,1,0,1,1,1]
                # Finish collecting the control probes and freeze a shared interval.
                cutoff=int(time.time())
                time.sleep(1.1)
                options=dict(origin=origin,start=begin,end=cutoff)
                broad=preview([rule("block",None,"10.10.2.2","drop"),*base],**options)
                assert broad["services"][0]["status"]=="Conflict"
                before=time.monotonic()
                cli("activate",approve=True,id=broad["id"],password=password,reason="Isolated collateral impact experiment")
                assert measure("broad")==[0,0,0,1,1,1]
                while time.monotonic()-before<6:
                    if probe(2,[443])==[1]:
                        break
                else:
                    raise AssertionError("No restored connectivity")
                recovery_ms=round((time.monotonic()-before)*1000,2)
                assert cli()["outcome"]=="timeout"
                assert measure("restored")==[1,1,0,1,1,1]
                narrow=preview([rule("restrict",22,"10.10.2.2","drop"),*base],**options)
                with (out/"impact.csv").open("x",newline="") as impact:
                    fields=["start","end","evaluated","missing","truncated","blocked","opened","targeted","other"]
                    w=csv.writer(impact)
                    w.writerow(["scope",*fields])
                    for scope,v in [("broad",broad),("narrow",narrow)]:
                        w.writerow([scope,*[v["sample"][k] for k in fields]])
                assert broad["sample"]["evaluated"]==narrow["sample"]["evaluated"]
                assert broad["sample"]["targeted"]==narrow["sample"]["targeted"]>0
                assert broad["sample"]["other"]>0 and narrow["sample"]["other"]==0
                assert all(r["status"]=="Passing" for r in narrow["services"])
                confirm(narrow)
                assert measure("narrow")==[0,1,0,1,1,1]
            (out/"deployment.json").write_text(json.dumps(dict(
                activation_request_to_observed_recovery_ms=recovery_ms,
                investigation=investigation,history=cli("responses")),indent=2))
            print("PASS isolated live alert, collateral denial, timeout recovery, scoped response and database isolation")
        finally:
            server.terminate()
