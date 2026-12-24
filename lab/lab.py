"""Bastion's isolated IPv4 lab. Invoked by the CLI with an embedded policy."""
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import time

binary, action, mode, policy = sys.argv[1:]
root = Path("/run/bastion-lab-m1")
host, trusted, external = names = ["bst-m1-" + role for role in ("host", "trusted", "external")]
queue = "54242"
if os.geteuid() != 0:
    raise SystemExit("The namespace lab requires root inside Linux.")


def call(*args, **kwargs):
    return sp.run(args, check=True, text=True, **kwargs)


def inside(ns, *args):
    return ["ip", "netns", "exec", ns, *args]


def identity(ns):
    return os.stat("/run/netns/" + ns).st_ino


def owned():
    if not root.is_dir() or root.is_symlink() or root.stat().st_uid or root.stat().st_mode & 0o077:
        raise SystemExit("No private lab directory. Use lab create.")
    saved = json.loads((root / "namespaces").read_text())
    if not saved or any(ns not in names or identity(ns) != ino for ns, ino in saved.items()):
        raise SystemExit("Namespace ownership mismatch. Refusing to modify it.")
    return saved


def create():
    if root.exists() or any(Path("/run/netns", n).exists() for n in names):
        raise SystemExit("Lab names occupied. Refusing to reuse existing namespaces.")
    root.mkdir(mode=0o700)
    saved = {}
    try:
        for ns in names:
            call("ip", "netns", "add", ns)
            saved[ns] = identity(ns)
            (root / "namespaces").write_text(json.dumps(saved))
            call("ip", "-n", ns, "link", "set", "lo", "up")
        for i, ns in enumerate((trusted, external), 1):
            link = f"lab{i}"
            call("ip", "-n", host, "link", "add", link, "type", "veth",
                 "peer", "name", "client", "netns", ns)
            for target, dev, node in [(host, link, 1), (ns, "client", 2)]:
                call("ip", "-n", target, "addr", "add", f"10.10.{i}.{node}/24", "dev", dev)
                call("ip", "-n", target, "link", "set", dev, "up")
        (root / "policy.json").write_text(policy)
    except BaseException:
        if saved:
            destroy()
        else:
            root.rmdir()
        raise


def status():
    return json.loads(call(binary, "status", "--queue", queue, capture_output=True).stdout)


def start():
    owned()
    if (root / "pid").exists():
        raise SystemExit("Lab already started.")
    cmd = inside(host, "setpriv", "--no-new-privs", "--bounding-set=-all,+net_admin",
                 binary, "run", str(root / "policy.json"), "--queue", queue, "--verbose")
    (root / "shadow.json").write_text(json.dumps(dict(schema_version=1, name="deny all", rules=[],
        defaults=dict(inbound="drop", outbound="drop"))))
    cmd.extend(["--shadow", str(root / "shadow.json")])
    if mode == "enforce":
        cmd.append("--enforce")
    with (root / "events").open("w") as log:
        proc = sp.Popen(cmd, start_new_session=True, stdin=sp.DEVNULL, stdout=log, stderr=(root / "daemon.log").open("w"))
    (root / "pid").write_text(str(proc.pid))
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError((root / "daemon.log").read_text())
        try:
            status()
            break
        except sp.CalledProcessError:
            time.sleep(.05)
    else:
        raise RuntimeError("Daemon readiness timeout")
    # Only local traffic in the isolated protected host. No forwarding or default route.
    call(*inside(host, "nft", "-f", "-"), input=f"""
table ip bastion_m1 {{
 chain incoming {{ type filter hook input priority 0; policy accept; iifname "lab*" queue num {queue} bypass
 }}
 chain outgoing {{ type filter hook output priority 0; policy accept; oifname "lab*" queue num {queue} bypass
 }}
}}
""")
    if action == "start":
        print(json.dumps(status()), flush=True)


server = """
import socket,sys
s=socket.socket(type=socket.SOCK_STREAM if sys.argv[1]=='tcp' else socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind((sys.argv[2],int(sys.argv[3])))
s.settimeout(3)
if sys.argv[1]=='tcp':
    s.listen()
    print('ready',flush=True)
    c,_=s.accept()
    c.settimeout(2)
    c.sendall(c.recv(20))
else:
    print('ready',flush=True)
    data,addr=s.recvfrom(20)
    s.sendto(data,addr)
"""
client = """
import socket,sys
s=socket.socket(type=socket.SOCK_STREAM if sys.argv[1]=='tcp' else socket.SOCK_DGRAM)
s.settimeout(.65)
try:
    s.connect((sys.argv[2],int(sys.argv[3])))
    s.sendall(b'bastion')
    sys.exit(0 if s.recv(20)==b'bastion' else 2)
except TimeoutError:
    sys.exit(1)
"""


def exchange(ns, addr, proto, port):
    if proto == "icmp":
        res = sp.run(inside(ns, "ping", "-n", "-c1", "-W1", addr), stdout=sp.DEVNULL, timeout=4)
    else:
        args = (proto, addr, str(port))
        with sp.Popen(inside(host, "python3", "-I", "-c", server, *args), stdout=sp.PIPE) as srv:
            try:
                if srv.stdout.readline().strip() != b"ready":
                    raise RuntimeError("Echo server startup failed")
                res = sp.run(inside(ns, "python3", "-I", "-c", client, *args), timeout=4)
            finally:
                srv.terminate()
    if res.returncode not in (0, 1):
        raise RuntimeError("Client failed independently of firewall")
    return res.returncode == 0


def test():
    owned()
    monitor = status()["mode"] == "monitor"
    results = []
    for i, ns in enumerate((trusted, external), 1):
        for proto in ("tcp", "udp", "icmp"):
            ok = exchange(ns, f"10.10.{i}.1", proto, 18080)
            results.append([ns, proto, monitor or ns == trusted, ok])
    ok = exchange(trusted, "10.10.1.1", "tcp", 18081)
    results.append(["state rule", "tcp", monitor, ok])
    current = status()
    counters = current["counters"]
    seen = [json.loads(s)["decision"] for s in (root / "events").read_text().splitlines()
            if '"decision"' in s]
    passed = (all(expect == got for _, _, expect, got in results)
              and current["shadow_tracked"] == 0
              and any('"changed":true' in line for line in (root / "events").read_text().splitlines())
              and counters["dropped"] >= 4 and counters["allowed"] >= 6
              and any(d["reason"] == "tracked_reply" for d in seen)
              and any(d["rule"] == "deny-established-18081" and d["state"] == "established"
                      and d["action"] == "drop" for d in seen)
              and all(d["applied"] == ("allow" if monitor else d["action"]) for d in seen))
    (root / "report.json").write_text(json.dumps(dict(
        passed=passed, policy_schema=1, columns=["source","protocol","expected_pass","observed_pass"],
        tests=results, daemon=current), indent=2))
    if not passed:
        report()
        raise SystemExit("Lab verdict mismatch")


def report():
    owned()
    print((root / "report.json").read_text())


def stop_listener(saved):
    pidfile = root / "pid"
    if pidfile.exists():
        pid = int(pidfile.read_text())
        try:
            fd = os.pidfd_open(pid)
            try:
                if os.stat(f"/proc/{pid}/ns/net").st_ino == saved[host]:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
            finally:
                os.close(fd)
        except (ProcessLookupError, FileNotFoundError):
            pass
        for _ in range(100):
            if not Path(f"/proc/{pid}/ns/net").exists():
                break
            time.sleep(.02)
    pidfile.unlink(missing_ok=True)


def check_replay():
    stop_listener(owned())
    replay = json.loads(call(binary, "history", str(root / "policy.json"), str(root / "events"),
                             stdout=sp.PIPE).stdout)
    if replay["status"] != "complete" or any(
            row["observed"][key] != row["replayed"][key]
            for row in replay["events"] for key in ("action", "rule", "reason", "state", "log")):
        raise RuntimeError("Live replay mismatch or incomplete evidence")
    path = root / "report.json"
    result = json.loads(path.read_text())
    result["replayed"] = len(replay["events"])
    path.write_text(json.dumps(result, indent=2))


def destroy():
    saved = owned()
    stop_listener(saved)
    for ns in reversed(list(saved)):
        call("ip", "netns", "del", ns)
    for name in ("daemon.log", "shadow.json", "events", "namespaces", "pid", "policy.json", "report.json"):
        (root / name).unlink(missing_ok=True)
    root.rmdir()


if action == "run":
    create()
    try:
        start()
        test()
        check_replay()
        report()
    finally:
        destroy()
else:
    {"create":create, "start":start, "test":test, "report":report, "destroy":destroy}[action]()
