"""Exercise both disposable namespace modes and validate complete stdout."""
import json
from pathlib import Path
import subprocess
import sys

binary, output = sys.argv[1:]
for mode in ("monitor", "enforce"):
    args = ["--monitor"] if mode == "monitor" else []
    raw = subprocess.check_output([binary, "lab", "run", *args])
    report = json.loads(raw)
    daemon = report["daemon"]
    if (report["passed"] is not True or daemon["mode"] != mode
            or not report["replayed"] or daemon["receive_overruns"]
            or daemon["lost_events"]):
        raise RuntimeError(report)
    for name in ("host", "trusted", "external"):
        if Path("/run/netns", "bst-m1-" + name).exists():
            raise RuntimeError("namespace left behind")
    Path(output, mode + ".json").write_bytes(raw)
    print(mode, "replayed", report["replayed"])
