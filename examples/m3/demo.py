"""Run from the repository root with the release executable as argument."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

folder = Path("examples/m3")
candidate = folder / "candidate.json"
later = folder / "later.json"
options = ["--previous", folder / "base.json", "--history", folder / "history.jsonl"]


def run(*args, expected=0):
    result = subprocess.run([sys.argv[1], *args, "--db", db], capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


with tempfile.TemporaryDirectory() as directory:
    db = Path(directory) / "suite.sqlite"
    suggestions = run("suggest", candidate, *options)
    assert suggestions["history"]["status"] == "complete"
    assert not any(e["changed"] for e in suggestions["history"]["events"])
    edge, = (s for s in suggestions["suggestions"]
             if s["review"]["input"]["dport"] == 8010 and s["review"]["input"]["state"] == "new")
    print(json.dumps(edge, indent=2))
    assert edge["review"]["sources"]["boundary"] and edge["review"]["sources"]["change"]
    # The fixture independently requires the service to remain open through port 8010.
    run("approve", edge["id"], "allow")
    report = run("test", candidate, *options)
    assert run("coverage", candidate) == report
    for metric in ("rules", "boundaries", "assertions", "changes"):
        counts = report["coverage"][metric]
        print(metric, counts["covered"], "of", counts["total"])
    failed = run("test", later, "--previous", candidate, expected=1)
    assert failed["regressions"] == 1
    print(json.dumps(failed["results"], indent=2))
