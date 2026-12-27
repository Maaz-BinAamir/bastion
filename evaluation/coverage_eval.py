"""Audit the fixture labels independently and repeat analysis with only the owner's allow check."""

import csv
import ipaddress
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def verdict(policy, req):
    # Fully specified non-reply, new connections only. No Bastion analysis input.
    direction = req["direction"]
    side = "source" if direction == "inbound" else "destination"
    address = ipaddress.ip_address(req[side]["addresses"][0])
    port = req["destination"]["ports"][0]
    for rule in policy["rules"]:
        if rule["direction"] != direction or rule["protocol"] != req["protocol"]:
            continue
        if rule.get("expires_at", 4102444800) < 1800000000:
            continue
        if address not in ipaddress.ip_network(rule[side]["addresses"][0]):
            continue
        spec = rule["destination"]["ports"][0]
        lo, hi = spec if isinstance(spec, list) else (spec, spec)
        if lo <= port <= hi:
            return rule["action"]
    return policy["defaults"][direction]


binary, folder = sys.argv[1:]
folder = Path(folder)
with (
    tempfile.TemporaryDirectory() as tmp,
    (folder / "coverage.csv").open("x", newline="") as f,
):
    path = Path(tmp) / "owner.json"
    writer = csv.writer(f)
    writer.writerow(
        [
            "case",
            "family",
            "fault",
            "oracle_violations",
            "full",
            "owner_only",
            "owner_complete",
        ]
    )
    for case in map(json.loads, (folder / "cases.jsonl").read_text().splitlines()):
        p = case["policy"]
        faults = {a["id"] for a in p["assertions"] if verdict(p, a) != a["expected"]}
        assert bool(faults) == case["fault"]
        p["assertions"] = [a for a in p["assertions"] if a["id"] == "owner"]
        path.write_text(json.dumps(p))
        limited = json.loads(subprocess.check_output([binary, "analyze", path]))
        writer.writerow(
            [
                case["case"],
                case["family"],
                case["fault"],
                ",".join(sorted(faults)),
                case["result"],
                limited["assertions"]["status"],
                limited["complete_grid"],
            ]
        )
