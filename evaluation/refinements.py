"""Reproduce the focused policy and detector comparisons with fresh output files."""

import argparse
import csv
import json
import math
import random
import statistics
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

PROFILES = ("steady", "periodic", "variable", "busy_web", "drift", "low_contrast")


def load_lines(path):
    with path.open() as source:
        return [json.loads(line) for line in source]


def write_csv(path, rows):
    with path.open("x", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def rate_inputs(folder):
    with (folder / "rate-inputs.jsonl").open("x") as output:
        for j, profile in enumerate(PROFILES):
            for repeat in range(5):
                seed = 4_841_000 + 100 * j + repeat
                rng = random.Random(seed)
                trial = dict(profile=profile, seed=seed)
                index = 0
                for split, length in (
                    ("train", 1500), ("tune", 500), ("trusted_refresh", 128), ("test", 500)
                ):
                    rows = trial[split] = []
                    for i in range(length):
                        if i % 10 == 0:
                            target = split in ("tune", "test") and rng.random() < 0.25
                            span = rng.randint(1, 5)
                        anomaly = target and i % 10 < span
                        mean = 40
                        if profile == "periodic":
                            mean += 16 * math.sin(index * 2 * math.pi / 60)
                        if profile == "drift":
                            mean += max(0, index - 1499) * 0.022
                        draw = rng.gauss(mean, 12 if profile == "variable" else 4)
                        spike = rng.random() < (0.065 if profile == "busy_web" else 0.004)
                        count = round(draw) + (rng.randint(16, 55) if spike else 0)
                        if anomaly:
                            count += rng.randint(5, 16) if profile == "low_contrast" else rng.randint(20, 60)
                        rows.append(dict(at=10_000 + index, packets=max(1, count),
                                         anomaly=anomaly, legitimate_spike=spike))
                        index += 1
                print(json.dumps(trial), file=output)


def metrics(c):
    tp, fp, tn, fn = (c[k] for k in ("tp", "fp", "tn", "fn"))
    return dict(tp=tp, fp=fp, tn=tn, fn=fn,
                precision=tp / max(1, tp + fp), recall=tp / max(1, tp + fn),
                f1=2 * tp / max(1, 2 * tp + fp + fn), fpr=fp / max(1, fp + tn))


def rates(folder):
    tests = load_lines(folder / "rate-inputs.jsonl")
    results = load_lines(folder / "rate-outputs.jsonl")
    assert len(tests) == len(results) == 30
    counts = defaultdict(Counter)
    rows = []
    grouping = []
    for t, observed in zip(tests, results, strict=True):
        profile, seed = t["profile"], t["seed"]
        assert (profile, seed) == (observed["profile"], observed["seed"])
        assert max(row["at"] for row in t["tune"]) < min(row["at"] for row in t["test"])
        assert len(t["test"]) == 500 and len({row["at"] for row in t["test"]}) == 500
        model = observed["original_baseline"]
        train = []
        total = 0
        for row in reversed(t["train"]):
            total += row["packets"]
            if total > 4096:
                break
            train.append(row["packets"])
        train = train[:128]
        assert model["active_seconds"] == len(train)
        assert model["alert_at"] == math.ceil(statistics.mean(train) + 3 * max(1, statistics.pstdev(train)))
        assert observed["sensitivity"] == max((3, 2, 4, 5), key=lambda k: observed["tuning"][str(k)]["f1"])
        refreshed = observed["refreshed_baseline"]
        if refreshed:
            assert profile == "drift" and observed["warning_after_tune"]
        for name, alerts in observed["models"].items():
            at = {alert["at"] for alert in alerts}
            assert len(at) == len(alerts)
            cutoff = model["alert_at"]
            if name != "original":
                cutoff = math.ceil(statistics.mean(train) + observed["sensitivity"] * max(1, statistics.pstdev(train)))
                if name == "refined" and refreshed:
                    trusted = []
                    total = 0
                    for row in reversed(t["trusted_refresh"]):
                        total += row["packets"]
                        if total > 4096:
                            break
                        trusted.append(row["packets"])
                    trusted = trusted[:128]
                    proposed = refreshed["proposed"]
                    assert proposed["active_seconds"] == len(trusted)
                    cutoff = math.ceil(statistics.mean(trusted) + observed["sensitivity"] * max(1, statistics.pstdev(trusted)))
                    assert proposed["alert_at"] == cutoff
            assert at == {row["at"] for row in t["test"] if row["packets"] >= cutoff}
            assert all(alert["packets_this_second"] == cutoff for alert in alerts)
            label = {(True, True): "tp", (True, False): "fn", (False, True): "fp", (False, False): "tn"}
            c = Counter(label[row["anomaly"], row["at"] in at] for row in t["test"])
            assert sum(c.values()) == 500
            counts[name, profile].update(c)
            counts[name, "pooled"].update(c)
            rows.append(dict(profile=profile, seed=seed, model=name, cutoff=cutoff,
                             retained_train=len(train), refreshed=bool(refreshed) and name == "refined", **metrics(c)))
            groups = Counter(second // 60 for second in at)
            if name == "refined":
                actual = {g["id"][0]: len(g["alerts"]) for g in observed["refined_groups"]}
                assert actual == groups
            grouping.append(dict(profile=profile, seed=seed, model=name, raw_alerts=len(at),
                                 minute_groups=len(groups), largest_group=max(groups.values(), default=0)))
    write_csv(folder / "detectors.csv", rows)
    write_csv(folder / "alert-grouping.csv", grouping)
    summary = {m: {p: metrics(counts[m, p]) for p in (*PROFILES, "pooled")}
               for m in ("original", "sensitivity_only", "refined")}
    for model, data in summary.items():
        assert sum(data["pooled"][k] for k in ("tp", "fp", "tn", "fn")) == 15000
        assert sum(r["raw_alerts"] for r in grouping if r["model"] == model) == data["pooled"]["tp"] + data["pooled"]["fp"]
    with (folder / "detectors-verified.json").open("x") as output:
        json.dump(summary, output, indent=2)
        print(file=output)


def measured(binary, args):
    started = time.monotonic()
    result = subprocess.run([binary, *args], capture_output=True, check=False)
    duration = (time.monotonic() - started) * 1000
    assert result.stdout, result.stderr.decode()
    return json.loads(result.stdout), duration, result.returncode, len(result.stdout)


def small_cases(binary, folder, prior):
    output = folder / "policies"
    output.mkdir()
    rows = []
    reference = load_lines(prior / "offline/cases.jsonl")
    with tempfile.TemporaryDirectory() as tmp, (output / "cases.jsonl").open("x") as raw:
        policy = Path(tmp) / "policy.json"
        for case in reference:
            policy.write_text(json.dumps(case["policy"]))
            report, elapsed, rc, _ = measured(binary, ["analyze", policy])
            assert rc == 0 and report["complete_grid"] and report["assertions"] == case["assertions"], case
            assert report["samples"] == case["samples"]
            result = "conflict" if report["assertions"]["failures"] else "pass"
            assert (result == "conflict") == case["fault"]
            meta = {k: v for k, v in case.items() if k not in ("policy", "assertions")}
            meta.update(result=result, complete=True, samples=report["samples"], elapsed_ms=elapsed)
            print(json.dumps(dict(**meta, policy=case["policy"], assertions=report["assertions"])), file=raw)
            rows.append(meta)
    write_csv(output / "policies.csv", rows)
    subprocess.run(["python3", "evaluation/coverage_eval.py", binary, output], check=True)
    with (output / "coverage.csv").open() as raw:
        coverage = list(csv.DictReader(raw))
    assert len(rows) == len(coverage) == 120
    assert all(r["owner_complete"] == "True" for r in coverage)
    assert sum(r["fault"] == "True" and r["owner_only"] == "failed" for r in coverage) == 30


def mixed(size):
    rules = [
        dict(id="admin", direction="inbound", protocol="tcp", state="new",
             source=dict(addresses=["192.0.2.2"]), destination=dict(ports=[22]), action="allow"),
        dict(id="reply", direction="outbound", protocol="tcp", state="established",
             source=dict(ports=[443]), destination=dict(addresses=["192.0.2.0/24"]), action="allow"),
        dict(id="echo", direction="inbound", protocol="icmp", icmp_type=8, action="allow"),
        dict(id="expired", direction="inbound", protocol="tcp", action="allow", expires_at=1),
        dict(id="app", direction="outbound", protocol="udp", state="new",
             destination=dict(ports=[53]), action="allow",
             applications=[dict(path="/usr/bin/resolver", uid=1001, sha256="a" * 64)]),
        dict(id="web", direction="inbound", protocol="tcp", state="new",
             destination=dict(ports=[[440, 450]]), action="allow", log=True),
    ]
    for i in range(size - len(rules)):
        direction, protocol = (("inbound", "tcp"), ("inbound", "udp"),
                               ("outbound", "tcp"), ("outbound", "udp"))[i % 4]
        endpoint = dict(ports=[[10000 + 3 * (i // 4), 10001 + 3 * (i // 4)]])
        r = dict(id=f"service-{i}", direction=direction, protocol=protocol, destination=endpoint,
                 action="drop" if i % 9 == 0 else "allow")
        if i % 7 == 0:
            r["interfaces"] = ["lan0"]
        if i % 11 == 0:
            r["source"] = dict(addresses=["192.0.2.0/24"])
        rules.append(r)
    assertions = [
        dict(id="owner", direction="inbound", protocol="tcp", state="new",
             source=dict(addresses=["192.0.2.2"]), destination=dict(ports=[22]), expected="allow"),
        dict(id="external", direction="inbound", protocol="tcp", state="new",
             source=dict(addresses=["198.51.100.8"]), destination=dict(ports=[22]), expected="drop"),
    ]
    return dict(schema_version=1, name="mixed", defaults=dict(inbound="drop", outbound="allow"),
                rules=rules, assertions=assertions)


def profile_policy(before, after, folder):
    rows = []
    fixtures = folder / "profile-policies"
    fixtures.mkdir()
    old = fixtures / "previous.json"
    old.write_text(json.dumps(mixed(6)))
    for kind, sizes in (("ports", (10, 100, 1000, 10000)), ("mixed", (24, 100, 1000))):
        for size in sizes:
            doc = mixed(size)
            if kind == "ports":
                doc.update(rules=[dict(id=str(i), direction="inbound", protocol="tcp",
                                       action="drop", destination=dict(ports=[10000+i]))
                                  for i in range(size)])
                doc["assertions"] = []
            policy = fixtures / f"{kind}-{size}.json"
            policy.write_text(json.dumps(doc))
            for repeat in range(1, 4):
                complete_reports = {}
                for version, binary in (("before", before), ("after", after))[::1 if repeat % 2 else -1]:
                    with tempfile.TemporaryDirectory() as tmp:
                        for stage in ("analyze", "suggest", "test"):
                            args = [stage, policy, "--previous", old]
                            if stage != "analyze":
                                args += ["--db", str(Path(tmp) / f"{stage}.sqlite")]
                            report, elapsed, rc, output_bytes = measured(binary, args)
                            if stage == "analyze":
                                complete, samples = report["complete_grid"], report["samples"]
                            elif stage == "suggest":
                                complete, samples = report["complete"], len(report["suggestions"])
                            else:
                                complete = report["coverage"]["grid_complete"]
                                samples = report["coverage"]["boundaries"]["total"]
                            if complete:
                                if stage in complete_reports:
                                    assert report == complete_reports[stage], (kind, size, stage)
                                complete_reports[stage] = report
                            rows.append(dict(kind=kind, rules=size, repeat=repeat, binary=version,
                                             stage=stage, complete=complete, samples=samples,
                                             elapsed_ms=elapsed, exit_code=rc, output_bytes=output_bytes))
    write_csv(folder / "policy-profile.csv", rows)


def scale(folder, prior, name):
    groups = defaultdict(list)
    expected = {(n, size, rep) for n in (1, 8, 16, 32, 64, 128)
                for size in (10, 100, 1000, 10000) for rep in range(1, 6)}
    for version, file in (("before", prior / "scale.csv"), ("after", folder / name)):
        with file.open() as source:
            rows = list(csv.DictReader(source))
        assert len(rows) == 120 and {(int(r["protections"]), int(r["rules"]), int(r["repeat"])) for r in rows} == expected
        for r in rows:
            state = ("error" if r["status"] != "ok" else "complete"
                     if r["analysis_complete"] == r["test_complete"] == "True" else "partial")
            elapsed = float(r["elapsed_ms"])
            assert math.isfinite(elapsed) and elapsed > 0
            groups[version, int(r["protections"]), int(r["rules"]), state].append(elapsed)
    verified = []
    for (version, protections, rules, state), timings in sorted(groups.items()):
        p95 = sorted(timings)[math.ceil(len(timings) * 0.95) - 1]
        verified.append(dict(binary=version, protections=protections, rules=rules, state=state,
                             n=len(timings), min_ms=min(timings), median_ms=statistics.median(timings),
                             p95_ms=p95, max_ms=max(timings)))
    write_csv(folder / f"{Path(name).stem}-verified.csv", verified)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("rate-inputs", "rates", "policies", "profile", "scale"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--after", type=Path)
    parser.add_argument("--scale-file", default="scale.csv")
    parser.add_argument("--prior", type=Path, default=Path(".bastion/expanded-01"))
    args = parser.parse_args()
    if args.mode == "rate-inputs":
        rate_inputs(args.output)
    elif args.mode == "rates":
        rates(args.output)
    elif args.mode == "policies":
        small_cases(args.after, args.output, args.prior)
    elif args.mode == "profile":
        profile_policy(args.before, args.after, args.output)
    else:
        scale(args.output, args.prior, args.scale_file)
