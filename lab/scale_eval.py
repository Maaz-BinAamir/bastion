"""Measure round-trip managed previews without sending traffic or applying drafts."""

import csv
import json
import random
import subprocess
import time


def measure(cli, path):
    status = cli()
    base = status["version"]
    with open(path, "x", newline="", buffering=1) as f:
        write = csv.writer(f).writerow
        write(
            "protections rules repeat elapsed_ms analysis_complete test_complete samples bytes status".split()
        )
        prior = 0
        for n in [1, 8, 16, 32, 64, 128]:
            for i in range(prior, n):
                status = cli(
                    "save_protection",
                    revision=status["revision"],
                    service=dict(
                        name=f"Service {i}",
                        direction="inbound",
                        protocol="tcp",
                        port=3000 + i,
                        remote="any",
                        expected="drop",
                        exclusive=False,
                    ),
                )
            assert len(status["results"]) == n
            prior = n
            sizes = [10, 100, 1000, 10000]
            for repeat in range(1, 6):
                random.Random(484 + n + repeat).shuffle(sizes)
                for size in sizes:
                    policy = dict(
                        schema_version=1,
                        name="scale",
                        defaults=dict(inbound="drop", outbound="allow"),
                        rules=[
                            dict(
                                direction="inbound",
                                protocol="tcp",
                                action="drop",
                                id=str(j),
                                destination=dict(ports=[10000 + j]),
                            )
                            for j in range(size)
                        ],
                    )
                    payload = len(json.dumps(policy))
                    start = time.monotonic()
                    try:
                        v = cli("preview", policy=policy, base=base)
                    except subprocess.CalledProcessError as error:
                        write(
                            [
                                n,
                                size,
                                repeat,
                                (time.monotonic() - start) * 1000,
                                "",
                                "",
                                "",
                                payload,
                                (error.stderr or error.stdout)[:140].strip(),
                            ]
                        )
                        continue
                    elapsed = (time.monotonic() - start) * 1000
                    write(
                        [
                            n,
                            size,
                            repeat,
                            elapsed,
                            v["analysis"]["complete_grid"],
                            v["tests"]["coverage"]["grid_complete"],
                            v["analysis"]["samples"],
                            payload,
                            "ok",
                        ]
                    )
            print("scale", n, flush=True)
