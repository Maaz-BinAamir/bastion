# Bastion

See the [independent review and rerun](docs/REVIEW.md) for fixes, measurements, current local packages and remaining limitations.

A Rust userspace IPv4 firewall for one Linux host. M1 through [M6](docs/M6.md) are implemented. Protection covers Linux IPv4 only and excludes IPv6 and native Windows. M1 provides a reference evaluator, stateful IPv4 filtering, a foreground NFQUEUE daemon, a CLI and an isolated networking lab. The [SvelteKit dashboard](dashboard/src/routes/+page.svelte) is embedded in the executable. The original mock remains separate.

## Run the demonstration

On this workstation, open Ubuntu in WSL and run the following from the checkout.

```bash
cd /mnt/d/code/is-project
cargo build --release --locked
B="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release/bastion"
$B --config examples/bastion.json validate examples/policies/m1.json
$B replay examples/policies/m1.json < examples/packets.jsonl
sudo "$B" lab run --monitor
sudo "$B" lab run
```

Build as your normal user. Only the network lab needs elevated access. The two lab commands create three temporary network namespaces, run the checks, print JSON reports and tear them down. A successful run includes `"passed": true`. No system service is installed. No Windows firewall rules are involved.

In this WSL checkout, a Git-ignored `.cargo/config.toml` places build artifacts in `/home/maaz/.cache/bastion/target` on Ubuntu's ext4 disk. The source stays on D:. Run Cargo from the workspace root in Ubuntu. The command above also works in fresh clones with the default Cargo target directory.

The Linux lab requires Python 3.11+, iproute2, iputils-ping, util-linux, nftables and a kernel with network namespaces, virtual Ethernet and nftables queue support. The four Rust crates use edition 2024. Cargo fetches dependencies on first build. The Linux adapter uses the Rust nfq crate. A C compiler builds bundled SQLite. No system SQLite development package is required.

## Reproduce M6

Use the release binary above. Run the privileged benchmark only inside the disposable Linux lab environment. Each report needs a fresh output directory.

~~~bash
mkdir -p .bastion
sudo python3 lab/throughput.py "$B" > .bastion/network.json
python3 evaluation/run.py "$B" .bastion/report --network .bastion/network.json
bash packaging/build.sh "$B" .bastion/dist
python3 packaging/lifecycle.py .bastion/dist
~~~

Omit the first benchmark and the --network argument for offline evaluation. See [measurements and limits](docs/M6.md) and the [redacted example](docs/results/report.html). The Debian lifecycle runs as an ordinary user with a temporary package database. Keep the packages private. No installation on the development host is required.

## Inspect application activity

Run `"$B" compare examples/m5/counts.json` after building. The [M5 walkthrough](docs/M5.md) covers application rules, unknown identity fallback, trusted training in Intelligence and the isolated live trial. Alerts are advisory. Live attribution requires registered dedicated processes and supports connected outbound IPv4 TCP and UDP sockets.

## Administer a policy

Run these after building the release binary. Both demonstrations use temporary state without attaching to a queue. The second also needs Playwright and Chromium.

~~~bash
python3 examples/m4/demo.py "$B"
python3 examples/m4/demo.py "$B" --browser
~~~

The [M4 walkthrough](docs/M4.md) covers signing in, preview, activation, rollback, CLI requests and the isolated managed lab. Use guard and manage for persistent administration. Keep the database private and the confirmed snapshot separately protected.

## Replay and test a change

Run `python3 examples/m3/demo.py "$B"` after the release build. The demo uses a temporary SQLite database and catches a regression on TCP 8010. The [M3 walkthrough](docs/M3.md) covers history, suggest, approve, test and coverage, including how to keep approvals. Use a private directory for captures and databases.

The isolated labs now compare a deny-all shadow with independent state. Lab run checks the recorded decisions again after stopping the listener. For an existing isolated queue, `run FILE --verbose --shadow CANDIDATE` writes replayable metadata to stdout. Keep stderr separate and stop cleanly to preserve the final counts.

## Inspect a running lab

```bash
sudo "$B" lab create
sudo "$B" lab start
sudo "$B" lab test
sudo "$B" status --queue 54242
sudo "$B" lab report
sudo "$B" lab destroy
```

Use `lab start --monitor` for observation. The CLI embeds the [lab harness](lab/lab.py) and [lab policy](examples/policies/m1.json) at build time. Rebuild to incorporate edits. The staged workflow leaves the lab up until destruction. Read the temporary decision log with `sudo cat /run/bastion-lab-m1/events` before destroying it. Use `lab destroy` after an interrupted run. The harness refuses unrelated or mismatched namespaces. Lab names are fixed, so run one instance at a time.

## Inspect and explain

```bash
$B analyze examples/m2/candidate.json --previous examples/policies/workstation.json --evidence examples/m2/evidence.json
$B explain examples/policies/m1.json --previous examples/policies/workstation.json < examples/packets.jsonl
```

The candidate deliberately violates an SSH assertion. Analysis previews changes offline. See the [M2 handoff](docs/M2.md) for all seven findings, evidence limits and validation checks.

## Commands and limits

- `validate FILE` loads version 1 JSON with optional global `--config FILE`. M1 actions are `allow` and `drop`. Typed assertions are supported in the [workstation example](examples/policies/workstation.json). Failed assertions block startup. Temporary rules accept expires_at in Unix seconds.
- `replay FILE` reads [JSON Lines fixtures](examples/packets.jsonl) on standard input. Each line contains integer monotonic seconds in `at`, direction, optional interface, and one IPv4 datagram in hex without Ethernet framing. Each output includes the hypothetical action, applied action, state, rule ID and reason. This offline utility never sends packets.
- `run FILE` is a foreground listener for an **existing** Linux IPv4 local input/output queue (default 4242). It installs no hooks. Monitor mode accepts packets returned to the kernel. Explicit `--enforce` enables filtering. `--verbose` writes decisions to stdout. Stop with SIGINT or SIGTERM. Use the isolated lab for live work.
- `status` reads a private local socket under `/run/bastion-m1-QUEUE/`. Run it as the daemon owner. Counters reflect policy decisions, including hypothetical drops in monitor mode.
- `bench --rules 100 --iterations 100000` measures mean and sampled p95 engine evaluation time for a repeated UDP flow with no matching rule. It excludes kernel, logging and network latency. Add --indexed to bench or run to select the experimental direction and protocol index.

Queue overflow and listener loss are different conditions. The lab uses nftables bypass for an absent listener. The queue's fail-open flag controls saturation and is enabled for monitoring. A stalled listener can still cause delay or loss. Avoid attaching this experimental listener to a workstation's traffic. The standalone run command has no production supervisor or persistent administration.

## Verification

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

See the [M1 handoff](docs/M1.md), [project specification](docs/PROJECT.md), [acceptance criteria](docs/TESTING.md) and [roadmap](docs/roadmap.md).
