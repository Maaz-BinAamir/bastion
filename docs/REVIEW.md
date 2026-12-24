# Bastion M1-M6 independent review

The verified Ubuntu WSL release is in `.bastion/review/dist` on this workstation. Its binary SHA-256 is `aca63407096f7db681077f0339a01f1b81015172a0cfc355a9d14f318f8c79c9`. The two Debian revisions contain that same binary. The old `.bastion/dist` and [M6 report](M6.md) are historical. Keep packages private. Checksums only establish local consistency.

## Findings and regression checks

- **M1** A delayed duplicate SYN erased a previously observed SYN-ACK. The engine retains handshake progress and tests the final ACK. A live run also revealed two JSON documents on stdout. Only staged start emits readiness now. [The lab check](../lab/check.py) parses the entire output of both modes and verifies cleanup.
- **M2 and M3** Replay accepted contradictions between recorded direction and packet metadata or between applied verdict and mode. Those captures now give inconclusive evidence. The CLI gap tests exercise both. The TCP 8010 demo reproduced an approved regression absent from history. Static findings, assertion validation and explanations were checked through the workspace tests.
- **M4** Live guard responses could precede packet-thread publication. The guard releases its lock and waits for installation, reporting uncertainty after two seconds. Query status before retrying an uncertain change. The managed lab compares listener and activation versions immediately. The browser now discards stale poll and preview responses, preserves cleared drafts and clears expired sessions. Chromium exercised an empty editor and a delayed preview while editing, then activation, rollback, audit and sign-out. CI now builds the UI before Rust and runs the browser check.
- **M4 and M6** A missing approved-test table could be recreated empty. Management now checks suite columns before review. Offline maintenance checks required columns and foreign keys. The management demo renames the table and expects degraded operation. The package rehearsal rejects an incomplete backup without changing the live database.
- **M5** The live registered UDP trial verified 40 windows, three persistent profiles and 12 advisory alerts. Changed and unavailable identity were dropped. CLI alert polling took 21-410 ms. Statistical and Isolation Forest F1 were 1.00 and 0.40 on the schedule, 0.86 and 0.52 on noisy synthetic data.
- **M6** Evaluation and throughput scripts now refuse optimized Python, which disables their assertions. The private dpkg rehearsal passed upgrade, failed migration, restore, removal and explicit purge. Dependencies were overridden in the empty temporary registry. No host installation or service activation occurred.

## Evidence and limits

Formatting, warnings-denied Clippy, 33 locked workspace tests, documentation, release build, Svelte autofixer, Prettier, dashboard build and Chromium passed. Generated SvelteKit code emitted deprecation warnings. The loopback demo checked authentication, CSRF, CLI parity, stale approval, all six risk triggers, override, storage loss, expiry, restart and audit divergence. A divergent audit suffix still requires independent reconciliation. Preserve both stores and keep changes blocked.

The final monitor and enforce runs replayed 39 and 19 decisions respectively with zero receive overruns or lost events. Packet counts vary between runs. The managed lab verified timeout rollback during database loss. One CLI activation through publication took 36.49 ms including review and storage. The idle guard consumed one 10 ms tick in three seconds (0.33% of one core). These short samples cannot establish sustained behavior. No lab namespaces, Bastion processes or runtime directories remained.

Local output under `.bastion/review/report` includes validated JSON, CSV and HTML. On 13 labeled cases, static, replay, generated and combined methods detected 4, 3, 9 and 11 faults respectively. Static analysis had one inconclusive case. The combined method caught all nine labeled regressions. The sample is synthetic and includes related boundary variants.

Two unpaced trials with one connected UDP flow and 100 TCP rules delivered 2,889-3,752 packets/s linear and 4,008-6,139 indexed with no loss. Both missed the 50,000 target. WSL load varied and a release test build overlapped part of the benchmark. The 100-rule microbenchmark p95 was 3.07-3.47 microseconds linear. Under separate stopped-listener pressure, 238 packets queued and 3,763 were lost at the netlink socket. Recovery and listener-exit bypass passed. Queue-limit overflow itself remains unproven.

Remaining exclusions include public labeled traffic, browser event rendering latency, isolated switch timing, whole-system peak memory, dependency advisory scans, remote CI and systemd deployment. Live identity is limited to dedicated registered processes. The guard trusts the management identity for administrator authentication and risk classification. Use separate owners and trusted parent directories. See [M4](M4.md) for the recovery and audit boundaries. Coverage is Linux IPv4 only.

## Reproduce

Build the dashboard with `npm.cmd run build` in dashboard on this Windows workstation. In Ubuntu WSL use the [M6 build and check commands](M6.md). For the reviewed binary use the following from the checkout. The browser demo exits automatically. See [interactive setup](M4.md) to keep the dashboard open.

~~~bash
B=/home/maaz/.cache/bastion/target/release/bastion
python3 examples/m4/demo.py "$B" --browser
python3 examples/m4/demo.py "$B"
OUT=$(mktemp -d)
sudo python3 lab/check.py "$B" "$OUT"
sudo python3 lab/managed.py "$B" "$USER"
sudo python3 lab/applications.py "$B" "$USER"
sudo python3 lab/throughput.py "$B" > "$OUT/network.json"
python3 evaluation/run.py "$B" "$OUT/report" --network "$OUT/network.json"
bash packaging/build.sh "$B" "$OUT/dist"
python3 packaging/lifecycle.py "$OUT/dist"
ip netns list
~~~

Run one lab at a time. All test hooks and live traffic stay in disposable namespaces. For interrupted runs inspect namespace ownership and use the [lab cleanup instructions](../README.md).
