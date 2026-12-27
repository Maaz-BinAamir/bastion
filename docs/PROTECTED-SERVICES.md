# Protected services and incident response

## Operator workflow

Use **Protected services** to declare required or forbidden new IPv4 connections. Pick a preset or enter a TCP or UDP destination port. For inbound traffic the remote address is the source. For outbound traffic it is the destination. Use a single host, an aligned subnet or `any`. **Block all other sources** on an inbound allow also checks the complement of the selected source. Saving a requirement never opens a port. Passing describes sampled firewall decisions and cannot establish service health.

Expand an Intelligence alert and choose **Investigate**. The graph shows retained packets in the minute on either side of the alert, ending at the present for recent alerts. Select a traffic group to draft a rule. Check its address, port, action, position and expiration. A blank port covers all ports for that protocol. Verify that the intended rule wins in the preview. Existing explicit state rules can take precedence. Expiration uses an absolute deadline calculated when the response is edited.

Use **Save and preview** in Policies to compare with the active version. Testing lab shows the same review and lets an administrator approve specific suggested outcomes. Suggestions carry no expectation until approved. Removing a protection does not delete approved tests. Review **Responses** to reload a reviewed proposal, or load a previous version under **Versions** and preview it against current requirements.

The impact window compares the active and proposed verdicts at each recorded state. It cannot reconstruct missing continuations. The target is the originally selected remote address, direction, protocol and destination port. Other affected traffic has unknown intent. Counts refer to observations, not connections or people. The dashboard shows up to 100 affected examples. Use the separate ordered replay command for compatible complete captures.

## Operational boundaries

- Up to 128 protections, single-port TCP or UDP, state new. Exclusive access takes one source range. Active probes and automatic blocking are outside scope.
- The managed preview and activation paths include private registry requirements. Standalone offline policy commands only know about the assertions in their input. Packet evaluation stays unchanged.
- The registry is the latest full protection revision in the verified audit log. The guard saves the digest and revision at checkpoint time. Management schema 2 adds a review table. Existing schema 1 databases migrate on connection. Use the offline backup tool before upgrades. Both schema versions are supported by the updated offline storage validator.
- The review retains the protection definitions and a bounded impact summary. Raw traffic can expire independently. Review summaries can still contain addresses. Restrict access to the management directory and backups. Display masking is cosmetic.
- The selected history window is at most 24 hours, newest 4,096 rows or 8 MiB. Investigation lists the 100 largest traffic groups. Missing evidence and truncation limit conclusions. An absent alert record prevents creating a linked review.
- Policy and protection revisions, approvals, analysis limits and active guard generation are checked again during activation. The sample remains the evidence seen at review time. Intervening traffic does not silently replace it.
- Failed requirements require authenticated justification and provisional deployment. Regressions and incomplete mandatory checks cannot be overridden. Upcoming expiry projects the next expiration only. Subsequent deadlines are reassessed on refresh. Emergency timeout recovery uses the confirmed snapshot independently of SQLite.
- Live Intelligence uses statistical packet rates and counts denied observations. A legitimate burst can trigger an alert. Isolation Forest is confined to offline comparison.

## Reproduce verification

Build the dashboard before compiling Rust because the admin server embeds its HTML. Run as an unprivileged Linux user with Playwright Chromium available. Use an unused output path for every run. Adjust B for a configured Cargo target directory.

```sh
(cd dashboard && npm ci && npm run build)
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked --workspace
cargo build --release --locked
B="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')/release/bastion"
mkdir -p .bastion
E="$(mktemp -d .bastion/services-XXXXXX)"
python3 examples/m4/demo.py "$B"
python3 examples/m4/demo.py "$B" --browser
python3 examples/m4/demo.py "$B" --protected "$E/cli"
python3 examples/m4/demo.py "$B" --protected "$E/browser" --browser
bash packaging/build.sh "$B" "$E/dist"
python3 packaging/lifecycle.py "$E/dist"
```

Run the following sequentially only in a disposable Linux lab supporting NFQUEUE and network namespaces. The harness owns the fixed bst-m1 namespaces. Do not attach it to real host traffic.

```sh
sudo python3 lab/managed.py "$B" "$(id -un)" "$E/live"
sudo python3 lab/managed.py "$B" "$(id -un)"
sudo python3 lab/throughput.py "$B" > "$E/network.json"
python3 evaluation/run.py "$B" "$E/evaluation" --network "$E/network.json"
```

## Acceptance matrix

Test references below identify executable checks. Core refers to `crates/core/src/protection.rs`. CLI refers to `examples/m4/protected.py` via the demo harness. Browser refers to `dashboard/protected.mjs`. Live refers to `lab/response.py` via the managed lab. Recovery refers to the original demo and managed lab. A row marked inspection includes behavior verified by following the indicated code path, without a separate automated assertion for every UI state.

| Criteria | Expected behavior | Verification |
|---|---|---|
| AC-1.1–1.2 | Named allow and block definitions with form editing and deletion | CLI edit and deletion, Browser create and delete, form inspection |
| AC-1.3–1.4 | Direction, TCP/UDP, port, subnet, host and input validation | Core outbound DNS and subnet tests, CLI invalid inputs |
| AC-1.5–1.7 | Persistence, unchanged enforcement and violations on existing policies | CLI restart, version equality and new requirement during pending deployment |
| AC-1.8 | Confirm and audit weakening and removal | CLI unconfirmed deletion refused, registry revision checks, form inspection |
| AC-2.1–2.3 | Reject equivalent definitions, accept compatible overlap and warn | Core intersection and CLI Faculty HTTPS |
| AC-2.4–2.7 | Reject opposing intersections, identify witness, allow disjoint and self-edit | Core intersection, CLI conflicting edit paths and saved edit |
| AC-2.8 | Exclusive host and subnet complement | Core complement and outbound tests, CLI exposure, Live database probes |
| AC-3.1–3.3 | Evaluate every protection and explain failed decisions | CLI service list, incomplete grid, database rule witness |
| AC-3.4–3.6 | Examples, transitions and dormant traffic | CLI dormant exposure and repair, Browser broad then narrow |
| AC-3.7 | No passing result on incomplete analysis | CLI complex grid |
| AC-3.8–3.9 | Restore with current registry and reassess expiry | CLI old base, saved snapshot, expiry and refreshed conflict |
| AC-4.1–4.2 | Alert drill-down with time, port, protocol and verdict | Browser investigation, CLI group counts, Live statistical alert |
| AC-4.3–4.5 | Editable draft with no enforcement until approval | Browser draft, port revision, activation and rollback, RuleDraft inspection |
| AC-4.6–4.7 | Missing evidence and origin trace | CLI pruning and preserved response origin |
| AC-5.1–5.3 | Select intervals, measure both directions and target overlap | CLI impact CSV and reverse preview, Browser incident window |
| AC-5.4–5.5 | Disclose incomplete data and rerun approvals | CLI scale CSV and failed regression |
| AC-5.6–5.8 | Explicit suggestions, empty tests and mandatory gate | CLI suggestion approval, Browser empty-suite screenshot, Recovery approval |
| AC-6.1–6.3 | Require authentication and justification, force provisional activation | CLI invalid password, broad override with immediate requested, Live broad experiment |
| AC-6.4–6.5 | Incomplete and stale approvals fail | CLI complex grid and changed revision |
| AC-6.6–6.8 | Timeout and manual recovery, including unavailable storage and changed requirements | CLI pending requirement, Browser rollback, Live restoration, Recovery offline timeout |
| AC-6.9 | Confirmed override remains in conflict | CLI authenticated override and repair |
| AC-7.1–7.2 | Record protection changes and affected IDs | CLI revision, override reason and response conflicts, guard checkpoint checks |
| AC-7.3–7.4 | Follow reviews to outcomes and reload versions | CLI response history, Browser load reviewed draft, Versions workflow inspection |
| AC-7.5–7.6 | Preserve historical requirements and recheck restored proposals | CLI post-pruning revision, old policy preview and current definitions |

## Evidence from the implementation run

Local outputs are under `.bastion/protected-v1/`, excluded from Git. The report and original review artifacts were left unchanged.

| Path | Use |
|---|---|
| `baseline.log`, `base-demo.log`, `base-ui.log` | Pre-change Rust, management, browser and build checks |
| `verified/results.log`, `ui-clean.log`, `final.log` | Rust suite, Clippy, local dashboard build and embedded release verification |
| `management-final.log`, `smoke-final.log`, `package.log` | Original management, browser and private Debian package lifecycle |
| `final-cli.log`, `final-cli/impact.csv`, `final-cli/scale.csv` | Synthetic recorded-state oracle, override, bounds and timing samples |
| `ci-browser/`, `ci-browser.log` | Playwright screenshots and synthetic fixture results |
| `paired/connections.csv`, `paired/alerts.csv`, `paired/deployment.json`, `paired/impact.csv` | Primary live run. Both previews use the same recorded interval. Includes independent client outcomes, labelled bursts, reviews and timeout recovery |
| `paired.log`, `offline-recovery.log` | Isolated experiment and recovery without SQLite |
| `network-historical.csv`, `engine-historical.csv` | Prior and current raw rows matched by workload and trial. The prior files are from `.bastion/review/report/`. Host load and run dates differ. |
| `network.json`, `evaluation/*.csv` | Separate existing throughput and evaluation suite, run before final UI and guard refinements. Analysis covers 11 faults and two clean controls. |

Do not pool the synthetic fixture with live probes. The live listeners return a small acknowledgement on service ports, without implementing SSH, TLS or PostgreSQL. The two client namespaces model trusted and external addresses. Detection timing includes polling. Recovery timing runs from activation request to first successful external web probe. The scale CSV has one end-to-end measurement per configuration, including CLI startup. The original engine and network suites do not establish a controlled before-and-after performance difference or an iptables comparison.
