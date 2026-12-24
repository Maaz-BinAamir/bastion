# Milestone acceptance criteria

See the [M1 results](M1.md), [M2 results](M2.md), [M3 results](M3.md) [M4 results](M4.md) [M5 results](M5.md) and [M6 results](M6.md). Retain the input, policy version, expected behavior and actual result for each case. Use isolated namespaces for live traffic and disposable installations for lifecycle tests.

| Stage | Acceptance evidence |
| --- | --- |
| M1 · R1 | Verify monitor mode leaves traffic unchanged. In enforcement, admit a permitted request and reply, drop unrelated inbound traffic, and show an explicit state rule taking precedence. Exercise TCP, UDP and ICMP, malformed inputs, expiration and table exhaustion. Check that lab teardown preserves host networking. |
| M2 · R2–R3 | Compare labeled fixtures for all seven finding classes. Include a reachable but unused rule. Reject invalid JSON fields even with an override. Compare explanations with actual winning decisions. |
| M3 · R4–R5 | Introduce a changed range absent from history. Confirm a generated boundary example finds it. Approve a suggestion, rerun it and inspect all four coverage denominators. Verify an incomplete replay is inconclusive and shadow state cannot affect live state. |
| M4 · R6 | Compare CLI and dashboard results. Reject unauthorized actions and stale previews. Test all six provisional risk triggers, confirmation before timeout, timeout without confirmation, daemon restart and storage failure during a pending change. Verify rollback preserves settings and cannot revive expired access. |
| M5 · R7 | Test known, changed and unavailable application identities. Verify missing identity cannot satisfy a named allow rule. Compare detectors on held-out observations and confirm alerts never change enforcement. |
| M6 · R8 | Repeat the four analysis comparisons and throughput baselines. Validate JSON, CSV and HTML reports. Exercise install, backup, failed migration, restore, uninstall and explicit purge on disposable data. |

## Cross-cutting checks

- Run unit, property, differential, integration, network and end-to-end tests as features arrive. Follow [CI separation](evaluation.md) for privileged tests.
- Compare indexed and linear verdicts, rule IDs and effects. Record all mismatches. Keep [performance goals](engineering.md) separate from correctness results.
- Simulate listener loss, stalls and queue saturation independently. Test storage loss separately from daemon loss. Verify audit write failure blocks sensitive changes, deadline recovery proceeds and any gaps are visible.
- Verify disabled update checks, local-only analysis, redacted exports and absence of payloads. Detect altered checkpointed records and report limits for uncheckpointed history.
