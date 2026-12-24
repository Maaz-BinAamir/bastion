# Runtime architecture

One Rust distribution provides separate process roles. Keep the core evaluator portable and free of Linux, database and HTTP dependencies.

```text
Local CLI ─────────┐
                   ├─ Management service ── SQLite and background workers
Embedded dashboard ┘         │
                         Unix socket
                             │
Linux NFQUEUE ────── Enforcement daemon ────── Kernel verdict
```

## Enforcement

The Linux adapter owns only Bastion's queue integration. Check kernel capabilities before enabling enforcement. Restrict privileges after setup. A dedicated packet thread validates headers, looks up state, applies [verdict precedence](policy-design.md#verdict-precedence) against one immutable snapshot and returns the decision. Record the effective policy version and reason, including automatic replies and defaults.

Track only admitted exchanges. Serialize updates affecting the same connection. Maintain independent hypothetical state for shadow and offline evaluation. A dropped live packet cannot create a real reply. Mark the missing continuation as unknown when replay depends on it.

Start with a linear reference evaluator. An indexed evaluator must preserve category, first matching rule, effects and verdict. Run differential tests before selecting it for enforcement.

## Management

Use an unprivileged Tokio process for the local API, static dashboard and CLI operations. Restrict the daemon socket to authorized service identities. Validate requested operations at the daemon boundary. Move JSON parsing for drafts, report generation, anomaly training, database writes and expensive comparisons off packet threads.

Use bounded event delivery. Count and expose missing or aggregated observations. Privileged commands require explicit replies and version checks. Losing an event must never be interpreted as successful activation.

## Change lifecycle

1. Validate the draft, analyze differences, run tests and show affected connections. Structural errors block activation. An assertion failure requires an audited override.
2. Prepare the snapshot and bind approval to the reviewed revision and active base version. Reject stale approvals.
3. Persist the required audit intent and recovery state before the atomic switch. Re-evaluate connections by default. Explicit preservation cannot extend an expired permission.
4. Report the effective version. For provisional changes, the daemon owns the deadline even if management disappears. Follow [recovery rules](DATABASE.md) on failure.
