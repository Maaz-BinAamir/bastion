# Persistence and recovery

Use SQLite with batched telemetry writes. The following logical records define required information. Table names and indexes are provisional.

| Records | Required information |
| --- | --- |
| Policy versions | Immutable document, schema version, parent revision, author and creation time |
| Activations | Operation ID, old and new versions, actor, risk reasons, connection handling, deadline, confirmation and outcome |
| Traffic | Ordered observations, connection ID, selected headers, state transitions, effective policy version, verdict, reason and replay gaps |
| Tests | Input and state, expected result, evidence sources, approval status and results per version |
| Profiles and alerts | Scope, training window, detector version, baseline, measured deviations and score |
| Audit | Sequence, actor, operation ID, justification where required, outcome, time and integrity linkage |
| Migration history | Schema kind, previous and target versions, backup reference and outcome |

Index traffic by time and connection, tests by policy version and audit by sequence. Prune traffic at seven days or 500 MB by default, whichever comes first. Keep approved tests and audit records independent of traffic pruning. Store no packet payloads.

## Recovery invariants

- Keep a durable, independently readable last confirmed snapshot. A provisional switch cannot overwrite it. Acknowledge confirmation only after the confirmed state is durable.
- With storage offline, continue enforcing from memory, expose degraded status and reject changes requiring persistence. A pending timer still restores the last confirmed policy. Record any audit gap on recovery.
- On enforcement restart, discard unconfirmed activation, restore the confirmed snapshot and recheck expirations. A management-only restart reconnects to the daemon and reads its actual state.
- Reconcile incomplete operations against daemon state before allowing further changes. Do not infer success from an audit intent alone. If no valid recovery snapshot exists, surface an explicit failure and honor the configured failure behavior.
- Keep [audit checkpoints](security.md) outside the database writer's control. A restored database cannot silently replace its independent checkpoint.
