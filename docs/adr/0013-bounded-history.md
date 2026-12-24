# Bound traffic history and keep enforcement independent of storage

Start with SQLite, batched writes, indexes and separate retention for traffic and audit records. Store connection summaries, significant state transitions, verdict changes and selected header metadata in event order. Exclude payloads. Report replay gaps when the evidence is insufficient.

Use bounded queues. Under load, aggregate routine events, prioritize important events and report telemetry loss without delaying enforcement. Reject administrative changes requiring an audit record if that record cannot be persisted.

On database loss, retain the in-memory enforcement snapshot and enter degraded mode. Display health and loss counters. Reject administrative changes requiring persistence. The daemon must still honor expiration and provisional rollback deadlines.
