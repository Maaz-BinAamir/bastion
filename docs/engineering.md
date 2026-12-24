# Bastion engineering plan

See the [milestones](roadmap.md) and [evaluation protocol](evaluation.md). These plans describe intended work.

## Workspace

Start with a Rust 2024 Cargo workspace containing a portable domain core, a policy engine, Linux integration, management and a CLI. Keep process entry points distinct from library boundaries. Extract additional crates when independent responsibilities justify them.

See the decisions on [processes](adr/0011-process-boundary.md), [activation](adr/0012-policy-snapshots.md) and [storage](adr/0013-bounded-history.md).

## Correctness

- Use typed domain values, explicit errors, structured logs and bounded resources.
- Keep unsafe operations isolated and document their safety requirements. Avoid unchecked unwrap and expect calls in production packet processing.
- Automate formatting and Clippy checks. Use property tests for decision logic and fuzz packet and policy parsers.
- Run integration tests inside isolated network namespaces. Exercise policy changes during traffic, slow storage, queue saturation and missing replay evidence.
- Compare linear and indexed decisions on the same corpus before optimizing.

## Provisional benchmark targets

Compare these goals with the [M6 measurements](M6.md).

| Measure | Initial goal |
| --- | --- |
| End-to-end packet throughput | 50,000 packets/s |
| Rule evaluation at 100 rules | p95 below 10 µs |
| Firewall daemon memory | Below 150 MB |
| Idle CPU | Below 2% of one core |
| Policy replacement after preparation | Below 100 ms |
| Dashboard event delay | Below 1 s |
| Reference and indexed verdict agreement | 100% on the test corpus |

Record the host, WSL and kernel versions, build profile, traffic mix, rule count, connection count and logging configuration. Vary traffic rates and repeat trials. Report losses alongside throughput and separate rule evaluation time from end-to-end latency.
