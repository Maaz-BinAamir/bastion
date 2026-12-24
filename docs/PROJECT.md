# Bastion

*Understand every decision. Predict every change.*

**Academic title**  
Bastion — An Explainable, Self-Testing Stateful Firewall with Predictive Policy Analysis and Behavioral Anomaly Detection

Bastion is a Linux host firewall written in Rust. It explains traffic decisions and evaluates policy changes using rule inspection, historical replay and generated regression tests. These methods can miss cases outside the available evidence.

Keep development private through academic submission. Plan a public portfolio release under the repository name `bastion` after checking naming conflicts, university requirements and dependency licenses. Choose a license before publication.

## Specification map

M1, [M2](M2.md), [M3](M3.md) [M4](M4.md) [M5](M5.md) and [M6](M6.md) are implemented and tested in Ubuntu on WSL 2. See the [quick start](../README.md) and [M1 handoff](M1.md). The [requirements](REQUIREMENTS.md) and [six milestones](roadmap.md) describe the full target. Each milestone ends with a demonstration and [acceptance tests](TESTING.md).

| Question | Authoritative document |
| --- | --- |
| How does a packet get a verdict? | [Policy specification](policy-design.md) and [architecture](ARCHITECTURE.md) |
| How are changes reviewed and applied? | [Operator experience](product-design.md) and [management API](API.md) |
| What survives failure or restart? | [Storage and recovery](DATABASE.md) |
| Who can change protection? | [Threat model](security.md) |
| How is Bastion installed or removed? | [Deployment](deployment.md) |
| What counts as evidence? | [Engineering standards](engineering.md) and [evaluation protocol](evaluation.md) |
| What do the terms mean? | [Glossary](../CONTEXT.md) |

The numbered [decision records](adr/) explain trade-offs. See [M4](M4.md) for the implemented command API, storage and recovery limits. M3 persists offline test reviews and results in SQLite. The M1 policy example is executable.
