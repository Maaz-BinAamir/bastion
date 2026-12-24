# Bastion implementation milestones

Each milestone ends with a working demonstration and automated tests for the behavior introduced. Build the isolated lab alongside M1 and collect measurements throughout development so M6 can reproduce earlier results.

| Milestone | Deliverable | Demonstration |
| --- | --- | --- |
| M1 | Stateful Linux firewall, CLI and isolated lab | Allow a connection and its reply, drop an unrelated inbound connection and show the winning decision. |
| M2 | Policy inspection, validation and explanations | Identify a shadowed rule, explain a verdict and prevent an invalid policy from replacing the active one. |
| M3 | Historical replay, shadow evaluation, regression tests and coverage | Find a changed verdict absent from the recorded history, approve a generated test and catch a later regression. |
| M4 | Embedded dashboard and administration | Preview a policy edit, activate it provisionally, demonstrate rollback and inspect the audit record through both interfaces. |
| M5 | Application rules, profiles and anomaly detection | Distinguish known and unknown identities and compare statistical alerts with Isolation Forest on held-out observations. |
| [M6](M6.md) | Benchmarks, reporting and hardening | Repeat the [evaluation](evaluation.md), export results and demonstrate recovery under resource pressure. |

Application attribution moves from the original second milestone to M5. Security controls belong with the features they protect. M6 checks the integrated system.
