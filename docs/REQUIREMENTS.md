# Bastion requirements

Protect one Linux host. Develop and test inside Ubuntu on WSL 2 using isolated network namespaces. Native Windows enforcement and IPv6 coverage are outside the initial release. Show these limits wherever protection status is displayed.

| ID | Required outcome | First milestone |
| --- | --- | --- |
| R1 | Apply ordered, stateful IPv4 TCP, UDP and ICMP rules with consistent verdicts and bounded resource use. Provide CLI and isolated lab controls. | M1 |
| R2 | Inspect policies for shadowing, redundancy, partial overlap, opposing actions, excessive access, regressions and unused rules. Explain findings, preview proposed fixes and label missing evidence. | M2 |
| R3 | Explain decisions in plain language, trace evaluation, show a counterfactual and compare versions where history permits. | M2 |
| R4 | Replay recorded evidence, compare a shadow policy and generate deduplicated test suggestions from history, changes, assertions and boundary values. Preserve provenance and require approval for suggestions. | M3 |
| R5 | Report rule, boundary, assertion and change coverage by policy version. Distinguish observed matches from tests. | M3 |
| R6 | Provide an embedded SvelteKit dashboard and equivalent administrative CLI. Authenticate, authorize and audit changes. Support provisional activation and recovery. | M4 |
| R7 | Add application rules and explainable alerts, comparing statistical detection with Isolation Forest. Keep detection advisory. | M5 |
| R8 | Deliver reproducible experiments, redacted reports, Linux packages, upgrade and removal tests. | M6 |

Apply the [security requirements](security.md) as each operation becomes available. Never expose an interim unauthenticated management interface. CLI operations and the dashboard must report the same policy version, verdict reasons and errors.

The primary research comparison is how much replay and generated tests add to static analysis. Record misses and inconclusive outcomes. Passing a finite suite does not guarantee a policy is correct for unseen traffic.
