# Host firewall

The firewall controls traffic to and from one host. It helps the operator understand decisions and check proposed changes.

## Language

**Protected host**:
The system whose incoming or outgoing traffic the firewall controls.

**Active policy**:
The rules currently in force on the protected host.

**Candidate policy**:
A proposed set of rules under evaluation before activation.

**Verdict**:
The final decision for traffic under a policy. Allow passes traffic, drop discards it silently and reject requests an explicit refusal.

**Rule effect**:
An observation or notification, such as a log entry or alert, accompanying a verdict.

**Rule group**:
A named, flat collection of values of one kind that rules can reference, such as addresses or ports.

**Established response**:
Return traffic consistent with a tracked, previously permitted exchange.

**Rule expiration**:
The instant from which a temporary rule no longer matches traffic.

**Decision explanation**:
An account of how traffic characteristics, connection state, and the applicable rules or default determined a verdict.

**Policy replay**:
Evaluation of recorded traffic examples under another policy to identify changes in verdict.

**Policy regression test**:
A traffic example paired with an expected verdict that future policies should preserve.

**Policy difference**:
A set of traffic examples for which the active and candidate policies return different verdicts. A difference can be intentional.

**Generated example**:
A traffic example derived from policy conditions to illustrate a difference, even when no matching traffic has been recorded.

**Behavioral anomaly**:
An observed departure from a statistical baseline for network activity. An anomaly alone does not establish malicious intent.

**Security assertion**:
A requirement that specifies the expected verdict for a class of traffic.

**Suggested regression test**:
A traffic example and proposed verdict awaiting operator approval. A suggestion alone cannot prevent policy activation.

**Policy override**:
An explicit, audited decision to activate a candidate despite a failed security assertion.

**Connection state**:
The tracked history of a connection relevant to deciding how to handle its next packet.

**Directional default**:
The verdict for inbound or outbound traffic when no rule or connection-state decision applies.

**Policy version**:
A saved revision of the rules and defaults that can be compared with other revisions or restored.

**Policy activation**:
The point at which a policy takes effect, including the operator's choice of how to handle existing connections.

**Audit history**:
The record of administrative actions, kept separately from traffic history.

**Shadowed rule**:
A rule whose matching traffic is entirely handled by earlier rules.

**Unused rule**:
A rule with no observed matches during a stated period. It may still be reachable.

**Policy coverage**:
The share of defined rules, boundaries, assertions or identified changes exercised by tests for a particular policy version.

**Behavioral baseline**:
A reference for typical activity on a host, at a remote endpoint or within an identified application.

**Counterfactual explanation**:
A description of a change in traffic or policy conditions that would produce a different verdict.

**Application identity**:
The executable path, file hash and process metadata associated with a connection. Identity is unknown when attribution is unavailable or unreliable.

**Enforcement**:
The active policy determines which traffic passes.

**Monitoring**:
Observation of live traffic with hypothetical verdicts and no blocking by Bastion.

**Learning**:
Collection of trusted observations for a behavioral baseline.

**Simulation**:
Offline evaluation of recorded or generated traffic.

**Shadow evaluation**:
Evaluation of a candidate policy against live traffic while the active policy remains in control.

**Connection summary**:
A compact record of one connection, including its endpoints, timing and traffic counts.

**Replay gap**:
Missing evidence that prevents reconstruction of a historical decision or connection state.

**State rule**:
A rule that explicitly matches connection state and takes precedence over automatic response handling and general rules.

**Provisional activation**:
A policy change that takes effect immediately and rolls back unless the administrator confirms it before the deadline.

**Audit checkpoint**:
An independently protected reference to the verified audit history through a specific record.

**Last confirmed policy**:
The most recent policy accepted for continued enforcement. It remains the recovery target until a replacement is confirmed.

**Degraded mode**:
An operating condition in which enforcement continues while storage or other supporting functions are unavailable.
