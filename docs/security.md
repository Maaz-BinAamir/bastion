# Bastion threat model

These are design requirements. See [M4](M4.md) for implemented controls, tests and remaining limitations.

## Scope

Protect the host against unauthorized inbound and outbound traffic within the supported IPv4 scope. Detect policy mistakes and regressions, handle malformed packets and restrict dashboard access and policy changes.

Mitigate resource exhaustion and audit manipulation. Detect abnormal application activity and alert the operator. Assume a trusted host kernel and root administrator. Encrypted payload inspection, upstream traffic saturation and recovery from kernel or root compromise are outside scope.

## Local administration

The [privilege boundary](adr/0016-administrative-security.md) separates the daemon from the management service. Run analysis and behavioral learning without elevated privileges. Restrict database access to authorized service identities.

| Operation | Required control |
| --- | --- |
| Inspect traffic, edit drafts or simulate | Authenticated dashboard session or authorized CLI identity |
| Activate a policy | Explicit confirmation before applying the change |
| Override failed assertions | Reauthentication and recorded justification |
| Disable enforcement or change authentication settings | Reauthentication |
| Delete audit history | Restricted administrative procedure |

Audit sensitive operations. Decline changes that require an audit record if it cannot be persisted. For [provisional activation](adr/0017-provisional-activation.md), confirmation after activation is separate from approval to apply the change.

## Audit integrity and privacy

Use established integrity mechanisms to link successive records. Verify continuity and integrity against independently protected checkpoints. Report the last verified record and any gaps. Changes after the latest checkpoint may escape detection if the entire uncheckpointed suffix disappears.

Keep behavioral analysis local and send no external telemetry. Support offline operation. Exclude packet payloads, restrict database permissions, make metadata retention configurable, offer dashboard IP masking and redact report exports. Masking displayed addresses does not remove the underlying stored values.
