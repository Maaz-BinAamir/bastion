# Bastion policy and connection design

## Policy model

Keep JSON rules ordered. The first matching rule decides within the applicable rule list. Defaults are configurable, initially inbound `drop` and outbound `allow`.

Match direction, interface, connection state, protocol, source and destination IPv4 addresses or CIDRs, TCP and UDP ports or ranges, and ICMP type and code. Support flat address, port and interface groups. Add application matching and application groups in M5. Exclude domain names and recurring schedules from the initial design.

Use `allow`, `drop` and `reject` as terminal verdicts. “Deny” describes blocked traffic in prose only. Logging and alerts are independent effects. Introduce rate limiting incrementally with a threshold and explicit behavior for excess traffic. Reject unsupported features until implemented.

After the initial engine, support one-time expiration with an absolute timestamp. Record expiration in audit history. Immediately re-evaluate affected connections against the remaining policy, even when activation preserved existing connections. An expired permission cannot authorize a later packet.

## Decision constraints

- In enforcement mode, drop and record malformed supported packets and invalid transitions. Count them separately from unsupported protocols and processing failures. Use an explicit fallback for unsupported IPv4 protocols. IPv6 is outside initial coverage.
- Use one policy snapshot per decision. After validation and connection lookup, apply the order below. Use the same order for live evaluation, explanations, replay and analysis.
- Represent unavailable application identity as unknown. Report inconclusive replay where missing evidence prevents a reliable decision.
- Monitor mode records hypothetical decisions. Shadow evaluation cannot change live enforcement.

## Verdict precedence

1. Evaluate rules with explicit connection-state conditions in their declared order. The first match decides.
2. Otherwise allow a valid response to an authorized tracked exchange.
3. Otherwise evaluate general rules in their declared order. The first match decides.
4. Otherwise apply the directional default.

Show both rule categories and the automatic response step in the dashboard. A general inbound drop permits a valid reply to an allowed outbound HTTPS request. An earlier state-specific drop for that reply prevents automatic acceptance. An unrelated inbound packet gains no permission from the exchange.

## Provisional global tracking settings

| Setting | Starting value |
| --- | ---: |
| Maximum tracked connections | 65,536 |
| TCP handshake timeout | 60 seconds |
| TCP established idle timeout | 30 minutes |
| TCP closing timeout | 30 seconds |
| UDP idle timeout | 60 seconds |
| ICMP association timeout | 30 seconds |

Validate these values in the lab. Reclaim expired entries first. If an otherwise allowed packet requires a new entry and none is available, drop it in enforcement mode. Preserve valid entries, count capacity failures and rate-limit repeated alerts.
