# Scope initial enforcement to IPv4 TCP, UDP and ICMP

Default to dropping inbound traffic and allowing outbound traffic when no rule or connection state decides the verdict. Both defaults are configurable. IPv6 is outside initial coverage.

Support configurable fail-open and fail-closed behavior, using fail-open in the isolated development lab. Verify listener loss, stalls and queue saturation separately before claiming coverage for each failure mode.
