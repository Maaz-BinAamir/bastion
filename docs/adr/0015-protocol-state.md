# Track protocol state within a bounded table

Use simplified TCP states, temporary UDP associations and ICMP request, reply and related-error handling. Legitimate established responses pass by default, subject to explicit state restrictions. Full TCP sequence and acknowledgment validation is outside initial scope.

Apply global limits and reclaim expired entries first. At capacity, preserve valid connections, drop traffic that requires an unavailable new entry and rate-limit capacity alerts. See [verdict precedence](../policy-design.md#verdict-precedence).
