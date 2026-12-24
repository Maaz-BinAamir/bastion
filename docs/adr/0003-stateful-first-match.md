# Use stateful filtering with ordered rules

The first matching rule determines the verdict when evaluating rules. Because connection history can affect decisions, replay must preserve event order and relevant connection state. Record header fields and connection metadata without packet payloads.
