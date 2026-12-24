# Reject invalid policies before activation

Use typed, flat groups and distinguish terminal verdicts from logging and notification effects. Reject unknown fields, malformed values, unresolved references and incompatible conditions. Return the field path, reason and suggested correction through both editors and the CLI.

An audited override applies to failed security assertions only. It cannot make an invalid policy eligible for activation. See the [policy design](../policy-design.md).
