# Version policy changes and audit local administration

Keep the dashboard local and require administrator authentication for changes. Retain policy versions for comparison and rollback, with an audit trail. On activation, re-evaluate existing connections by default and let the operator choose to preserve them instead.

Keep audit records separate from traffic history so that pruning replay data cannot erase administrative history. Default to seven days or 500 MB of traffic history, whichever limit is reached first, with both limits configurable.
