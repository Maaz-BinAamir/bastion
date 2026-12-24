# Local management contract

The [M5 extensions](M5.md) add intelligence, train and compare. The [implemented M4 contract](M4.md#administrative-contract) uses one authenticated command endpoint. The following proposed routes use JSON under `/api/v1`. Bind to loopback by default. Use authenticated browser sessions with request-forgery protection. Authorize the CLI using its local OS identity. The CLI and dashboard call the same management operations. The privileged daemon accepts only bounded, typed commands over its restricted socket.

| Proposed operation | Behavior |
| --- | --- |
| `GET /status` | Mode, coverage limits, active and confirmed versions, pending deadline, storage health and lost event counts |
| `POST /policies/preview` | Validate a draft against a base version and return field errors, risk reasons, test results and evidence gaps without activating |
| `POST /activations` | Apply a reviewed revision with approval, base version, connection handling and optional provisional timeout |
| `POST /activations/{id}/confirm` | Confirm the currently pending change before its deadline |
| `POST /activations/{id}/rollback` | Restore the previous confirmed version and report the resulting state |
| `GET /events/{id}/explanation` | Report evidence, trace, effective version and available comparisons |
| `POST /simulations` | Evaluate recorded or generated inputs without changing live state |
| `GET /coverage` | Return counts, denominators and missing evidence for a version |
| `GET /audit` | Return authorized, paginated administrative history and integrity status |

Return a stable error code, readable explanation, optional JSON field path and operation ID. Distinguish invalid input, unauthorized access, stale versions, assertion failures and storage failures. A repeated request with the same operation ID must not activate twice. Never accept an actor identity supplied in a JSON field as authorization.

Follow the [administrative controls](security.md) for reauthentication and overrides. Report historical uncertainty explicitly. Keep exports redacted and avoid logging passwords or session secrets.
