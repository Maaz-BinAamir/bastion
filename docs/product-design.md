# Bastion operator experience

## Operation

Enforcement applies the active policy. Monitor mode records hypothetical verdicts without blocking. Operators can collect trusted learning data and evaluate a shadow policy while enforcement continues. Simulation runs offline and cannot affect live decisions.

## Local dashboard

Use a dark, minimal technical interface with readable tables and restrained color. Give verdicts and warnings explicit text labels.

| Area | Operator tasks |
| --- | --- |
| Overview | Check protection status, live traffic, alerts and policy health. |
| Traffic | Inspect live and past connections, application activity and decision explanations. |
| Policies | Edit rules, analyze changes, compare versions and review history. |
| Testing Lab | Simulate traffic, replay history, run regression tests, inspect coverage and compare shadow verdicts. |
| Intelligence | Review anomalies, behavioral profiles and model performance. |
| Audit Logs | Inspect administrative actions and overrides. |
| Settings | Configure protection, retention and local administration. |

The visual editor and JSON editor share one draft. Validate it and show conflicts and affected traffic before saving. Saving a draft and activating a policy are distinct actions.

## CLI

Expose every administrative operation through the CLI, including preview and review actions. Provide optional JSON output for automation.
