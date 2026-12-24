# Introduce application rules after host filtering

The initial firewall can operate without process attribution. Deliver policy analysis and testing first so the main research questions can be evaluated independently of process attribution. In [M5](../roadmap.md), use executable path, file hash and process metadata for application rules and profiles.

Represent unreliable or missing attribution as `unknown`. A rule requiring a named application cannot authorize unknown traffic. When permission depends on identity, use the configured unknown-identity fallback, defaulting to drop. Do not fall through to a permissive outbound default in that case. Rules independent of identity remain usable.
