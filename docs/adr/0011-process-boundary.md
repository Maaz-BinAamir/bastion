# Separate enforcement from management

Run the privileged Linux firewall daemon and unprivileged management service as separate processes communicating over Unix domain sockets. The dashboard and administrative CLI share the management interface. One executable can provide both process roles.

Dedicated packet threads evaluate rules and track connections synchronously. Tokio serves management requests. Background workers handle batched writes, anomaly detection and CPU-intensive analysis so a slow query cannot hold up a packet verdict.
