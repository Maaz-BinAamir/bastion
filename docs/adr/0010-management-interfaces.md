# Embed the dashboard and support full CLI administration

Build the dashboard as static assets embedded in the Rust executable so deployment requires no separate frontend server. The CLI must support every administrative operation, including on headless hosts, with optional JSON output. Both interfaces must share policy validation and activation behavior.
