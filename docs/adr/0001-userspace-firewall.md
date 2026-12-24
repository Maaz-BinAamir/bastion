# Evaluate traffic in a portable Rust userspace engine

Linux will provide the first packet interception adapter. Keeping verdicts in a portable Rust engine lets live filtering, replay, and tests share decision logic at the cost of passing traffic through userspace. The CLI and local web dashboard will use the same policy semantics.
