# Activate immutable policy snapshots atomically

Prepare and review the candidate while the active policy continues serving traffic. Atomically publish a complete snapshot after validation, conflict analysis, regression testing, compilation and approval. Each packet uses one snapshot throughout its decision.

Apply the activation choice to existing connections. By default, a cached verdict from an earlier version must be re-evaluated before reuse. Explicit preservation may retain an existing connection's earlier verdict. Record which version supplied the verdict.

Build a linear first-match evaluator as the reference. Introduce indexing only after correctness tests and benchmarks exist. Compare the winning rule as well as the verdict so explanations remain consistent.
