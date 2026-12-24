# Bastion evaluation protocol

The [M5 trial](M5.md) records the first controlled detection comparison. The [M6 results](M6.md) cover the four analysis methods, namespace measurements and remaining exclusions.

## Primary questions

1. How effectively does policy analysis detect misconfigurations?
2. How many additional regressions does combining replay and generated tests detect?

Pair handcrafted scenarios with deterministic datasets of 10, 100, 1,000 and 10,000 rules. Include correct policies and intentional behavior changes alongside shadowing, redundancy, opposing actions, excessive permissions, ordering errors, broken assertions, expiration and range boundaries. Label expected verdicts and faults independently of the analyzer. Record seeds, timestamps, scenario IDs and the expected policy behavior before running trials.

Run four configurations on the same policy pairs and histories. Evaluate static analysis alone, historical replay alone, generated tests alone and all three combined. Keep the expected answers out of example generation. Classify a change as a regression only when it violates an independently specified expectation.

Count distinct faults detected, missed faults, false positives, regression detection rate, analysis time and coverage. Report inconclusive cases separately. For each policy pair, show what the combined method found that each individual method missed. Keep coverage denominators explicit and mark inapplicable metrics as such.

## Supporting questions

3. How accurately do statistical baselines and Isolation Forest flag anomalous activity? Use controlled lab observations and compatible labeled public data. Keep results separate by dataset. Split training, tuning and evaluation chronologically and fit preprocessing on training data only. Report precision, recall, F1, false-positive rate, detection latency, memory and inference time.
4. What overhead does enforcement add? Compare an isolated lab without filtering, equivalent nftables rules, linear Bastion and indexed Bastion. Measure logging, shadow evaluation and intelligence separately against the same engine baseline. Document policy differences and follow the [benchmark targets and recording requirements](engineering.md#provisional-benchmark-targets).

## Lab and reports

Provide CLI operations to create, start, test, report on and destroy a lab of isolated network namespaces. Include trusted and external test clients and a protected host with test services. Scope changes to lab resources. Confirm teardown leaves the host network unchanged.

Generate JSON summaries, environment and coverage data, CSV measurements and a redacted visual HTML report. Include scenario versions, seeds, software versions, trial counts, failures and exclusions so another run can reproduce the comparison.

## Required test layers

Use unit, property-based, differential, integration, isolated network and end-to-end tests. Add them incrementally. Cover expiration, invalid activation, shadow and monitor isolation, atomic replacement, failed audit writes, incomplete replay, unauthorized edits and rollback after rule expiration.

Run formatting, Clippy, compilation, unit and property tests, integration tests, frontend checks and tests, dependency auditing and documentation checks in GitHub Actions. Keep privileged network tests in a separate isolated environment.
