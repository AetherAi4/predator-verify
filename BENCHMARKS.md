# Reproducible benchmarks

Run `node scripts/benchmarks.mjs` from the repository root using Node 22+. It generates real Ed25519-signed synthetic histories in memory, checks them with the production coverage verifier, repeats verification nine times, compares deterministic report digests, and refuses two invalid histories per workload. It writes JSON with CPU, Node, OS, observation counts, input sizes, median, p95, throughput and maximum sampled process RSS. Setup/signing and report fingerprint comparison are outside the timed call. RSS is sampled between invocations, not OS peak RSS. For controlled memory and cross-platform measurements, repeat on otherwise idle hosts and retain raw results.

The v1 format has explicit limits (8 MiB, 64 sweeps, 256 rows each). Test 1, 1,000, 10,000 and up to 16,384 observations subject to byte bounds. 100,000-observation workloads need a separately versioned format and performance budget; do not quietly lift the existing quota.

```sh
node scripts/qualify.mjs
node scripts/benchmarks.mjs > benchmark.json
node --test tests/conformance.test.mjs
```

The qualification runner executes the Node tests and inherited receipt fixture self-test. Python conformance, browser interaction and field qualification are only established where their actual test environments ran. A skipped test is not a pass. Benchmark results are synthetic workload observations; no guarantee of production latency, field custody, compliance or detection capability. Store results alongside the exact commit, runtime and platform.

No network instrumentation or OS-level isolation certification is implied by the benchmark. Record site network isolation separately.
