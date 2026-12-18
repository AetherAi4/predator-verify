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

## Measured Windows baseline — 18 December 2026

Source `79fa979811d8308594112adc3f7737f92300cd27`; Node 24.18.0, Windows x64, Intel Core i7-8700, nine timed calls per workload. The same report digest repeated within each workload; all eight negative cases were rejected. CPU model is included for reproducibility, not as a performance guarantee.

| Observations | Input bytes | Median ms | p95 ms | Obs/s | Sampled RSS MiB | Invalid refused |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 744 | 0.466 | 1.001 | 2,146 | 47.76 | 2/2 |
| 1,000 | 284,995 | 24.126 | 42.568 | 41,449 | 70.96 | 2/2 |
| 10,000 | 2,843,526 | 218.829 | 228.878 | 45,698 | 222.69 | 2/2 |
| 16,384 | 4,659,688 | 356.895 | 432.132 | 45,907 | 261.57 | 2/2 |

The v1 core and benchmark are unchanged in this hillclimb. These are timings from one native host and one synthetic input family; results do not establish cross-platform performance or field qualification. Ephemeral demo signing produces different report digests across runs; compare canonical report bytes for the same pinned input, not independently generated histories. See [raw baseline record](docs/qualification/benchmark-windows-2026-12-18.json).
