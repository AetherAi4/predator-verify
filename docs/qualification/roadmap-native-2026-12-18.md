# Native roadmap qualification — 18 December 2026

Base revision: `79fa979811d8308594112adc3f7737f92300cd27`. Public source only. The original verification and v1 coverage cores were preserved. A 76-file pinned checkout was reconstructed and each Git blob validated before work. Six swarm workstreams were then integrated; native results below are from the integrated source or explicitly named targeted tests.

| Gate | Actual outcome |
|---|---|
| Local integrated Node suite | **73/73 pass, zero failures and zero skips** in final strict run with actual npm CLI; 41.869s TAP duration. Initial strict direct-Node run correctly rejected one skipped install test. |
| Separate native npm archive installation | 1/1 passed on the same integrated checkout using actual npm CLI and a fresh offline cache: installed CLI demo, exports, viewer path. |
| Original receipt fixtures | 56/56 passed; incumbent source digest matched. |
| Native Python / Node coverage | 12 positive signed review/replay cases agreed across actual CLIs and Node SDK, 33 refusals on both CLIs. 9/9 focused tests including incumbent tests. |
| External adapters / intelligence | 29/29 focused native tests, including pinned external comparison, raw-source projection replay, parsing, output bounds. |
| Trust policy / witness attestation | 10/10 focused native tests, anchored version chain, revocation continuity, distinct reviewer/witness attestation and CLI handoff. |
| Browser verifier and UI | Native Node WebCrypto execution with exact generated HTML and negative cases; UI model tests included in integrated suite. Edge smoke launched but exited before DevTools connection (zero completed checkpoints). Real rendered browser/network/accessibility qualification remains open. |
| Release archive | Integrated deterministic native packing, inspection, synthetic signing and malicious archive negative tests passed; native offline installation passed separately. No production signing or registry publishing. |
| Independent Rust v1 | Rust 1.95.0 compiled directly, 2/2 native unit tests; 4/4 positive signed reports byte-identical to Node; 13/13 invalid cases refused by both. OpenSSL 3.5.4 explicit local provider; scratch cleanup checked. No WASM/Cargo registry or cross-OS qualification claim. |
| Benchmarks | Native Windows baseline, 1 to 16,384 observations, 8/8 invalid histories refused; nine measured calls per workload. [Measured results](../../BENCHMARKS.md). |
| Replay kit | 1/1 native test: valid signed sample, unchanged trust and altered signature refusal; output directories distinct; all witness/field records remain pending. |

Native versions: Node 24.18.0, Python 3.13.5, Windows x64; no hosted Actions. A managed Windows helper intermittently failed process creation, but successful launches produced the native results above. The [initial strict record](native-node-record-2026-12-18.json) captures the actual skipped installation test; the separate install run succeeded (one test, 0 fail/skips, 14.107s total). A final complete strict run with actual npm CLI then passed every test; see [final strict record](native-node-strict-2026-12-18.json). Do not sum overlapping targeted and integrated counts as independent tests. The fixed public signed coverage fixture digest agreed across native Node/Python/Rust and browser verifier: `sha256:c09618ec39cdf8e63636e30ad68e39dbc73c89aa599e38044ee77b0f40677683`.

## Repeat locally

```sh
npm test
node scripts/qualify.mjs --record qualifying-run.json
node scripts/benchmarks.mjs
node scripts/replay-kit.mjs replay-rehearsal
node web/smoke-browser.mjs /absolute/path/to/chromium-or-edge
```

The local runner supports `--strict` to reject skipped or todo tests. Use a genuine npm environment for the installation test; record skips and failures. The record is generated locally and is not a signed claim or proof of independent witness. Read [Rust independent conformance](../portable-sdk.md) for rustc and OpenSSL commands.

## Still open

- Native Linux/macOS and additional runtime versions, real browser interaction and network observation; actual five-reader timed usability and witnessed two-machine disconnected replay.
- External signature verification where not implemented, complete Go/WASM ports, hardware/PQ coverage, owner-controlled signing and registry publication; no fake compliance or production certification.
- GitHub repository About/topics/social preview settings and genuine adoption metrics. Launch collateral is source-level; no actual repo settings or adoption numbers claimed.
- No hosted Actions or billing changes. No proprietary Predator systems, customer records, private keys or remote execution introduced.
