# Changelog

## Unreleased — public Verify development swarm

- Native Windows coverage/receipt and Node/Python CLI conformance extended; 12 positive canonical cases and 33 refused cases.
- Independent Rust source reader using a selected trusted OpenSSL executable: 4 positive parity cases, 13 refused cases, 2 unit tests.
- Offline reviewer pagination, review priority, clear/restart and accessibility improvements; native emitted WebCrypto tests; real-browser gate pending.
- Reproduce unsigned normalized external reports directly from raw source; compare with optional independently retained digest commitments, bounded parsing and SDK output.
- Bounded anchored policy-version advancement, revocation continuity and separately pinned witness receipts; signed assertions do not establish physical custody.
- Deterministic release archive generation and inspection, synthetic signature and negative archive tests, native offline npm installation. Registry release not published.
- Local strict qualification records, replay preparation kit and measured Windows synthetic benchmarks. See [actual results](docs/qualification/roadmap-native-2026-12-18.md).

## 0.2.0 — initial public coverage integration

- Explain, Compare, Remember and Verify on signed v1 history, site pins and a caller-supplied public key.
- Existing public Node receipt verifier retained byte-identically.
- Local CLI, JS SDK and static HTML report, plus synthetic demo.
- Original local baseline: five coverage test groups, 56 inherited receipt fixtures and two synthetic producer-to-reader integration tests. See `packages/coverage/QUALIFICATION.md`.
