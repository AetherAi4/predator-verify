# Predator Verify — locked development goal

Owner-approved 17 December 2026 ET. Standalone public repository only. Establish Predator Verify as an independently useful, open-source security evidence verification and assessment review toolkit maintained by Aether AI LLC. A first-time visitor should understand and try a genuine verification within 60 seconds. Preserve the current public coverage contract, existing receipt commands and MIT license. No private Predator collection, model, decision, execution, policy or raw customer data belongs here.

## Build lanes

| Lane | Deliverable | Acceptance |
|---|---|---|
| PV-01 | Professional README, identity, genuine demonstrations, discoverability, launch material | Real demo and measured claims only; clear setup, trust model, examples, docs and contribution paths; metadata/topics align with delivered scope |
| PV-02 | Installation, CLI simplification, reproducible packaging and release verification | One-command synthetic demo; source installation; compatible existing CLI; explicit trust inputs; package and checksum verification, optional authorized signing |
| PV-03 | Interactive offline application | Local file import, real signature and pin verification, bounded parsing, search and assessment views, report export, no network; cross-run report equality; wrong key/tamper refused |
| PV-04 | Universal evidence adapters | SARIF, CycloneDX, SPDX, Trivy, Grype, Semgrep, GitHub code scanning, OpenSSF Scorecard, in-toto and Sigstore where supported; document exact schemas and capabilities, unsigned imports clearly identified |
| PV-05 | Evidence intelligence | Freshness, coverage regression, lineage and disagreement, explain why disappearing findings may be lost visibility; no false remediation or unearned trust |
| PV-06 | Portable passport and developer SDK | Bounded .pverify format, versioned manifest and digests, standalone verification with recipient-held pins and keys; JS/TS and Python parity; later Go/Rust/WASM |
| PV-07 | Enterprise and disconnected trust | Organization/key policy, expiry/revocation, rollback and historical replay, reviewer attestations, customer-held trust, mapping to control frameworks where accurately supported; hardware and PQ coverage future until qualified |
| PV-08 | Benchmarks, repository community and release engineering | Repeatable local tests, latency/throughput/memory and negative cases with actual runtime and sample limits, contribution and security guides, changelog, documented release and field gates |

## Non-negotiable boundaries

- Signature integrity under caller-supplied key and pinned history establishes producer assertion integrity. It does not independently establish real-world security, original scanner evidence, remediation, compliance, customer custody or permission.
- Imported third-party observations must remain visibly unverified unless the applicable independent verification succeeds. Unsupported format, missing baseline, expired or revoked keys and missing coverage must fail closed or be clearly unknown. Never imply a material finding disappeared through remediation just because it was omitted.
- All demonstration data is synthetic. Do not publish private keys, proprietary source, customer records, production credentials or internal histories. No autonomous assessment or execution, telemetry, managed trust enrollment or external transfers.
- Existing public v1 coverage JSON and canonical report digest remain stable. Extensions use versioned formats, bounded reads and explicit migration. No fabricated CI, signature, benchmark, download, star, witness or adoption claim.

## Acceptance gate

Code landing requires reviewed public paths, actual local/hosted evidence when available, exact source and tests, cross-implementation negative cases, and post-merge blob verification. If managed local execution or hosted Actions prevents independent test execution, record the precise boundary; do not imply tests passed. A source merge conveys no production clearance. Preserve earlier frozen field qualification: five actual first-time participants (four correctly answer observation/gap/request within 30 seconds; zero infer repair from absence); two disconnected machines, distinct operators, independent trust custody and witness, matching canonical reports. An engineering demo or two processes cannot close field gates. User-authorized independent field work needs actual participants and machines. 
   
## Road to stable release

Engineering milestones v0.3 through v0.9 serve adoption, interoperability, offline interfaces and trust. v1.0 requires stable format compatibility, reproducible cross-platform qualification and independent field evidence. Package name/registry availability, signed release key ownership and publishing credentials must be confirmed before any public registry release. No fake Trending or star manipulation; track genuine visitors, clones, contributors, integrations and repeat usage. See ROADMAP.md for the sequence and BENCHMARKS.md for exact reproduction.
