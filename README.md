# Predator Verify

<img src="docs/assets/social-preview.png" alt="Predator Verify. Offline evidence verification by Aether AI LLC." width="640">

**Review signed assessment histories and receipts offline.**

Predator Verify is an open-source tool for evidence reviewers, security teams, and auditors. Given an assessment export and separately held trust files, it verifies the signed history and shows what was observed, what changed, and where evidence is still missing.

## Quick start (60-second target)

Clone the repository and run the demo with Node.js 22 or later. The CLI has no npm dependencies and runs without a cloud account.

```sh
git clone https://github.com/AetherAi4/predator-verify.git
cd predator-verify
node packages/coverage/cli.mjs demo
```

The command signs and verifies a synthetic history, prints a coverage review, and writes `report.html` and `report.json` to a new temporary directory. The output includes that directory's path. Open `report.html` locally. Start with three rows:

- **Database** is an expected check with no observation in the latest snapshot.
- **Build** reuses an earlier observation. The report asks for a new one.
- **Identity** has a new matching observation under the same comparison context.

The sample public key and pins are generated for the demo. For an operational review, get the trusted producer public key and site pins through a separately authorized channel.

**Development checkpoint:** native Windows Node, npm installation, Python and Rust conformance have now run. The v1 signed coverage and receipt contracts remain unchanged. Real browser interaction, cross-platform qualification and independent field trials are not yet complete. See [measured qualification](docs/qualification/roadmap-native-2026-12-18.md).

## Open the offline browser reviewer

Open `web/index.html` from the local checkout or package. It verifies the bundled signed example when it opens. To review your own history, choose **Import history** and select the history, separately held producer public key, and site pins. [Browser guide](docs/browser.md)

## What you can review

| Capability | What the report shows |
| --- | --- |
| Explain | The observed fact, the remaining evidence gap, and the next request for each check. |
| Compare | What changed across signed snapshots, including fresh observations, reused evidence, stale records, and missing checks. |
| Remember | Which check and asset pairs were expected under the recipient-selected baseline and which were additional. |
| Verify | Whether the Ed25519 signatures, history chain, and selected site pins agree. The same inputs produce the same canonical report. |

## Verify your own export

Supply the signed history, a trusted producer public key, and your site pins. Pins include the expected history head, selected baseline, and review cutoff.

```sh
node packages/coverage/cli.mjs coverage history.json --trusted-key producer.pub.pem --pins site.json
```

Add `--json` for the canonical machine-readable report or `--html` for a standalone report you can open offline. The CLI prints the canonical report's SHA-256 digest to stderr. Run `node packages/coverage/cli.mjs --help` for commands, including existing receipt-verification commands.

A successful coverage review establishes integrity under the supplied trust inputs. A signed observation remains a producer assertion about the source evidence. Live service health, remediation, custody, and authorization require separate evidence.

## Evidence exchange and team review

- Import supported third-party formats without silently promoting imported assertions to signed evidence.
- Compare external reports using independently retained digests and reproduce a normalized projection from the original bytes.
- Transfer signed passports; verify organizational policy history, reviewer attestations and separately signed witness claims against site-held trust.
- Run the independent [Python](python/README.md) and [Rust](docs/portable-sdk.md) v1 coverage readers. Rust requires an operator-selected local OpenSSL provider.
- Prepare a synthetic disconnected rehearsal using `node scripts/replay-kit.mjs NEW_DIRECTORY` from a source checkout. The generated records are pending, not witnessed.

## Native baseline

The measured Windows benchmark reached **16,384 observations** with a 356.895 ms median (nine timed calls; synthetic workload, one host). [Reproduce the benchmark](BENCHMARKS.md). The tool verifies producer assertions and comparison context, not live remediation or compliance.

## Documentation

- [Offline installation and package integrity](docs/installation.md)
- [Coverage guide and signed format](packages/coverage/README.md)
- [Input adapters](ADAPTERS.md)
- [Gap analysis and comparison across histories](docs/intelligence.md)
- [Portable verification passports](docs/passport.md) and [trust tools](docs/trust.md)
- [Developer SDK](docs/sdk.md), [Python reader](python/README.md) and [independent Rust reader](docs/portable-sdk.md)
- [Customer-defined control reference mapping](docs/control-mapping.md)
- [Benchmarks](BENCHMARKS.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md), and [MIT license](LICENSE)

Run `npm test` from the repository root to check the implementation and receipt fixtures without hosted Actions. The [latest qualification record](docs/qualification/roadmap-native-2026-12-18.md) identifies actual native results and remaining gates. Independent reviewer and disconnected replay trials remain pending for field qualification.

Maintained by Aether AI LLC.
