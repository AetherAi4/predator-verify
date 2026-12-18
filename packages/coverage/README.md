# Coverage review · Explain / Compare / Remember / Verify

**Goal.** Make assessment reviews portable and independently reproducible, even on a disconnected site. Predator Verify is an open reader; collection, private record formats, ranking policies, agents and execution remain outside this tool. Maintained by Aether AI LLC.

## Try the four builds locally

Requires Node.js 22+ (Node 24.18+ for the existing verifier's hybrid ML-DSA support). No npm packages, cloud account, or services are required. From this repository's root:

```sh
node packages/coverage/demo.mjs demo-review
node packages/coverage/cli.mjs coverage demo-review/transfer/history.json --trusted-key demo-review/trust/producer.pub.pem --pins demo-review/trust/site.json
node packages/coverage/cli.mjs coverage demo-review/transfer/history.json --trusted-key demo-review/trust/producer.pub.pem --pins demo-review/trust/site.json --json > review.json
node packages/coverage/cli.mjs coverage demo-review/transfer/history.json --trusted-key demo-review/trust/producer.pub.pem --pins demo-review/trust/site.json --html > review.html
node packages/coverage/cli.mjs fixtures
node --test packages/coverage/coverage.test.mjs
```

Open review.html locally. It is a **static CLI-generated report**, not a browser signature verifier; recompute the report using the CLI and separately held trust files. Existing receipt verification commands still run via the same CLI; standalone legacy Python/browser/Node receipt tools remain available from [Predator](https://github.com/AetherAi4/Predator/tree/main/packages). Coverage v1 also has a new native Python implementation and self-contained browser reviewer in this repository. See [Python](../../python/README.md) and [browser](../../docs/browser.md). Their native conformance checks are tracked in the [qualification record](../../docs/qualification/PV-01-08.md).

The demo intentionally shows three expected check/asset pairs, two present, one missing twice and one additional. A cached observation and a changed-to-matching observation remain distinct. No missing result is counted as remediation. The generated test key is ephemeral and never written; the colocated demo trust is not site custody.

## Use with actual authorized exports

- Receive only reviewed producer-signed portable snapshots. Keep the public key and site pins from an independently authorized channel. Merely receiving them together with the history establishes no trust.
- Keep the same approved assessment alias, check/asset aliases and context digests across reviews. To change coverage expectations, explicitly update the selected baseline in site pins after review. The reader never rewrites it.
- A new observation must carry a new evidence digest and later source time under the same approved context for a "now matches" trend. Expired, unknown, cached, missing, changed-context or incomplete records cannot establish this.
- `--json` emits canonical ASCII sorted JSON plus newline. The stderr SHA-256 excludes that terminal newline. `--html` renders the same projection without external assets, scripts or network requests. HTML is unsigned.
- In a disconnected review, use independently held site key/pins and the same reader revision on each machine. Recompute and compare canonical report digests. Record custody and witness separately.
- Signature and chain validity are integrity conclusions. The public format is a producer assertion; the reader cannot independently inspect the original source records, see a live asset, prove remediation or grant authority.

## Public format v1

ASCII IDs of 1–64 characters: letters, digits, periods, underscores and hyphens; first character alphanumeric. All digests are lowercase `sha256:` followed by 64 hex characters. Strict UTF-8 JSON; no duplicate names, floats, unsafe integers or unknown members. Canonical bytes are sorted-by-code-point compact ASCII JSON. Each input history is bounded to 8 MiB, 64 snapshots, 256 distinct check/asset pairs per snapshot. Pins max 8,192 bytes; key 4,096 bytes. Reader refuses instead of truncating. Time values are UTC epoch milliseconds; historical cutoff is explicit.

### Signed statement

```json
{"schema":"predator.verify-assessment/v1","assessment":"customer-review","sequence":0,"previous":null,"at_ms":100,"complete":true,"source_digest":"sha256:…","rows":[{"asset":"db-01","check":"configuration","answer":"different","context":"sha256:…","evidence":"sha256:…","observed_ms":100,"expires_ms":200,"cached":false}]}
```

Digests in examples are placeholders; use actual values. Each statement is wrapped as `{"alg":"ed25519","statement":...,"signature":"<128 lowercase hex>"}`. The signed bytes are ASCII `predator.verify-assessment/v1` plus one NUL byte plus canonical statement. Envelope digest includes signature. Sequence begins at 0; previous is previous envelope digest; times strictly increase; all snapshots share the assessment alias. A determinate answer needs an evidence digest and finite expiry; unknown may use null. Context digest is an opaque commitment to an approved comparison context, not a private policy or asset identifier. Source digest commits to the producer's review source; not verification of the original proof. The evidence digest must commit to the underlying observation, not the new envelope or scan time. Cached marks reused observations. A producer must not substitute new hashes for reused evidence.

Bundle: `{"schema":"predator.verify-assessment-history/v1","snapshots":[ ... envelopes oldest first ... ]}`.

Site pins: `{"schema":"predator.verify-assessment-pins/v1","assessment":"customer-review","key":"sha256:…","head":"sha256:…","baseline":"sha256:…","cutoff_ms":100}`. Key is the SHA-256 of DER SubjectPublicKeyInfo; head and baseline are signed envelope digests; baseline can be null (no denominator) or a complete nonempty snapshot. Fixed cutoff at least the latest timestamp. A local authenticated operator holds pins; the reader does not select or auto-adopt them from input.

Report: `predator.verify-assessment-review/v1`. Deterministic expected/previous/latest slots, status, comparison, membership, fact, gap, request, summary, key, pin fingerprint, cutoff, baseline/head and explicit custody limitation. `verifyCoverage(historyText,pinsText,keyPem)` in coverage.mjs is the JavaScript SDK. `project` is a non-verifying helper; it must never be used to accept evidence.

## Release boundary and gates

New source is a public, generic format implementation. Legacy Node verifier is preserved byte-for-byte; no private scanner modules, collection recipes, policy tables, research records, data or signing keys are present. Merge does not establish independent custody, customer acceptance, compliance, or production authorization. Frozen field gates: five first-time readers, at least four identify fact/gap/request within 30 seconds, none infer repair from missing evidence; two separate disconnected machines with separate operators and an actual witness. Local tests are engineering checks only. Hosted Actions remains unavailable; use the recorded local test command and preserve output.
