# Import evidence from local files

```sh
predator-verify import scan.sarif --format sarif
predator-verify import bom.cdx.json --format cyclonedx > bom-import.json
predator-verify import report.json --format trivy --expect-sha256 sha256:DIGEST
```

Select the format explicitly. Replace `DIGEST` with the 64 lowercase hexadecimal digits of a SHA-256 commitment obtained from an independent source. Exit 0 means the reader recognized and projected the document. Exit 1 means input refusal and exit 2 means command usage error. The dependency-free Node reader opens the explicitly supplied regular local files and does not fetch document URIs, certificates, logs, sources, or reference data.

## Compare two external reports

```sh
predator-verify import previous.sarif --format sarif --compare-after current.sarif --context same-target-rules-and-scan-options
```

Supply `--expect-sha256 sha256:BEFORE_DIGEST` and `--expect-after-sha256 sha256:AFTER_DIGEST` to enforce separately retained commitments to each original report. Use full lowercase 64-character digest values after the prefix. The output remains an unsigned external report comparison, not a verification of scanner identity or remediation. The context label is required and is asserted by the reviewer; different versions, explicit digest mismatches, and incompatible options are refused without emitting an output report.

## Reproduce an unsigned projection

Keep the original bytes and the normalized report separately. A receiving reviewer can recompute and compare the complete projection, including source digest, projected attributes, record order and fragment pointers/digests:

```sh
predator-verify import scan.sarif --format sarif > scan-import.json
predator-verify import scan.sarif --format sarif --reproduce scan-import.json
```

Optionally pin the original digest using `--expect-sha256`. A match emits the independently recomputed projection; changing the raw input, projected attributes, trust label or declared lineage causes refusal (unless the entire report is correspondingly recomputed and accepted without a separately held digest). Equivalent JSON formatting is permitted for the supplied normalized report, but raw file bytes are committed exactly. Reproduction never establishes source provenance, scanner accuracy, signature verification or coverage.

On any machine, avoid network-mounted storage, symlinked parent directories and remote shares when operating offline. The reader refuses explicit URL/UNC paths and non-regular leaf files; lexical checks alone cannot establish a host's network isolation.

## Supported input shapes

This table specifies the supported portions of each format. The readers validate the versions, structures, and fields they use. They permit unmapped fields and do not implement full upstream schema validation.

| `--format` | Input | Projected records | Format reference |
|---|---|---|---|
| `sarif` | SARIF 2.1.0 JSON, including GitHub code scanning and Semgrep SARIF reports | Result rule, tool, status, severity, suppression count and primary physical location when supplied. Resolves indexes into the run's artifact and driver rule arrays. | [GitHub SARIF reference](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) |
| `cyclonedx` | CycloneDX JSON 1.4–1.7 | Metadata and nested components, component package data, vulnerability IDs, analysis state, and affected component references. | [CycloneDX JSON reference](https://cyclonedx.org/docs/1.7/json/) |
| `spdx` | SPDX 2.2 or 2.3 JSON | Package identifiers, names, versions, package URLs, and declared licenses. | [SPDX 2.3 specification](https://spdx.github.io/spdx-spec/v2.3/) |
| `trivy` | Trivy JSON report schema 2 | Vulnerability, misconfiguration, secret-rule and license records, with target labels and available producer status. Raw secret values are excluded from the projection. | [Trivy report example](https://github.com/aquasecurity/trivy/discussions/10093) |
| `grype` | Grype 0.x JSON reports with a Grype descriptor and `matches` | Vulnerability ID, package identity, severity, and distinction between `matches` and `ignoredMatches`. | [Grype report model](https://github.com/anchore/grype/tree/main/grype/presenter/models) |
| `semgrep` | Semgrep 1.x CLI JSON | Rule, path, start position, severity and the supplied ignore flag. Source text and scan diagnostics stay in the original. | [Semgrep output schema](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.jsonschema) |
| `scorecard` | OpenSSF Scorecard 4.x or 5.x scored JSON | Repository and per-check score, including the producer's inconclusive score of −1. | [OpenSSF Scorecard](https://github.com/ossf/scorecard) |
| `in-toto` | One in-toto Statement v0.1 or v1, optionally inside a DSSE JSON envelope with payload type `application/vnd.in-toto+json` | Predicate type, subject name and declared hex digests, and whether a DSSE signature was supplied. | [in-toto Statement specification](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) |
| `sigstore` | Sigstore Bundle JSON media types 0.1, 0.2 and 0.3, with one DSSE envelope or one message signature | Supplied signature presence, declared message digest if present, or decoded in-toto subject metadata. | [Sigstore Bundle format](https://docs.sigstore.dev/about/bundle/) |

Artifact locations, package IDs and subject names are producer-supplied labels. A locator can refer to a file, URL, or digest without resolving it. SPDX tag-value, CycloneDX XML, in-toto JSON Lines and link/layout metadata, detached Sigstore signatures, and service-specific alert API payloads need a different reader.

## SDK

```js
import { readFileSync } from 'node:fs';
import { compareEvidenceImports, importEvidence, reproduceEvidenceImport } from 'aether-predator-verify/adapters';

const current = readFileSync('scan.sarif');
const earlier = readFileSync('previous.sarif');
const report = importEvidence(current, { format: 'sarif' });
const comparison = compareEvidenceImports(earlier, current, {
  format: 'sarif',
  context: 'same-target-rules-and-scan-options',
});
const reproduced = reproduceEvidenceImport(current, readFileSync('scan-import.json'), { format: 'sarif' });
```

`importEvidence` accepts a `Uint8Array` (including a Node Buffer) and an explicit `format`. The optional `expectedSha256` is the prefixed lowercase SHA-256 of the raw input. The import result has schema `predator.verify-import/v1` and trust marker `unverified_external_report`. It records the format, input version, byte count, and SHA-256 of the exact file bytes. Each normalized row has `kind`, `id`, `scope`, `attributes`, and `lineage`. Missing ID and scope are represented as null. The output preserves the reader's traversal order.

Each lineage contains a JSON Pointer and the SHA-256 of the UTF-8 domain `predator.verify-import-fragment/v1`, one NUL byte, and the compact JSON of the parsed source fragment with object keys sorted by JavaScript's ordinal string order. CycloneDX component fragments commit to their own fields with nested `components` omitted and separately projected. DSSE subjects use JSON Pointers relative to the decoded payload, identified by `lineage.document` and `lineage.encoding`. Reformatting JSON can change the file SHA-256 while preserving a fragment SHA-256. Retain the original separately to recompute both.

Comparison uses equal format versions and exact keys derived from kind, ID, scope and available producer, base URI label, start position, namespace, artifact, target type, category, package, version, and predicate type. The caller must establish equivalent targets and configuration and supply a context label. The reader does not infer them from file contents. Missing IDs/scopes and signature rows appear under `unmatched`. Duplicate keys are `ambiguous`. Unique matches show equal or changed projected fields. Records that appear on one side are `reported_before_only` or `reported_after_only`; absence may reflect scan scope, filtering, stale inputs, tool errors or changed location.

Each raw-input limit is 8 MiB, 64 levels of JSON nesting, 500,000 parsing tokens and 10,000 projected records. Reproduction accepts a normalized report of at most 16 MiB and 2,000,000 parsing tokens; comparison output is limited to 32 MiB. The reader also limits individual projected strings to 2,048 UTF-16 units, normalized record output to approximately 16 MiB, decoded DSSE payloads to 4 MiB and decoded signatures to 16 KiB each. Invalid UTF-8, duplicate JSON members, unpaired surrogates, malformed required fields, unsupported versions and exceeded limits are refused. JSON numbers use finite IEEE-754 values with safe integer range for integral values.

## Trust and interpretation

The source hash checks integrity against a separately held commitment. A changed source, an invented finding, or a substituted report can still be imported when no independent commitment was supplied. Imported findings can be false positives, and report contents can contain sensitive names or paths. Scope, producer identity, scan completeness, freshness, custody, applicability and remediation remain unestablished.

Signature records use `present_unverified`. This package performs structural inspection and does not verify DSSE signatures, artifact bytes, certificate identity, certificate chains, timestamps, or transparency logs. A bundle's own verification material provides no independently established trust. The import schema never enters the producer-signed v1 verification path and carries no coverage baseline or remediation decision.

Run the synthetic adapter and replay fixtures with `node --test packages/adapters/adapters.test.mjs packages/adapters/replay.test.mjs` from the repository root.
