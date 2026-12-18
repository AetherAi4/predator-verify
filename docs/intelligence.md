# Evidence intelligence

Run the dependency-free Node CLI from this repository with Node 22 or later.

```sh
node packages/coverage/demo.mjs demo-review
node packages/intelligence/cli.mjs demo-review/transfer/history.json --pins demo-review/trust/site.json --trusted-key demo-review/trust/producer.pub.pem
node --test packages/intelligence/intelligence.test.mjs
```

The installed CLI provides `predator-verify analyze` with the same arguments. Add `--json` for canonical ASCII JSON and its SHA-256 on stderr. The digest excludes the terminal newline. JSON uses the separate `predator.verify-intelligence/v1` schema. The existing assessment review retains its canonical v1 bytes. A successful exit means the inputs passed the format and trust checks appropriate to their respective types.

### Read a signed history

Use the producer key and site pins from independently held channels. For each peer, add `--peer HISTORY PINS KEY`. All signed inputs must pin the same review cutoff. A rejected signature, key, pin, chain or cutoff causes the entire command to refuse without emitting a report.

| Report field | Meaning |
|---|---|
| `expected`, `expected_reported`, `expected_missing`, `additional` | Scope derives from the site's pinned baseline. A new key can be additional even when an expected key is absent. These counts are unknown when the baseline is unset. |
| `rows[].gaps` | Missing, incomplete, expired, unknown, cached, reused and changed-context gaps can coexist. Evidence expires at its stated expiry millisecond. Completeness is a producer assertion. |
| `rows[].missing_sweeps` | Consecutive supplied sweeps with no row since its last appearance. An omission in an incomplete sweep stays uncertain. |
| `versus_baseline`, `versus_previous` | Counts over each reference sweep's check/asset keys, evaluated at the reference publication time and the pinned current cutoff. Literal reported differences retain expired, cached and other unavailable assertions. Available differences require a complete sweep, determinate and unexpired evidence, and the same context, with cached and reused evidence excluded. The two comparisons can be absent. |
| `decline_with_coverage_loss` | Reported or available differences decreased while reporting or comparable coverage was lost. Request the missing or unusable evidence to interpret the change. |
| `comparable_new_matches` | A reference difference and a current match with complete, available evidence in the same context, a later observed time and a distinct evidence digest. This describes the supplied observations. |
| `timeline`, `rows[].lineage` | Signed envelope and parent digests, source and evidence digests, observations, times, and the earlier sequence used to detect repeated evidence or a non-increasing observation time. The coverage review digest identifies the original canonical projection. |
| `opposing_reports` | Opposite answers appear within one assessment and check/asset pair. Comparison requires matching context and exact observed time, available evidence, and distinct producer key, source and evidence digests. Otherwise reasons explain the declined comparison. |

A matching assessment alias and context carry the meanings assigned by the authorized reviewer. Distinct separately pinned keys and distinct digests identify distinct assertions. Collection independence, original records, current service health, repair and custody require evidence beyond this report. The output carries no security, health or confidence score.

### Read unsigned normalized adapter output

Pass `--adapter NORMALIZED.json` for a `predator.verify-import/v1` document from a supported adapter. This also works without a signed history. The report includes the declared source digest and bytes, record counts by kind and declared record lineage digests. Its import digest commits to that summary. The original source bytes and record digests remain unsigned declarations in this path. Scope, completeness and freshness are unknown. Adapter records cannot create expected coverage, establish a trend, or enter the signed assertion comparison.

The CLI accepts up to eight sources. The established bounds apply to signed histories. Normalized adapter files are bounded to 16 MiB, 64 levels of JSON nesting, 2,000,000 parsing tokens and 10,000 records each; malformed UTF-8 or duplicate members are refused. Canonical reports larger than 32 MiB cause a CLI or SDK refusal. The CLI reads explicitly supplied local regular files and refuses URL/UNC paths. Use the raw-source [projection reproduction command](../ADAPTERS.md#reproduce-an-unsigned-projection) when the original bytes accompany a normalized import. The intelligence report itself does not promote a reproduced import to signed trust.

### JavaScript SDK

```js
import { analyze } from 'aether-predator-verify/intelligence';

const intelligence = analyze({
  histories: [{historyText, pinsText, keyPem}],
  adapters: [normalizedAdapterDocument],
});
```

The SDK uses the same coverage verifier as the original command. Text inputs for history, pins and the PEM are supplied separately. With only unsigned input, `cutoff_ms` can record an explicit review time and defaults to null. Unsigned evidence freshness remains unknown either way.
