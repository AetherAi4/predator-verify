# Developer SDK

Install the checked-in package from a trusted local checkout. The Node package includes ESM entry points for coverage, adapters, intelligence, passport and trust. Coverage has TypeScript declarations; the other v1 modules document their inputs/outputs in their corresponding guides. Type declarations describe the public format and do not replace runtime validation. The package is intentionally private to prevent accidental registry publishing.

```js
import { verifyCoverage, fingerprint } from 'aether-predator-verify/coverage';

const report = verifyCoverage(historyText, sitePinsText, independentlyObtainedProducerKeyPem);
console.log(report.summary, fingerprint(report));
```

Use local file reads with size limits in your application. Do not derive trust material from the history. If the verifier throws, refuse the review. Do not treat `project` (an unverified projection helper) as verification.

[Native Python coverage SDK](../python/README.md) · [Public coverage format](../packages/coverage/README.md) · [Evidence adapters](../ADAPTERS.md) · [Intelligence](intelligence.md) · [Passport](passport.md) · [Trust](trust.md)

Go, Rust, and WebAssembly SDKs and native Python/browser parity for newer extension formats remain future work. Python currently covers the stable v1 coverage format; see the conformance suite and release evidence for what was actually run.

## Independent implementation

For a separately compiled v1 assessment coverage reader, see [Rust portability guide](portable-sdk.md). It requires explicit trusted local OpenSSL and private scratch; it supports canonical coverage review, not the entire JavaScript SDK or all trust/passport formats. The Python reader remains available independently. See native conformance evidence before adopting either new runtime.
