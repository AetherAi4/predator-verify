# Customer-defined control reference mapping

The standalone Node SDK `reviewControlMap` accepts actual signed v1 assessment history, independent site pins and producer public key, plus a separate local mapping file. Supported framework names identify NIST SP 800-53, NIST SP 800-171, CMMC, ISO 27001, SOC 2 and CIS Controls. The toolkit does not reproduce framework text or validate the user's control identifiers or applicability.

Example mapping (customer-provided reference, not a recommended mapping):

```json
{"schema":"predator.verify-control-map/v1","assessment":"approved-review","framework":"nist-sp-800-53","revision":"r5","entries":[{"control":"AC-1","check":"configuration","asset":"db"}]}
```

```js
import { reviewControlMap } from 'aether-predator-verify/control-map';
const report = reviewControlMap({ historyText, pinsText, keyPem, mappingText });
```

Each reference reports current signed observation status or missing evidence, source and context digest, and next request. It binds the mapping and canonical coverage report digests. A mapping is a customer assertion, and compliance applicability, sufficiency, remediation and formal certification are not evaluated. The mapping is intentionally separate from signed evidence.
