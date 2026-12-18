# Native Python coverage verification

An independent Python 3.10+ implementation of the public coverage v1 contract, using the already-public MIT Ed25519 verification primitive from Aether AI LLC (see included copyright and source attribution). No runtime dependencies or network calls. It implements the coverage command; legacy receipt and newer Node-specific interfaces retain their existing entry points. This is an independent implementation to compare decisions and canonical bytes; review release qualification records for the platforms actually tested.

From the repository root, use the source implementation without installing dependencies:

```sh
PYTHONPATH=python python3 -m predator_verify coverage demo-review/transfer/history.json --trusted-key demo-review/trust/producer.pub.pem --pins demo-review/trust/site.json --json
```

PowerShell: `$env:PYTHONPATH = "$PWD/python"`, then run `python -m predator_verify coverage ...`.

For a site with a prepared Python build environment, install the local Python project, not an unverified registry package. No package registry publication is implied. The same public history, key and pins must yield identical canonical bytes and digest as Node; `node --test tests/conformance.test.mjs` tests this using generated signed history, wrong key and malformed data. The input and output trust limitations of v1 are unchanged. The v1 report's historical `producer_signature_verified_by_cli` field identifies successful CLI verification; the runtime is recorded separately.

[Coverage specification](../packages/coverage/README.md) · [Security policy](../SECURITY.md)

Ed25519 primitive provenance: [AetherAi4/Predator, public MIT implementation, blob 5a511467b49d7a8b54f554ef112ac1169e0e3ea0](https://github.com/AetherAi4/Predator/blob/e39d67f6f5f3a01e3700bb19e09bc6a343e09ad8/tools/verify_core/ed25519.py).
