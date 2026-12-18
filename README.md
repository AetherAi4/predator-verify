# Predator Verify

Open-source, offline evidence verification maintained by **Aether AI LLC**. Review receipts and signed assessment histories without a cloud account, model or access to private Predator systems.

| Capability | What you get |
|---|---|
| Explain | Observed fact, unknown condition and next request |
| Compare | Changed, lost, stale or reused observations; comparable new matches |
| Remember | Recipient-selected baseline, missing and additional checks |
| Verify | Signature, history and site-pin verification with deterministic replay |

## Quick start

Clone or download this repository. Run the dependency-free Node CLI with Node 22+:

```sh
node packages/coverage/demo.mjs demo-review
node packages/coverage/cli.mjs coverage demo-review/transfer/history.json --trusted-key demo-review/trust/producer.pub.pem --pins demo-review/trust/site.json
node packages/coverage/cli.mjs --help
npm test
```

[Coverage guide and format](packages/coverage/README.md) · [Predator public repository](https://github.com/AetherAi4/Predator) · [MIT license](LICENSE)

The existing Node receipt verifier is vendored from the public Predator repository; all existing commands still run through the new CLI. Python and interactive browser receipt verification remain available in [Predator's packages](https://github.com/AetherAi4/Predator/tree/main/packages). Generate an offline graphical coverage report via `--html` after CLI verification.

**Trust boundary:** PASS means signature integrity under the chosen producer key and match to the separately held site pins. It is not proof of original scanner evidence, service health, repair, custody or authorization. No independent field qualification is claimed. No proprietary systems are distributed.
