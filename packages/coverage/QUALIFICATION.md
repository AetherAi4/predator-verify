# Local release qualification

Date: 17 December 2026 ET. Node 24.18.0 on Windows; Python private bridge tested independently in a scoped current-stage checkout. Source qualification, not field certification.

| Gate | Result |
|---|---|
| Coverage unit/integration suites | 5/5 passed: real generated Ed25519 signatures, 2 omissions, coverage membership, new match, cached, expiry, context and negative cases |
| Inherited public receipt self-test | 56/56 passed; vendor core digest MATCH |
| Demo | Signed three-snapshot exercise; text, canonical JSON and static HTML produced; demo summary: 3 reported, 3 expected, 2 expected/reported, 1 missing, 1 additional |
| Private producer round trip | 2/2 synthetic tests passed, including actual private verified sweep to portable signed statement to public Node CLI, repeated bytes and tamper refusal |
| Local scope | No full-repo CI or independent field witness; hosted Actions unavailable |
| Public boundary | Fresh generic format and code only, plus byte-identical already-public MIT verifier. No private artifacts, scanner modules, algorithm/rule contents, keys, actual customer data or private fixture history. |
| Independent qualification | Five first-time readers and two disconnected machines with separate operators and witness remain pending. |

Commands: `node --test packages/coverage/coverage.test.mjs`, `node packages/coverage/cli.mjs fixtures`, the synthetic demo as documented. Private round trip is retained in the producer repository. The static HTML is a rendering of a verified result, not a browser signature validator. No release to npm or production approval claimed.
