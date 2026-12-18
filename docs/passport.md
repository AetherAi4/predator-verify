# Portable evidence passport

A `.pverify` file carries a producer-signed manifest and the public signed assessment history consumed by [Coverage](../packages/coverage/README.md). The verifier reads local files and reconstructs the Coverage review. A separately held Ed25519 producer public key and site pins are required. The passport may be transported on removable media and does not need a network connection, private scanner, enrollment account, or signing key at the review station.

## Create and verify

```sh
predator-verify passport create history.json --pins site.json --signing-key producer-private.pem --organization example-org --out review.pverify
predator-verify passport verify review.pverify --pins site.json --trusted-key producer-public.pem
```

Creation rechecks the signed history and site pins. It refuses to overwrite an existing output and prints the canonical passport SHA-256. Verification prints a JSON review with the canonical passport digest, manifest digest, evidence references, signed interval, and complete Coverage projection. Exit status 0 reports producer and site-pin integrity. Status 1 reports refusal and status 2 reports incorrect usage. To check the exact delivered envelope, also supply `--passport-digest sha256:...` using an expected digest from the reviewer’s independent channel.

Keep the producer private key on the issuing station. The reviewer obtains the site pins and the public-key fingerprint from the site’s independent trust channel. The site pins contain the assessment ID, key fingerprint, expected history head, optional baseline, and historical cutoff. Follow that channel for corrections and retain earlier pins and their review context.

JavaScript exports `createPassport({ historyText, pinsText, producerPrivateKeyPem, organization, references })` and `verifyPassport({ passportText, pinsText, producerKeyPem, expectedPassportDigest })` from the `./passport` package subpath.

## Version 1 wire format

The file is a single UTF-8 JSON value, encoded canonically, with one optional final LF. The packed form uses the project’s canonical JSON encoding. Object keys are sorted by Unicode code point. Strings use JSON escapes and every non-ASCII UTF-16 code unit is escaped using lower-case hexadecimal. Arrays preserve order. Numbers must be safe integers and use ordinary decimal notation. Duplicate object keys, unknown members, noncanonical representations, unsupported versions, and unexpected signature algorithms cause refusal. No part is compressed or extracted to disk.

| Object | Exact members |
| --- | --- |
| Passport | `schema` = `predator.verify-passport/v1`, `manifest`, `history` |
| Manifest envelope | `alg` = `ed25519`, `payload`, `signature` = 128 lower-case hex characters |
| Manifest payload | `schema` = `predator.verify-passport-manifest/v1`, `organization`, `assessment`, `producer_key`, `head`, `history_sha256`, `references` |
| Evidence reference | `id`, `sha256` |

The Ed25519 message is the ASCII manifest payload schema, a zero byte, and the canonical payload bytes. `history` is the public Coverage `predator.verify-assessment-history/v1` object. `history_sha256` is the canonical history digest. The producer key is identified by SHA-256 of its DER SPKI bytes. `head` is the final signed snapshot envelope’s canonical digest. Hashes use the `sha256:` prefix followed by 64 lower-case hexadecimal characters. The passport and manifest envelope digests exclude the optional LF. The Ed25519 scalar must be canonical.

The passport is bounded by 8 MiB plus 64 KiB, with the existing Coverage limit of 8 MiB for history, 64 snapshots, 256 observations per snapshot, and at most 256 references. Organization and reference IDs are 1–64 ASCII characters using letters, digits, underscores, dots, or hyphens and begin with a letter or digit. Reference entries are sorted by unique ID. Each digest must occur as an evidence digest in the verified history.

## Export and interpretation

The default is an empty evidence-reference array. Give `--references refs.json` to include a JSON array of opaque IDs and evidence digests. There are no fields for attachment bytes, URLs, paths, raw scanner records, policy, or private keys. Use approved opaque identifiers for site, asset, check, organization, and reference IDs. Review metadata for sensitive identifiers before release. A digest of low-entropy data may reveal it to someone who can guess the original value.

The publisher claims the organization string. Enforce an authority-signed organization and key binding with [Enterprise trust and offline review](trust.md). The Coverage result describes the signed observations and their review cutoff. The integrity result leaves the original evidence, current health, repair, custody, and compliance unassessed.
