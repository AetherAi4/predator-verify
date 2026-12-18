# Enterprise trust and offline review

The `trust` commands use an authority-signed, versioned policy to bind a passport producer and an independent reviewer to named organization principals. Verification uses the separately held authority key, a local policy checkpoint, the separately held site pins, and the producer public key. All operations run locally on Node.js 22 or later. Inputs can be carried on removable media through an approved process.

## Issue and evaluate a policy

An authority supplies a policy payload with the following fields.

| Field | Meaning |
| --- | --- |
| `schema` | `predator.verify-trust-policy/v1` |
| `organization` | Organization ID that must match both the passport and the local checkpoint |
| `version`, `previous` | Positive safe integer. Version 1 has `previous: null`. Successors carry the previous signed envelope’s canonical SHA-256 digest |
| `authority_key` | SHA-256 fingerprint of DER SPKI for the authority key |
| `published_ms`, `expires_ms` | Policy validity window in epoch milliseconds, inclusive at the start and exclusive at expiry |
| `require_reviewer` | Boolean that requires a separately signed reviewer attestation for a trust result |
| `bindings` | Array of 1–128 organization key bindings |

A binding has exactly `principal`, `role` (`producer` or `reviewer`), `key` (the public key’s DER SPKI SHA-256), `not_before_ms`, `expires_ms`, and `revoked_ms` (UTC epoch milliseconds or null). Each fingerprint has exactly one binding. A principal can hold several keys for a single role. The authority key is separate from all producer and reviewer keys. The organization and principal ID syntax matches the passport format.

```sh
predator-verify trust sign policy-payload.json --signing-key authority-private.pem --out policy.signed.json > issued-checkpoint.json
predator-verify trust verify review.pverify --policy policy.signed.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --trusted-key producer-public.pem --pins site.json --at-ms 1790000000000
```

Signing emits the canonical checkpoint candidate. Provision the site’s initial checkpoint and authority fingerprint through the independent enrollment channel after confirming the authority, organization, policy version, and exact signed-policy digest. The checkpoint fields are `schema` = `predator.verify-trust-checkpoint/v1`, `organization`, `authority_key`, `version`, and `policy_sha256`. Keep this local checkpoint under their own trusted access controls.

At verification, the policy must be the exact pinned version or its immediate successor with the correct previous envelope digest. Lower versions, forks at the same version, skips, wrong issuers, and expired policies are refused. After successful verification and approval of a new policy by the site, atomically persist the returned `policy_checkpoint` through the site’s trusted configuration process. The CLI returns the proposed state and leaves persistence to the caller. Verify and commit under a site lock or compare-and-swap so an older result cannot overwrite a newer checkpoint. Offline freshness depends on the protected checkpoint, a locally trusted time, and the policy versions actually received.

Use an independently sourced UTC time for `--at-ms`. The example value is a placeholder. The policy must be active at that time. A producer binding must be active throughout the verified history and at the historical cutoff in the site pins. Revocation is effective beginning at `revoked_ms`. A later revocation leaves a prior cutoff eligible. A newly provisioned policy can express a retrospective revocation. Producer timestamps are signed claims and have no external timestamp authority in this format.

## Reviewer attestation and custody

The reviewing operator must actually perform the disconnected review, use a separate review key and principal from the organization policy, and explicitly confirm the disconnected condition.

```sh
predator-verify trust attest review.pverify --policy policy.signed.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --trusted-key producer-public.pem --pins site.json --at-ms 1790000000000 --reviewer reviewer-1 --reviewer-signing-key reviewer-private.pem --reviewed-ms 1790000000000 --confirm-disconnected --out review.attestation.json
```

The command re-verifies the bundle and signs the reviewer’s statement only after validating the reviewer binding. Submit the result with the reviewer public key for a subsequent trust verification by adding `--attestation review.attestation.json --reviewer-key reviewer-public.pem`. The verifier checks the signed payload against the exact canonical passport, local site pins, policy, and organization. It also checks that the reviewer key and principal are distinct from the producer and that the reviewer binding is active at the review and policy evaluation times.

A witness can retain a separate bounded custody record documenting the media identifier, transfer times, artifact fingerprints, and the people who custody-checked each stage. Use `--custody-record RECORD` on both commands to bind the exact bytes into the reviewer statement and compare them on replay. The report shows `not_assessed` when a custody record is unavailable. With a matching record it reports `reviewer_attested_record_matched`. The verifier authenticates the reviewer’s statement and matches the bytes. A signed statement records the reviewer’s claim about disconnection, and the custody record still requires witness assessment.

Policies and reviewer statements are canonical JSON Ed25519 envelopes with `alg`, `payload`, and `signature`. Each signs its distinct payload schema, a zero byte, and the canonical payload bytes. The reviewer schema is `predator.verify-offline-review/v1`; its exact payload members are `schema`, `organization`, `reviewer`, `reviewer_key`, `passport_sha256`, `pins_sha256`, `policy_sha256`, `reviewed_ms`, `mode` = `network_disconnected`, `outcome` = `integrity_verified`, and `custody_sha256` (the SHA-256 of the raw detached bytes or null). The same canonical encoding and algorithm checks as [Portable evidence passport](passport.md) apply. Signed policy and custody record are each limited to 64 KiB; checkpoint and reviewer attestation are each limited to 8 KiB.

SDK exports from `./trust` are `signTrustPolicy`, `verifyTrustPolicy`, `createReviewerAttestation`, and `verifyTrust`. SDK options use `policyText`, `checkpointText`, `authorityKeyPem`, and `policyAtMs`, plus the passport verification options. Reviewer creation also takes `reviewerPrivateKeyPem`, `reviewerId`, `reviewedMs`, and explicit `confirmedDisconnected: true`. Verification takes `attestationText` and `reviewerKeyPem` together. The optional `custodyRecord` is a Uint8Array of the detached bytes.

## Disconnected qualification runbook

1. Assign a producer operator on machine A, a reviewer on separate machine B, and a witness with separate custody responsibility. Record the exact CLI artifact digest and the two machines’ identities in the organization’s review system. Install the prevalidated artifact before disconnecting machine B.
2. Provision site pins, the producer and authority public keys, the current checkpoint, and a trusted evaluation time to machine B through the independent trust channel. The producer prepares the passport and signed public policy for transfer using approved media, and the witness records transfer custody and checks the exact artifact digest.
3. The reviewer verifies the passport on disconnected machine B. The witness observes the local network state and verification and records commands, exit status, canonical passport digest, policy digest, report digest, times, and the verified identities. The reviewer creates the separate attestation on machine B and returns it through the recorded process.
4. Use clearly labeled copies to exercise a wrong producer key, changed passport, policy rollback, revoked producer, and altered custody record. Capture the expected nonzero results and absence of a success report. Replay the good bundle and signed reviewer attestation with independently held trust inputs and verify the original recorded digests.
5. Store the operator and witness sign-offs and record the result in the gate log. Record the gate as pending until the two physical environments, independent people, and custody observations are evidenced. The repository tests use synthetic fixtures.

## Evidence mapping

| Available output | Potential review evidence | Additional assessment |
| --- | --- | --- |
| Pinned signed history and manifest | Integrity and provenance of the transferred assessment | Source data collection, scope, authenticity, and current state |
| Versioned authority policy and key validity | Documented organization key authorization at the configured evaluation times | Revocation distribution, key control, and enrollment procedures |
| Independent reviewer signature and matched custody-record digest | Reviewer attribution and binding of the record | Witness identities, disconnected operation, custody completeness, and retention |

Version 1 validates Ed25519 software signatures and SHA-256 digests. Hardware key protection, hardware attestation, trusted timestamping, post-quantum algorithms, policy federation, automated revocation feeds, and certification require separate controls. No compliance decision is produced.
