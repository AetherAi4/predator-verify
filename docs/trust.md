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

## Advance across multiple disconnected policy updates

A site that missed several authority updates can verify up to 64 retained versions in one explicit operation. The package must start with the exact envelope identified by the site's independently protected checkpoint. Every later envelope must be signed by the pinned authority, use the same organization, advance by exactly one version, link the previous digest and not move its publication time backward or beyond the trusted evaluation time. Intermediate versions may have expired; only the final policy must be active at that time.

Use the `createTrustPolicyHistory([signedPolicy1Text, signedPolicy2Text, ...])` SDK helper to serialize the retained envelopes into a canonical JSON package with members `schema` = `predator.verify-trust-policy-history/v1` and `policies` (array of signed policy envelopes in order). The helper packages but does not authenticate the envelopes. The recipient verifies the package independently:

```sh
predator-verify trust advance policy-history.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --at-ms 1790000000000
```

The command returns a `predator.verify-trust-advance/v1` report with anchor and final digests, number of verified successors and a proposed `checkpoint`. It never updates site state. After approval, compare-and-swap the checkpoint against the prior local value, then use the last signed policy and approved checkpoint with the existing trust commands.

Within the presented anchored history, a removed key may not reappear, a known key cannot change principal or role, and an observed revocation may not be erased or moved later. Use a newly enrolled key for replacement. These checks do not establish earlier events outside the anchor or detect undistributed policy updates. Maintain prior policy history and use this chain path consistently when these stronger continuity properties are required. The original exact-version/immediate-successor command remains supported. The package has a 64-version, approximately 4 MiB limit; each signed envelope retains the 64 KiB bound.

## Reviewer attestation and custody

The reviewing operator must actually perform the disconnected review, use a separate review key and principal from the organization policy, and explicitly confirm the disconnected condition.

```sh
predator-verify trust attest review.pverify --policy policy.signed.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --trusted-key producer-public.pem --pins site.json --at-ms 1790000000000 --reviewer reviewer-1 --reviewer-signing-key reviewer-private.pem --reviewed-ms 1790000000000 --confirm-disconnected --out review.attestation.json
```

The command re-verifies the bundle and signs the reviewer’s statement only after validating the reviewer binding. Submit the result with the reviewer public key for a subsequent trust verification by adding `--attestation review.attestation.json --reviewer-key reviewer-public.pem`. The verifier checks the signed payload against the exact canonical passport, local site pins, policy, and organization. It also checks that the reviewer key and principal are distinct from the producer and that the reviewer binding is active at the review and policy evaluation times.

A witness can retain a separate bounded custody record documenting the media identifier, transfer times, artifact fingerprints, and the people who custody-checked each stage. Use `--custody-record RECORD` on both commands to bind the exact bytes into the reviewer statement and compare them on replay. The report shows `not_assessed` when a custody record is unavailable. With a matching record it reports `reviewer_attested_record_matched`. The verifier authenticates the reviewer’s statement and matches the bytes. A signed statement records the reviewer’s claim about disconnection, and the custody record still requires witness assessment.

Policies and reviewer statements are canonical JSON Ed25519 envelopes with `alg`, `payload`, and `signature`. Each signs its distinct payload schema, a zero byte, and the canonical payload bytes. The reviewer schema is `predator.verify-offline-review/v1`; its exact payload members are `schema`, `organization`, `reviewer`, `reviewer_key`, `passport_sha256`, `pins_sha256`, `policy_sha256`, `reviewed_ms`, `mode` = `network_disconnected`, `outcome` = `integrity_verified`, and `custody_sha256` (the SHA-256 of the raw detached bytes or null). The same canonical encoding and algorithm checks as [Portable evidence passport](passport.md) apply. Signed policy and custody record are each limited to 64 KiB; checkpoint and reviewer attestation are each limited to 8 KiB.

SDK exports from `./trust` are `signTrustPolicy`, `verifyTrustPolicy`, `createReviewerAttestation`, and `verifyTrust`. SDK options use `policyText`, `checkpointText`, `authorityKeyPem`, and `policyAtMs`, plus the passport verification options. Reviewer creation also takes `reviewerPrivateKeyPem`, `reviewerId`, `reviewedMs`, and explicit `confirmedDisconnected: true`. Verification takes `attestationText` and `reviewerKeyPem` together. The optional `custodyRecord` is a Uint8Array of the detached bytes.

## Separate witness-signed custody receipt

A reviewer attests to the replay and its detached custody record. A **separate actual witness** may then countersign a receipt over the exact verified trust report, signed reviewer attestation and detached custody bytes. This adds attributable cryptographic evidence, not proof that anyone physically disconnected or observed the machines. Keep the existing two-machine and two-operator field requirements, and record actual witness sign-off separately.

Provision an independent, caller-held witness public key and witness pin document through the site's authorization channel. The document has precisely `schema` = `predator.verify-witness-pins/v1`, `organization`, `witness` (principal ID), `witness_key` (DER SPKI SHA-256), `not_before_ms`, `expires_ms`, and `revoked_ms` (UTC millis or null). A witness's key and principal must differ from all producer/reviewer bindings, and the key must differ from the authority key. The witness binding must be active at both the witnessed time and the supplied policy evaluation time.

After creating the reviewer attestation with the record, the witness runs this command only after personally observing the field event. Use the actual recorded UTC times; the values below are placeholders.

```sh
predator-verify trust witness review.pverify --policy policy.signed.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --trusted-key producer-public.pem --pins site.json --at-ms 1790000000000 --attestation review.attestation.json --reviewer-key reviewer-public.pem --custody-record custody.txt --witness-pins witness-pins.json --witness-signing-key witness-private.pem --witnessed-ms 1790000000000 --confirm-witnessed --out custody.witness.json
predator-verify trust verify-witness review.pverify --policy policy.signed.json --checkpoint site-checkpoint.json --authority-key authority-public.pem --trusted-key producer-public.pem --pins site.json --at-ms 1790000000000 --attestation review.attestation.json --reviewer-key reviewer-public.pem --custody-record custody.txt --witness-pins witness-pins.json --witness-key witness-public.pem --witness-receipt custody.witness.json
```

The signed receipt schema is `predator.verify-custody-witness/v1`. Its exact payload fields are `schema`, `organization`, `witness`, `witness_key`, `witness_pins_sha256`, `trust_report_sha256`, `reviewer_attestation_sha256`, `custody_sha256`, `witnessed_ms`, and `claim` = `witnessed_disconnected_replay`. The Ed25519 signature uses the schema as the domain. The receipt and pins are bounded at 8 KiB each. Verification replays the complete trust check and refuses changed report inputs, attestations, records or witness pins; preserve the original independently held pins and policy time for historical replay. Any live requalification needs new applicable inputs.

The returned `predator.verify-witness-review/v1` explicitly says `physical_disconnection: "not_independently_observed_by_software"`. The signature and independent pins authenticate a witness's assertion, not their physical observation. Maintain witness pin freshness and custody of keys independently; matching a digest or obtaining a signature does not close the field gate.

SDK exports `createTrustPolicyHistory(policyTexts)`, `verifyTrustPolicyHistory({ historyText, checkpointText, authorityKeyPem, policyAtMs })`, `createWitnessReceipt(options)` and `verifyWitnessReceipt(options)` from `./trust`. Witness operations take the existing trust verification inputs with `attestationText`, `reviewerKeyPem`, `custodyRecord` and `witnessPinsText`. Creation also requires `witnessPrivateKeyPem`, `witnessedMs`, and `confirmedWitnessed: true`; replay needs `witnessKeyPem` and `witnessReceiptText`.

## Disconnected qualification runbook

1. Assign a producer operator on machine A, a reviewer on separate machine B, and a witness with separate custody responsibility. Record the exact CLI artifact digest and the two machines’ identities in the organization’s review system. Install the prevalidated artifact before disconnecting machine B.
2. Provision site pins, the producer and authority public keys, the current checkpoint, and a trusted evaluation time to machine B through the independent trust channel. The producer prepares the passport and signed public policy for transfer using approved media, and the witness records transfer custody and checks the exact artifact digest.
3. The reviewer verifies the passport on disconnected machine B. The witness observes the local network state and verification and records commands, exit status, canonical passport digest, policy digest, report digest, times, and the verified identities. The reviewer creates the separate attestation on machine B and returns it through the recorded process.
4. Use clearly labeled copies to exercise a wrong producer key, changed passport, policy rollback, revoked producer, and altered custody record. Capture the expected nonzero results and absence of a success report. Replay the good bundle and signed reviewer attestation with independently held trust inputs and verify the original recorded digests.
5. The witness may sign the separate receipt using the independently held witness key, applicable pins, and actual recorded times. Store all operator and witness sign-offs and record the result in the gate log. Record the gate as pending until the two physical environments, independent people, and custody observations are evidenced. The repository tests use synthetic fixtures.

## Evidence mapping

| Available output | Potential review evidence | Additional assessment |
| --- | --- | --- |
| Pinned signed history and manifest | Integrity and provenance of the transferred assessment | Source data collection, scope, authenticity, and current state |
| Versioned authority policy and key validity | Documented organization key authorization at the configured evaluation times | Revocation distribution, key control, and enrollment procedures |
| Independent reviewer signature and matched custody-record digest | Reviewer attribution and binding of the record | Witness identities, disconnected operation, custody completeness, and retention |

Version 1 validates Ed25519 software signatures and SHA-256 digests. Hardware key protection, hardware attestation, trusted timestamping, post-quantum algorithms, policy federation, automated revocation feeds, and certification require separate controls. No compliance decision is produced.
