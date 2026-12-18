// SPDX-License-Identifier: MIT
import { canonical, fingerprint, parseInput } from '../coverage/coverage.mjs';
import { verifyPassport } from '../passport/index.mjs';
import { byteDigest, check, checkEnvelope, hasFields, isDigest, isId, isTime, parseCanonical,
  publicKey, signPayload, signingKey, verifyEnvelope } from '../passport/format.mjs';

export const TRUST_POLICY = 'predator.verify-trust-policy/v1';
export const TRUST_CHECKPOINT = 'predator.verify-trust-checkpoint/v1';
export const REVIEWER_ATTESTATION = 'predator.verify-offline-review/v1';
export const TRUST_REPORT = 'predator.verify-trust-review/v1';
export const MAX_POLICY_BYTES = 65_536;
export const MAX_ATTESTATION_BYTES = 8192;
export const MAX_CUSTODY_BYTES = 65_536;

function isVersion(value) {
  return Number.isSafeInteger(value) && value >= 1;
}

function checkPolicy(policy) {
  check(hasFields(policy, ['schema', 'organization', 'version', 'previous', 'authority_key',
    'published_ms', 'expires_ms', 'require_reviewer', 'bindings']) && policy.schema === TRUST_POLICY &&
    isId(policy.organization) && isVersion(policy.version) &&
    (policy.version === 1 ? policy.previous === null : isDigest(policy.previous)) &&
    isDigest(policy.authority_key) && isTime(policy.published_ms) && isTime(policy.expires_ms) &&
    policy.published_ms < policy.expires_ms && typeof policy.require_reviewer === 'boolean' &&
    Array.isArray(policy.bindings) && policy.bindings.length > 0 && policy.bindings.length <= 128,
    'Invalid trust policy.');
  const principalRoles = new Map();
  const fingerprints = new Set();
  const roles = new Set();
  for (const binding of policy.bindings) {
    check(hasFields(binding, ['principal', 'role', 'key', 'not_before_ms', 'expires_ms', 'revoked_ms']) &&
      isId(binding.principal) && ['producer', 'reviewer'].includes(binding.role) && isDigest(binding.key) &&
      binding.key !== policy.authority_key && !fingerprints.has(binding.key) &&
      isTime(binding.not_before_ms) && isTime(binding.expires_ms) && binding.not_before_ms < binding.expires_ms &&
      (binding.revoked_ms === null || isTime(binding.revoked_ms)) &&
      (!principalRoles.has(binding.principal) || principalRoles.get(binding.principal) === binding.role),
      'Invalid or conflicting key binding.');
    principalRoles.set(binding.principal, binding.role);
    fingerprints.add(binding.key);
    roles.add(binding.role);
  }
  check(roles.has('producer') && (!policy.require_reviewer || roles.has('reviewer')), 'Policy is missing a required role.');
  return policy;
}

function checkCheckpoint(checkpoint) {
  check(hasFields(checkpoint, ['schema', 'organization', 'authority_key', 'version', 'policy_sha256']) &&
    checkpoint.schema === TRUST_CHECKPOINT && isId(checkpoint.organization) && isDigest(checkpoint.authority_key) &&
    isVersion(checkpoint.version) && isDigest(checkpoint.policy_sha256), 'Invalid local trust checkpoint.');
  return checkpoint;
}

export function signTrustPolicy({ policyText, authorityPrivateKeyPem }) {
  const policy = checkPolicy(parseInput(policyText, MAX_POLICY_BYTES));
  const authority = signingKey(authorityPrivateKeyPem);
  check(policy.authority_key === authority.fingerprint, 'Policy authority does not match the signing key.');
  const signed = canonical(signPayload(TRUST_POLICY, policy, authority.key));
  check(signed.length <= MAX_POLICY_BYTES, 'Signed policy exceeds the format limit.');
  return signed;
}

export function verifyTrustPolicy({ policyText, checkpointText, authorityKeyPem, policyAtMs }) {
  const checkpoint = checkCheckpoint(parseInput(checkpointText, 8192));
  const authority = publicKey(authorityKeyPem);
  check(authority.fingerprint === checkpoint.authority_key, 'Authority key does not match the local checkpoint.');
  const envelope = parseCanonical(policyText, MAX_POLICY_BYTES);
  const policy = checkPolicy(checkEnvelope(envelope));
  check(policy.authority_key === authority.fingerprint && policy.organization === checkpoint.organization,
    'Policy and local checkpoint identify different authorities or organizations.');
  verifyEnvelope(TRUST_POLICY, envelope, authority.key);
  const digest = fingerprint(envelope);
  check((policy.version === checkpoint.version && digest === checkpoint.policy_sha256) ||
    (policy.version === checkpoint.version + 1 && policy.previous === checkpoint.policy_sha256),
    'Policy rollback, fork or unverified version gap.');
  check(isTime(policyAtMs) && policy.published_ms <= policyAtMs && policyAtMs < policy.expires_ms,
    'Policy is not valid at the supplied policy evaluation time.');
  return {
    policy,
    checkpoint: { schema: TRUST_CHECKPOINT, organization: policy.organization, authority_key: authority.fingerprint,
      version: policy.version, policy_sha256: digest },
  };
}

function activeAt(binding, atMs) {
  return binding && binding.not_before_ms <= atMs && atMs < binding.expires_ms &&
    (binding.revoked_ms === null || atMs < binding.revoked_ms);
}

function verifyBundle(options) {
  const { policy, checkpoint } = verifyTrustPolicy(options);
  const passport = verifyPassport(options);
  const cutoff = passport.review.cutoff_ms;
  check(cutoff <= options.policyAtMs && passport.organization === policy.organization,
    'Passport organization or historical cutoff conflicts with trust policy.');
  const producer = policy.bindings.find(binding => binding.role === 'producer' && binding.key === passport.review.key);
  check(activeAt(producer, passport.signed_interval_ms.first) && activeAt(producer, cutoff),
    'Producer binding is absent, expired or revoked in the signed interval or at the historical cutoff.');
  return { passport, policy, checkpoint, producer };
}

function custodyDigest(bytes) {
  if (bytes === undefined) return null;
  check(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_CUSTODY_BYTES,
    'Invalid detached custody record.');
  return byteDigest(bytes);
}

function checkReviewer(attestation, bundle, reviewer, policyAtMs) {
  const { passport, policy, producer, checkpoint } = bundle;
  check(hasFields(attestation, ['schema', 'organization', 'reviewer', 'reviewer_key', 'passport_sha256',
    'pins_sha256', 'policy_sha256', 'reviewed_ms', 'mode', 'outcome', 'custody_sha256']) &&
    attestation.schema === REVIEWER_ATTESTATION && attestation.organization === policy.organization &&
    isId(attestation.reviewer) && attestation.reviewer !== producer.principal &&
    attestation.reviewer_key === reviewer.fingerprint && attestation.passport_sha256 === passport.passport_sha256 &&
    attestation.pins_sha256 === passport.review.pins_digest && attestation.policy_sha256 === checkpoint.policy_sha256 &&
    isTime(attestation.reviewed_ms) && passport.review.cutoff_ms <= attestation.reviewed_ms &&
    policy.published_ms <= attestation.reviewed_ms && attestation.reviewed_ms <= policyAtMs &&
    attestation.mode === 'network_disconnected' && attestation.outcome === 'integrity_verified' &&
    (attestation.custody_sha256 === null || isDigest(attestation.custody_sha256)),
    'Offline reviewer attestation does not match the verified inputs or review time.');
  const binding = policy.bindings.find(entry => entry.role === 'reviewer' &&
    entry.principal === attestation.reviewer && entry.key === reviewer.fingerprint);
  check(activeAt(binding, attestation.reviewed_ms) && activeAt(binding, policyAtMs),
    'Reviewer binding is absent, expired or revoked at review or policy evaluation time.');
}

export function createReviewerAttestation(options) {
  check(options.confirmedDisconnected === true, 'Reviewer must confirm that the review is disconnected.');
  const bundle = verifyBundle(options);
  const reviewer = signingKey(options.reviewerPrivateKeyPem);
  const statement = {
    schema: REVIEWER_ATTESTATION,
    organization: bundle.policy.organization,
    reviewer: options.reviewerId,
    reviewer_key: reviewer.fingerprint,
    passport_sha256: bundle.passport.passport_sha256,
    pins_sha256: bundle.passport.review.pins_digest,
    policy_sha256: bundle.checkpoint.policy_sha256,
    reviewed_ms: options.reviewedMs,
    mode: 'network_disconnected',
    outcome: 'integrity_verified',
    custody_sha256: custodyDigest(options.custodyRecord),
  };
  checkReviewer(statement, bundle, reviewer, options.policyAtMs);
  return canonical(signPayload(REVIEWER_ATTESTATION, statement, reviewer.key));
}

export function verifyTrust(options) {
  const bundle = verifyBundle(options);
  const { passport, policy, checkpoint, producer } = bundle;
  let reviewer = { status: 'not_supplied' };
  let custody = { status: 'not_assessed' };
  if (options.attestationText !== undefined) {
    const key = publicKey(options.reviewerKeyPem);
    const envelope = parseCanonical(options.attestationText, MAX_ATTESTATION_BYTES);
    const statement = checkEnvelope(envelope);
    checkReviewer(statement, bundle, key, options.policyAtMs);
    verifyEnvelope(REVIEWER_ATTESTATION, envelope, key.key);
    reviewer = { status: 'signature_and_binding_verified', principal: statement.reviewer,
      reviewed_ms: statement.reviewed_ms, claimed_mode: statement.mode };
    if (options.custodyRecord !== undefined) {
      const digest = custodyDigest(options.custodyRecord);
      check(statement.custody_sha256 === digest, 'Detached custody record does not match the attestation.');
      custody = { status: 'reviewer_attested_record_matched', sha256: digest };
    }
  } else {
    check(!policy.require_reviewer && options.reviewerKeyPem === undefined && options.custodyRecord === undefined,
      'A separately signed reviewer attestation is required for these inputs or policy.');
  }
  return {
    schema: TRUST_REPORT,
    policy_checkpoint: checkpoint,
    policy_at_ms: options.policyAtMs,
    organization_binding: { status: 'verified', organization: policy.organization, producer: producer.principal },
    reviewer,
    custody,
    passport,
  };
}

// Policy-history advancement: explicit, anchored, contiguous signed versions.
export const TRUST_POLICY_HISTORY = 'predator.verify-trust-policy-history/v1';
export const TRUST_ADVANCE_REPORT = 'predator.verify-trust-advance/v1';
export const MAX_POLICY_VERSIONS = 64;
export const MAX_POLICY_HISTORY_BYTES = MAX_POLICY_VERSIONS * MAX_POLICY_BYTES + 4096;

// Package retained envelopes without changing their signed representation.
// This helper is not a verification entry point; the recipient must advance.
export function createTrustPolicyHistory(policyTexts) {
  check(Array.isArray(policyTexts) && policyTexts.length >= 1 && policyTexts.length <= MAX_POLICY_VERSIONS,
    'Invalid trust policy history.');
  const policies = policyTexts.map(value => {
    const envelope = parseCanonical(value, MAX_POLICY_BYTES);
    checkPolicy(checkEnvelope(envelope));
    return envelope;
  });
  return canonical({ schema: TRUST_POLICY_HISTORY, policies });
}

/**
 * The first signed policy must be exactly the separately held checkpoint.
 * All consecutive successors must be included and correctly signed. Only the
 * final policy need be unexpired at evaluation time. No state is persisted.
 */
export function verifyTrustPolicyHistory({ historyText, checkpointText, authorityKeyPem, policyAtMs }) {
  const local = checkCheckpoint(parseInput(checkpointText, 8192));
  const authority = publicKey(authorityKeyPem);
  check(authority.fingerprint === local.authority_key, 'Authority key does not match the local checkpoint.');
  check(isTime(policyAtMs), 'Invalid policy evaluation time.');
  const history = parseCanonical(historyText, MAX_POLICY_HISTORY_BYTES);
  check(hasFields(history, ['schema', 'policies']) && history.schema === TRUST_POLICY_HISTORY &&
    Array.isArray(history.policies) && history.policies.length >= 1 && history.policies.length <= MAX_POLICY_VERSIONS,
    'Invalid trust policy history.');
  let prior = null, priorDigest = null;
  let firstDigest;
  // Within the presented, independently anchored chain, do not reuse a retired
  // key or let an observed revocation be delayed/erased. The site must retain
  // its earlier chain if it needs continuity before the checkpoint.
  const remembered = new Map();
  let visible = new Set();
  for (const envelope of history.policies) {
    check(canonical(envelope).length <= MAX_POLICY_BYTES, 'Signed policy exceeds the format limit.');
    const policy = checkPolicy(checkEnvelope(envelope));
    check(policy.organization === local.organization && policy.authority_key === authority.fingerprint,
      'Policy and local checkpoint identify different authorities or organizations.');
    verifyEnvelope(TRUST_POLICY, envelope, authority.key);
    const digest = fingerprint(envelope);
    if (prior === null) {
      check(policy.version === local.version && digest === local.policy_sha256,
        'Policy history must start at the exact independently pinned version.');
      firstDigest = digest;
    } else {
      check(policy.version === prior.version + 1 && policy.previous === priorDigest,
        'Policy history rollback, fork or unverified version gap.');
      check(policy.published_ms >= prior.published_ms, 'Policy publication time moved backward.');
    }
    check(policy.published_ms <= policyAtMs, 'Policy publication is after the supplied evaluation time.');
    const current = new Set();
    for (const binding of policy.bindings) {
      const old = remembered.get(binding.key);
      if (old) {
        check(visible.has(binding.key), 'A retired key was reintroduced; use a new key.');
        check(old.role === binding.role && old.principal === binding.principal, 'A known key was reassigned.');
        if (old.revoked_ms !== null) check(binding.revoked_ms !== null && binding.revoked_ms <= old.revoked_ms,
          'An observed key revocation was erased or delayed.');
      }
      remembered.set(binding.key, binding);
      current.add(binding.key);
    }
    visible = current;
    prior = policy;
    priorDigest = digest;
  }
  check(policyAtMs < prior.expires_ms, 'Final policy is not valid at the supplied policy evaluation time.');
  const checkpoint = { schema: TRUST_CHECKPOINT, organization: prior.organization, authority_key: authority.fingerprint,
    version: prior.version, policy_sha256: priorDigest };
  return { schema: TRUST_ADVANCE_REPORT, policy_at_ms: policyAtMs, history_sha256: fingerprint(history),
    anchor_version: local.version, anchor_policy_sha256: firstDigest, successors_verified: history.policies.length - 1,
    checkpoint, status: 'anchored_signed_chain_verified',
    limitation: 'Proposed checkpoint only; no persistence, time source or revocation distribution is assessed.' };
}

// Separate witness assertion; never evidence of physical disconnection in itself.
export const WITNESS_PINS = 'predator.verify-witness-pins/v1';
export const WITNESS_RECEIPT = 'predator.verify-custody-witness/v1';
export const WITNESS_REPORT = 'predator.verify-witness-review/v1';
export const MAX_WITNESS_BYTES = 8192;

function bindWitness(options, key) {
  const pins = parseInput(options.witnessPinsText, MAX_WITNESS_BYTES);
  check(hasFields(pins, ['schema', 'organization', 'witness', 'witness_key', 'not_before_ms', 'expires_ms', 'revoked_ms']) &&
    pins.schema === WITNESS_PINS && isId(pins.organization) && isId(pins.witness) &&
    isDigest(pins.witness_key) && isTime(pins.not_before_ms) && isTime(pins.expires_ms) &&
    pins.not_before_ms < pins.expires_ms && (pins.revoked_ms === null || isTime(pins.revoked_ms)),
    'Invalid local witness pins.');
  const review = verifyTrust(options);
  check(review.reviewer.status === 'signature_and_binding_verified' &&
    review.custody.status === 'reviewer_attested_record_matched',
    'A verified separate reviewer and matched detached custody record are required.');
  const { policy } = verifyTrustPolicy(options);
  check(pins.organization === review.organization_binding.organization && pins.witness_key === key.fingerprint,
    'Witness key or organization does not match independent witness pins.');
  check(key.fingerprint !== policy.authority_key &&
    !policy.bindings.some(binding => binding.principal === pins.witness || binding.key === key.fingerprint),
    'Witness must use a separate principal and key from all bound producers, reviewers and authority key.');
  const attestation = parseCanonical(options.attestationText, MAX_ATTESTATION_BYTES);
  return { review, pins, attestation };
}

function checkStatement(statement, bundle, policyAtMs) {
  const { review, pins, attestation } = bundle;
  check(hasFields(statement, ['schema', 'organization', 'witness', 'witness_key', 'witness_pins_sha256',
    'trust_report_sha256', 'reviewer_attestation_sha256', 'custody_sha256', 'witnessed_ms', 'claim']) &&
    statement.schema === WITNESS_RECEIPT && statement.organization === pins.organization &&
    statement.witness === pins.witness && statement.witness_key === pins.witness_key &&
    statement.witness_pins_sha256 === fingerprint(pins) && statement.trust_report_sha256 === fingerprint(review) &&
    statement.reviewer_attestation_sha256 === fingerprint(attestation) &&
    statement.custody_sha256 === review.custody.sha256 && isTime(statement.witnessed_ms) &&
    review.reviewer.reviewed_ms <= statement.witnessed_ms && statement.witnessed_ms <= policyAtMs &&
    statement.claim === 'witnessed_disconnected_replay',
    'Witness receipt does not match the exact independently verified review, custody bytes or time.');
  check(activeAt(pins, statement.witnessed_ms) && activeAt(pins, policyAtMs),
    'Witness key is absent, expired or revoked at witness time or policy evaluation time.');
}

export function createWitnessReceipt(options) {
  check(options.confirmedWitnessed === true, 'Witness must explicitly confirm personally witnessing the disconnected replay.');
  const key = signingKey(options.witnessPrivateKeyPem);
  const bundle = bindWitness(options, key);
  const { review, pins, attestation } = bundle;
  const statement = {
    schema: WITNESS_RECEIPT, organization: pins.organization, witness: pins.witness, witness_key: pins.witness_key,
    witness_pins_sha256: fingerprint(pins), trust_report_sha256: fingerprint(review),
    reviewer_attestation_sha256: fingerprint(attestation), custody_sha256: review.custody.sha256,
    witnessed_ms: options.witnessedMs, claim: 'witnessed_disconnected_replay',
  };
  checkStatement(statement, bundle, options.policyAtMs);
  return canonical(signPayload(WITNESS_RECEIPT, statement, key.key));
}

export function verifyWitnessReceipt(options) {
  const key = publicKey(options.witnessKeyPem);
  const bundle = bindWitness(options, key);
  const envelope = parseCanonical(options.witnessReceiptText, MAX_WITNESS_BYTES);
  const statement = checkEnvelope(envelope);
  checkStatement(statement, bundle, options.policyAtMs);
  verifyEnvelope(WITNESS_RECEIPT, envelope, key.key);
  return { schema: WITNESS_REPORT, witness_receipt_sha256: fingerprint(envelope),
    witness_pins_sha256: fingerprint(bundle.pins), trust_report_sha256: fingerprint(bundle.review),
    reviewer_attestation_sha256: fingerprint(bundle.attestation), custody_sha256: statement.custody_sha256,
    witness: { status: 'signature_and_independent_pins_verified', principal: statement.witness,
      witnessed_ms: statement.witnessed_ms, claimed_event: statement.claim },
    physical_disconnection: 'not_independently_observed_by_software', trust_review: bundle.review };
}
