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
