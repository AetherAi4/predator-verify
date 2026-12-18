// SPDX-License-Identifier: MIT
import { canonical, fingerprint, MAX_BYTES, parseInput, verifyCoverage } from '../coverage/coverage.mjs';
import { check, checkEnvelope, hasFields, isDigest, isId, parseCanonical, publicKey,
  signPayload, signingKey, verifyEnvelope } from './format.mjs';

export const PASSPORT = 'predator.verify-passport/v1';
export const PASSPORT_MANIFEST = 'predator.verify-passport-manifest/v1';
export const PASSPORT_REPORT = 'predator.verify-passport-review/v1';
export const MAX_PASSPORT_BYTES = MAX_BYTES + 65_536;
const MAX_REFERENCES = 256;

function checkReferences(references, history) {
  check(Array.isArray(references) && references.length <= MAX_REFERENCES, 'Invalid evidence references.');
  const observed = new Set(history.snapshots.flatMap(envelope => envelope.statement.rows.map(row => row.evidence)));
  let previous = '';
  for (const reference of references) {
    check(hasFields(reference, ['id', 'sha256']) && isId(reference.id) && reference.id > previous &&
      isDigest(reference.sha256) && observed.has(reference.sha256), 'Invalid or unmatched evidence reference.');
    previous = reference.id;
  }
}

export function createPassport({ historyText, pinsText, producerPrivateKeyPem, organization, references = [] }) {
  check(isId(organization), 'Invalid organization identifier.');
  const signer = signingKey(producerPrivateKeyPem);
  const review = verifyCoverage(historyText, pinsText, signer.publicPem);
  const history = parseInput(historyText);
  checkReferences(references, history);
  const manifest = {
    schema: PASSPORT_MANIFEST,
    organization,
    assessment: review.assessment,
    producer_key: review.key,
    head: review.head,
    history_sha256: fingerprint(history),
    references,
  };
  const passport = canonical({
    schema: PASSPORT,
    manifest: signPayload(PASSPORT_MANIFEST, manifest, signer.key),
    history,
  });
  check(passport.length <= MAX_PASSPORT_BYTES, 'Passport exceeds the format limit.');
  return passport;
}

export function verifyPassport({ passportText, pinsText, producerKeyPem, expectedPassportDigest }) {
  const passport = parseCanonical(passportText, MAX_PASSPORT_BYTES);
  check(hasFields(passport, ['schema', 'manifest', 'history']) && passport.schema === PASSPORT,
    'Invalid passport format.');
  const manifest = checkEnvelope(passport.manifest);
  check(hasFields(manifest, ['schema', 'organization', 'assessment', 'producer_key', 'head', 'history_sha256', 'references']) &&
    manifest.schema === PASSPORT_MANIFEST && isId(manifest.organization) && isId(manifest.assessment) &&
    isDigest(manifest.producer_key) && isDigest(manifest.head) && isDigest(manifest.history_sha256),
    'Invalid passport manifest.');
  const producer = publicKey(producerKeyPem);
  check(manifest.producer_key === producer.fingerprint, 'Passport producer key does not match the supplied key.');
  verifyEnvelope(PASSPORT_MANIFEST, passport.manifest, producer.key);
  check(manifest.history_sha256 === fingerprint(passport.history), 'Passport history digest mismatch.');

  const review = verifyCoverage(canonical(passport.history), pinsText, producerKeyPem);
  check(manifest.assessment === review.assessment && manifest.head === review.head,
    'Passport assessment or head does not match the supplied pins.');
  checkReferences(manifest.references, passport.history);
  const passport_sha256 = fingerprint(passport);
  if (expectedPassportDigest !== undefined) {
    check(isDigest(expectedPassportDigest) && expectedPassportDigest === passport_sha256,
      'Passport does not match the independently supplied digest.');
  }
  return {
    schema: PASSPORT_REPORT,
    passport_sha256,
    manifest_sha256: fingerprint(passport.manifest),
    organization: manifest.organization,
    references: { status: 'digests_only', entries: manifest.references },
    signed_interval_ms: { first: passport.history.snapshots[0].statement.at_ms,
      last: passport.history.snapshots.at(-1).statement.at_ms },
    integrity: 'producer_and_site_pins_verified',
    organization_binding: 'not_assessed',
    custody: 'not_assessed',
    review,
  };
}
