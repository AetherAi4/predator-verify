// SPDX-License-Identifier: MIT
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { keyFromPem } from '../predator-verify.mjs';
import { canonical, parseInput } from '../coverage/coverage.mjs';

const ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HEX_SIGNATURE = /^[0-9a-f]{128}$/;
const ED25519_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

export const MAX_KEY_BYTES = 4096;
export const hasFields = (value, fields) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === fields.length &&
  fields.every(field => Object.hasOwn(value, field));
export const isId = value => typeof value === 'string' && ID.test(value);
export const isDigest = value => typeof value === 'string' && DIGEST.test(value);
export const isTime = value => Number.isSafeInteger(value) && value >= 0 && value < 253402300800000;
export const byteDigest = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');

export function check(condition, message) {
  if (!condition) throw new Error(message);
}

export function parseCanonical(text, max) {
  const value = parseInput(text, max);
  const encoded = canonical(value);
  check(text === encoded || text === encoded + '\n', 'Expected canonical JSON encoding.');
  return value;
}

export function publicKey(pem) {
  check(typeof pem === 'string' && Buffer.byteLength(pem) <= MAX_KEY_BYTES, 'Invalid Ed25519 public key.');
  return keyFromPem(pem);
}

export function signingKey(pem) {
  check(typeof pem === 'string' && Buffer.byteLength(pem) <= MAX_KEY_BYTES, 'Invalid Ed25519 signing key.');
  let key;
  try {
    key = createPrivateKey({ key: pem, format: 'pem' });
  } catch {
    throw new Error('Invalid Ed25519 signing key.');
  }
  check(key.asymmetricKeyType === 'ed25519', 'Only Ed25519 signing keys are supported.');
  const publicPem = createPublicKey(key).export({ type: 'spki', format: 'pem' });
  return { key, publicPem, fingerprint: publicKey(publicPem).fingerprint };
}

function signatureMessage(domain, payload) {
  return Buffer.from(domain + '\0' + canonical(payload), 'ascii');
}

export function signPayload(domain, payload, key) {
  return { alg: 'ed25519', payload, signature: sign(null, signatureMessage(domain, payload), key).toString('hex') };
}

export function checkEnvelope(envelope) {
  check(hasFields(envelope, ['alg', 'payload', 'signature']) && envelope.alg === 'ed25519' &&
    typeof envelope.signature === 'string' && HEX_SIGNATURE.test(envelope.signature), 'Invalid Ed25519 envelope.');
  const scalar = Buffer.from(envelope.signature.slice(64), 'hex').reverse().toString('hex');
  check(BigInt('0x' + scalar) < ED25519_ORDER, 'Noncanonical Ed25519 signature.');
  return envelope.payload;
}

export function verifyEnvelope(domain, envelope, key) {
  checkEnvelope(envelope);
  check(verify(null, signatureMessage(domain, envelope.payload), key, Buffer.from(envelope.signature, 'hex')),
    'Ed25519 signature does not verify.');
}
