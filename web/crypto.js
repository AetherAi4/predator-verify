// SPDX-License-Identifier: MIT
const utf8 = new TextEncoder();
const unhex = value => Uint8Array.from(value.match(/../g), byte => Number.parseInt(byte, 16));
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

function getSubtle() {
  require(globalThis.crypto?.subtle, 'This browser cannot verify local files with Web Crypto.');
  return globalThis.crypto.subtle;
}
async function sha256(bytes) {
  return 'sha256:' + hex(new Uint8Array(await getSubtle().digest('SHA-256', bytes)));
}
async function importEd25519(der) {
  try {
    return await getSubtle().importKey('spki', der, 'Ed25519', false, ['verify']);
  } catch (error) {
    if (error.name === 'NotSupportedError') fail('This browser does not support Ed25519 in Web Crypto.');
    fail('Could not import the Ed25519 public key.');
  }
}
