// SPDX-License-Identifier: MIT
// Build a self-contained file:// app from the public Node verifier and browser sources.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const sha256base64 = value => createHash('sha256').update(value).digest('base64');
function extract(source, start, end) {
  const first = source.indexOf(start);
  const last = source.indexOf(end, first + start.length);
  if (first < 0 || last < 0) throw new Error('Missing verifier build boundary: ' + start);
  return source.slice(first, last).trimEnd();
}
function line(source, start) {
  const result = source.split('\n').find(value => value.startsWith(start));
  if (result === undefined) throw new Error('Missing verifier declaration: ' + start);
  return result;
}
function swap(source, expected, replacement) {
  const first = source.indexOf(expected);
  if (first === -1 || source.indexOf(expected, first + expected.length) !== -1) {
    throw new Error('Expected exactly one browser substitution: ' + expected);
  }
  return source.slice(0, first) + replacement + source.slice(first + expected.length);
}
const receipt = read('../packages/predator-verify.mjs');
const coverage = read('../packages/coverage/coverage.mjs');
let input = [
  line(receipt, 'const MAX_DEPTH ='),
  line(receipt, 'const P ='),
  line(receipt, 'const isObject ='),
  swap(line(receipt, 'const SPKI_PREFIX ='), "Buffer.from('302a300506032b6570032100', 'hex')", "unhex('302a300506032b6570032100')"),
  extract(receipt, 'export function compareCodePoints', '// ---------- keys ----------'),
  extract(receipt, 'function edPointBytesCanonical', 'function scalarBelowOrder'),
  extract(receipt, 'export function keyFromPem', 'function readBytes'),
].join('\n\n');
input = swap(input, 'function keyFromPem(text)', 'async function keyFromPem(text)');
input = swap(input, "Buffer.from(b64, 'base64')", 'Uint8Array.from(atob(b64), byte => byte.charCodeAt(0))');
input = swap(input, '!der.subarray(0, 12).equals(SPKI_PREFIX)', '!SPKI_PREFIX.every((byte, index) => byte === der[index])');
input = swap(input, "fingerprint: 'sha256:' + sha256hex(der)", 'fingerprint: await sha256(der)');
input = swap(input, "createPublicKey({ key: der, format: 'der', type: 'spki' })", 'await importEd25519(der)');

let logic = extract(coverage, 'export const SNAPSHOT', 'export function renderText');
logic = swap(logic, "'sha256:' + createHash('sha256').update(canonical(value), 'ascii').digest('hex')", 'sha256(utf8.encode(canonical(value)))');
logic = swap(logic, "Buffer.byteLength(text, 'utf8')", 'utf8.encode(text).length');
logic = swap(logic, "Buffer.from(SNAPSHOT + '\\0' + canonical(s), 'ascii')", "utf8.encode(SNAPSHOT + '\\0' + canonical(s))");
logic = swap(logic, 'function verifyCoverage(historyText, pinsText, keyPem)', 'async function verifyHistory(historyText, pinsText, keyPem)');
logic = swap(logic, 'Buffer.byteLength(keyPem)', 'utf8.encode(keyPem).length');
logic = swap(logic, 'const key = keyFromPem(keyPem)', 'const key = await keyFromPem(keyPem)');
logic = swap(logic, 'const statements = [];', 'const statements = [];\n  const timeline = [];');
logic = swap(logic, "verifySignature(null, signatureMessage(s), key.key, Buffer.from(envelope.signature,'hex'))",
  "await getSubtle().verify('Ed25519', key.key, unhex(envelope.signature), signatureMessage(s))");
logic = swap(logic, 'previous = fingerprint(envelope)', 'previous = await fingerprint(envelope)');
logic = swap(logic, '    statements.push(s);', [
  '    statements.push(s);',
  '    timeline.push({sequence:s.sequence, at_ms:s.at_ms, complete:s.complete, count:s.rows.length,',
  '      digest:previous, head:previous === pins.head, baseline:previous === pins.baseline,',
  '      previous:s.previous, source_digest:s.source_digest});',
].join('\n'));
logic = swap(logic, "return {...project(statements, baseline, pins), trust:'producer_signature_verified_by_cli'};",
  "return {report:{...await project(statements, baseline, pins), trust:'producer_signature_verified_by_cli'}, timeline};");
logic = swap(logic, 'function project(statements, baseline, pins)', 'async function project(statements, baseline, pins)');
logic = swap(logic, 'pins_digest:fingerprint(pins)', 'pins_digest:await fingerprint(pins)');

const shared = (input + '\n\n' + logic).replace(/^export /gm, '');
if (/\b(?:Buffer|createHash|createPublicKey|verifySignature)\b/.test(shared)) {
  throw new Error('A Node-only dependency remains in the extracted verifier.');
}
const demo = JSON.stringify(JSON.parse(read('demo.json'))).replaceAll('<', '\\u003c');
const script = [
  "// SPDX-License-Identifier: MIT\n'use strict';",
  read('crypto.js').trim(),
  '// Extracted from packages/predator-verify.mjs and packages/coverage/coverage.mjs.\n' + shared,
  'const DEMO = ' + demo + ';',
  read('app.js').trim(),
].join('\n\n');
const style = read('style.css').trim();
if (/<\/script/i.test(script) || /<\/style/i.test(style)) throw new Error('Unexpected inline element closing tag.');
let html = read('template.html');
for (const [marker, value] of Object.entries({
  SCRIPT_HASH: sha256base64(script), STYLE_HASH: sha256base64(style), SCRIPT: script, STYLE: style,
})) html = swap(html, '{{' + marker + '}}', value);

const path = new URL('index.html', import.meta.url);
if (process.argv[2] === '--check') {
  if (read('index.html') !== html) throw new Error('web/index.html differs from the browser sources. Run node web/build.mjs.');
} else {
  writeFileSync(path, html);
}
