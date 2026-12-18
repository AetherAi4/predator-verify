// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';
import { canonical, fingerprint, verifyCoverage } from '../packages/coverage/coverage.mjs';

const html = readFileSync(new URL('index.html', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const script = html.match(/<script>([\s\S]+)<\/script>/)[1];
const style = html.match(/<style>([\s\S]+)<\/style>/)[1];
const entry = '// SPDX-License-Identifier: MIT\nconst views = [';
const uiStart = script.indexOf(entry);
assert.ok(uiStart > 0, 'inline verifier source precedes UI initialization');
const browser = runInNewContext(script.slice(0, uiStart) + '\n({verifyHistory, fingerprint, canonical, decodeUtf8, DEMO})',
  {crypto:webcrypto, TextEncoder, TextDecoder, atob});
const {history, pins, key} = browser.DEMO;

test('inline app requires only its exact script and stylesheet', () => {
  const hash = value => createHash('sha256').update(value).digest('base64');
  assert.ok(html.includes("script-src 'sha256-" + hash(script) + "'"));
  assert.ok(html.includes("style-src 'sha256-" + hash(style) + "'"));
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("connect-src 'none'"));
  assert.equal(/<\s*(?:link|iframe|img)\b|<script\s/i.test(html), false);
});

test('browser Web Crypto verifies the signed sample and reproduces canonical Node output', async () => {
  const expected = verifyCoverage(history, pins, key);
  const result = await browser.verifyHistory(history, pins, key);
  assert.equal(browser.canonical(result.report), canonical(expected));
  assert.equal(await browser.fingerprint(result.report), fingerprint(expected));
  assert.equal(result.report.custody, 'not_assessed');
  assert.equal(result.timeline.length, 3);
  assert.equal(result.timeline[0].digest, expected.baseline);
  assert.equal(result.timeline.at(-1).digest, expected.head);
  for (const value of ['now_matches', 'cached', 'expired', 'absent']) {
    assert.ok(result.report.rows.some(row => row.change === value), value);
  }
});

function changed(text, update) {
  const parsed = JSON.parse(text);
  update(parsed);
  return canonical(parsed);
}

const digest = 'sha256:' + '0'.repeat(64);
const foreignKey = generateKeyPairSync('ed25519').publicKey.export({type:'spki', format:'pem'});
const invalid = [
  ['tampered observation', changed(history, h => { h.snapshots.at(-1).statement.rows[0].answer = 'different'; }), pins, key],
  ['truncated history', changed(history, h => h.snapshots.pop()), pins, key],
  ['wrong head pin', history, changed(pins, p => { p.head = digest; }), key],
  ['missing baseline pin', history, changed(pins, p => { p.baseline = digest; }), key],
  ['wrong public key', history, pins, foreignKey],
  ['cutoff before latest', history, changed(pins, p => { p.cutoff_ms = 0; }), key],
  ['duplicate escaped member', history.replace('"schema":', '"s\\u0063hema":null,"schema":'), pins, key],
  ['non-integer number', history.replace('"sequence":0', '"sequence":0.0'), pins, key],
  ['byte order mark', '\ufeff' + history, pins, key],
  ['high signature scalar', changed(history, h => {
    h.snapshots[0].signature = h.snapshots[0].signature.slice(0,64) + 'f'.repeat(64);
  }), pins, key],
  ['oversized pins', history, pins + ' '.repeat(8192), key],
  ['oversized key', history, pins, key + '\n'.repeat(4096)],
];
for (const [name, h, p, k] of invalid) {
  test('browser and Node refuse ' + name, async () => {
    assert.throws(() => verifyCoverage(h, p, k));
    await assert.rejects(browser.verifyHistory(h, p, k));
  });
}
test('malformed UTF-8 fails without replacement', () => {
  assert.throws(() => browser.decodeUtf8(new Uint8Array([0xff])), /valid UTF-8/);
});
