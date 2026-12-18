// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const cli = join(root, 'packages', 'coverage', 'cli.mjs');
const release = join(root, 'scripts', 'release.mjs');
const packageMetadata = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

function node(args, options = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd: root, encoding: 'utf8', timeout: 30000, ...options,
  });
  if (result.error) throw result.error;
  return result;
}

function status(result, expected = 0) {
  assert.equal(result.status, expected, result.stderr || result.stdout);
}

function scratch(t) {
  const directory = mkdtempSync(join(tmpdir(), 'predator-verify-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('CLI demo produces a replayable genuine synthetic review and local HTML', t => {
  const directory = scratch(t);
  const result = node([cli, 'demo'], {
    env: { ...process.env, TEMP: directory, TMP: directory, TMPDIR: directory },
  });
  status(result);
  assert.match(result.stdout, /Synthetic sample\. Same-host trust rehearsal only/u);
  assert.match(result.stderr, /^Canonical report SHA-256: sha256:[a-f0-9]{64}/u);

  const sample = join(directory, readdirSync(directory).find(name => name.startsWith('predator-verify-demo-')));
  assert.deepEqual(readdirSync(join(sample, 'transfer')), ['history.json']);
  assert.deepEqual(readdirSync(join(sample, 'trust')), ['producer.pub.pem', 'site.json']);
  const history = join(sample, 'transfer', 'history.json');
  const key = join(sample, 'trust', 'producer.pub.pem');
  const pins = join(sample, 'trust', 'site.json');
  const signedArgs = [history, '--trusted-key', key, '--pins', pins, '--offline'];
  const expectedJson = readFileSync(join(sample, 'report.json'), 'utf8');
  const html = readFileSync(join(sample, 'report.html'), 'utf8');

  const report = JSON.parse(expectedJson);
  assert.equal(report.assessment, 'synthetic-demo');
  assert.equal(report.trust, 'producer_signature_verified_by_cli');
  assert.equal(report.custody, 'not_assessed');
  assert.match(html, /Content-Security-Policy/u);
  assert.doesNotMatch(html, /<script|<iframe|\bsrc=/iu);

  for (const [command, heading] of [
    ['coverage', 'Coverage review'], ['explain', 'Explain'], ['compare', 'Compare'], ['verify', 'Verify'],
  ]) {
    const text = node([cli, command, ...signedArgs]);
    status(text);
    assert.ok(text.stdout.startsWith(heading), text.stdout);
    const json = node([cli, command, ...signedArgs, '--json']);
    status(json);
    assert.equal(json.stdout, expectedJson);
    assert.equal(json.stderr, result.stderr);
  }
  const htmlReplay = node([cli, 'coverage', ...signedArgs, '--html']);
  status(htmlReplay);
  assert.equal(htmlReplay.stdout, html);
});

test('CLI rejects missing trust, mismatched keys, bad pins, tampering, flags and existing demo directory', t => {
  const directory = scratch(t);
  const sample = join(directory, 'new sample');
  status(node([cli, 'demo', '--offline', sample]));
  const history = join(sample, 'transfer', 'history.json');
  const key = join(sample, 'trust', 'producer.pub.pem');
  const pins = join(sample, 'trust', 'site.json');
  const reportPath = join(sample, 'report.json');
  const before = readFileSync(reportPath, 'utf8');

  status(node([cli, 'demo', sample]), 1);
  status(node([cli, 'demo', '--offline', '--offline']), 2);
  assert.equal(readFileSync(reportPath, 'utf8'), before);

  for (const command of ['coverage', 'explain', 'compare', 'verify']) {
    const noPins = node([cli, command, history, '--trusted-key', key]);
    status(noPins, 2);
    assert.equal(noPins.stdout, '');
    const noKey = node([cli, command, history, '--pins', pins]);
    status(noKey, 2);
    assert.equal(noKey.stdout, '');
  }
  status(node([cli, 'coverage', history, '--trusted-key', key, '--pins', pins, '--json', '--html']), 2);

  const wrongKey = join(directory, 'wrong.pub.pem');
  writeFileSync(wrongKey, generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }));
  const wrongPins = join(directory, 'wrong.json');
  const changedPins = JSON.parse(readFileSync(pins, 'utf8'));
  changedPins.head = 'sha256:' + '0'.repeat(64);
  writeFileSync(wrongPins, JSON.stringify(changedPins));
  const tampered = join(directory, 'tampered.json');
  const changedHistory = JSON.parse(readFileSync(history, 'utf8'));
  changedHistory.snapshots[0].signature = '0'.repeat(128);
  writeFileSync(tampered, JSON.stringify(changedHistory));
  for (const [file, trustedKey, sitePins] of [[history, wrongKey, pins], [history, key, wrongPins], [tampered, key, pins]]) {
    const result = node([cli, 'verify', file, '--trusted-key', trustedKey, '--pins', sitePins, '--json']);
    status(result, 1);
    assert.match(result.stderr, /Coverage review refused/u);
    assert.equal(result.stdout, '');
  }
});

test('CLI reports the package version and keeps legacy help and receipts available', () => {
  const version = node([cli, '--version']);
  status(version);
  assert.equal(version.stdout.trim(), 'predator-verify ' + packageMetadata.version);
  const help = node([cli, '--help']);
  status(help);
  for (const command of ['receipt', 'chain', 'coverage', 'demo', 'import', 'analyze', 'passport', 'trust']) {
    assert.ok(help.stdout.includes('predator-verify ' + command) || help.stdout.includes('<' + command + '|'));
  }
  status(node([cli, 'fixtures', '--offline']));
  status(node([cli, 'receipt']), 2);
});

test('repeated packaging, offline npm install, installed CLI and explicit owner signature', {
  skip: process.env.npm_execpath ? false : 'Run npm test to exercise local npm packaging.',
  timeout: 90000,
}, t => {
  const directory = scratch(t);
  const output = join(directory, 'release');
  const npm = process.env.npm_execpath;
  status(node([release, 'pack', output], { timeout: 60000 }));

  const archive = join(output, packageMetadata.name + '-' + packageMetadata.version + '.tgz');
  assert.ok(existsSync(archive));
  assert.equal(existsSync(join(output, 'SHA256SUMS.sig')), false);
  status(node([release, 'verify', output]));
  status(node([release, 'sign', output]), 2);

  const installation = join(directory, 'install');
  mkdirSync(installation);
  const npmOptions = { cwd: installation };
  const cache = join(directory, 'empty-npm-cache');
  status(node([npm, 'init', '--yes', '--offline'], npmOptions));
  status(node([npm, 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock',
    '--cache', cache, archive], npmOptions));
  const installedDemo = join(directory, 'installed-demo');
  status(node([npm, 'exec', '--offline', '--cache', cache, '--', 'predator-verify', 'demo', installedDemo], npmOptions));
  assert.ok(existsSync(join(installedDemo, 'report.html')));
  for (const command of ['import', 'analyze', 'passport', 'trust']) {
    status(node([npm, 'exec', '--offline', '--cache', cache, '--', 'predator-verify', command, '--help'], npmOptions));
  }
  status(node(['--input-type=module', '--eval',
    'for (const name of ["coverage", "adapters", "intelligence", "passport", "trust"]) await import("aether-predator-verify/" + name);'],
  npmOptions));
  assert.ok(existsSync(join(installation, 'node_modules', packageMetadata.name, 'web', 'index.html')));

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const ownerKey = join(directory, 'owner.pem');
  const ownerPublic = join(directory, 'owner.pub.pem');
  writeFileSync(ownerKey, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(ownerPublic, publicKey.export({ type: 'spki', format: 'pem' }));
  status(node([release, 'sign', output, '--key', ownerKey]));
  status(node([release, 'sign', output, '--key', ownerKey]), 1);
  status(node([release, 'verify', output, '--trusted-key', ownerPublic]));
  const incorrectPublic = join(directory, 'incorrect.pub.pem');
  writeFileSync(incorrectPublic, generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }));
  status(node([release, 'verify', output, '--trusted-key', incorrectPublic]), 1);

  appendFileSync(archive, 'tamper');
  status(node([release, 'verify', output]), 1);
  status(node([release, 'verify', output, '--trusted-key', ownerPublic]), 1);
});
