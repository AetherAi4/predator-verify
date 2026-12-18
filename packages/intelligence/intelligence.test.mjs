// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { canonical, fingerprint, HISTORY, PINS, signatureMessage, SNAPSHOT, verifyCoverage } from '../coverage/coverage.mjs';
import { analyze, INTELLIGENCE } from './intelligence.mjs';

const digest = input => 'sha256:' + createHash('sha256').update(input).digest('hex');
const signer = () => generateKeyPairSync('ed25519');
function row(asset, answer, observed_ms, options = {}) {
  return {
    asset, check: 'configuration', answer, context: digest(options.context ?? 'shared-approved-context'),
    evidence: answer === 'unknown' ? null : digest(options.evidence ?? asset + ':' + observed_ms),
    observed_ms, expires_ms: answer === 'unknown' ? null : (options.expires ?? 200),
    cached: options.cached ?? false,
  };
}
function makeHistory(sweeps, options = {}) {
  const {publicKey, privateKey} = options.signer ?? signer();
  const assessment = options.assessment ?? 'synthetic-review';
  const snapshots = [];
  for (const {rows, at_ms, complete = true} of sweeps) {
    const statement = {
      schema: SNAPSHOT, assessment, sequence: snapshots.length,
      previous: snapshots.length ? fingerprint(snapshots.at(-1)) : null,
      at_ms, complete, source_digest: digest((options.source ?? 'synthetic-source') + ':' + at_ms), rows,
    };
    snapshots.push({
      alg: 'ed25519', statement, signature: sign(null, signatureMessage(statement), privateKey).toString('hex'),
    });
  }
  return {
    historyText: canonical({schema: HISTORY, snapshots}),
    pinsText: canonical({
      schema: PINS, assessment, key: digest(publicKey.export({type: 'spki', format: 'der'})),
      head: fingerprint(snapshots.at(-1)), baseline: options.noBaseline ? null : fingerprint(snapshots[0]),
      cutoff_ms: options.cutoff ?? 100,
    }),
    keyPem: publicKey.export({type: 'spki', format: 'pem'}),
  };
}

function regression() {
  return makeHistory([
    {at_ms: 10, rows: [
      row('db', 'different', 10), row('cache', 'matches', 10), row('api', 'different', 10),
      row('expiry', 'different', 10), row('unknown', 'different', 10), row('scope', 'different', 10),
    ]},
    {at_ms: 20, rows: [row('api', 'different', 20)]},
    {at_ms: 30, rows: [
      row('cache', 'matches', 10, {cached: true}), row('api', 'matches', 30),
      row('expiry', 'matches', 30, {expires: 100}), row('unknown', 'unknown', 30),
      row('scope', 'matches', 30, {context: 'other-context'}), row('extra', 'matches', 30),
    ]},
  ]);
}

test('findings decline with coverage loss while comparable matches and additional scope stay distinct', () => {
  const history = regression();
  const report = analyze({histories: [history]});
  const source = report.sources[0];
  const rows = new Map(source.rows.map(item => [item.asset, item]));
  assert.equal(report.schema, INTELLIGENCE);
  assert.equal(source.trust, 'producer_signature_verified_by_cli');
  assert.equal(source.coverage_review_digest, fingerprint(verifyCoverage(history.historyText, history.pinsText, history.keyPem)));
  assert.equal(source.versus_baseline.decline_with_coverage_loss, true);
  assert.equal(source.versus_baseline.reference_reported_differences, 5);
  assert.equal(source.versus_baseline.lost_comparable_coverage, 5);
  assert.equal(source.versus_baseline.comparable_new_matches, 1);
  assert.equal(source.versus_previous.comparable_new_matches, 1);
  assert.equal(source.versus_previous.decline_with_coverage_loss, false);
  assert.deepEqual([source.expected, source.expected_reported, source.expected_missing, source.additional], [6, 5, 1, 1]);
  assert.equal(rows.get('db').missing_sweeps, 2);
  assert.deepEqual(rows.get('db').gaps, ['missing']);
  assert.equal(rows.get('db').lineage[0].evidence, digest('db:10'));
  assert.equal(rows.get('db').lineage[0].envelope_digest, source.timeline[0].envelope_digest);
  assert.equal(source.timeline[1].previous, source.timeline[0].envelope_digest);
  assert.deepEqual(rows.get('cache').gaps, ['cached', 'reused']);
  assert.deepEqual(rows.get('expiry').gaps, ['expired']);
  assert.deepEqual(rows.get('unknown').gaps, ['unknown']);
  assert.deepEqual(rows.get('scope').gaps, ['context_changed']);
  assert.equal(rows.get('extra').membership, 'additional');
  assert.equal(canonical(report), canonical(analyze({histories: [history]})));
});

test('absence without a baseline, history replays and partial sweeps preserve uncertainty', () => {
  const history = makeHistory([
    {at_ms: 10, rows: [row('db', 'different', 10, {evidence: 'digest-one'}), row('old', 'different', 10)]},
    {at_ms: 20, rows: [row('db', 'different', 20, {evidence: 'digest-two'})]},
    {at_ms: 30, complete: false, rows: [row('db', 'matches', 30, {evidence: 'digest-one'})]},
  ], {noBaseline: true});
  const {sources: [source]} = analyze({histories: [history]});
  assert.equal(source.expected, null);
  assert.equal(source.versus_baseline, null);
  assert.equal(source.versus_previous.comparable_new_matches, 0);
  assert.equal(source.versus_previous.decline_with_coverage_loss, true);
  assert.deepEqual(source.rows[0].gaps, ['incomplete', 'reused']);
  assert.equal(source.rows[0].latest.reused_from_sequence, 0);
  assert.equal(source.rows[1].missing_sweeps, 2);
  assert.deepEqual(source.rows[1].gaps, ['missing', 'incomplete']);
});

test('same assessment, check, asset, context and observation time yield distinct pinned opposing assertions', () => {
  const primary = makeHistory([{at_ms: 40, rows: [row('db', 'matches', 30)]}], {source: 'producer-a'});
  const peer = makeHistory([{at_ms: 50, rows: [row('db', 'different', 30, {evidence: 'peer-evidence'})]}], {source: 'producer-b'});
  const a = analyze({histories: [primary, peer]});
  assert.equal(a.opposing_reports.length, 1);
  const [pair] = a.opposing_reports;
  assert.equal(pair.status, 'opposing_separately_pinned_assertions');
  assert.notEqual(pair.observations[0].key, pair.observations[1].key);
  assert.notEqual(pair.observations[0].evidence, pair.observations[1].evidence);
  assert.equal(canonical(a), canonical(analyze({histories: [peer, primary]})));
});

test('declines opposition when times, contexts, source/evidence digests or signers do not support comparison', () => {
  const key = signer();
  const primary = makeHistory([{at_ms: 40, rows: [row('db', 'matches', 30)]}], {source: 'producer-a', signer: key});
  for (const example of [
    {rowOptions: {context: 'changed'}, reason: 'different_context'},
    {at: 31, reason: 'different_observation_time'},
    {rowOptions: {expires: 100}, reason: 'unavailable_evidence'},
    {rowOptions: {evidence: 'db:30'}, reason: 'common_lineage'},
    {historyOptions: {source: 'producer-a'}, at_ms: 40, reason: 'common_lineage'},
    {historyOptions: {signer: key}, reason: 'common_lineage'},
  ]) {
    const peer = makeHistory([{
      at_ms: example.at_ms ?? 50,
      rows: [row('db', 'different', example.at ?? 30, {evidence: 'peer-evidence', ...example.rowOptions})],
    }], {source: 'producer-b', ...example.historyOptions});
    const [pair] = analyze({histories: [primary, peer]}).opposing_reports;
    assert.equal(pair.status, 'comparison_declined');
    assert.deepEqual(pair.reasons, [example.reason]);
  }
  for (const peer of [
    makeHistory([{at_ms: 50, rows: [row('db', 'different', 30)]}], {assessment: 'other-review'}),
    makeHistory([{at_ms: 50, rows: [row('other', 'different', 30)]}]),
    makeHistory([{at_ms: 50, rows: [{...row('db', 'different', 30), check: 'other-check'}]}]),
  ]) assert.deepEqual(analyze({histories: [primary, peer]}).opposing_reports, []);
});

test('tampered secondary input, different cutoff, substituted key and duplicate input fail closed', () => {
  const history = regression();
  const other = regression();
  assert.throws(() => analyze({histories: [history, {...other, keyPem: history.keyPem}]}), /Trusted key/);
  const tampered = JSON.parse(other.historyText);
  tampered.snapshots[0].statement.rows[0].answer = 'matches';
  assert.throws(() => analyze({histories: [history, {...other, historyText: canonical(tampered)}]}), /signature/i);
  assert.throws(() => analyze({histories: [history, history]}), /Duplicate signed head/);
  assert.throws(() => analyze({histories: [history], cutoff_ms: 101}), /pinned cutoff/);
  const pins = JSON.parse(other.pinsText);
  assert.throws(() => analyze({histories: [history, {...other, pinsText: canonical({...pins, cutoff_ms: 101})}]}), /pinned cutoff/);
  assert.throws(() => analyze({histories: [history, {...other, pinsText: canonical({...pins, head: digest('bad')})}]}), /pinned head/);
});

const external = {
  schema: 'predator.verify-import/v1', trust: 'unverified_external_report',
  source: {format: 'sarif', version: '2.1.0', sha256: digest('synthetic import bytes'), bytes: 37},
  records: [{kind: 'finding', message: 'not projected', lineage: {pointer: '/runs/0/results/0', sha256: digest('record')}}],
};

test('adapter documents remain unsigned with unknown coverage and no freshness or conflict inference', () => {
  const report = analyze({adapters: [external], histories: [regression()]});
  const [result] = report.imports;
  assert.equal(result.trust, 'unverified_external_report');
  assert.equal(result.declared_source_digest, external.source.sha256);
  assert.equal(result.records_by_kind.finding, 1);
  assert.equal(result.completeness, 'unknown');
  assert.equal(result.freshness, 'unknown');
  assert.equal(result.scope, 'unknown');
  assert.deepEqual(report.opposing_reports, []);
  assert.doesNotMatch(canonical(result), /not projected|\/runs/);
  assert.equal(analyze({adapters: [external]}).cutoff_ms, null);
  assert.throws(() => analyze({adapters: [{...external, trust: 'verified'}]}), /unsigned/);
  assert.throws(() => analyze({adapters: [external, external]}), /Duplicate adapter/);
});

test('standalone CLI verifies from disk and emits no report on refusal', () => {
  const dir = mkdtempSync(join(tmpdir(), 'predator-intelligence-'));
  try {
    const input = regression();
    const history = join(dir, 'history.json');
    const pins = join(dir, 'pins.json');
    const key = join(dir, 'key.pem');
    writeFileSync(history, input.historyText);
    writeFileSync(pins, input.pinsText);
    writeFileSync(key, input.keyPem);
    const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
    const run = args => spawnSync(process.execPath, [cli, history, '--pins', pins, '--trusted-key', key, ...args],
      {encoding: 'utf8'});
    const result = run(['--json']);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, canonical(analyze({histories: [input]})) + '\n');
    assert.match(result.stderr, /Canonical intelligence SHA-256:/);
    assert.match(run([]).stdout, /Fewer differences coincide with lost coverage/);
    writeFileSync(key, regression().keyPem);
    const refused = run(['--json']);
    assert.equal(refused.status, 1, refused.stderr);
    assert.equal(refused.stdout, '');
    assert.equal(run(['--unknown-flag']).status, 2);
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});

test('normalized adapter CLI reads strictly bounded regular local files and refuses remote and malformed inputs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pv-intelligence-import-'));
  try {
    const file = join(dir, 'normalized.json');
    const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
    const run = path => spawnSync(process.execPath, [cli, '--adapter', path, '--json'], {encoding: 'utf8'});
    writeFileSync(file, JSON.stringify(external));
    const result = run(file);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).imports[0].trust, 'unverified_external_report');
    for (const value of [
      JSON.stringify(external).replace('"trust":', '"trust":"unverified_external_report","trust":'),
      JSON.stringify({...external, extra: '['}).replace('"["', '['.repeat(65) + '0' + ']'.repeat(65)),
      JSON.stringify({...external, source: {...external.source, version: ''}}),
      JSON.stringify({...external, source: {...external.source, version: 'x'.repeat(2049)}}),
    ]) {
      writeFileSync(file, value);
      const refused = run(file);
      assert.equal(refused.status, 1, refused.stderr);
      assert.equal(refused.stdout, '');
    }
    for (const path of ['https://example.invalid/normalized.json', '//example.invalid/normalized.json']) {
      const refused = run(path);
      assert.equal(refused.status, 2, refused.stderr);
      assert.equal(refused.stdout, '');
    }
    const nonfile = run(dir);
    assert.equal(nonfile.status, 1);
    assert.equal(nonfile.stdout, '');
  } finally {
    rmSync(join(dir, 'normalized.json'), {force: true});
    rmdirSync(dir);
  }
});
