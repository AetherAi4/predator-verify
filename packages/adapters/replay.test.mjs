// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareEvidenceImports, importEvidence, reproduceEvidenceImport } from './adapters.mjs';
import { importMain } from './cli.mjs';
import { isLocalPath, readLocalFile } from './local-file.mjs';
import { MAX_INPUT_BYTES, parseStrictJson } from './strict-json.mjs';

const bytes = value => Buffer.from(JSON.stringify(value));
const format = 'sarif';
const context = 'same-tool-rules-and-target';
const finding = {ruleId: 'synthetic-rule', level: 'warning', message: {text: 'synthetic'},
  locations: [{physicalLocation: {artifactLocation: {uri: 'sample.txt'}}}]};
const sample = results => ({version: '2.1.0', runs: [{tool: {driver: {name: 'synthetic'}}, results}]});
const before = bytes(sample([finding]));
const after = bytes(sample([{...finding, level: 'error'}]));
const beforeReport = importEvidence(before, {format});
const afterReport = importEvidence(after, {format});

test('compare verifies separately held before and after byte commitments and never promotes trust', () => {
  const opts = {format, context, expectedBeforeSha256: beforeReport.source.sha256,
    expectedAfterSha256: afterReport.source.sha256};
  const result = compareEvidenceImports(before, after, opts);
  assert.equal(result.trust, 'unverified_external_report');
  assert.equal(result.rows[0].status, 'changed_reported_fields');
  assert.deepEqual(result, compareEvidenceImports(before, after, opts));
  assert.throws(() => compareEvidenceImports(after, after, opts), /SHA-256 did not match/);
  assert.throws(() => compareEvidenceImports(before, before, opts), /SHA-256 did not match/);
  assert.equal(compareEvidenceImports(before, bytes(sample([])), {format, context}).rows[0].status, 'reported_before_only');
});

test('reproduce checks the entire supplied normalized projection, including lineage and source identity', () => {
  const normalized = Buffer.from(JSON.stringify(beforeReport, null, 2));
  const opts = {format, expectedSha256: beforeReport.source.sha256};
  assert.deepEqual(reproduceEvidenceImport(before, normalized, opts), beforeReport);
  assert.throws(() => reproduceEvidenceImport(after, normalized, opts), /SHA-256 did not match/);
  assert.throws(() => reproduceEvidenceImport(after, normalized, {format}), /does not match/);
  for (const mutate of [
    doc => { doc.trust = 'verified'; },
    doc => { doc.records = []; },
    doc => { doc.records[0].attributes.severity = 'error'; },
    doc => { doc.records[0].lineage.pointer += '/tampered'; },
    doc => { doc.source.sha256 = afterReport.source.sha256; },
    doc => { doc.extra = 'unexpected'; },
  ]) {
    const value = structuredClone(beforeReport);
    mutate(value);
    assert.throws(() => reproduceEvidenceImport(before, bytes(value), opts), /does not match/);
  }
  const duplicate = Buffer.from(JSON.stringify(beforeReport).replace('"trust":', '"trust":"unverified_external_report","trust":'));
  assert.throws(() => reproduceEvidenceImport(before, duplicate, opts), /Duplicate JSON member/);
});

test('normalized parsing has an explicit larger byte budget but refuses depth and duplicate-key ambiguity', () => {
  const bigger = bytes('a'.repeat(MAX_INPUT_BYTES));
  assert.throws(() => parseStrictJson(bigger), /byte limit/);
  assert.equal(parseStrictJson(bigger, {normalized: true}).length, MAX_INPUT_BYTES);
  for (const invalid of ['{"a":1,"a":2}', '['.repeat(65) + '0' + ']'.repeat(65)]) {
    assert.throws(() => parseStrictJson(Buffer.from(invalid), {normalized: true}));
  }
});

test('CLI comparison and raw-source projection replay expose only unsigned results and refuse bad commitments', () => {
  const directory = mkdtempSync(join(tmpdir(), 'pv-replay-'));
  try {
    const first = join(directory, 'before.json');
    const second = join(directory, 'after.json');
    const replay = join(directory, 'normalized.json');
    writeFileSync(first, before);
    writeFileSync(second, after);
    writeFileSync(replay, bytes(beforeReport));
    const output = [], errors = [];
    const streams = {stdout: {write: chunk => output.push(chunk)}, stderr: {write: chunk => errors.push(chunk)}};
    const run = args => importMain(['import', first, '--format', format, ...args], streams);
    assert.equal(run(['--compare-after', second, '--context', context,
      '--expect-sha256', beforeReport.source.sha256, '--expect-after-sha256', afterReport.source.sha256]), 0);
    assert.equal(JSON.parse(output.pop()).rows[0].status, 'changed_reported_fields');
    assert.equal(run(['--reproduce', replay, '--expect-sha256', beforeReport.source.sha256]), 0);
    assert.deepEqual(JSON.parse(output.pop()), beforeReport);
    assert.equal(run(['--compare-after', second, '--context', context,
      '--expect-after-sha256', beforeReport.source.sha256]), 1);
    assert.match(errors.at(-1), /SHA-256 did not match/);
    writeFileSync(replay, bytes({...beforeReport, trust: 'verified'}));
    assert.equal(run(['--reproduce', replay]), 1);
    assert.equal(run(['--compare-after', second]), 2);
    assert.equal(run(['--context', context]), 2);
    assert.equal(run(['--expect-after-sha256', afterReport.source.sha256]), 2);
    assert.equal(run(['--compare-after', second, '--context', context, '--reproduce', replay]), 2);
    assert.equal(run(['--reproduce', 'https://example.invalid/input']), 2);
    assert.equal(run(['--compare-after', '//example.invalid/input', '--context', context]), 2);
    assert.equal(output.length, 0);
    assert.throws(() => readLocalFile(directory, 4096), /regular local file/);
    assert.throws(() => readLocalFile(first, 1), /byte limit/);
    assert.deepEqual(readLocalFile(first, before.length), before);
  } finally {
    for (const name of ['before.json', 'after.json', 'normalized.json']) rmSync(join(directory, name), {force: true});
    rmdirSync(directory);
  }
});

test('reject lexical remote, device and invalid local path inputs before opening', () => {
  for (const path of ['https://example.invalid/data', 'file:///tmp/data', '//example.invalid/share/data',
    '\\\\example.invalid\\share\\data', '\\\\?\\C:\\data', 'abc\u0000def', '']) {
    assert.equal(isLocalPath(path), false, path);
  }
  if (process.platform === 'win32') {
    for (const path of ['NUL', 'C:\\data\\file:stream', 'C:\\data\\COM1.txt']) {
      assert.equal(isLocalPath(path), false, path);
    }
  }
  assert.equal(isLocalPath('sample.json'), true);
});
