// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  compareEvidenceImports, importEvidence, IMPORT_FORMATS, IMPORT_SCHEMA, MAX_INPUT_BYTES, MAX_RECORDS,
} from './adapters.mjs';
import { importMain } from './cli.mjs';

const bytes = value => Buffer.from(JSON.stringify(value));
const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  subject: [{ name: 'synthetic.tar', digest: { sha256: 'a'.repeat(64) } }],
  predicateType: 'https://example.invalid/test/fixture/v1',
  predicate: {},
};
const envelope = {
  payloadType: 'application/vnd.in-toto+json',
  payload: bytes(statement).toString('base64'),
  signatures: [{ keyid: 'synthetic', sig: 'AA==' }],
};
const sigstoreBundle = {
  mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
  verificationMaterial: {},
  dsseEnvelope: envelope,
};
const semgrepFinding = {
  check_id: 'example.rule',
  path: 'src/sample.txt',
  start: { line: 3, col: 1, offset: 9 },
  end: { line: 3, col: 2, offset: 10 },
  extra: { severity: 'WARNING', lines: 'SYNTHETIC_SNIPPET_DO_NOT_PROJECT', is_ignored: false },
};
const cases = {
  sarif: [
    { version: '2.1.0', runs: [{
      tool: { driver: { name: 'Semgrep', rules: [{ id: 'example.rule' }] } },
      artifacts: [{ location: { uri: 'src/sample.txt', uriBaseId: 'SRCROOT' } }],
      results: [{ ruleIndex: 0, level: 'warning', message: { text: 'synthetic result' },
        locations: [{ physicalLocation: { artifactLocation: { index: 0 }, region: { startLine: 3 } } }] }],
    }] },
    ['finding'],
  ],
  cyclonedx: [
    { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
      components: [{ type: 'application', name: 'synthetic',
        components: [{ type: 'library', name: 'sub', purl: 'pkg:generic/sub@1' }] }],
      vulnerabilities: [{ id: 'SYNTHETIC-01', affects: [{ ref: 'pkg:generic/sub@1' }] }],
    },
    ['component', 'component', 'finding'],
  ],
  spdx: [
    { spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT', name: 'synthetic', dataLicense: 'CC0-1.0',
      documentNamespace: 'https://example.invalid/synthetic',
      packages: [{ SPDXID: 'SPDXRef-Component', name: 'sample', versionInfo: '1',
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:generic/sample@1' }] }],
    },
    ['component'],
  ],
  trivy: [
    { SchemaVersion: 2, ArtifactName: 'synthetic:1', ArtifactType: 'container_image', Results: [{
      Target: 'synthetic:1',
      Vulnerabilities: [{ VulnerabilityID: 'SYNTHETIC-01', PkgName: 'sample', Severity: 'LOW' }],
      Misconfigurations: [{ ID: 'SYNTHETIC-RULE', Status: 'FAIL' }],
      Secrets: [{ RuleID: 'SYNTHETIC-SECRET', Match: 'SYNTHETIC_SECRET_DO_NOT_PROJECT', StartLine: 1 }],
      Licenses: [{ Name: 'MIT' }],
    }] },
    ['finding', 'finding', 'finding', 'finding'],
  ],
  grype: [
    { descriptor: { name: 'grype', version: '0.91.0' }, matches: [{
      vulnerability: { id: 'SYNTHETIC-01', severity: 'Low', namespace: 'example:synthetic' },
      artifact: { name: 'sample', purl: 'pkg:generic/sample@1', version: '1' },
    }], ignoredMatches: [{
      vulnerability: { id: 'SYNTHETIC-02' }, artifact: { name: 'sample', version: '1' },
    }] },
    ['finding', 'finding'],
  ],
  semgrep: [
    { version: '1.100.0', errors: [], paths: { scanned: ['src/sample.txt'] }, results: [semgrepFinding] },
    ['finding'],
  ],
  scorecard: [
    { repo: { name: 'example.invalid/work/synthetic' }, scorecard: { version: 'v5.0.0' },
      score: 3.33, checks: [{ name: 'Synthetic', score: -1 }, { name: 'SyntheticOther', score: 4 }] },
    ['check', 'check'],
  ],
  'in-toto': [statement, ['subject']],
  sigstore: [sigstoreBundle, ['signature', 'subject']],
};

for (const [format, [document, kinds]] of Object.entries(cases)) {
  test(format + ' projects its supported records with deterministic unverified lineage', () => {
    const input = bytes(document);
    const report = importEvidence(input, { format });
    assert.equal(report.schema, IMPORT_SCHEMA);
    assert.equal(report.trust, 'unverified_external_report');
    assert.equal(report.source.format, format);
    assert.match(report.source.sha256, /^sha256:[a-f0-9]{64}$/);
    assert.equal(report.source.bytes, input.length);
    assert.deepEqual(report.records.map(row => row.kind), kinds);
    for (const record of report.records) {
      assert.match(record.lineage.pointer, /^\//);
      assert.match(record.lineage.sha256, /^sha256:[a-f0-9]{64}$/);
    }
    assert.deepEqual(importEvidence(input, { format, expectedSha256: report.source.sha256 }), report);
    assert.doesNotMatch(JSON.stringify(report), /SYNTHETIC_(?:SECRET|SNIPPET)_DO_NOT_PROJECT/);
    assert.throws(() => importEvidence(bytes({}), { format }));
  });
}

test('explicit version and format refusals', () => {
  assert.deepEqual(IMPORT_FORMATS, Object.keys(cases));
  const revisions = [
    ['sarif', 'version', '2.0'],
    ['cyclonedx', 'specVersion', '2.0'],
    ['spdx', 'spdxVersion', 'SPDX-3.0'],
    ['trivy', 'SchemaVersion', 3],
    ['grype', 'descriptor', { name: 'grype', version: '2.0.0' }],
    ['semgrep', 'version', '2.0.0'],
    ['scorecard', 'scorecard', { version: '6.0.0' }],
    ['in-toto', '_type', 'https://in-toto.io/Statement/v2'],
    ['sigstore', 'mediaType', 'application/vnd.dev.sigstore.bundle.v0.4+json'],
  ];
  for (const [format, key, value] of revisions) {
    assert.throws(() => importEvidence(bytes({ ...cases[format][0], [key]: value }), { format }));
  }
  for (const format of [undefined, 'constructor', '__proto__', 'xml']) {
    assert.throws(() => importEvidence(bytes(cases.sarif[0]), { format }), /Unsupported import format/);
  }
});

test('interprets scope and flags without implying scan outcome or remediation', () => {
  const sarif = importEvidence(bytes(cases.sarif[0]), { format: 'sarif' });
  assert.equal(sarif.records[0].scope, 'src/sample.txt');
  assert.equal(sarif.records[0].id, 'example.rule');
  assert.equal(sarif.records[0].attributes.uri_base_id, 'SRCROOT');
  assert.deepEqual(importEvidence(bytes(cases.cyclonedx[0]), { format: 'cyclonedx' })
    .records[0].lineage.omitted, ['components']);
  assert.equal(importEvidence(bytes(cases.grype[0]), { format: 'grype' }).records[1].attributes.status,
    'ignored');
  const empty = importEvidence(bytes({ version: '2.1.0', runs: [] }), { format: 'sarif' });
  assert.deepEqual(empty.records, []);
  assert.equal(empty.complete, undefined);
  assert.equal(empty.trust, 'unverified_external_report');
});

test('attestation encodings inspect declarations and record only signature presence', () => {
  const inspected = importEvidence(bytes(envelope), { format: 'in-toto' });
  assert.equal(inspected.records[0].attributes.status, 'present_unverified');
  assert.equal(inspected.records[1].lineage.document, '/payload');
  assert.equal(inspected.records[1].lineage.encoding, 'base64');
  assert.equal(inspected.records[1].attributes.digests.sha256, 'a'.repeat(64));
  const bundle = { ...sigstoreBundle, dsseEnvelope: undefined, messageSignature: {
    messageDigest: { algorithm: 'SHA2_256', digest: Buffer.alloc(32).toString('base64') }, signature: 'AA==',
  } };
  const message = importEvidence(bytes(bundle), { format: 'sigstore' }).records[0];
  assert.equal(message.kind, 'signature');
  assert.equal(message.attributes.status, 'present_unverified');
  assert.equal(message.attributes.declared_artifact_digest, '0'.repeat(64));
  assert.throws(() => importEvidence(bytes({ ...bundle, dsseEnvelope: envelope }), { format: 'sigstore' }),
    /Exactly one/);
  assert.throws(() => importEvidence(bytes({
    ...sigstoreBundle, dsseEnvelope: { ...envelope, signatures: [...envelope.signatures, ...envelope.signatures] },
  }), { format: 'sigstore' }), /signature count/);
  assert.throws(() => importEvidence(bytes({ ...envelope, payload: envelope.payload + '!' }), { format: 'in-toto' }),
    /Invalid base64/);
  assert.throws(() => importEvidence(bytes({ ...envelope, payload: Buffer.from('{"a":1,"a":2}').toString('base64') }),
    { format: 'in-toto' }), /Duplicate JSON member/);
  assert.throws(() => importEvidence(bytes({ ...statement, subject: [{ digest: { sha256: 'aabb' } }] }),
    { format: 'in-toto' }), /Invalid in-toto subject digest/);
});

test('refuses ambiguous Unicode, duplicate members, malformed JSON, unsafe numbers and excessive inputs', () => {
  const importSarif = value => importEvidence(value, { format: 'sarif' });
  const valid = '{"version":"2.1.0","runs":[]}';
  for (const invalid of [
    '{"version":"2.1.0","runs":[],"r\\u0075ns":[]}',
    '{"version":"2.1.0","runs":[],"s":"\\ud800"}',
    '{"version":"2.1.0","runs":[],"n":1e309}',
    '{"version":"2.1.0","runs":[],"n":9007199254740992}',
    '{"version":"2.1.0","runs":[],}',
    valid + ' {}',
    '\uFEFF' + valid,
    '{"version":"2.1.0","runs":[],"deep":' + '['.repeat(65) + '0' + ']'.repeat(65) + '}',
    '{"version":"2.1.0","runs":[],"many":[' + '0,'.repeat(500_000) + '0]}',
  ]) assert.throws(() => importSarif(Buffer.from(invalid)));
  assert.throws(() => importSarif(Buffer.from([0xc3, 0x28])), /UTF-8/);
  assert.throws(() => importSarif(Buffer.alloc(MAX_INPUT_BYTES + 1)), /import limit/);
  const [sample] = cases.semgrep;
  assert.throws(() => importEvidence(bytes({
    ...sample, results: Array(MAX_RECORDS + 1).fill(semgrepFinding),
  }), { format: 'semgrep' }), /record limit/);
  assert.throws(() => importEvidence(bytes({
    ...sample, results: [{ ...semgrepFinding, path: 'x'.repeat(2049) }],
  }), { format: 'semgrep' }), /Invalid string/);
});

test('source digest detects changed bytes and fragment digest detects changed reported evidence', () => {
  const [sample] = cases.semgrep;
  const original = importEvidence(bytes(sample), { format: 'semgrep' });
  const changed = {
    ...sample, results: [{ ...semgrepFinding, extra: { ...semgrepFinding.extra, severity: 'ERROR' } }],
  };
  assert.throws(() => importEvidence(bytes(changed), {
    format: 'semgrep', expectedSha256: original.source.sha256,
  }), /SHA-256 did not match/);
  const altered = importEvidence(bytes(changed), { format: 'semgrep' });
  assert.notEqual(original.records[0].lineage.sha256, altered.records[0].lineage.sha256);
  const reformatted = importEvidence(Buffer.from(JSON.stringify(sample, null, 2)), { format: 'semgrep' });
  assert.notEqual(original.source.sha256, reformatted.source.sha256);
  assert.deepEqual(original.records, reformatted.records);
});

test('compare reports exact scoped membership, differences, duplicates and unsupported matches', () => {
  const [sample] = cases.semgrep;
  const before = bytes(sample);
  const context = { format: 'semgrep', context: 'same-rules-and-target' };
  const compare = after => compareEvidenceImports(before, bytes(after), context);
  assert.equal(compare(sample).rows[0].status, 'same_reported_fields');
  assert.equal(compare({ ...sample, results: [] }).rows[0].status, 'reported_before_only');
  assert.equal(compare({ ...sample, results: [semgrepFinding, semgrepFinding] }).rows[0].status, 'ambiguous');
  assert.equal(compare({ ...sample, results: [
    { ...semgrepFinding, extra: { ...semgrepFinding.extra, severity: 'ERROR' } },
  ] }).rows[0].status, 'changed_reported_fields');
  assert.throws(() => compare({ ...sample, version: '1.101.0' }), /versions differ/);
  assert.throws(() => compareEvidenceImports(before, before, { format: 'semgrep' }), /context label/);
  const sigstore = bytes(sigstoreBundle);
  const inspected = compareEvidenceImports(sigstore, sigstore, { ...context, format: 'sigstore' });
  assert.equal(inspected.unmatched.before.length, 1);
  assert.equal(inspected.trust, 'unverified_external_report');
});

test('CLI handler reads one bounded local file and has usage and refusal exits', () => {
  const directory = mkdtempSync(join(tmpdir(), 'pv-import-'));
  const path = join(directory, 'synthetic.json');
  const output = [];
  const errors = [];
  const streams = {
    stdout: { write: chunk => output.push(chunk) },
    stderr: { write: chunk => errors.push(chunk) },
  };
  const run = args => importMain(['import', ...args], streams);
  try {
    writeFileSync(path, bytes(cases.sarif[0]));
    assert.equal(run(['--help']), 0);
    assert.match(output.pop(), /--format/);
    assert.equal(run([path, '--format', 'sarif']), 0);
    assert.equal(JSON.parse(output.pop()).trust, 'unverified_external_report');
    assert.equal(run([path, '--format', 'sarif', '--format', 'sarif']), 2);
    assert.equal(run(['https://example.invalid/test.json', '--format', 'sarif']), 2);
    assert.equal(run([path, '--format', 'sarif', '--expect-sha256', 'sha256:' + '0'.repeat(64)]), 1);
    assert.match(errors.at(-1), /SHA-256 did not match/);
    assert.equal(run([directory, '--format', 'sarif']), 1);
    assert.equal(output.length, 0);
  } finally {
    rmSync(path, { force: true });
    rmdirSync(directory);
  }
});
