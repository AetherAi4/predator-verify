// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { canonical, fingerprint, HISTORY, PINS, signatureMessage, SNAPSHOT } from '../coverage/coverage.mjs';
import { createPassport, verifyPassport } from '../passport/index.mjs';
import { byteDigest, publicKey } from '../passport/format.mjs';
import { createReviewerAttestation, signTrustPolicy, TRUST_CHECKPOINT, TRUST_POLICY,
  verifyTrust, verifyTrustPolicy, verifyTrustPolicyHistory, createTrustPolicyHistory, TRUST_POLICY_HISTORY,
  createWitnessReceipt, verifyWitnessReceipt, WITNESS_PINS } from './index.mjs';

function keyPair() {
  const { publicKey: pub, privateKey } = generateKeyPairSync('ed25519');
  const publicPem = pub.export({ type: 'spki', format: 'pem' });
  return { publicPem, privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    digest: publicKey(publicPem).fingerprint, privateKey };
}

function fixture({ requireReviewer = false } = {}) {
  const authority = keyPair();
  const producer = keyPair();
  const reviewer = keyPair();
  const intruder = keyPair();
  const evidence = byteDigest(Buffer.from('synthetic evidence reference'));
  const context = byteDigest(Buffer.from('synthetic context'));
  const snapshots = [];
  for (const [sequence, at_ms] of [100, 200].entries()) {
    const statement = { schema: SNAPSHOT, assessment: 'sample', sequence, at_ms,
      previous: sequence ? fingerprint(snapshots.at(-1)) : null,
      complete: true, source_digest: context, rows: [{ asset: 'synthetic', check: 'configuration',
        answer: 'matches', context, evidence, observed_ms: at_ms, expires_ms: 500, cached: false }] };
    const signature = sign(null, signatureMessage(statement), producer.privateKey).toString('hex');
    snapshots.push({ alg: 'ed25519', statement, signature });
  }
  const history = { schema: HISTORY, snapshots };
  const pins = { schema: PINS, assessment: 'sample', key: producer.digest, head: fingerprint(snapshots.at(-1)),
    baseline: fingerprint(snapshots[0]), cutoff_ms: 250 };
  const passportInput = { historyText: canonical(history), pinsText: canonical(pins),
    producerPrivateKeyPem: producer.privatePem, organization: 'synthetic-org' };
  const policy = { schema: TRUST_POLICY, organization: 'synthetic-org', authority_key: authority.digest,
    version: 1, previous: null, published_ms: 290, expires_ms: 1000, require_reviewer: requireReviewer,
    bindings: [
      { principal: 'capture', role: 'producer', key: producer.digest,
        not_before_ms: 50, expires_ms: 300, revoked_ms: null },
      { principal: 'audit', role: 'reviewer', key: reviewer.digest,
        not_before_ms: 260, expires_ms: 900, revoked_ms: null },
    ] };
  const signPolicy = value => signTrustPolicy({ policyText: canonical(value), authorityPrivateKeyPem: authority.privatePem });
  const checkpoint = policyText => {
    const envelope = JSON.parse(policyText);
    return canonical({ schema: TRUST_CHECKPOINT, organization: envelope.payload.organization,
      authority_key: authority.digest, version: envelope.payload.version, policy_sha256: fingerprint(envelope) });
  };
  const policyText = signPolicy(policy);
  const opts = { passportText: createPassport(passportInput), pinsText: canonical(pins), producerKeyPem: producer.publicPem,
    policyText, checkpointText: checkpoint(policyText), authorityKeyPem: authority.publicPem, policyAtMs: 400 };
  const attest = { ...opts, reviewerPrivateKeyPem: reviewer.privatePem, reviewerId: 'audit',
    reviewedMs: 350, confirmedDisconnected: true };
  return { authority, producer, reviewer, intruder, evidence, history, pins, passportInput,
    policy, signPolicy, checkpoint, opts, attest };
}

test('passport is deterministic, binds signed history and defaults to digest-only evidence', () => {
  const f = fixture();
  const report = verifyPassport(f.opts);
  assert.equal(report.custody, 'not_assessed');
  assert.equal(report.organization_binding, 'not_assessed');
  assert.deepEqual(report.references, { status: 'digests_only', entries: [] });
  assert.equal(report.review.baseline, f.pins.baseline);
  assert.equal(report.review.head, f.pins.head);
  assert.equal(f.opts.passportText, createPassport(f.passportInput));
  const references = [{ id: 'safe-reference', sha256: f.evidence }];
  const passportText = createPassport({ ...f.passportInput, references });
  assert.deepEqual(verifyPassport({ ...f.opts, passportText }).references.entries, references);
  assert.throws(() => createPassport({ ...f.passportInput,
    references: [{ id: 'bad', sha256: f.producer.digest }] }), /reference/i);
  assert.throws(() => createPassport({ ...f.passportInput,
    references: [references[0], references[0]] }), /reference/i);
  assert.throws(() => verifyPassport({ ...f.opts, passportText, expectedPassportDigest: report.passport_sha256 }), /digest/i);
  assert.equal(verifyPassport({ ...f.opts, expectedPassportDigest: report.passport_sha256 }).passport_sha256,
    report.passport_sha256);
});

test('passport refuses tamper, unsupported algorithms, re-encoding, wrong key and history pin', () => {
  const f = fixture();
  function replace(mutator) {
    const value = JSON.parse(f.opts.passportText);
    mutator(value);
    return verifyPassport({ ...f.opts, passportText: canonical(value) });
  }
  assert.throws(() => verifyPassport({ ...f.opts, producerKeyPem: f.intruder.publicPem }), /key/i);
  assert.throws(() => replace(value => { value.manifest.alg = 'ml-dsa-65'; }), /envelope/i);
  assert.throws(() => replace(value => { value.manifest.signature = 'f'.repeat(128); }), /signature/i);
  assert.throws(() => replace(value => { value.history.snapshots.pop(); }), /history digest/i);
  assert.throws(() => replace(value => { value.manifest.payload.organization = 'replaced'; }), /signature/i);
  assert.throws(() => verifyPassport({ ...f.opts, passportText: '{ "schema":1,' +
    f.opts.passportText.slice(1) }), /duplicate/i);
  assert.throws(() => verifyPassport({ ...f.opts, passportText: ' ' + f.opts.passportText }), /canonical/i);
  assert.throws(() => verifyPassport({ ...f.opts, pinsText: canonical({ ...f.pins, head: f.pins.baseline }) }), /pinned head/i);
});

test('signed policy binds organization and evaluates key expiry and revocation at the historical cutoff', () => {
  const f = fixture();
  function withPolicy(patch) {
    const policyText = f.signPolicy({ ...f.policy, ...patch });
    return { ...f.opts, policyText, checkpointText: f.checkpoint(policyText) };
  }
  function withProducer(patch) {
    return withPolicy({ bindings: [{ ...f.policy.bindings[0], ...patch }, f.policy.bindings[1]] });
  }
  assert.deepEqual(verifyTrust(f.opts).organization_binding,
    { status: 'verified', organization: 'synthetic-org', producer: 'capture' });
  assert.equal(verifyTrust(withProducer({ revoked_ms: 251 })).custody.status, 'not_assessed');
  assert.throws(() => verifyTrust(withProducer({ revoked_ms: 250 })), /revoked/i);
  assert.throws(() => verifyTrust(withProducer({ expires_ms: 250 })), /expired/i);
  assert.throws(() => verifyTrust(withProducer({ not_before_ms: 101 })), /binding/i);
  assert.throws(() => verifyTrust(withPolicy({ organization: 'elsewhere' })), /organization/i);
  assert.throws(() => verifyTrust({ ...f.opts, authorityKeyPem: f.intruder.publicPem }), /authority/i);
  assert.throws(() => verifyTrust({ ...f.opts, policyAtMs: 1000 }), /evaluation time/i);
  assert.throws(() => verifyTrust({ ...f.opts, policyAtMs: 289 }), /evaluation time/i);
  assert.throws(() => signTrustPolicy({ policyText: canonical({ ...f.policy, bindings: [
    f.policy.bindings[0], { ...f.policy.bindings[1], principal: 'capture' },
  ] }), authorityPrivateKeyPem: f.authority.privatePem }), /conflicting/i);
});

test('checkpoint rejects rollback, version skips, fork and wrong previous digest', () => {
  const f = fixture();
  const digest = JSON.parse(f.opts.checkpointText).policy_sha256;
  const policy2 = f.signPolicy({ ...f.policy, version: 2, previous: digest });
  const second = verifyTrustPolicy({ ...f.opts, policyText: policy2 });
  assert.equal(second.checkpoint.version, 2);
  assert.equal(verifyTrust({ ...f.opts, policyText: policy2,
    checkpointText: canonical(second.checkpoint) }).policy_checkpoint.version, 2);
  assert.throws(() => verifyTrust({ ...f.opts, checkpointText: canonical(second.checkpoint) }), /rollback/i);
  assert.throws(() => verifyTrust({ ...f.opts, policyText: f.signPolicy({ ...f.policy, expires_ms: 2000 }) }), /fork/i);
  assert.throws(() => verifyTrust({ ...f.opts, policyText: f.signPolicy({ ...f.policy, version: 3, previous: digest }) }),
    /gap/i);
  assert.throws(() => verifyTrust({ ...f.opts,
    policyText: f.signPolicy({ ...f.policy, version: 2, previous: f.intruder.digest }) }), /fork/i);
  const unsigned = JSON.parse(f.opts.policyText);
  unsigned.payload.expires_ms = 5000;
  assert.throws(() => verifyTrust({ ...f.opts, policyText: canonical(unsigned) }), /signature/i);
});

test('independent reviewer may attest a disconnected review; custody evidence is detached', () => {
  const f = fixture({ requireReviewer: true });
  const custodyRecord = Buffer.from('synthetic test custody record, no witnessed event');
  assert.throws(() => verifyTrust(f.opts), /attestation/i);
  assert.throws(() => createReviewerAttestation({ ...f.attest, confirmedDisconnected: false }), /confirm/i);
  assert.throws(() => createReviewerAttestation({ ...f.attest, reviewerPrivateKeyPem: f.producer.privatePem }), /binding/i);
  assert.throws(() => createReviewerAttestation({ ...f.attest, reviewedMs: 401 }), /review time/i);
  const attestationText = createReviewerAttestation({ ...f.attest, custodyRecord });
  const review = { ...f.opts, attestationText, reviewerKeyPem: f.reviewer.publicPem };
  assert.equal(verifyTrust(review).reviewer.status, 'signature_and_binding_verified');
  assert.equal(verifyTrust(review).custody.status, 'not_assessed');
  assert.deepEqual(verifyTrust({ ...review, custodyRecord }).custody,
    { status: 'reviewer_attested_record_matched', sha256: byteDigest(custodyRecord) });
  assert.throws(() => verifyTrust({ ...review, reviewerKeyPem: f.intruder.publicPem }), /match/i);
  assert.throws(() => verifyTrust({ ...review, custodyRecord: Buffer.from('altered') }), /custody record/i);
  assert.throws(() => verifyTrust({ ...review, pinsText: canonical({ ...f.pins, cutoff_ms: 251 }) }), /match/i);
  const forged = JSON.parse(attestationText);
  forged.signature = '0'.repeat(128);
  assert.throws(() => verifyTrust({ ...review, attestationText: canonical(forged) }), /signature/i);
  const revoked = { ...f.policy, bindings: [f.policy.bindings[0], { ...f.policy.bindings[1], revoked_ms: 400 }] };
  const policyText = f.signPolicy(revoked);
  assert.throws(() => createReviewerAttestation({ ...f.attest, policyText,
    checkpointText: f.checkpoint(policyText) }), /revoked/i);
});

test('CLI creates and verifies a passport, refuses the wrong key, overwrite and duplicate inputs', () => {
  const f = fixture();
  const dir = mkdtempSync(join(tmpdir(), 'pverify-'));
  const cli = new URL('./cli.mjs', import.meta.url).href;
  const main = (...args) => spawnSync(process.execPath, ['--input-type=module', '-e',
    'import { main } from ' + JSON.stringify(cli) + '; process.exitCode = main(process.argv.slice(1));', '--', ...args],
  { cwd: dir, encoding: 'utf8' });
  try {
    writeFileSync(join(dir, 'h.json'), f.passportInput.historyText);
    writeFileSync(join(dir, 'p.json'), f.opts.pinsText);
    writeFileSync(join(dir, 'secret.pem'), f.producer.privatePem);
    writeFileSync(join(dir, 'public.pem'), f.producer.publicPem);
    writeFileSync(join(dir, 'wrong.pem'), f.intruder.publicPem);
    const create = ['passport', 'create', 'h.json', '--pins', 'p.json', '--signing-key', 'secret.pem',
      '--organization', 'synthetic-org', '--out', 'test.pverify'];
    const verify = ['passport', 'verify', 'test.pverify', '--pins', 'p.json', '--trusted-key'];
    assert.equal(main(...create).status, 0);
    assert.equal(readFileSync(join(dir, 'test.pverify'), 'utf8'), f.opts.passportText + '\n');
    assert.equal(main(...create).status, 1);
    assert.equal(JSON.parse(main(...verify, 'public.pem').stdout).integrity, 'producer_and_site_pins_verified');
    const rejected = main(...verify, 'wrong.pem');
    assert.equal(rejected.status, 1);
    assert.equal(rejected.stdout, '');
    assert.equal(main(...verify, 'public.pem', '--pins', 'p.json').status, 2);
    assert.equal(main('trust', '--help').status, 0);

    // Native command integration: one pinned policy and its successor, then a
    // distinct witness receipt over the verified signed reviewer statement.
    const witness = keyPair();
    const custodyRecord = Buffer.from('synthetic custody bytes for CLI testing');
    const attestationText = createReviewerAttestation({ ...f.attest, custodyRecord });
    const witnessPins = { schema: WITNESS_PINS, organization: f.policy.organization, witness: 'site-witness',
      witness_key: witness.digest, not_before_ms: 310, expires_ms: 450, revoked_ms: null };
    const policy2 = f.signPolicy({ ...f.policy, version: 2, previous: fingerprint(JSON.parse(f.opts.policyText)) });
    const inputs = {
      'authority.pem': f.authority.publicPem, 'policy.json': f.opts.policyText, 'checkpoint.json': f.opts.checkpointText,
      'policy-history.json': createTrustPolicyHistory([f.opts.policyText, policy2]),
      'reviewer.pem': f.reviewer.publicPem, 'attestation.json': attestationText, 'custody.txt': custodyRecord,
      'witness-pins.json': canonical(witnessPins), 'witness-secret.pem': witness.privatePem, 'witness-public.pem': witness.publicPem,
    };
    for (const [name, data] of Object.entries(inputs)) writeFileSync(join(dir, name), data);
    const advance = main('trust', 'advance', 'policy-history.json', '--checkpoint', 'checkpoint.json',
      '--authority-key', 'authority.pem', '--at-ms', '400');
    assert.equal(advance.status, 0, advance.stderr);
    assert.equal(JSON.parse(advance.stdout).checkpoint.version, 2);
    assert.equal(readFileSync(join(dir, 'checkpoint.json'), 'utf8'), f.opts.checkpointText);
    const common = ['test.pverify', '--policy', 'policy.json', '--checkpoint', 'checkpoint.json',
      '--authority-key', 'authority.pem', '--trusted-key', 'public.pem', '--pins', 'p.json', '--at-ms', '400',
      '--attestation', 'attestation.json', '--reviewer-key', 'reviewer.pem', '--custody-record', 'custody.txt',
      '--witness-pins', 'witness-pins.json'];
    const witnessArgs = ['trust', 'witness', ...common, '--witness-signing-key', 'witness-secret.pem',
      '--witnessed-ms', '360', '--out', 'witness.json'];
    assert.equal(main(...witnessArgs).status, 2);
    const witnessResult = main(...witnessArgs, '--confirm-witnessed');
    assert.equal(witnessResult.status, 0, witnessResult.stderr);
    assert.equal(main(...witnessArgs, '--confirm-witnessed').status, 1);
    const verifyArgs = ['trust', 'verify-witness', ...common, '--witness-receipt', 'witness.json', '--witness-key'];
    const replay = main(...verifyArgs, 'witness-public.pem');
    assert.equal(replay.status, 0, replay.stderr);
    assert.equal(JSON.parse(replay.stdout).physical_disconnection, 'not_independently_observed_by_software');
    const wrong = main(...verifyArgs, 'wrong.pem');
    assert.equal(wrong.status, 1);
    assert.equal(wrong.stdout, '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bounded policy history advances across missed versions, including expired anchor', () => {
  const f = fixture();
  const first = JSON.parse(f.opts.policyText);
  const secondPolicy = { ...f.policy, version: 2, previous: fingerprint(first), published_ms: 950, expires_ms: 1100 };
  const second = JSON.parse(f.signPolicy(secondPolicy));
  const third = JSON.parse(f.signPolicy({ ...secondPolicy, version: 3, previous: fingerprint(second),
    published_ms: 1090, expires_ms: 1500 }));
  const chain = policies => canonical({ schema: TRUST_POLICY_HISTORY, policies });
  const advance = (policies, policyAtMs = 1200, extra = {}) => verifyTrustPolicyHistory({
    historyText: chain(policies), checkpointText: f.opts.checkpointText, authorityKeyPem: f.authority.publicPem,
    policyAtMs, ...extra,
  });
  assert.equal(createTrustPolicyHistory([first, second, third].map(canonical)), chain([first, second, third]));
  assert.throws(() => createTrustPolicyHistory([]), /history/i);
  const report = advance([first, second, third]);
  assert.equal(report.checkpoint.version, 3);
  assert.equal(report.successors_verified, 2);
  assert.equal(report.checkpoint.policy_sha256, fingerprint(third));
  assert.equal(verifyTrustPolicy({ ...f.opts, policyAtMs: 1200, policyText: canonical(third),
    checkpointText: canonical(report.checkpoint) }).checkpoint.version, 3);
  assert.equal(advance([first], 400).successors_verified, 0);
  assert.throws(() => advance([second, third]), /pinned version/i);
  assert.throws(() => advance([first, third]), /gap/i);
  assert.throws(() => advance([first, second, second]), /fork/i);
  assert.throws(() => advance([first, second, third], 1089), /publication/i);
  assert.throws(() => advance([first, second], 1100), /final policy/i);
  assert.throws(() => advance([first, second, third], 1200, { authorityKeyPem: f.intruder.publicPem }), /authority/i);
  assert.throws(() => advance([first, { ...second, payload: { ...second.payload, expires_ms: 1250 } }, third]), /signature/i);
  assert.throws(() => advance([]), /history/i);
  assert.throws(() => advance(Array(65).fill(first)), /history/i);
  const backward = JSON.parse(f.signPolicy({ ...secondPolicy, published_ms: 289 }));
  assert.throws(() => advance([first, backward], 1000), /publication time/i);
  const fork = JSON.parse(f.signPolicy({ ...secondPolicy, previous: f.intruder.digest }));
  assert.throws(() => advance([first, fork], 1000), /fork/i);
});

test('policy-chain continuity refuses revocation resurrection, key reassignment or reuse', () => {
  const f = fixture();
  const first = JSON.parse(f.opts.policyText);
  const successor = (previous, bindings) => JSON.parse(f.signPolicy({ ...f.policy, version: previous.payload.version + 1,
    previous: fingerprint(previous), bindings }));
  const advance = policies => verifyTrustPolicyHistory({ historyText: canonical({ schema: TRUST_POLICY_HISTORY, policies }),
    checkpointText: f.opts.checkpointText, authorityKeyPem: f.authority.publicPem, policyAtMs: 400 });
  const revoked = [{ ...f.policy.bindings[0], revoked_ms: 250 }, f.policy.bindings[1]];
  const second = successor(first, revoked);
  const earlier = successor(second, [{ ...revoked[0], revoked_ms: 200 }, revoked[1]]);
  assert.equal(advance([first, second, earlier]).checkpoint.version, 3);
  assert.throws(() => advance([first, second, successor(second, f.policy.bindings)]), /revocation/i);
  assert.throws(() => advance([first, second, successor(second, [{ ...revoked[0], revoked_ms: 251 }, revoked[1]])]), /revocation/i);
  assert.throws(() => advance([first, successor(first, [{ ...f.policy.bindings[0], principal: 'renamed' }, revoked[1]])]),
    /reassigned/i);
  const rotated = successor(second, [{ ...f.policy.bindings[0], key: f.intruder.digest }, revoked[1]]);
  assert.equal(advance([first, second, rotated]).checkpoint.version, 3);
  assert.throws(() => advance([first, second, rotated, successor(rotated, revoked)]), /retired key/i);
});

test('custody witness signs the precise replay under independently held identity and key pins', () => {
  const f = fixture({ requireReviewer: true });
  const witness = keyPair();
  const custodyRecord = Buffer.from('synthetic custody transfer, not a witnessed human event');
  const attestationText = createReviewerAttestation({ ...f.attest, custodyRecord });
  const pins = { schema: WITNESS_PINS, organization: f.policy.organization, witness: 'site-witness',
    witness_key: witness.digest, not_before_ms: 310, expires_ms: 450, revoked_ms: null };
  const base = { ...f.opts, attestationText, reviewerKeyPem: f.reviewer.publicPem, custodyRecord,
    witnessPinsText: canonical(pins) };
  const create = { ...base, witnessPrivateKeyPem: witness.privatePem, witnessedMs: 360, confirmedWitnessed: true };
  const witnessReceiptText = createWitnessReceipt(create);
  const verify = { ...base, witnessKeyPem: witness.publicPem, witnessReceiptText };
  const result = verifyWitnessReceipt(verify);
  assert.equal(result.witness.status, 'signature_and_independent_pins_verified');
  assert.equal(result.witness.principal, 'site-witness');
  assert.equal(result.physical_disconnection, 'not_independently_observed_by_software');
  assert.equal(result.custody_sha256, byteDigest(custodyRecord));
  assert.equal(result.trust_report_sha256, fingerprint(verifyTrust(base)));
  assert.equal(result.reviewer_attestation_sha256, fingerprint(JSON.parse(attestationText)));
  assert.equal(createWitnessReceipt(create), witnessReceiptText);
  assert.throws(() => createWitnessReceipt({ ...create, confirmedWitnessed: false }), /explicitly confirm/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessedMs: 349 }), /time/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessedMs: 401 }), /time/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessPinsText: canonical({ ...pins, witness: 'audit' }) }), /separate/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessPinsText: canonical({ ...pins, witness_key: f.producer.digest }),
    witnessPrivateKeyPem: f.producer.privatePem }), /separate/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessPinsText: canonical({ ...pins, witness_key: f.authority.digest }),
    witnessPrivateKeyPem: f.authority.privatePem }), /separate/i);
  assert.throws(() => createWitnessReceipt({ ...create, witnessPinsText: canonical({ ...pins, revoked_ms: 400 }) }), /revoked/i);
  assert.throws(() => createWitnessReceipt({ ...create, custodyRecord: undefined }), /matched detached/i);
  assert.throws(() => verifyWitnessReceipt({ ...verify, witnessKeyPem: f.intruder.publicPem }), /pins/i);
  assert.throws(() => verifyWitnessReceipt({ ...verify, custodyRecord: Buffer.from('altered') }), /custody/i);
  assert.throws(() => verifyWitnessReceipt({ ...verify, policyAtMs: 401 }), /exact/i);
  assert.throws(() => verifyWitnessReceipt({ ...verify, witnessPinsText: canonical({ ...pins, expires_ms: 451 }) }), /exact/i);
  assert.throws(() => verifyWitnessReceipt({ ...verify,
    witnessReceiptText: canonical({ ...JSON.parse(witnessReceiptText), signature: '0'.repeat(128) }) }), /signature/i);
});
