// SPDX-License-Identifier: MIT
import { closeSync, fstatSync, lstatSync, openSync, readSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { canonical, fingerprint, MAX_BYTES, parseInput } from '../coverage/coverage.mjs';
import { MAX_PASSPORT_BYTES, createPassport, verifyPassport } from '../passport/index.mjs';
import { MAX_KEY_BYTES } from '../passport/format.mjs';
import { MAX_ATTESTATION_BYTES, MAX_CUSTODY_BYTES, MAX_POLICY_BYTES, TRUST_CHECKPOINT,
  MAX_POLICY_HISTORY_BYTES, MAX_WITNESS_BYTES, createReviewerAttestation, signTrustPolicy, verifyTrust,
  verifyTrustPolicyHistory, createWitnessReceipt, verifyWitnessReceipt } from './index.mjs';

const trustInputs = '--policy POLICY --checkpoint CHECKPOINT --authority-key AUTHORITY.pem ' +
  '--trusted-key PRODUCER.pem --pins SITE.json --at-ms TIME [--passport-digest DIGEST]';
const usage = {
  passport: 'predator-verify passport create HISTORY --pins SITE.json --signing-key PRODUCER.pem ' +
    '--organization ID [--references REFS.json] --out OUTPUT.pverify\n' +
    'predator-verify passport verify PASSPORT --trusted-key PRODUCER.pem --pins SITE.json [--passport-digest DIGEST]',
  trust: 'predator-verify trust sign POLICY --signing-key AUTHORITY.pem --out SIGNED-POLICY\n' +
    'predator-verify trust verify PASSPORT ' + trustInputs +
    ' [--attestation REVIEW --reviewer-key REVIEWER.pem [--custody-record RECORD]]\n' +
    'predator-verify trust attest PASSPORT ' + trustInputs +
    ' --reviewer ID --reviewer-signing-key REVIEWER.pem --reviewed-ms TIME --confirm-disconnected ' +
    '[--custody-record RECORD] --out REVIEW\n' +
    'predator-verify trust advance HISTORY --checkpoint CHECKPOINT --authority-key AUTHORITY.pem --at-ms TIME\n' +
    'predator-verify trust witness PASSPORT ' + trustInputs +
    ' --attestation REVIEW --reviewer-key REVIEWER.pem --custody-record RECORD --witness-pins PINS ' +
    '--witness-signing-key WITNESS.pem --witnessed-ms TIME --confirm-witnessed --out RECEIPT\n' +
    'predator-verify trust verify-witness PASSPORT ' + trustInputs +
    ' --attestation REVIEW --reviewer-key REVIEWER.pem --custody-record RECORD --witness-pins PINS ' +
    '--witness-key WITNESS.pem --witness-receipt RECEIPT',
};
const commonTrust = ['policy', 'checkpoint', 'authority-key', 'trusted-key', 'pins', 'at-ms'];
const witnessTrust = [...commonTrust, 'attestation', 'reviewer-key', 'custody-record', 'witness-pins'];
const commands = {
  'passport create': { required: ['pins', 'signing-key', 'organization', 'out'], optional: ['references'] },
  'passport verify': { required: ['trusted-key', 'pins'], optional: ['passport-digest'] },
  'trust sign': { required: ['signing-key', 'out'], optional: [] },
  'trust verify': { required: commonTrust, optional: ['passport-digest', 'attestation', 'reviewer-key', 'custody-record'] },
  'trust attest': { required: [...commonTrust, 'reviewer', 'reviewer-signing-key', 'reviewed-ms', 'out'],
    optional: ['passport-digest', 'custody-record'], boolean: 'confirm-disconnected' },
  'trust advance': { required: ['checkpoint', 'authority-key', 'at-ms'], optional: [] },
  'trust witness': { required: [...witnessTrust, 'witness-signing-key', 'witnessed-ms', 'out'],
    optional: ['passport-digest'], boolean: 'confirm-witnessed' },
  'trust verify-witness': { required: [...witnessTrust, 'witness-key', 'witness-receipt'], optional: ['passport-digest'] },
};

function readBounded(path, max) {
  if (!lstatSync(path).isFile()) throw new Error('A regular local file is required.');
  const fd = openSync(path, 'r');
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > max) throw new Error('Input exceeds the format limit.');
    const bytes = Buffer.alloc(max + 1);
    let used = 0;
    while (used < bytes.length) {
      const count = readSync(fd, bytes, used, bytes.length - used, null);
      if (count === 0) break;
      used += count;
    }
    if (used === 0 || used > max) throw new Error('Input is empty or exceeds the format limit.');
    return bytes.subarray(0, used);
  } finally {
    closeSync(fd);
  }
}

function readText(path, max) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readBounded(path, max));
}

function integerArgument(value) {
  if (!/^(0|[1-9][0-9]{0,14})$/.test(value)) throw new Error('Expected an epoch-millisecond argument.');
  return Number(value);
}

function getTrustInputs(values, file) {
  return {
    passportText: readText(file, MAX_PASSPORT_BYTES),
    producerKeyPem: readText(values['trusted-key'], MAX_KEY_BYTES),
    pinsText: readText(values.pins, 8192),
    expectedPassportDigest: values['passport-digest'],
    policyText: readText(values.policy, MAX_POLICY_BYTES),
    checkpointText: readText(values.checkpoint, 8192),
    authorityKeyPem: readText(values['authority-key'], MAX_KEY_BYTES),
    policyAtMs: integerArgument(values['at-ms']),
    custodyRecord: values['custody-record'] === undefined ? undefined :
      readBounded(values['custody-record'], MAX_CUSTODY_BYTES),
  };
}

function getReviewInputs(values, file) {
  return {
    ...getTrustInputs(values, file),
    attestationText: values.attestation === undefined ? undefined : readText(values.attestation, MAX_ATTESTATION_BYTES),
    reviewerKeyPem: values['reviewer-key'] === undefined ? undefined : readText(values['reviewer-key'], MAX_KEY_BYTES),
  };
}

function getWitnessInputs(values, file) {
  return { ...getReviewInputs(values, file), witnessPinsText: readText(values['witness-pins'], MAX_WITNESS_BYTES) };
}

function writeNew(file, text) {
  writeFileSync(file, text + '\n', { flag: 'wx', mode: 0o600 });
}

function run(command, file, values) {
  switch (command) {
    case 'passport create': {
      const text = createPassport({
        historyText: readText(file, MAX_BYTES),
        pinsText: readText(values.pins, 8192),
        organization: values.organization,
        producerPrivateKeyPem: readText(values['signing-key'], MAX_KEY_BYTES),
        references: values.references === undefined ? undefined : parseInput(readText(values.references, 65_536), 65_536),
      });
      writeNew(values.out, text);
      process.stdout.write(canonical({ passport_sha256: fingerprint(parseInput(text, MAX_PASSPORT_BYTES)) }) + '\n');
      break;
    }
    case 'passport verify': {
      const report = verifyPassport({
        passportText: readText(file, MAX_PASSPORT_BYTES),
        producerKeyPem: readText(values['trusted-key'], MAX_KEY_BYTES),
        pinsText: readText(values.pins, 8192),
        expectedPassportDigest: values['passport-digest'],
      });
      process.stdout.write(canonical(report) + '\n');
      break;
    }
    case 'trust sign': {
      const text = signTrustPolicy({ policyText: readText(file, MAX_POLICY_BYTES),
        authorityPrivateKeyPem: readText(values['signing-key'], MAX_KEY_BYTES) });
      writeNew(values.out, text);
      const envelope = parseInput(text, MAX_POLICY_BYTES);
      const { organization, authority_key, version } = envelope.payload;
      process.stdout.write(canonical({ schema: TRUST_CHECKPOINT, organization, authority_key, version,
        policy_sha256: fingerprint(envelope) }) + '\n');
      break;
    }
    case 'trust verify': {
      const report = verifyTrust(getReviewInputs(values, file));
      process.stdout.write(canonical(report) + '\n');
      break;
    }
    case 'trust advance': {
      const report = verifyTrustPolicyHistory({
        historyText: readText(file, MAX_POLICY_HISTORY_BYTES),
        checkpointText: readText(values.checkpoint, 8192),
        authorityKeyPem: readText(values['authority-key'], MAX_KEY_BYTES),
        policyAtMs: integerArgument(values['at-ms']),
      });
      process.stdout.write(canonical(report) + '\n');
      break;
    }
    case 'trust witness':
      writeNew(values.out, createWitnessReceipt({
        ...getWitnessInputs(values, file), witnessPrivateKeyPem: readText(values['witness-signing-key'], MAX_KEY_BYTES),
        witnessedMs: integerArgument(values['witnessed-ms']), confirmedWitnessed: values['confirm-witnessed'],
      }));
      break;
    case 'trust verify-witness': {
      const report = verifyWitnessReceipt({
        ...getWitnessInputs(values, file), witnessKeyPem: readText(values['witness-key'], MAX_KEY_BYTES),
        witnessReceiptText: readText(values['witness-receipt'], MAX_WITNESS_BYTES),
      });
      process.stdout.write(canonical(report) + '\n');
      break;
    }
    case 'trust attest':
      writeNew(values.out, createReviewerAttestation({
        ...getTrustInputs(values, file),
        reviewerId: values.reviewer,
        reviewerPrivateKeyPem: readText(values['reviewer-signing-key'], MAX_KEY_BYTES),
        reviewedMs: integerArgument(values['reviewed-ms']),
        confirmedDisconnected: values['confirm-disconnected'],
      }));
      break;
  }
}

export function main(argv) {
  const [group, action, ...args] = argv;
  if (!Object.hasOwn(usage, group)) return 2;
  const command = group + ' ' + action;
  if (argv.length === 1 || action === '--help' || action === '-h' ||
      args.length === 1 && ['--help', '-h'].includes(args[0]) && Object.hasOwn(commands, command)) {
    process.stdout.write(usage[group] + '\n');
    return 0;
  }
  let parsed;
  try {
    const spec = commands[command];
    if (!spec) throw new Error('Unknown command.');
    const options = Object.fromEntries([...spec.required, ...spec.optional].map(name => [name, { type: 'string' }]));
    if (spec.boolean) options[spec.boolean] = { type: 'boolean' };
    parsed = parseArgs({ args, options, strict: true, allowPositionals: true, tokens: true });
    const seen = new Set();
    for (const token of parsed.tokens) {
      if (token.kind !== 'option') continue;
      if (seen.has(token.name)) throw new Error('Duplicate flag.');
      seen.add(token.name);
    }
    if (parsed.positionals.length !== 1 || !parsed.positionals[0] ||
        spec.required.some(name => !parsed.values[name]) || (spec.boolean && parsed.values[spec.boolean] !== true) ||
        Object.values(parsed.values).some(value => value === '')) throw new Error('Missing input.');
  } catch {
    process.stderr.write(usage[group] + '\n');
    return 2;
  }
  try {
    run(command, parsed.positionals[0], parsed.values);
    return 0;
  } catch (error) {
    const message = error.code ? 'Cannot read or create a local file, or decode UTF-8 (' + error.code + ').' : error.message;
    process.stderr.write('Verification command refused. ' + message + '\n');
    return 1;
  }
}
