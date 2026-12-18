// SPDX-License-Identifier: MIT
import { fingerprint } from '../coverage/coverage.mjs';
import { IMPORT_FORMATS, MAX_INPUT_BYTES, MAX_RECORDS } from '../adapters/adapters.mjs';
export { MAX_NORMALIZED_BYTES } from '../adapters/strict-json.mjs';

const schema = 'predator.verify-import/v1';
const trust = 'unverified_external_report';
const digest = value => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);
const kinds = ['finding', 'component', 'check', 'subject', 'signature'];

export function summarizeImport(document) {
  const source = document?.source;
  if (document?.schema !== schema || document.trust !== trust || !IMPORT_FORMATS.includes(source?.format) ||
      typeof source.version !== 'string' || source.version.length === 0 || source.version.length > 2048 || /[\x00-\x1f\x7f]/.test(source.version) ||
      !digest(source.sha256) || !Number.isSafeInteger(source.bytes) || source.bytes < 1 || source.bytes > MAX_INPUT_BYTES ||
      !Array.isArray(document.records) || document.records.length > MAX_RECORDS) {
    throw new Error('Expected a bounded, explicitly unsigned normalized adapter document.');
  }
  const records_by_kind = Object.fromEntries(kinds.map(kind => [kind, 0]));
  const record_lineage = document.records.map(record => {
    if (!kinds.includes(record?.kind) || !digest(record.lineage?.sha256)) {
      throw new Error('Invalid unsigned import record kind or lineage digest.');
    }
    records_by_kind[record.kind]++;
    return {kind: record.kind, declared_digest: record.lineage.sha256};
  }).sort((a, b) => {
    const left = a.kind + a.declared_digest;
    const right = b.kind + b.declared_digest;
    return left < right ? -1 : left > right ? 1 : 0;
  });
  const projection = {
    trust, format: source.format, declared_source_digest: source.sha256,
    declared_source_bytes: source.bytes, records: document.records.length, records_by_kind, record_lineage,
    scope: 'unknown', freshness: 'unknown', completeness: 'unknown',
  };
  return {...projection, import_digest: fingerprint(projection)};
}
