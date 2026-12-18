// SPDX-License-Identifier: MIT
import { fingerprint } from '../coverage/coverage.mjs';

const schema = 'predator.verify-import/v1';
const trust = 'unverified_external_report';
const digest = value => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);
const kinds = ['finding', 'component', 'check', 'subject', 'signature'];
const formats = ['sarif', 'cyclonedx', 'spdx', 'trivy', 'grype', 'semgrep', 'scorecard', 'in-toto', 'sigstore'];
const MAX_DECLARED_BYTES = 8 * 1024 * 1024;
export const MAX_NORMALIZED_BYTES = 16 * 1024 * 1024;

export function summarizeImport(document) {
  const source = document?.source;
  if (document?.schema !== schema || document.trust !== trust || !formats.includes(source?.format) ||
      !digest(source.sha256) || !Number.isSafeInteger(source.bytes) || source.bytes < 1 || source.bytes > MAX_DECLARED_BYTES ||
      !Array.isArray(document.records) || document.records.length > 10000) {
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
