// SPDX-License-Identifier: MIT
import { createHash } from 'node:crypto';
import { MAX_INPUT_BYTES, ImportError, parseStrictJson, requireInput } from './strict-json.mjs';
import { object, readers } from './readers.mjs';

export { MAX_INPUT_BYTES, ImportError };
export const IMPORT_SCHEMA = 'predator.verify-import/v1';
export const IMPORT_FORMATS = Object.freeze(Object.keys(readers));
export const MAX_RECORDS = 10_000;
const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const TRUST = 'unverified_external_report';
const SHA256 = /^sha256:[0-9a-f]{64}$/;
const hash = data => 'sha256:' + createHash('sha256').update(data).digest('hex');

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}

/**
 * Inspect a supported external JSON document from local bytes. A caller may
 * supply a SHA-256 commitment obtained separately to refuse changed bytes.
 */
export function importEvidence(bytes, { format, expectedSha256 } = {}) {
  requireInput(typeof format === 'string' && Object.hasOwn(readers, format), 'Unsupported import format.');
  requireInput(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_INPUT_BYTES,
    'Input must be nonempty bytes within the import limit.');
  requireInput(expectedSha256 === undefined || (typeof expectedSha256 === 'string' && SHA256.test(expectedSha256)),
    'Expected digest must be sha256: followed by 64 lowercase hex digits.');

  const input = Buffer.from(bytes);
  const sha256 = hash(input);
  requireInput(expectedSha256 === undefined || sha256 === expectedSha256, 'Input SHA-256 did not match.');
  const root = object(parseStrictJson(input), '/');
  const records = [];
  let outputBytes = 0;
  function add(kind, id, scope, attributes, original, pointer, basis) {
    requireInput(records.length < MAX_RECORDS, 'Normalized record limit exceeded.');
    const lineage = { pointer };
    let committed = original;
    if (basis === 'children-omitted') {
      const { components, ...withoutChildren } = original;
      committed = withoutChildren;
      lineage.omitted = ['components'];
    } else if (basis !== undefined) {
      lineage.document = basis.document;
      lineage.encoding = basis.encoding;
    }
    lineage.sha256 = hash('predator.verify-import-fragment/v1\0' + canonical(committed));
    const record = {
      kind,
      id,
      scope: scope ?? null,
      attributes: Object.fromEntries(Object.entries(attributes).filter(([, value]) => value !== undefined)),
      lineage,
    };
    outputBytes += Buffer.byteLength(JSON.stringify(record)) + 1;
    requireInput(outputBytes <= MAX_OUTPUT_BYTES - 1024, 'Normalized output byte limit exceeded.');
    records.push(record);
  }
  const version = readers[format](root, add);
  return {
    schema: IMPORT_SCHEMA,
    trust: TRUST,
    source: { format, version, sha256, bytes: input.byteLength },
    records,
  };
}

function comparisonKey(record) {
  const { kind, id, scope, attributes } = record;
  if (!id || !scope || kind === 'signature') return null;
  return canonical([
    kind, id, scope, attributes.producer ?? null, attributes.uri_base_id ?? null,
    attributes.line ?? null, attributes.column ?? null, attributes.namespace ?? null,
    attributes.artifact ?? null, attributes.target_type ?? null, attributes.category ?? null,
    attributes.package ?? null, attributes.version ?? null, attributes.predicate_type ?? null,
  ]);
}

function groupRecords(records) {
  const keyed = new Map();
  const unkeyed = [];
  for (const record of records) {
    const key = comparisonKey(record);
    if (key === null) {
      unkeyed.push(record.lineage);
    } else {
      const previous = keyed.get(key);
      if (previous) previous.push(record);
      else keyed.set(key, [record]);
    }
  }
  return { keyed, unkeyed };
}

/**
 * Compare the projected records in two external documents. The caller is
 * responsible for establishing equivalent scope/configuration and naming it.
 */
export function compareEvidenceImports(beforeBytes, afterBytes, { format, context } = {}) {
  requireInput(typeof context === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(context),
    'An explicit comparison context label is required.');
  const before = importEvidence(beforeBytes, { format });
  const after = importEvidence(afterBytes, { format });
  requireInput(before.source.version === after.source.version, 'Import versions differ.');
  const first = groupRecords(before.records);
  const second = groupRecords(after.records);
  const keys = [...new Set([...first.keyed.keys(), ...second.keyed.keys()])].sort();
  const rows = keys.map(key => {
    const a = first.keyed.get(key) ?? [];
    const b = second.keyed.get(key) ?? [];
    let status;
    if (a.length > 1 || b.length > 1) status = 'ambiguous';
    else if (a.length === 0) status = 'reported_after_only';
    else if (b.length === 0) status = 'reported_before_only';
    else if (canonical(a[0].attributes) === canonical(b[0].attributes)) status = 'same_reported_fields';
    else status = 'changed_reported_fields';
    return {
      key: JSON.parse(key),
      status,
      before: a.map(record => record.lineage),
      after: b.map(record => record.lineage),
    };
  });
  return {
    schema: 'predator.verify-import-comparison/v1',
    trust: TRUST,
    context,
    before: before.source,
    after: after.source,
    unmatched: { before: first.unkeyed, after: second.unkeyed },
    rows,
  };
}
