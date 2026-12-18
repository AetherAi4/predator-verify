#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonical, fingerprint, MAX_BYTES, parseInput } from '../coverage/coverage.mjs';
import { analyze, MAX_SOURCES } from './intelligence.mjs';
import { MAX_NORMALIZED_BYTES } from './imports.mjs';

export const analyzeUsage =
  'predator-verify analyze HISTORY --trusted-key KEY.pem --pins SITE.json\n' +
  '  [--peer HISTORY PINS KEY]... [--adapter NORMALIZED.json]... [--json]\n' +
  'predator-verify analyze --adapter NORMALIZED.json [--adapter NORMALIZED.json]... [--cutoff-ms MS] [--json]\n' +
  'Supply the site pins and trusted key separately for each signed history. Adapter input is unsigned.';

export function renderIntelligence(report) {
  const lines = ['Evidence intelligence | cutoff ' + (report.cutoff_ms ?? 'unspecified')];
  for (const source of report.sources) {
    lines.push('', source.assessment + ' | pinned producer signatures verified | ' + source.head,
      source.complete ? 'Complete supplied assessment' : 'Incomplete supplied assessment');
    if (source.expected === null) lines.push('Expected scope unset');
    else lines.push(source.expected + ' expected | ' + source.expected_reported + ' reported and expected | ' +
      source.expected_missing + ' missing | ' + source.additional + ' additional');
    for (const [label, comparison] of [['Baseline', source.versus_baseline], ['Previous sweep', source.versus_previous]]) {
      if (!comparison) continue;
      lines.push(label + ' | reported differences ' + comparison.reference_reported_differences + ' to ' +
        comparison.current_reported_differences_in_reference_scope + ' in reference scope | ' +
        comparison.lost_reporting + ' no longer reported | ' +
        comparison.lost_comparable_coverage + ' lost comparable observations | ' +
        comparison.comparable_new_matches + ' newer comparable matches');
      if (comparison.decline_with_coverage_loss) {
        lines.push('Fewer differences coincide with lost coverage. Request comparable evidence for the affected checks.');
      }
    }
    for (const row of source.rows) {
      lines.push('  ' + row.asset + '/' + row.check + ' | ' + row.membership.replaceAll('_', ' ') +
        ' | ' + (row.latest?.answer ?? 'omitted') + (row.gaps.length ? ' | ' + row.gaps.join(', ') : '') +
        (row.missing_sweeps ? ' | consecutive sweeps omitted ' + row.missing_sweeps : ''));
      const observation = row.lineage.at(-1);
      if (observation.evidence) lines.push('    Last reported evidence ' + observation.evidence +
        ' | sequence ' + observation.sequence + ' | observed ' + observation.observed_ms);
      for (const request of row.requests) lines.push('    ' + request);
    }
  }
  for (const imported of report.imports) {
    lines.push('', 'Unsigned external report | ' + imported.format + ' | ' + imported.records + ' records',
      'Declared source digest ' + imported.declared_source_digest,
      'Scope, completeness and freshness are unavailable.');
  }
  for (const pair of report.opposing_reports) {
    lines.push('', pair.assessment + ' ' + pair.asset + '/' + pair.check + ' | ' +
      (pair.status === 'opposing_separately_pinned_assertions' ?
        'Opposing assertions from separately pinned producer keys' : 'Comparison declined | ' + pair.reasons.join(', ')));
    for (const item of pair.observations) lines.push('    ' + item.key + ' | ' + item.answer + ' | ' + item.evidence);
  }
  return [...lines, '', report.limitation].join('\n');
}

function readBounded(path, max) {
  if (!lstatSync(path).isFile()) throw new Error('Regular local file required.');
  const descriptor = openSync(path, 'r');
  try {
    const info = fstatSync(descriptor);
    if (!info.isFile() || info.size > max) throw new Error('Input exceeds file limit.');
    const buffer = Buffer.alloc(max + 1);
    let used = 0;
    let count;
    while (used < buffer.length && (count = readSync(descriptor, buffer, used, buffer.length - used, null)) > 0) used += count;
    if (used === 0 || used > max) throw new Error('Empty or oversized input.');
    return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(buffer.subarray(0, used));
  } finally {
    closeSync(descriptor);
  }
}

function parseOptions(args) {
  args = [...args];
  const take = () => {
    const value = args.shift();
    if (!value || value.startsWith('-')) throw new Error('Missing option value.');
    return value;
  };
  const main = args[0] && !args[0].startsWith('-') ? {history: take()} : null;
  const histories = main ? [main] : [];
  const adapters = [];
  let json = false;
  let cutoff_ms;
  while (args.length) {
    const flag = args.shift();
    if (flag === '--trusted-key' && main && !main.key) main.key = take();
    else if (flag === '--pins' && main && !main.pins) main.pins = take();
    else if (flag === '--peer' && main) histories.push({history: take(), pins: take(), key: take()});
    else if (flag === '--adapter') adapters.push(take());
    else if (flag === '--cutoff-ms' && !main && cutoff_ms === undefined) {
      const value = take();
      if (!/^(0|[1-9][0-9]{0,14})$/.test(value) || Number(value) >= 253402300800000) throw new Error('Invalid cutoff.');
      cutoff_ms = Number(value);
    } else if (flag === '--json' && !json) json = true;
    else throw new Error('Unknown or duplicate option.');
  }
  const sources = histories.length + adapters.length;
  if (sources === 0 || sources > MAX_SOURCES || main && (!main.key || !main.pins)) throw new Error('Invalid sources.');
  return {histories, adapters, cutoff_ms, json};
}

export function analyzeMain(argv) {
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) {
    console.log(analyzeUsage);
    return 0;
  }
  let options;
  try {
    options = parseOptions(argv);
  } catch {
    console.error(analyzeUsage);
    return 2;
  }
  try {
    const histories = options.histories.map(({history, pins, key}) => ({
      historyText: readBounded(history, MAX_BYTES), pinsText: readBounded(pins, 8192),
      keyPem: readBounded(key, 4096),
    }));
    const adapters = options.adapters.map(path => parseInput(readBounded(path, MAX_NORMALIZED_BYTES), MAX_NORMALIZED_BYTES));
    const report = analyze({histories, adapters, cutoff_ms: options.cutoff_ms});
    const body = options.json ? canonical(report) : renderIntelligence(report);
    if (Buffer.byteLength(body, 'utf8') > 4 * MAX_BYTES) throw new Error('Report exceeds limit.');
    process.stdout.write(body + '\n');
    process.stderr.write('Canonical intelligence SHA-256: ' + fingerprint(report) + '\n');
    return 0;
  } catch {
    process.stderr.write('Intelligence review refused. Check signed inputs, site pins, cutoff and normalized adapter format. No report emitted.\n');
    return 1;
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  process.exitCode = analyzeMain(process.argv.slice(2));
}
