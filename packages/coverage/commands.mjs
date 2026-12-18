// SPDX-License-Identifier: MIT
import { openSync, fstatSync, readSync, closeSync, lstatSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyCoverage, renderText, renderHtml, canonical, fingerprint, MAX_BYTES } from './coverage.mjs';
import { demoLabel, writeDemo } from './demo.mjs';

export const coverageUsage = 'predator-verify <coverage|explain|compare|verify> HISTORY --trusted-key KEY.pem --pins SITE.json [--json | --html] [--offline]\n' +
  'Obtain the public key and site pins independently from the history. Exit 0 for verified integrity, 1 for refusal, 2 for usage.';
export const demoUsage = 'predator-verify demo [NEW_DIRECTORY] [--offline]\n' +
  'Generate and verify a synthetic example, then save its canonical JSON and standalone HTML reports. Defaults to a new OS temp directory.';

function readBounded(path, max) {
  if (!lstatSync(path).isFile()) throw new Error('regular local file required');
  const fd = openSync(path, 'r');
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > max) throw new Error('file exceeds limit');
    const buf = Buffer.alloc(max + 1);
    let used = 0;
    while (used < buf.length) {
      const length = readSync(fd, buf, used, buf.length - used, null);
      if (length === 0) break;
      used += length;
    }
    if (used === 0 || used > max) throw new Error('empty or oversized input');
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf.subarray(0, used));
  } finally {
    closeSync(fd);
  }
}

function readVerifiedHistory(history, pins, key) {
  return verifyCoverage(readBounded(history, MAX_BYTES), readBounded(pins, 8192), readBounded(key, 4096));
}

function usageError(usage) {
  console.error(usage);
  return 2;
}

const integrity = 'Producer signatures and site pins verified (integrity only). Custody not assessed.';

function renderView(command, report) {
  if (command === 'coverage') return renderText(report);
  const title = command[0].toUpperCase() + command.slice(1) + ' | ' + report.assessment;
  const summary = [title, integrity, ''];
  if (command === 'verify') {
    summary.push('Head     ' + report.head, 'Baseline ' + (report.baseline ?? 'none'),
      'Key      ' + report.key, 'Pins     ' + report.pins_digest, 'Cutoff   ' + report.cutoff_ms);
  } else if (command === 'explain') {
    for (const row of report.rows) {
      summary.push(row.asset + ' / ' + row.check, 'Observed: ' + row.fact,
        'Unknown: ' + row.gap, 'Request: ' + row.request, '');
    }
  } else {
    summary.push('Previous sequence ' + (report.previous_sequence ?? 'none') + ' → latest sequence ' + report.latest_sequence);
    for (const row of report.rows) {
      summary.push(row.asset + ' / ' + row.check + ' — ' + row.change +
        ' | ' + (row.previous?.status ?? 'absent') + ' → ' + (row.latest?.status ?? 'absent'));
    }
  }
  return [...summary, '', report.limitation].join('\n');
}

function reportBody(body) {
  if (Buffer.byteLength(body) > MAX_BYTES) throw new Error('report exceeds limit');
  return body + '\n';
}

function printFingerprint(report) {
  process.stderr.write('Canonical report SHA-256: ' + fingerprint(report) + '\n');
}

export function coverageMain([command, ...args]) {
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log(coverageUsage);
    return 0;
  }
  const file = args.shift();
  const values = new Map();
  if (!file || file.startsWith('-')) return usageError(coverageUsage);
  for (let i = 0; i < args.length; i++) {
    const flag = args[i];
    if (values.has(flag) || !['--trusted-key', '--pins', '--json', '--html', '--offline'].includes(flag)) {
      return usageError(coverageUsage);
    }
    if (flag === '--trusted-key' || flag === '--pins') {
      const value = args[++i];
      if (!value || value.startsWith('-')) return usageError(coverageUsage);
      values.set(flag, value);
    } else {
      values.set(flag, true);
    }
  }
  if (!values.has('--trusted-key') || !values.has('--pins') || (values.has('--json') && values.has('--html'))) {
    return usageError(coverageUsage);
  }
  try {
    const report = readVerifiedHistory(file, values.get('--pins'), values.get('--trusted-key'));
    const body = values.has('--json') ? canonical(report)
      : values.has('--html') ? renderHtml(report)
      : renderView(command, report);
    process.stdout.write(reportBody(body));
    printFingerprint(report);
    return 0;
  } catch {
    process.stderr.write('Coverage review refused: check the supplied history, separately held site pins, key, times and format. No report emitted.\n');
    return 1;
  }
}

export function demoMain(args) {
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log(demoUsage);
    return 0;
  }
  let directory;
  let offline = false;
  for (const arg of args) {
    if (arg === '--offline' && !offline) offline = true;
    else if (arg && !arg.startsWith('-') && directory === undefined) directory = arg;
    else return usageError(demoUsage);
  }
  try {
    const target = writeDemo(directory);
    const report = readVerifiedHistory(join(target, 'transfer', 'history.json'),
      join(target, 'trust', 'site.json'), join(target, 'trust', 'producer.pub.pem'));
    writeFileSync(join(target, 'report.json'), reportBody(canonical(report)), { flag: 'wx' });
    writeFileSync(join(target, 'report.html'), reportBody(renderHtml(report)), { flag: 'wx' });
    process.stdout.write(demoLabel + '\n' + renderText(report) + '\n\nDemo files: ' + target + '\n');
    printFingerprint(report);
    return 0;
  } catch {
    console.error('Demo could not finish. Supply a new directory with an existing parent and write access.');
    return 1;
  }
}
