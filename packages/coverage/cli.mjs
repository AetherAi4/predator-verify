#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { openSync, fstatSync, readSync, closeSync, lstatSync } from 'node:fs';
import { main as legacyMain } from '../predator-verify.mjs';
import { verifyCoverage, renderText, renderHtml, canonical, fingerprint, MAX_BYTES } from './coverage.mjs';

const usage = 'predator-verify coverage HISTORY --trusted-key KEY.pem --pins SITE.json [--json | --html]\n' +
  'Verify signed portable assessment history offline and reconstruct Explain, Compare, Remember and Verify.\n' +
  'Site pins and public key must be obtained separately. Exit 0 means integrity only; 1 refusal; 2 usage error.';
function readBounded(path, max) {
  if (!lstatSync(path).isFile()) throw new Error('regular local file required');
  const fd = openSync(path, 'r');
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > max) throw new Error('file exceeds limit');
    const buf = Buffer.alloc(max+1);
    let used=0, got;
    while (used < buf.length && (got=readSync(fd,buf,used,buf.length-used,null)) > 0) used+=got;
    if (used === 0 || used > max) throw new Error('empty or oversized input');
    return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buf.subarray(0,used));
  } finally { closeSync(fd); }
}
function main(argv) {
  if (argv[0] !== 'coverage') {
    if (argv.length === 1 && ['--help','-h','help'].includes(argv[0])) {
      legacyMain(argv); console.log('\n' + usage); return 0;
    }
    return legacyMain(argv);
  }
  if (argv.length === 2 && ['--help','-h'].includes(argv[1])) { console.log(usage); return 0; }
  const args=argv.slice(1), file=args.shift(), values=new Map();
  if (!file || file.startsWith('-')) { console.error(usage); return 2; }
  for (let i=0;i<args.length;i++) {
    const flag=args[i];
    if (values.has(flag) || !['--trusted-key','--pins','--json','--html','--offline'].includes(flag)) {
      console.error(usage);return 2;
    }
    if (['--trusted-key','--pins'].includes(flag)) {
      const value=args[++i]; if (!value || value.startsWith('-')) {console.error(usage);return 2;}
      values.set(flag,value);
    } else values.set(flag,true);
  }
  if (!values.has('--trusted-key') || !values.has('--pins') || values.has('--json') && values.has('--html')) {
    console.error(usage);return 2;
  }
  try {
    const report=verifyCoverage(readBounded(file,MAX_BYTES),readBounded(values.get('--pins'),8192),
      readBounded(values.get('--trusted-key'),4096));
    const body=values.has('--json') ? canonical(report) : values.has('--html') ? renderHtml(report) : renderText(report);
    if (Buffer.byteLength(body) > MAX_BYTES) throw new Error('report exceeds limit');
    process.stdout.write(body+'\n');
    process.stderr.write('Canonical report SHA-256: '+fingerprint(report)+'\n');
    return 0;
  } catch {
    process.stderr.write('Coverage review refused: check the supplied history, separately held site pins, key, times and format. No report emitted.\n');
    return 1;
  }
}
process.exitCode=main(process.argv.slice(2));
