#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { readFileSync } from 'node:fs';
import { main as legacyMain, USAGE as legacyUsage } from '../predator-verify.mjs';
import { coverageMain, coverageUsage, demoMain, demoUsage } from './commands.mjs';

const coverageCommands = new Set(['coverage', 'explain', 'compare', 'verify']);
const usage = [
  coverageUsage,
  demoUsage,
  'predator-verify import FILE --format FORMAT',
  'predator-verify analyze HISTORY --trusted-key KEY.pem --pins SITE.json [options]',
  'predator-verify passport <create|verify> ...',
  'predator-verify trust <sign|verify|attest> ...',
].join('\n\n');

function versionLine() {
  const metadata = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
  return 'predator-verify ' + metadata.version;
}

async function main(argv) {
  const [command] = argv;
  if (coverageCommands.has(command)) return coverageMain(argv);
  if (command === 'demo') return demoMain(argv.slice(1));
  if (command === 'import') {
    const { importMain } = await import('../adapters/cli.mjs');
    return importMain(argv);
  }
  if (command === 'analyze') {
    const { analyzeMain } = await import('../intelligence/cli.mjs');
    return analyzeMain(argv.slice(1));
  }
  if (command === 'passport' || command === 'trust') {
    const { main: trustMain } = await import('../trust/cli.mjs');
    return trustMain(argv);
  }
  if (argv.length === 1 && command === '--version') {
    console.log(versionLine());
    return 0;
  }
  if (argv.length === 1 && ['--help', '-h', 'help'].includes(command)) {
    console.log([versionLine(), ...legacyUsage.slice(1), '', usage].join('\n'));
    return 0;
  }
  return legacyMain(argv);
}

process.exitCode = await main(process.argv.slice(2));
