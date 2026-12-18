// SPDX-License-Identifier: MIT
import { constants, closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { IMPORT_FORMATS, MAX_INPUT_BYTES, ImportError, importEvidence } from './adapters.mjs';

export const importUsage =
  'predator-verify import FILE --format FORMAT [--expect-sha256 sha256:DIGEST]\n' +
  'Formats: ' + IMPORT_FORMATS.join(', ') + '\n' +
  'Inspects a local JSON file and prints an unverified external report.';

function readLocalFile(path) {
  const initial = lstatSync(path, { bigint: true });
  if (!initial.isFile()) throw new ImportError('A regular local file is required.');
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const fd = openSync(path, flags);
  try {
    const file = fstatSync(fd, { bigint: true });
    if (!file.isFile() || file.dev !== initial.dev || file.ino !== initial.ino) {
      throw new ImportError('The input file changed while opening.');
    }
    if (file.size === 0n || file.size > BigInt(MAX_INPUT_BYTES)) {
      throw new ImportError('Input file is empty or exceeds the byte limit.');
    }
    const bytes = Buffer.alloc(Number(file.size) + 1);
    let used = 0;
    while (used < bytes.length) {
      const count = readSync(fd, bytes, used, bytes.length - used, null);
      if (count === 0) break;
      used += count;
    }
    const after = fstatSync(fd, { bigint: true });
    if (BigInt(used) !== file.size || after.size !== file.size ||
      after.mtimeNs !== file.mtimeNs || after.ctimeNs !== file.ctimeNs) {
      throw new ImportError('The input file changed while reading.');
    }
    return bytes.subarray(0, used);
  } finally {
    closeSync(fd);
  }
}

export function importMain(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const usageError = () => {
    stderr.write(importUsage + '\n');
    return 2;
  };
  const [command, path, ...flags] = argv;
  if (command !== 'import') return usageError();
  if (['--help', '-h'].includes(path) && flags.length === 0) {
    stdout.write(importUsage + '\n');
    return 0;
  }
  if (!path || path.startsWith('-')) return usageError();
  // UNC and device paths can make Windows open a remote share or a device.
  if (/^[\\/]{2}/.test(path) || /^(?![a-z]:)[a-z][a-z0-9+.-]*:/i.test(path)) {
    return usageError();
  }
  const values = new Map();
  for (let index = 0; index < flags.length; index += 2) {
    const [flag, value] = [flags[index], flags[index + 1]];
    if (!['--format', '--expect-sha256'].includes(flag) || !value || value.startsWith('-') ||
      values.has(flag)) return usageError();
    values.set(flag, value);
  }
  const format = values.get('--format');
  if (!IMPORT_FORMATS.includes(format)) return usageError();
  try {
    const result = importEvidence(readLocalFile(path), { format, expectedSha256: values.get('--expect-sha256') });
    stdout.write(JSON.stringify(result) + '\n');
    return 0;
  } catch (error) {
    stderr.write('Import refused. ' + (error instanceof ImportError ? error.message : 'Unable to read the local file.') + '\n');
    return 1;
  }
}
