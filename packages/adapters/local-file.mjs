// SPDX-License-Identifier: MIT
import { constants, closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { ImportError, MAX_NORMALIZED_BYTES, requireInput } from './strict-json.mjs';

// An explicitly local path is required. Mounted volumes and parent-directory
// links remain the operator's responsibility on the host (especially offline).
export function isLocalPath(path) {
  if (typeof path !== 'string' || !path || /[\x00-\x1f\x7f]/.test(path) ||
      /^[\\/]{2}/.test(path) || /^(?![a-z]:)[a-z][a-z0-9+.-]*:/i.test(path)) return false;
  if (process.platform === 'win32') {
    const tail = path.replace(/^[a-z]:/i, '');
    if (tail.includes(':') ||
        tail.split(/[\\/]/).some(part => /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[. ]|$)/i.test(part))) return false;
  }
  return true;
}

export function readLocalFile(path, maxBytes) {
  requireInput(isLocalPath(path), 'A local file path is required.');
  requireInput(Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= MAX_NORMALIZED_BYTES, 'Invalid file limit.');
  const initial = lstatSync(path, { bigint: true });
  if (!initial.isFile()) throw new ImportError('A regular local file is required.');
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const fd = openSync(path, flags);
  try {
    const file = fstatSync(fd, { bigint: true });
    if (!file.isFile() || file.dev !== initial.dev || file.ino !== initial.ino) {
      throw new ImportError('The input file changed while opening.');
    }
    if (file.size === 0n || file.size > BigInt(maxBytes)) {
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
