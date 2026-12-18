// SPDX-License-Identifier: MIT
import {
  IMPORT_FORMATS, MAX_INPUT_BYTES, MAX_NORMALIZED_BYTES, ImportError,
  compareEvidenceImports, importEvidence, reproduceEvidenceImport,
} from './adapters.mjs';
import { isLocalPath, readLocalFile } from './local-file.mjs';

export const importUsage =
  'predator-verify import FILE --format FORMAT [--expect-sha256 sha256:DIGEST]\n' +
  '  [--compare-after FILE --context LABEL [--expect-after-sha256 sha256:DIGEST] | --reproduce NORMALIZED.json]\n' +
  'Formats: ' + IMPORT_FORMATS.join(', ') + '\n' +
  'Inspects local JSON files, compares reports in an explicitly equivalent context, or reproduces a normalized report. All results are unverified external reports.';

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
  if (!path || path.startsWith('-') || !isLocalPath(path)) return usageError();
  const values = new Map();
  for (let index = 0; index < flags.length; index += 2) {
    const [flag, value] = [flags[index], flags[index + 1]];
    if (!['--format', '--expect-sha256', '--compare-after', '--context', '--expect-after-sha256', '--reproduce'].includes(flag) ||
        !value || value.startsWith('-') || values.has(flag)) return usageError();
    values.set(flag, value);
  }
  const format = values.get('--format');
  const after = values.get('--compare-after');
  const replay = values.get('--reproduce');
  const context = values.get('--context');
  const expectedSha256 = values.get('--expect-sha256');
  const expectedAfterSha256 = values.get('--expect-after-sha256');
  if (!IMPORT_FORMATS.includes(format) ||
      (after && (!isLocalPath(after) || !context || replay)) ||
      (!after && (context || expectedAfterSha256)) ||
      (replay && !isLocalPath(replay))) return usageError();
  try {
    const input = readLocalFile(path, MAX_INPUT_BYTES);
    let result;
    if (after) {
      result = compareEvidenceImports(input, readLocalFile(after, MAX_INPUT_BYTES), {
        format, context, expectedBeforeSha256: expectedSha256, expectedAfterSha256,
      });
    } else if (replay) {
      result = reproduceEvidenceImport(input, readLocalFile(replay, MAX_NORMALIZED_BYTES), { format, expectedSha256 });
    } else {
      result = importEvidence(input, { format, expectedSha256 });
    }
    stdout.write(JSON.stringify(result) + '\n');
    return 0;
  } catch (error) {
    stderr.write('Import refused. ' + (error instanceof ImportError ? error.message : 'Unable to read the local file.') + '\n');
    return 1;
  }
}
