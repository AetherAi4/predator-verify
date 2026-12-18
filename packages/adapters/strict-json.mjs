// SPDX-License-Identifier: MIT

export const MAX_INPUT_BYTES = 8 * 1024 * 1024;
const MAX_DEPTH = 64;
const MAX_TOKENS = 500_000;
export const MAX_NORMALIZED_BYTES = 16 * 1024 * 1024;
const MAX_NORMALIZED_TOKENS = 2_000_000;

export class ImportError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ImportError';
  }
}

export function requireInput(condition, description) {
  if (!condition) throw new ImportError(description);
}

// Scan before accepting a tree so duplicate names never get overwritten.
// JSON.parse is used only for an individual string's escape semantics.
export function parseStrictJson(bytes, { normalized = false } = {}) {
  const maxBytes = normalized ? MAX_NORMALIZED_BYTES : MAX_INPUT_BYTES;
  const maxTokens = normalized ? MAX_NORMALIZED_TOKENS : MAX_TOKENS;
  requireInput(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= maxBytes,
    'JSON input is empty or exceeds the byte limit.');
  let input;
  try {
    input = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new ImportError('JSON input must be valid UTF-8.');
  }
  let index = 0;
  let tokens = 0;
  const stringChunk = /[^"\\\x00-\x1f]+/y;
  const escapeToken = /\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})/y;
  const numberToken = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const whitespace = /[ \r\n\t]*/y;

  function skipSpace() {
    whitespace.lastIndex = index;
    whitespace.exec(input);
    index = whitespace.lastIndex;
  }

  function readString() {
    requireInput(++tokens <= maxTokens, 'JSON token limit exceeded.');
    const start = index;
    requireInput(input[index++] === '"', 'Expected a JSON member name.');
    while (input[index] !== '"') {
      const token = input[index] === '\\' ? escapeToken : stringChunk;
      token.lastIndex = index;
      requireInput(token.exec(input) !== null, 'Invalid JSON string.');
      index = token.lastIndex;
    }
    index++;
    const value = JSON.parse(input.slice(start, index));
    requireInput(!/[\uD800-\uDFFF]/u.test(value), 'JSON contains an unpaired surrogate.');
    return value;
  }

  function readContainer(open, depth) {
    const isObject = open === '{';
    const close = isObject ? '}' : ']';
    const result = isObject ? Object.create(null) : [];
    index++;
    skipSpace();
    if (input[index] === close) {
      index++;
      return result;
    }
    for (;;) {
      if (isObject) {
        const key = readString();
        requireInput(!Object.hasOwn(result, key), 'Duplicate JSON member.');
        skipSpace();
        requireInput(input[index++] === ':', 'Invalid JSON object.');
        result[key] = readValue(depth + 1);
      } else {
        result.push(readValue(depth + 1));
      }
      skipSpace();
      const delimiter = input[index++];
      if (delimiter === close) return result;
      requireInput(delimiter === ',', 'Invalid JSON container.');
      skipSpace();
    }
  }

  function readValue(depth) {
    requireInput(depth <= MAX_DEPTH && ++tokens <= maxTokens,
      'JSON nesting or token limit exceeded.');
    skipSpace();
    const first = input[index];
    if (first === '"') return readString();
    if (first === '{' || first === '[') return readContainer(first, depth);
    for (const [literal, value] of [['null', null], ['false', false], ['true', true]]) {
      if (input.startsWith(literal, index)) {
        index += literal.length;
        return value;
      }
    }
    numberToken.lastIndex = index;
    const numeric = numberToken.exec(input);
    requireInput(numeric !== null, 'Invalid JSON value.');
    index = numberToken.lastIndex;
    const value = Number(numeric[0]);
    requireInput(Number.isFinite(value) &&
      (!Number.isInteger(value) || Number.isSafeInteger(value)), 'Unsupported JSON number.');
    return value;
  }

  const result = readValue(0);
  skipSpace();
  requireInput(index === input.length, 'Unexpected trailing JSON content.');
  return result;
}
