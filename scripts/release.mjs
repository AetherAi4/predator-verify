// SPDX-License-Identifier: MIT
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, gunzipSync } from 'node:zlib';

const root = fileURLToPath(new URL('../', import.meta.url));
const metadata = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const { name, version } = metadata;
if (name !== 'aether-predator-verify' || !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/u.test(version)) {
  throw new Error('Unrecognized Predator Verify package identity.');
}
const archive = name + '-' + version + '.tgz';
const manifest = 'SHA256SUMS';
const signature = manifest + '.sig';
const usage = [
  'node scripts/release.mjs pack NEW_DIRECTORY',
  'node scripts/release.mjs verify DIRECTORY [--trusted-key OWNER.pub.pem]',
  'node scripts/release.mjs inspect DIRECTORY',
  'node scripts/release.mjs sign DIRECTORY --key OWNER.pem',
].join('\n');
const MAX_COMPRESSED = 32 * 1024 * 1024;
const MAX_UNPACKED = 64 * 1024 * 1024;
const MAX_FILE = 16 * 1024 * 1024;
const MAX_FILES = 4096;
const BLOCK = 512;
const roots = new Set(['packages', 'web', 'docs']);
const rootFiles = new Set(['package.json', 'LICENSE', 'README.md', 'CHANGELOG.md', 'SECURITY.md',
  'ADAPTERS.md', 'ARCHITECTURE.md', 'THREAT_MODEL.md', 'BENCHMARKS.md', 'scripts/release.mjs']);
const extensions = new Set(['md', 'mjs', 'js', 'json', 'css', 'html', 'ts', 'png', 'svg', 'txt']);

function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function refuse(message) { throw new Error(message); }

function readSmall(path, limit) {
  const info = lstatSync(path);
  if (!info.isFile() || info.size > limit) refuse('Expected a bounded regular local file.');
  const bytes = readFileSync(path);
  if (bytes.length > limit || bytes.length !== info.size) refuse('File size changed or exceeded its limit.');
  return bytes;
}

function safePath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 92) return false;
  return path.split('/').every(part => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/u.test(part) &&
    !part.endsWith('.') && !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(part) &&
    !['node_modules', '__pycache__'].includes(part.toLowerCase()));
}

function publicFile(path) {
  if (!safePath(path)) return false;
  if (rootFiles.has(path)) return true;
  return roots.has(path.split('/')[0]) && (path.split('/').at(-1) === 'LICENSE' || extensions.has(path.split('.').at(-1)));
}

function validateMetadata(value) {
  const noDependencies = ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies',
    'bundleDependencies', 'bundledDependencies'].every(key =>
      value[key] === undefined || (value[key] && typeof value[key] === 'object' && Object.keys(value[key]).length === 0));
  const noAutomaticScripts = !Object.keys(value.scripts ?? {}).some(key =>
    /^(?:preinstall|install|postinstall|prepublish|prepublishOnly|preprepare|prepare|postprepare|prepack|postpack)$/u.test(key));
  if (value.name !== name || value.version !== version || value.private !== true || value.type !== 'module' ||
    value.license !== 'MIT' || !noDependencies || !noAutomaticScripts ||
    value.bin?.['predator-verify'] !== 'packages/coverage/cli.mjs' ||
    !Array.isArray(value.files) || value.files.length > 32 || new Set(value.files).size !== value.files.length ||
    !value.files.every(path => roots.has(path) || rootFiles.has(path))) {
    refuse('Package metadata is not the expected private, dependency-free release identity.');
  }
}

function archiveEntries() {
  validateMetadata(metadata);
  const names = new Set(['package.json', 'LICENSE', 'README.md']);
  const walk = (path) => {
    if (!safePath(path)) refuse('Unsafe release source path.');
    const info = lstatSync(join(root, path));
    if (info.isDirectory()) {
      for (const child of readdirSync(join(root, path)).sort()) walk(path + '/' + child);
    } else if (info.isFile() && publicFile(path)) {
      names.add(path);
      if (names.size > MAX_FILES) refuse('Release file-count limit exceeded.');
    } else {
      refuse('Unexpected file type or path in public release sources: ' + path);
    }
  };
  for (const path of metadata.files) walk(path);
  const result = [];
  let size = 2 * BLOCK;
  for (const path of [...names].sort()) {
    const bytes = readSmall(join(root, path), MAX_FILE);
    size += BLOCK + Math.ceil(bytes.length / BLOCK) * BLOCK;
    if (size > MAX_UNPACKED) refuse('Release uncompressed size limit exceeded.');
    result.push({ path, bytes });
  }
  return result;
}

function writeOctal(header, offset, width, value) {
  const text = value.toString(8).padStart(width - 1, '0') + '\0';
  if (text.length !== width) refuse('Invalid archive header value.');
  header.write(text, offset, width, 'ascii');
}

// Stable, deliberately small POSIX ustar subset: sorted regular files only,
// fixed modes, timestamps, owner IDs and gzip metadata; no extraction code.
function tarHeader(path, size) {
  const header = Buffer.alloc(BLOCK);
  header.write('package/' + path, 0, 100, 'ascii');
  writeOctal(header, 100, 8, path === metadata.bin['predator-verify'] ? 0o755 : 0o644);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, 0);
  header.fill(0x20, 148, 156);
  header[156] = 0x30;
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function buildArchive() {
  const blocks = [];
  for (const { path, bytes } of archiveEntries()) {
    blocks.push(tarHeader(path, bytes.length), bytes, Buffer.alloc((BLOCK - bytes.length % BLOCK) % BLOCK));
  }
  blocks.push(Buffer.alloc(BLOCK * 2));
  const compressed = gzipSync(Buffer.concat(blocks), { level: 9 });
  // RFC 1952 OS field 255 = unknown. Node already emits a zero timestamp.
  compressed[9] = 255;
  if (compressed.length > MAX_COMPRESSED) refuse('Release compressed size limit exceeded.');
  return compressed;
}

function zero(bytes) { return bytes.every(byte => byte === 0); }
function field(header, offset, length) {
  const bytes = header.subarray(offset, offset + length);
  const nul = bytes.indexOf(0);
  if (nul !== -1 && !zero(bytes.subarray(nul))) refuse('Malformed archive header field.');
  return bytes.subarray(0, nul === -1 ? bytes.length : nul).toString('latin1');
}

function inspect(bytes) {
  const tar = gunzipSync(bytes, { maxOutputLength: MAX_UNPACKED });
  if (tar.length % BLOCK !== 0) refuse('Truncated tar archive.');
  const seen = new Map();
  const folded = new Set();
  let position = 0;
  let terminated = false;
  while (position + BLOCK <= tar.length) {
    const header = tar.subarray(position, position + BLOCK);
    if (zero(header)) {
      if (tar.length - position < BLOCK * 2 || !zero(tar.subarray(position))) refuse('Malformed archive terminator.');
      terminated = true;
      break;
    }
    const path = field(header, 0, 100);
    if (!path.startsWith('package/') || !publicFile(path.slice(8))) refuse('Unsafe or unexpected archive path.');
    const relative = path.slice(8);
    if (folded.has(relative.toLowerCase())) refuse('Duplicate or case-colliding archive path.');
    folded.add(relative.toLowerCase());
    const sizeField = field(header, 124, 12);
    if (!/^[0-7]{11}$/u.test(sizeField)) refuse('Malformed archive entry size.');
    const size = Number.parseInt(sizeField, 8);
    if (size > MAX_FILE || seen.size >= MAX_FILES) refuse('Archive entry limit exceeded.');
    // Matching our canonical header rejects links, sparse files, special and
    // extended headers, hidden path prefixes, bad checksums and unusual modes.
    if (!header.equals(tarHeader(relative, size))) refuse('Noncanonical or unsafe archive entry header.');
    const start = position + BLOCK;
    position = start + Math.ceil(size / BLOCK) * BLOCK;
    if (position > tar.length || !zero(tar.subarray(start + size, position))) refuse('Truncated archive entry or invalid padding.');
    const content = tar.subarray(start, start + size);
    seen.set(relative, { size, sha256: digest(content), content });
  }
  if (!terminated) refuse('Missing archive terminator.');
  if (![...seen.keys()].every((path, i, list) => i === 0 || list[i - 1] < path)) refuse('Archive paths must be sorted.');
  for (const required of ['package.json', 'LICENSE', 'README.md', 'packages/coverage/cli.mjs', 'web/index.html']) {
    if (!seen.has(required)) refuse('Required archive entry absent: ' + required);
  }
  const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(seen.get('package.json').content));
  validateMetadata(parsed);
  for (const path of seen.keys()) {
    if (path !== 'package.json' && !['README.md', 'LICENSE'].includes(path) &&
      !parsed.files.some(item => path === item || path.startsWith(item + '/'))) {
      refuse('Archive path not declared by package metadata.');
    }
  }
  const checkExports = (value, depth = 0) => {
    if (depth > 8) refuse('Malformed export metadata.');
    if (typeof value === 'string') {
      if (!value.startsWith('./') || !seen.has(value.slice(2))) refuse('Archive export target absent.');
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const target of Object.values(value)) checkExports(target, depth + 1);
    } else {
      refuse('Malformed export metadata.');
    }
  };
  checkExports(parsed.exports);
  return {
    schema: 'predator-verify-release-inventory/v1',
    archive, sha256: digest(bytes), package: parsed.name, version: parsed.version,
    compressedBytes: bytes.length, uncompressedBytes: tar.length,
    files: [...seen].map(([path, { size, sha256 }]) => ({ path, size, sha256 })),
  };
}

function checkedArchive(directory) {
  const bytes = readSmall(join(directory, manifest), 256);
  const content = readSmall(join(directory, archive), MAX_COMPRESSED);
  const expected = Buffer.from(digest(content) + '  ' + archive + '\n', 'ascii');
  if (!bytes.equals(expected)) refuse('SHA-256 manifest does not match the archive for this version.');
  return { bytes, inventory: inspect(content) };
}

function pack(destination) {
  const first = buildArchive();
  const second = buildArchive();
  if (!first.equals(second)) refuse('Repeated builds produced different archive bytes.');
  const inventory = inspect(first);
  mkdirSync(destination);
  const created = [];
  try {
    const archivePath = join(destination, archive);
    const manifestPath = join(destination, manifest);
    writeFileSync(archivePath, first, { flag: 'wx' });
    created.push(archivePath);
    writeFileSync(manifestPath, inventory.sha256 + '  ' + archive + '\n', { flag: 'wx' });
    created.push(manifestPath);
  } catch (error) {
    // Only remove the exact files successfully created by this invocation.
    for (const path of created.reverse()) {
      try { unlinkSync(path); } catch { /* leave evidence of a partial write */ }
    }
    try { rmdirSync(destination); } catch { /* leave any other contents untouched */ }
    throw error;
  }
  console.log('Built identical archive bytes twice. ' + inventory.files.length + ' files, SHA-256 ' +
    inventory.sha256 + '. Archive and checksum: ' + destination);
}

function main([command, directory, option, keyPath, ...rest]) {
  if (command === '--help' || command === '-h') {
    console.log(usage);
    return 0;
  }
  const hasDirectory = directory && !directory.startsWith('-');
  const hasKey = keyPath && !keyPath.startsWith('-');
  const packRequested = command === 'pack' && option === undefined;
  const inspectRequested = command === 'inspect' && option === undefined;
  const verifyRequested = command === 'verify' && (option === undefined || (option === '--trusted-key' && hasKey));
  const signRequested = command === 'sign' && option === '--key' && hasKey;
  if (!hasDirectory || rest.length || !(packRequested || inspectRequested || verifyRequested || signRequested)) {
    console.error(usage);
    return 2;
  }
  const target = resolve(directory);
  try {
    if (packRequested) {
      pack(target);
      return 0;
    }
    const { bytes, inventory } = checkedArchive(target);
    if (inspectRequested) {
      console.log(JSON.stringify(inventory, null, 2));
    } else if (signRequested) {
      const key = createPrivateKey(readSmall(keyPath, 16384));
      if (key.asymmetricKeyType !== 'ed25519') refuse('Use an owner-controlled Ed25519 private key.');
      writeFileSync(join(target, signature), sign(null, bytes, key).toString('hex') + '\n', { flag: 'wx' });
      console.log('Signed the SHA-256 manifest with the supplied key.');
    } else if (option === '--trusted-key') {
      const pem = readSmall(keyPath, 4096).toString('utf8');
      if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) refuse('Supply a separately obtained Ed25519 public key.');
      const key = createPublicKey(pem);
      const encoded = readSmall(join(target, signature), 129).toString('latin1');
      if (key.asymmetricKeyType !== 'ed25519' || encoded.length !== 129 || !/^[a-f0-9]{128}\n$/u.test(encoded) ||
          !verify(null, bytes, key, Buffer.from(encoded.trim(), 'hex'))) refuse('Checksum signature verification failed.');
      console.log('Archive SHA-256 and checksum signature verified under the supplied public key. Package structure checked.');
    } else {
      console.log('Archive SHA-256 matches the supplied checksum and package structure was checked. Signer identity was not checked.');
    }
    return 0;
  } catch (error) {
    console.error(error.message);
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
