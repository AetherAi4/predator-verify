// SPDX-License-Identifier: MIT
import { spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { constants, copyFileSync, createReadStream, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const archive = name + '-' + version + '.tgz';
const manifest = 'SHA256SUMS';
const signature = manifest + '.sig';
const usage = [
  'npm run pack:release -- NEW_DIRECTORY',
  'npm run release:verify -- DIRECTORY [--trusted-key OWNER.pub.pem]',
  'npm run release:sign -- DIRECTORY --key OWNER.pem',
].join('\n');

async function digest(path) {
  if (!lstatSync(path).isFile()) throw new Error('The archive must be a regular local file.');
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

function readSmall(path, limit) {
  const info = lstatSync(path);
  if (!info.isFile() || info.size > limit) throw new Error('Invalid release manifest, signature, or key file.');
  const bytes = readFileSync(path);
  if (bytes.length > limit) throw new Error('Invalid release manifest, signature, or key file.');
  return bytes;
}

async function checkArchive(directory) {
  const bytes = readSmall(join(directory, manifest), 256);
  const expected = await digest(join(directory, archive));
  const line = Buffer.from(expected + '  ' + archive + '\n', 'ascii');
  if (!bytes.equals(line)) throw new Error('SHA-256 manifest does not match the archive for this version.');
  return bytes;
}

function npmPack(destination, cache) {
  if (!process.env.npm_execpath) throw new Error('Run this command through npm run pack:release.');
  const result = spawnSync(process.execPath, [process.env.npm_execpath, 'pack', '--offline', '--ignore-scripts',
    '--json', '--cache', cache, '--pack-destination', destination], { cwd: root, encoding: 'utf8' });
  if (result.error || result.status !== 0) throw new Error('Offline npm pack failed.');
}

async function pack(destination) {
  const workspace = mkdtempSync(join(tmpdir(), 'predator-verify-pack-'));
  try {
    const first = join(workspace, 'first');
    const second = join(workspace, 'second');
    mkdirSync(first);
    mkdirSync(second);
    const cache = join(workspace, 'cache');
    npmPack(first, cache);
    npmPack(second, cache);
    const source = join(first, archive);
    const checksum = await digest(source);
    if (checksum !== await digest(join(second, archive))) {
      throw new Error('Repeated offline builds produced different archive bytes.');
    }
    mkdirSync(destination);
    copyFileSync(source, join(destination, archive), constants.COPYFILE_EXCL);
    writeFileSync(join(destination, manifest), checksum + '  ' + archive + '\n', { flag: 'wx' });
    console.log('Built the same SHA-256 twice. Archive and checksum: ' + destination);
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }
}

async function main([command, directory, option, keyPath, ...rest]) {
  if (command === '--help' || command === '-h') {
    console.log(usage);
    return 0;
  }
  const hasDirectory = directory && !directory.startsWith('-');
  const hasKey = keyPath && !keyPath.startsWith('-');
  const packRequested = command === 'pack' && option === undefined;
  const verifyRequested = command === 'verify' && (option === undefined || (option === '--trusted-key' && hasKey));
  const signRequested = command === 'sign' && option === '--key' && hasKey;
  if (!hasDirectory || rest.length || !(packRequested || verifyRequested || signRequested)) {
    console.error(usage);
    return 2;
  }
  const target = resolve(directory);
  try {
    if (packRequested) {
      await pack(target);
      return 0;
    }
    const bytes = await checkArchive(target);
    if (signRequested) {
      const key = createPrivateKey(readSmall(keyPath, 16384));
      if (key.asymmetricKeyType !== 'ed25519') throw new Error('Use an owner-controlled Ed25519 private key.');
      writeFileSync(join(target, signature), sign(null, bytes, key).toString('hex') + '\n', { flag: 'wx' });
      console.log('Signed the SHA-256 manifest with the supplied key.');
    } else if (option === '--trusted-key') {
      const pem = readSmall(keyPath, 4096).toString('utf8');
      if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('Supply a separately obtained Ed25519 public key.');
      const key = createPublicKey(pem);
      const encoded = readSmall(join(target, signature), 129).toString('latin1');
      if (key.asymmetricKeyType !== 'ed25519' || encoded.length !== 129 || !/^[a-f0-9]{128}\n$/.test(encoded) ||
          !verify(null, bytes, key, Buffer.from(encoded.trim(), 'hex'))) {
        throw new Error('Checksum signature verification failed.');
      }
      console.log('Archive SHA-256 and checksum signature verified under the supplied public key.');
    } else {
      console.log('Archive SHA-256 matches the supplied checksum. Signer identity was not checked.');
    }
    return 0;
  } catch (error) {
    console.error(error.message);
    return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
