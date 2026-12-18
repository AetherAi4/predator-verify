// SPDX-License-Identifier: MIT
// The synthetic signing key is generated in memory and never saved.
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { canonical, fingerprint, signatureMessage, SNAPSHOT, HISTORY, PINS } from './coverage.mjs';

export const demoLabel = 'Synthetic sample. Same-host trust rehearsal only; no independent custody.';

export function writeDemo(directory) {
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const key=publicKey.export({type:'spki',format:'pem'});
  const keyDigest='sha256:'+createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
  const D=c=>'sha256:'+c.repeat(64);
  const row=(asset,answer,evidence,observed_ms,cached=false)=>({asset,check:'configuration',answer,
   context:D('a'),evidence,observed_ms,expires_ms:1000,cached});
  const snapshots=[];
  function add(rows,at_ms) {
   const statement={schema:SNAPSHOT,assessment:'synthetic-demo',sequence:snapshots.length,
    previous:snapshots.length?fingerprint(snapshots.at(-1)):null,at_ms,complete:true,source_digest:D('f'),rows};
   snapshots.push({alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')});
  }
  add([row('database','different',D('b'),10),row('identity','different',D('c'),10),
   row('build','matches',D('d'),10)],10);
  add([row('identity','different',D('c'),20),row('build','matches',D('d'),10,true)],20);
  add([row('identity','matches',D('e'),30),row('build','matches',D('d'),10,true),
   row('cloud','matches',D('1'),30)],30);
  const pins={schema:PINS,assessment:'synthetic-demo',key:keyDigest,head:fingerprint(snapshots.at(-1)),
   baseline:fingerprint(snapshots[0]),cutoff_ms:35};

  const target = directory === undefined
    ? mkdtempSync(join(tmpdir(), 'predator-verify-demo-'))
    : resolve(directory);
  if (directory !== undefined) mkdirSync(target);
  mkdirSync(join(target, 'transfer'));
  mkdirSync(join(target, 'trust'));
  writeFileSync(join(target, 'transfer', 'history.json'), canonical({ schema: HISTORY, snapshots }) + '\n', { flag: 'wx' });
  writeFileSync(join(target, 'trust', 'site.json'), canonical(pins) + '\n', { flag: 'wx' });
  writeFileSync(join(target, 'trust', 'producer.pub.pem'), key, { flag: 'wx' });
  return target;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 3 || !process.argv[2]) {
    console.error('Usage: node demo.mjs NEW_DIRECTORY');
    process.exitCode = 2;
  } else {
    try {
      writeDemo(process.argv[2]);
      console.log(demoLabel);
    } catch {
      console.error('Synthetic sample could not be written. Supply a new directory with an existing parent.');
      process.exitCode = 1;
    }
  }
}
