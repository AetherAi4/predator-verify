// SPDX-License-Identifier: MIT
// Run only with an explicitly selected compiled verifier and trusted OpenSSL.
// Generates synthetic tests locally; no private key persists or leaves process.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, unlinkSync, rmdirSync, readdirSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { verifyCoverage, canonical, fingerprint, signatureMessage } from '../packages/coverage/coverage.mjs';

const [verifier,openssl]=process.argv.slice(2);
if (!verifier||!openssl||!isAbsolute(verifier)||!isAbsolute(openssl)) {
  throw new Error('Usage: node rust/conformance.mjs ABSOLUTE_VERIFIER ABSOLUTE_OPENSSL');
}
const root=mkdtempSync(join(tmpdir(),'pv-rust-cross-'));
let positive=0,negative=0;
const files=['history.json','pins.json','producer.pem'];
function verify(label,h,p,k,valid) {
  let node;
  if(valid) node=verifyCoverage(h,p,k);
  else assert.throws(()=>verifyCoverage(h,p,k),'Node should refuse '+label);
  for (const [i,content] of [h,p,k].entries()) writeFileSync(join(root,files[i]),content);
  const run=spawnSync(verifier,['verify',...files.map(x=>join(root,x)),'--openssl',openssl,'--scratch',root],
    {encoding:'utf8',maxBuffer:16*1024*1024,timeout:60000,windowsHide:true});
  assert.ifError(run.error);
  if(valid) {
    assert.equal(run.status,0,run.stderr);
    assert.equal(run.stdout.replace(/\r?\n$/,''),canonical(node),label+' report bytes');
    assert.equal(run.stderr.trim(),fingerprint(node),label+' report digest');
    positive++;
    console.log('PASS',label,fingerprint(node));
  } else {
    assert.equal(run.status,1,label);
    assert.equal(run.stdout,'',label+' leaked a verified result');
    assert.match(run.stderr,/^REFUSED: /,label);
    negative++;
    console.log('REFUSED',label);
  }
  assert.deepEqual(readdirSync(root).sort(),files.slice().sort(),'scratch cleanup');
}
const sample=JSON.parse(readFileSync(new URL('../web/demo.json',import.meta.url),'utf8'));
const h=JSON.parse(sample.history), p=JSON.parse(sample.pins), key=sample.key;
const encode=JSON.stringify;
const test=(label,history,pins,k=key,valid=true)=>verify(label,encode(history),encode(pins),k,valid);
try {
  verify('fixed signed demo',sample.history,sample.pins,key,true);
  test('unpinned expected list',h,{...p,baseline:null});
  test('latest as baseline',h,{...p,baseline:p.head});
  // Generate a distinct, valid complete sequence and sign in this process.
  const pair=generateKeyPairSync('ed25519');
  const epk=pair.publicKey.export({type:'spki',format:'pem'});
  const edigest='sha256:'+ createHash('sha256').update(pair.publicKey.export({type:'spki',format:'der'})).digest('hex');
  const st=h.snapshots.map(e=>structuredClone(e.statement));
  let prev=null;
  const envelopes=st.map((statement,i)=>{
    statement.previous=prev; statement.sequence=i; statement.assessment='rust-independent-cross';
    const e={alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),pair.privateKey).toString('hex')};
    prev=fingerprint(e);return e;
  });
  const synthetic={schema:h.schema,snapshots:envelopes};
  test('new synthetic signatures',synthetic,{...p,key:edigest,assessment:st[0].assessment,baseline:fingerprint(envelopes[0]),head:prev},epk);
  let changed=structuredClone(h);
  const originalDigest=changed.snapshots[0].statement.source_digest; changed.snapshots[0].statement.source_digest=originalDigest.slice(0,-1)+(originalDigest.endsWith('0')?'1':'0');
  test('altered signed statement',changed,p,key,false);
  changed=structuredClone(h); changed.snapshots[0].signature='00'.repeat(64);
  test('incorrect signature',changed,p,key,false);
  changed=structuredClone(h); changed.snapshots[0].signature=changed.snapshots[0].signature.slice(0,64)+'ff'.repeat(32);
  test('noncanonical signature scalar',changed,p,key,false);
  test('wrong key fingerprint',h,p,epk,false);
  test('wrong head pin',h,{...p,head:'sha256:'+'f'.repeat(64)},key,false);
  test('missing baseline pin',h,{...p,baseline:'sha256:'+'f'.repeat(64)},key,false);
  test('cutoff before latest snapshot',h,{...p,cutoff_ms:0},key,false);
  test('wrong assessment identity',h,{...p,assessment:'other'},key,false);
  test('empty history', {schema:h.schema,snapshots:[]},p,key,false);
  verify('duplicate JSON member',sample.history.replace('"schema":','"schema":"x","schema":'),sample.pins,key,false);
  verify('noninteger JSON token',sample.history.replace(/"sequence":0/,'"sequence":0.0'),sample.pins,key,false);
  verify('trailing JSON',sample.history+'null',sample.pins,key,false);
  const smallDer=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.alloc(32)]);
  const smallPem='-----BEGIN PUBLIC KEY-----\n'+smallDer.toString('base64')+'\n-----END PUBLIC KEY-----\n';
  test('small-order public key',h,p,smallPem,false);
  console.log(positive+':'+negative+' passed signed replay/refusal cases');
} finally {
  // Intentionally delete only the known files in the exclusive test directory.
  // If a subprocess crashes and leaves scratch state, retain the folder for owner review.
  for(const f of files) {try{unlinkSync(join(root,f))}catch(e){if(e.code!=='ENOENT')throw e}}
  if(!readdirSync(root).length)rmdirSync(root);
  else console.error('Unexpected scratch entries retained for owner review:',root);
}

