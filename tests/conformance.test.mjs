// SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifyCoverage, canonical, fingerprint, signatureMessage, SNAPSHOT, HISTORY, PINS } from '../packages/coverage/coverage.mjs';

const pythonRoot=fileURLToPath(new URL('../python/',import.meta.url));
const py = [process.env.PREDATOR_VERIFY_PYTHON,'python3','python'].filter(Boolean).find(p=>{
  const r=spawnSync(p,['-c','import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'],{windowsHide:true,timeout:5000});
  return r.status===0;
});
const H=c=>'sha256:'+c.repeat(64);
function fixture(){
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const key=publicKey.export({type:'spki',format:'pem'});
 const row=(check,asset,answer,evidence,observed_ms,cached=false)=>({asset,check,answer,context:H('a'),evidence,observed_ms,expires_ms:1000,cached});
 const snapshots=[];
 function add(rows,at_ms,complete=true){
   const statement={schema:SNAPSHOT,assessment:'conformance',sequence:snapshots.length,previous:snapshots.length?fingerprint(snapshots.at(-1)):null,
    at_ms,complete,source_digest:H('f'),rows};
   snapshots.push({alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')});
 }
 // Check IDs with prefixes exercise ASCII concatenated-key ordering. Missing twice, cached and new match are explicit.
 add([row('a','db','different',H('b'),10),row('a-','ci','matches',H('c'),10),row('b','id','different',H('d'),10)],10);
 add([row('a-','ci','matches',H('c'),10,true),row('b','id','different',H('d'),20)],20);
 add([row('a-','ci','matches',H('c'),10,true),row('b','id','matches',H('e'),30),row('a.','cloud','matches',H('1'),30)],30);
 const pins={schema:PINS,assessment:'conformance',key:'sha256:'+createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),
 head:fingerprint(snapshots.at(-1)),baseline:fingerprint(snapshots[0]),cutoff_ms:35};
 return {history:canonical({schema:HISTORY,snapshots}),pins:canonical(pins),key};
}
function invoke(dir,h,p,k){
 for(const [name,data] of [['history.json',h],['pins.json',p],['key.pem',k]]) writeFileSync(join(dir,name),data);
 return spawnSync(py,['-m','predator_verify','coverage',join(dir,'history.json'),'--pins',join(dir,'pins.json'),'--trusted-key',join(dir,'key.pem'),'--json'],
   {env:{...process.env,PYTHONPATH:pythonRoot,PYTHONDONTWRITEBYTECODE:'1'},encoding:'utf8',timeout:60000,windowsHide:true,maxBuffer:16*1024*1024});
}
test('Python agrees byte-for-byte with Node for signed v1 history and refuses negative cases',{skip:!py && 'Python 3.10+ unavailable; conformance not evaluated'},()=>{
 const dir=mkdtempSync(join(tmpdir(),'pverify-conformance-'));
 try{
  const {history,pins,key}=fixture();
  for(const pp of [pins,canonical({...JSON.parse(pins),baseline:null}),canonical({...JSON.parse(pins),cutoff_ms:1001})]){
    const report=verifyCoverage(history,pp,key), r=invoke(dir,history,pp,key);
    assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.replace(/\r\n/g,'\n'),canonical(report)+'\n');
    assert.match(r.stderr,new RegExp(fingerprint(report)));
    const s=invoke(dir,history,pp,key);assert.equal(s.stdout,r.stdout);
  }
  const bad=JSON.parse(history);bad.snapshots[2].statement.rows[0].answer='different';
  const cases=[[canonical(bad),pins,key],[history,canonical({...JSON.parse(pins),head:H('0')}),key],
    [history,canonical({...JSON.parse(pins),cutoff_ms:25}),key],[history,pins,generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})],
    ['{"schema":"bad","schema":"also-bad","snapshots":[]}',pins,key],
    [canonical({...JSON.parse(history),snapshots:JSON.parse(history).snapshots.slice(1)}),pins,key],
    [history.replace('"sequence":0','"sequence":0.0'),pins,key]];
  for(const [h,p,k] of cases){
    assert.throws(()=>verifyCoverage(h,p,k));const r=invoke(dir,h,p,k);
    assert.equal(r.status,1,r.stderr);assert.equal(r.stdout,'');
  }
 }finally{rmSync(dir,{recursive:true,force:true});}
});
