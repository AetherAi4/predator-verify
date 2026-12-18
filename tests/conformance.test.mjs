// SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifyCoverage, canonical, fingerprint, signatureMessage, SNAPSHOT, HISTORY, PINS, MAX_BYTES, MAX_SWEEPS, MAX_ROWS } from '../packages/coverage/coverage.mjs';

const pythonRoot=fileURLToPath(new URL('../python/',import.meta.url));
const nodeCli=fileURLToPath(new URL('../packages/coverage/cli.mjs',import.meta.url));
const configuredPython=process.env.PREDATOR_VERIFY_PYTHON;
const py = (configuredPython ? [configuredPython] : ['python3','python']).find(p=>{
  const r=spawnSync(p,['-c','import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'],{windowsHide:true,timeout:5000});
  return r.status===0;
});
const pythonSkip = !py && !configuredPython && 'Python 3.10+ unavailable; conformance not evaluated';
const H=c=>'sha256:'+c.repeat(64);

function chain(specs, {baseline=0, cutoff_ms=specs.at(-1).at_ms, assessment='conformance'}={}) {
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const key=publicKey.export({type:'spki',format:'pem'});
 const snapshots=[];
 for(const {rows,at_ms,complete=true} of specs) {
   const statement={schema:SNAPSHOT,assessment,sequence:snapshots.length,previous:snapshots.length?fingerprint(snapshots.at(-1)):null,
    at_ms,complete,source_digest:H('f'),rows};
   snapshots.push({alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')});
 }
 const pins={schema:PINS,assessment,key:'sha256:'+createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),
 head:fingerprint(snapshots.at(-1)),baseline:baseline===null?null:fingerprint(snapshots[baseline]),cutoff_ms};
 return {history:canonical({schema:HISTORY,snapshots}),pins:canonical(pins),key,privateKey};
}
const row=(check,asset,answer,evidence,observed_ms,cached=false,context=H('a'),expires_ms=1000)=>
 ({asset,check,answer,context,evidence,observed_ms,expires_ms,cached});
function fixture() {
 // ASCII concatenated-key ordering (including prefixes), baseline-only, cached and new match.
 return chain([
 {at_ms:10,rows:[row('a','db','different',H('b'),10),row('a-','ci','matches',H('c'),10),row('b','id','different',H('d'),10)]},
 {at_ms:20,rows:[row('a-','ci','matches',H('c'),10,true),row('b','id','different',H('d'),20)]},
 {at_ms:30,rows:[row('a-','ci','matches',H('c'),10,true),row('b','id','matches',H('e'),30),row('a.','cloud','matches',H('1'),30)]}
 ],{cutoff_ms:35});
}
function invoke(dir,h,p,k){
 assert.ok(py, 'PREDATOR_VERIFY_PYTHON did not select a runnable Python 3.10+ interpreter');
 for(const [name,data] of [['history.json',h],['pins.json',p],['key.pem',k]]) writeFileSync(join(dir,name),data);
 return spawnSync(py,['-m','predator_verify','coverage',join(dir,'history.json'),'--pins',join(dir,'pins.json'),'--trusted-key',join(dir,'key.pem'),'--json'],
   {env:{...process.env,PYTHONPATH:pythonRoot,PYTHONDONTWRITEBYTECODE:'1'},encoding:'utf8',timeout:60000,windowsHide:true,maxBuffer:16*1024*1024});
}
function invokeNode(dir){
 return spawnSync(process.execPath,[nodeCli,'coverage',join(dir,'history.json'),'--pins',join(dir,'pins.json'),'--trusted-key',join(dir,'key.pem'),'--json'],
   {encoding:'utf8',timeout:60000,windowsHide:true,maxBuffer:16*1024*1024});
}
function inDirectory(run){
 const dir=mkdtempSync(join(tmpdir(),'pverify-conformance-'));
 try{run(dir);}finally{rmSync(dir,{recursive:true,force:true});}
}
function checkBoth(dir,h,p,k,name='signed case'){
 const report=verifyCoverage(h,p,k),python=invoke(dir,h,p,k);
 for(const [runtime,r] of [['Python CLI',python],['Node CLI',invokeNode(dir)]]){
   assert.equal(r.status,0,name+' ('+runtime+'): '+(r.error??r.stderr));
   assert.equal(r.stdout,canonical(report)+'\n',name+' ('+runtime+') canonical bytes');
   assert.equal(r.stderr.trim(),'Canonical report SHA-256: '+fingerprint(report),name+' ('+runtime+') digest');
 }
 return report;
}
function rejectBoth(dir,h,p,k,name='invalid case') {
 // SDK receives a string, CLI receives bytes and must reject invalid UTF-8 first.
 const decode=x=>Buffer.isBuffer(x)?new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(x):x;
 assert.throws(()=>verifyCoverage(decode(h),decode(p),decode(k)),undefined,name+' (Node accepted)');
 const python=invoke(dir,h,p,k);
 for(const [runtime,r] of [['Python CLI',python],['Node CLI',invokeNode(dir)]]){
   assert.equal(r.status,1,name+' ('+runtime+'): '+(r.error??r.stderr));
   assert.equal(r.stdout,'',name+' ('+runtime+') emitted a report');
   assert.match(r.stderr,/Coverage review refused.*No report emitted/,name+' ('+runtime+')');
 }
}
test('published signed v1 demo replays to the frozen canonical digest', {skip:pythonSkip},()=>inDirectory(dir=>{
 const {history,pins,key}=JSON.parse(readFileSync(new URL('../web/demo.json',import.meta.url),'utf8'));
 const report=checkBoth(dir,history,pins,key,'published demo');
 assert.equal(fingerprint(report),'sha256:c09618ec39cdf8e63636e30ad68e39dbc73c89aa599e38044ee77b0f40677683');
 assert.equal(report.custody,'not_assessed');
}));

test('native Python reproduces canonical output, replay and pinned-cutoff variants',{skip:pythonSkip},()=>inDirectory(dir=>{
 const {history,pins,key}=fixture();
 for(const pp of [pins,canonical({...JSON.parse(pins),baseline:null}),canonical({...JSON.parse(pins),cutoff_ms:1000})]){
   const report=checkBoth(dir,history,pp,key);
   const replay=checkBoth(dir,history,pp,key,'replay');
   assert.equal(canonical(replay),canonical(report));
 }
}));

test('signed projection transition matrix is identical across runtimes',{skip:pythonSkip},()=>inDirectory(dir=>{
 const r=(asset,answer,at,opts={})=>row('configuration',asset,answer,
  opts.evidence===undefined?H(at===10?'b':at===20?'c':'d'):opts.evidence,
  opts.observed_ms??at,opts.cached??false,opts.context??H('a'), opts.expires_ms===undefined?1000:opts.expires_ms);
 const variants=[
 ['both-match','matches','matches','still_matching'],
 ['new-difference','matches','different','newly_different'],
 ['new-match','different','matches','now_matches'],
 ['both-different','different','different','still_different'],
 ['context-changed','different','matches','context_changed',{}, {context:H('e')}],
 ['previous-unknown','unknown','matches','previous_unknown',{evidence:null,expires_ms:null}],
 ['previous-expired','different','matches','previous_expired',{observed_ms:9,expires_ms:10}],
 ['previous-cached','different','matches','previous_cached',{cached:true}],
 ['current-cached','different','matches','cached',{}, {cached:true}],
 ['current-expired','different','matches','expired',{}, {expires_ms:21}],
 ['current-unknown','different','unknown','unknown',{}, {evidence:null,expires_ms:null}],
 ['same-evidence','different','matches','no_new_evidence',{}, {evidence:H('b')}],
 ['same-time','different','matches','no_new_evidence',{}, {observed_ms:10}],
 ['missing','different',null,'absent']
 ];
 const previous=variants.map(([asset,answer,,,opts])=>r(asset,answer,10,opts));
 const latest=variants.flatMap(([asset,,answer,,,opts])=>answer===null?[]:[r(asset,answer,20,opts)]);
 latest.push(r('new-check','matches',20));
 const f=chain([{at_ms:10,rows:previous},{at_ms:20,rows:latest}],{cutoff_ms:21});
 const result=checkBoth(dir,f.history,f.pins,f.key,'transition matrix');
 const byAsset=Object.fromEntries(result.rows.map(x=>[x.asset,x]));
 for(const [asset,,,change] of variants)assert.equal(byAsset[asset].change,change,asset);
 assert.equal(byAsset['new-check'].change,'first');
 assert.equal(byAsset['new-check'].membership,'additional');
 assert.equal(byAsset.missing.membership,'missing');
 assert.equal(result.summary.no_longer_reported,1);
 assert.equal(result.summary.missing,1);
 assert.equal(result.summary.additional,1);
 // Baseline context remains authoritative even when adjacent snapshots agree.
 const changing=chain([{at_ms:10,rows:[r('db','matches',10)]},
 {at_ms:20,rows:[r('db','different',20,{context:H('e')})]},
 {at_ms:30,rows:[r('db','matches',30,{context:H('e')})]}]);
 assert.equal(checkBoth(dir,changing.history,changing.pins,changing.key,'baseline context').rows[0].change,'context_changed');
 // Incomplete prior and latest snapshots cannot establish a comparable change.
 for(const complete of [[false,true],[true,false]]) {
   const f=chain([{at_ms:10,rows:[r('db','different',10)]},
     {at_ms:20,complete:complete[0],rows:[r('db','different',20)]},
     {at_ms:30,complete:complete[1],rows:[r('db','matches',30)]}]);
   assert.equal(checkBoth(dir,f.history,f.pins,f.key,'incomplete').rows[0].change,'incomplete');
 }
 // Empty complete latest and null baseline: omission is never remediation.
 const f2=chain([{at_ms:10,rows:[r('db','different',10)]},{at_ms:20,rows:[]}],{baseline:null});
 const empty=checkBoth(dir,f2.history,f2.pins,f2.key,'null baseline');
 assert.equal(empty.summary.expected,null);
 assert.equal(empty.summary.reported,0);
 assert.equal(empty.rows[0].change,'absent');
 assert.match(empty.rows[0].gap,/Current condition/);
}));

test('native Python and Node refuse malformed signed histories, trust inputs and format boundaries',{skip:pythonSkip},()=>inDirectory(dir=>{
 const {history,pins,key,privateKey}=fixture();
 const parsed=JSON.parse(history),p=JSON.parse(pins);
 const bad=structuredClone(parsed);bad.snapshots[2].statement.rows[0].answer='different';
 const resign=(change)=>{
   // Re-sign every envelope: tests schema/chain enforcement, not just signature failure.
   const data=structuredClone(parsed);
   change(data.snapshots);
   for(const [index,envelope] of data.snapshots.entries()){
     if(index>0)envelope.statement.previous=fingerprint(data.snapshots[index-1]);
     envelope.signature=sign(null,signatureMessage(envelope.statement),privateKey).toString('hex');
   }
   return [canonical(data),canonical({...p,head:fingerprint(data.snapshots.at(-1)),baseline:fingerprint(data.snapshots[0])}),key];
 };
 const keyOfRaw=(raw)=> {
   const b=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]);
   return ['-----BEGIN PUBLIC KEY-----\n'+b.toString('base64')+'\n-----END PUBLIC KEY-----\n',
     canonical({...p,key:'sha256:'+createHash('sha256').update(b).digest('hex')})];
 };
 const small=Buffer.alloc(32);small[0]=1;
 const [smallKey,smallPins]=keyOfRaw(small), [noncanonicalKey,noncanonicalPins]=keyOfRaw(Buffer.alloc(32,255));
 const high=structuredClone(parsed);high.snapshots[0].signature=high.snapshots[0].signature.slice(0,64)+'f'.repeat(64);
 const extra=structuredClone(parsed);extra.snapshots[0].unexpected=true;
 const malformedUtf=Buffer.concat([Buffer.from(history),Buffer.from([0xff])]);
 const cases=[
 ['tampered statement',canonical(bad),pins,key],
 ['wrong pinned head',history,canonical({...p,head:H('0')}),key],
 ['wrong pinned baseline',history,canonical({...p,baseline:H('0')}),key],
 ['cutoff before head',history,canonical({...p,cutoff_ms:25}),key],
 ['wrong producer key',history,pins,generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})],
 ['duplicate member','{"schema":"bad","schema":"also-bad","snapshots":[]}',pins,key],
 ['escaped duplicate',history.replace('"schema":','"sch\\u0065ma":"duplicate","schema":'),pins,key],
 ['truncated chain',canonical({...parsed,snapshots:parsed.snapshots.slice(1)}),pins,key],
 ['fractional number',history.replace('"sequence":0','"sequence":0.0'),pins,key],
 ['exponent number',history.replace('"sequence":0','"sequence":0e0'),pins,key],
 ['unsafe integer',history.replace('"at_ms":10','"at_ms":9007199254740992'),pins,key],
 ['BOM','\ufeff'+history,pins,key],
 ['invalid UTF-8',malformedUtf,pins,key],
 ['nesting too deep','['.repeat(65)+'0'+']'.repeat(65),pins,key],
 ['over history bound',' '.repeat(MAX_BYTES+1),pins,key],
 ['over pins bound',history,' '.repeat(8193),key],
 ['over key bound',history,pins,' '.repeat(4097)],
 ['small-order key',history,smallPins,smallKey],
 ['noncanonical key',history,noncanonicalPins,noncanonicalKey],
 ['high S scalar',canonical(high),pins,key],
 ['unexpected envelope member',canonical(extra),pins,key],
 ['too many snapshots',canonical({...parsed,snapshots:Array(MAX_SWEEPS+1).fill(parsed.snapshots[0])}),pins,key],
 ['too many rows',...resign(ss=>{ss[0].statement.rows=Array.from({length:MAX_ROWS+1},(_,i)=>row('cfg','asset'+i,'matches',H('b'),10));})],
 ['duplicate row',...resign(ss=>{ss[0].statement.rows.push({...ss[0].statement.rows[0]});})],
 ['unknown row member',...resign(ss=>{ss[0].statement.rows[0].unexpected=true;})],
 ['determinate missing evidence',...resign(ss=>{ss[0].statement.rows[0].evidence=null;})],
 ['observation in future',...resign(ss=>{ss[0].statement.rows[0].observed_ms=11;})],
 ['expiry not after observation',...resign(ss=>{ss[0].statement.rows[0].expires_ms=10;})],
 ['out of order snapshot timestamp',...resign(ss=>{ss[1].statement.at_ms=10;ss[1].statement.rows[1].observed_ms=10;})],
 ['wrong sequence',...resign(ss=>{ss[1].statement.sequence=2;})],
 ['wrong assessment',...resign(ss=>{ss[1].statement.assessment='wrong-identity';})],
 ['baseline incomplete',...resign(ss=>{ss[0].statement.complete=false;})],
 ['baseline empty',...resign(ss=>{ss[0].statement.rows=[];})]
 ];
 for(const [name,h,pp,k] of cases)rejectBoth(dir,h,pp,k,name);
}));
