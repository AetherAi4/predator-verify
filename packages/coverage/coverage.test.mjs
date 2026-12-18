// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { verifyCoverage, project, fingerprint, canonical, signatureMessage, SNAPSHOT,HISTORY,PINS,renderHtml,parseInput } from './coverage.mjs';

const H = letter => 'sha256:' + letter.repeat(64);
const row = (asset,answer,evidence,at,context=H('a'),cached=false) =>
  ({asset,check:'configuration',answer,context,evidence,observed_ms:at,expires_ms:1000,cached});
function fixture() {
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const key=publicKey.export({type:'spki',format:'pem'});
 const other=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
 const {keyFingerprint}={keyFingerprint: 'sha256:'+ (awaitableHash(publicKey.export({type:'spki',format:'der'})))};
 const snapshots=[];
 function add(rows,at,complete=true){
   const statement={schema:SNAPSHOT,assessment:'synthetic-review',sequence:snapshots.length,
     previous:snapshots.length?fingerprint(snapshots.at(-1)):null,at_ms:at,complete,source_digest:H('f'),rows};
   const envelope={alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')};
   snapshots.push(envelope);return envelope;
 }
 const baseline=add([row('db','different',H('b'),10),row('ci','matches',H('c'),10),row('identity','different',H('d'),10)],10);
 add([row('ci','matches',H('c'),10,H('a'),true),row('identity','different',H('d'),20)],20);
 add([row('ci','matches',H('c'),10,H('a'),true),row('identity','matches',H('e'),30),row('cloud','matches',H('1'),30)],30);
 const history={schema:HISTORY,snapshots};
 const pins={schema:PINS,assessment:'synthetic-review',key:keyFingerprint,head:fingerprint(snapshots.at(-1)),
   baseline:fingerprint(baseline),cutoff_ms:35};
 const run=(h=history,p=pins,k=key)=>verifyCoverage(canonical(h),canonical(p),k);
 return {history,pins,key,other,run,add,privateKey};
}
import {createHash} from 'node:crypto';
const awaitableHash=data=>createHash('sha256').update(data).digest('hex');
test('all four builds: two omissions, cached, additional, genuinely new match',()=>{
 const f=fixture(), r=f.run();
 assert.deepEqual(r.summary,{reported:3,expected:3,expected_reported:2,missing:1,additional:1,no_longer_reported:0});
 const rows=Object.fromEntries(r.rows.map(x=>[x.asset,x]));
 assert.equal(rows.db.membership,'missing');assert.equal(rows.db.change,'absent');
 assert.match(rows.db.gap,/Current condition/);assert.equal(rows.db.previous,null);
 assert.equal(rows.ci.change,'cached'); assert.equal(rows.identity.change,'now_matches');
 assert.equal(rows.cloud.membership,'additional');assert.equal(r.custody,'not_assessed');
 assert.equal(r.trust,'producer_signature_verified_by_cli');
 assert.equal(canonical(r),canonical(f.run()));assert.match(renderHtml(r),/Static CLI-generated report/);
});
test('wrong key, changed head, truncated history, wrong baseline, invalid time, tampered row',()=>{
 const f=fixture();
 assert.throws(()=>f.run(f.history,f.pins,f.other));
 for(const pins of [{...f.pins,head:H('0')},{...f.pins,baseline:H('0')},{...f.pins,cutoff_ms:25}])assert.throws(()=>f.run(f.history,pins));
 assert.throws(()=>f.run({...f.history,snapshots:f.history.snapshots.slice(0,-1)}));
 const altered=structuredClone(f.history);altered.snapshots[2].statement.rows[1].answer='different';
 assert.throws(()=>f.run(altered));
});
test('no baseline makes denominator unknown; expiry is visible',()=>{
 const f=fixture(),r=f.run(f.history,{...f.pins,baseline:null,cutoff_ms:1001});
 assert.equal(r.summary.expected,null);assert.equal(r.summary.missing,null);
 assert.equal(r.rows.find(x=>x.asset==='identity').change,'expired');
});
test('strict JSON, duplicates, bounds, malformed signatures and duplicate rows fail closed',()=>{
 const f=fixture();
 assert.throws(()=>parseInput('{"a":1,"a":2}'));
 assert.throws(()=>parseInput('{"a":1.0}'));
 assert.throws(()=>parseInput('x'.repeat(8193),8192));
 for(const mutate of [
  h=>h.snapshots[0].signature='f'.repeat(128),
  h=>h.snapshots[0].statement.rows.push({...h.snapshots[0].statement.rows[0]}),
  h=>h.snapshots[0].statement.unapproved='private',
  h=>h.snapshots[1].statement.previous=H('0'),
 ]){const h=structuredClone(f.history);mutate(h);assert.throws(()=>f.run(h));}
});
test('changed context, incomplete snapshot and same evidence never imply now matches',()=>{
 const f=fixture(), ss=f.history.snapshots.map(x=>x.statement);
 const base=ss[0], latest=ss[2], old=ss[1];
 const make=(x,complete=true)=>({...latest,complete,rows:x});
 const changes=(v,p=old)=>project([base,p,v],base,f.pins).rows.find(x=>x.asset==='identity').change;
 assert.equal(changes(make([row('identity','matches',H('e'),30,H('b'))])),'context_changed');
 assert.equal(changes(make([row('identity','matches',H('e'),30)],false)),'incomplete');
 assert.equal(changes(make([row('identity','matches',H('d'),30)])),'no_new_evidence');
 assert.equal(changes(make([row('identity','matches',H('e'),20)])),'no_new_evidence');
});
