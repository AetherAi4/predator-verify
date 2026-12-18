// SPDX-License-Identifier: MIT
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {SNAPSHOT,HISTORY,PINS,canonical,fingerprint,signatureMessage} from '../coverage/coverage.mjs';
import {CONTROL_MAP,reviewControlMap} from './control-map.mjs';
test('control reference mapping never produces compliance or hides missing evidence',()=>{
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const keyPem=publicKey.export({type:'spki',format:'pem'});
 const H=c=>'sha256:'+c.repeat(64);
 const statement={schema:SNAPSHOT,assessment:'example',sequence:0,previous:null,at_ms:100,complete:true,source_digest:H('f'),
 rows:[{check:'configuration',asset:'db',answer:'matches',context:H('a'),evidence:H('b'),observed_ms:100,expires_ms:200,cached:false}]};
 const e={alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')};
 const historyText=canonical({schema:HISTORY,snapshots:[e]});
 const pinsText=canonical({schema:PINS,assessment:'example',key:'sha256:'+createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),
 head:fingerprint(e),baseline:fingerprint(e),cutoff_ms:100});
 const map={schema:CONTROL_MAP,assessment:'example',framework:'nist-sp-800-53',revision:'r5',entries:[
 {control:'AC-1',check:'configuration',asset:'db'},{control:'AC-1',check:'configuration',asset:'missing'}]};
 const args={historyText,pinsText,keyPem,mappingText:canonical(map)};
 const report=reviewControlMap(args);
 assert.equal(report.mapping_trust,'customer_supplied_mapping_not_assessed');
 assert.deepEqual(report.controls[0].evidence.map(r=>r.latest_status),['matches','missing']);
 assert.match(report.limitation,/formal compliance are not evaluated/);
 assert.throws(()=>reviewControlMap({...args,mappingText:canonical({...map,entries:[map.entries[0],map.entries[0]]})}));
 assert.throws(()=>reviewControlMap({...args,pinsText:canonical({...JSON.parse(pinsText),head:H('0')})}));
 assert.throws(()=>reviewControlMap({...args,mappingText:canonical({...map,assessment:'elsewhere'})}));
});
