// SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { prepareReplayKit } from './replay-kit.mjs';
import { verifyCoverage, fingerprint } from '../packages/coverage/coverage.mjs';
test('rehearsal kit separates inputs, trust and reviewer expected digest; tamper refused',()=>{
 const dir=mkdtempSync(join(tmpdir(),'pv-kit-'));
 try{
  const target=join(dir,'kit');const k=prepareReplayKit(target);
  assert.deepEqual(readdirSync(join(target,'transfer')).sort(),['README.txt','history.json','tampered.json']);
  const read=(part,name)=>readFileSync(join(target,part,name),'utf8');
  const pins=read('site-trust','site.json'),key=read('site-trust','producer.pub.pem');
  assert.equal(fingerprint(verifyCoverage(read('transfer','history.json'),pins,key)),k.expected);
  assert.throws(()=>verifyCoverage(read('transfer','tampered.json'),pins,key));
  const expected=JSON.parse(read('reviewer-only','expected.json'));assert.equal(expected.field_verdict,'pending');
  assert.equal(expected.report_sha256,k.expected);
  assert.equal(JSON.parse(read('reviewer-only','field-record.json')).witness,null);
  assert.throws(()=>prepareReplayKit(target));
 } finally { rmSync(dir,{recursive:true,force:true}); }
});

