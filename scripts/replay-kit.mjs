// SPDX-License-Identifier: MIT
// A synthetic rehearsal kit, not evidence of independent custody.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { canonical, fingerprint, verifyCoverage } from '../packages/coverage/coverage.mjs';
export function prepareReplayKit(directory) {
  const demo=JSON.parse(readFileSync(new URL('../web/demo.json',import.meta.url),'utf8'));
  const report=verifyCoverage(demo.history,demo.pins,demo.key);
  const altered=JSON.parse(demo.history);
  const sig=altered.snapshots.at(-1).signature;
  altered.snapshots.at(-1).signature=(sig[0]==='0'?'1':'0')+sig.slice(1);
  const rejected=canonical(altered);
  let refused=false;try{verifyCoverage(rejected,demo.pins,demo.key);}catch{refused=true;}
  if(!refused)throw Error('Synthetic negative case unexpectedly accepted');
  const target=resolve(directory);
  mkdirSync(target);
  for(const name of ['transfer','site-trust','reviewer-only'])mkdirSync(join(target,name));
  const save=(part,name,value)=>writeFileSync(join(target,part,name),value,{flag:'wx'});
  save('transfer','history.json',demo.history+'\n');
  save('transfer','tampered.json',rejected+'\n');
  save('site-trust','site.json',demo.pins+'\n');
  save('site-trust','producer.pub.pem',demo.key);
  save('reviewer-only','expected.json',canonical({schema:'predator.verify-rehearsal/v1',fixture:'public synthetic sample',report_sha256:fingerprint(report),expected_negative:'exit 1, no verified report',independent_custody:'not assessed',field_verdict:'pending'})+'\n');
  save('reviewer-only','field-record.json',JSON.stringify({schema:'predator.verify-field-record/v1',status:'pending',source_revision:null,operator_a:null,operator_b:null,witness:null,independent_machines:null,offline_check:null,site_trust_custody:null,report_digest_a:null,report_digest_b:null,tamper_refused_a:null,tamper_refused_b:null,exceptions:[],verdict:null},null,2)+'\n');
  save('transfer','README.txt','Synthetic rehearsal only. Copy this directory separately from trust data. Ask the site custodian for the trusted key and pins, and the reviewer for the authorized procedure. Verify history.json; refuse tampered.json with unchanged trust. Do not infer independent custody, repair or compliance.\n');
  return {target,expected:fingerprint(report)};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  if(process.argv.length!==3||!process.argv[2]){console.error('Usage: node scripts/replay-kit.mjs NEW_DIRECTORY');process.exitCode=2;}
  else try{prepareReplayKit(process.argv[2]);console.log('Synthetic kit prepared: transfer, site-trust, reviewer-only. No independent field verdict.');}catch(e){console.error('Could not prepare rehearsal kit:',e.code??e.message);process.exitCode=1;}
}

