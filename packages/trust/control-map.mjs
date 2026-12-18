// SPDX-License-Identifier: MIT
// Customer-defined evidence-to-control references; never a compliance verdict.
import { parseInput, fingerprint, verifyCoverage } from '../coverage/coverage.mjs';

export const CONTROL_MAP='predator.verify-control-map/v1';
export const CONTROL_REVIEW='predator.verify-control-review/v1';
export const FRAMEWORKS=Object.freeze(['nist-sp-800-53','nist-sp-800-171','cmmc','iso-27001','soc-2','cis-controls']);
const id=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const fields=(x,names)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===names.length&&names.every(n=>Object.hasOwn(x,n));
const acceptable=x=>typeof x==='string'&&id.test(x);
const check=(b,m)=>{if(!b)throw Error(m)};
export function reviewControlMap({historyText,pinsText,keyPem,mappingText}){
 const review=verifyCoverage(historyText,pinsText,keyPem);
 const map=parseInput(mappingText,65536);
 check(fields(map,['schema','assessment','framework','revision','entries'])&&map.schema===CONTROL_MAP&&
       map.assessment===review.assessment&&FRAMEWORKS.includes(map.framework)&&acceptable(map.revision)&&
       Array.isArray(map.entries)&&map.entries.length<=512,'Invalid assessment control mapping');
 const rows=new Map(review.rows.map(r=>[r.check+'/'+r.asset,r]));
 const seen=new Set(), controls=new Map();
 for(const entry of map.entries){
  check(fields(entry,['control','check','asset'])&&[entry.control,entry.check,entry.asset].every(acceptable),'Invalid control reference');
  const key=entry.control+'/'+entry.check+'/'+entry.asset;check(!seen.has(key),'Duplicate mapping');seen.add(key);
  const row=rows.get(entry.check+'/'+entry.asset);
  const evidence={check:entry.check,asset:entry.asset,membership:row?.membership??null,change:row?.change??null,
   latest_status:row?.latest?.status??'missing',evidence:row?.latest?.evidence??null,context:row?.latest?.context??null,
   next_request:row?.request??'Obtain an observation for this mapped reference.'};
  if(!controls.has(entry.control))controls.set(entry.control,[]);
  controls.get(entry.control).push(evidence);
 }
 const results=[...controls.keys()].sort().map(control=>({control,evidence:controls.get(control).sort((a,b)=>
  (a.check+'/'+a.asset)<(b.check+'/'+b.asset)?-1:(a.check+'/'+a.asset)>(b.check+'/'+b.asset)?1:0)}));
 return {schema:CONTROL_REVIEW,assessment:review.assessment,head:review.head,report_sha256:fingerprint(review),mapping_sha256:fingerprint(map),
  framework:map.framework,revision:map.revision,mapping_trust:'customer_supplied_mapping_not_assessed',
  evidence_trust:review.trust,custody:review.custody,controls:results,
  limitation:'Customer-defined references only. Control applicability, sufficiency and formal compliance are not evaluated.'};
}
