// SPDX-License-Identifier: MIT
// Measures real, locally generated signed coverage histories. No network or private data.
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { cpus, platform, arch, totalmem } from 'node:os';
import { performance } from 'node:perf_hooks';
import { verifyCoverage, canonical, fingerprint, signatureMessage, SNAPSHOT,HISTORY,PINS,MAX_BYTES,MAX_ROWS,MAX_SWEEPS } from '../packages/coverage/coverage.mjs';

const D=c=>'sha256:'+c.repeat(64);
const { publicKey,privateKey }=generateKeyPairSync('ed25519');
const key=publicKey.export({type:'spki',format:'pem'});
const keyDigest='sha256:'+createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
const digest=x=>'sha256:'+createHash('sha256').update(x).digest('hex');
function make(sweeps,rows){
 const snapshots=[];
 for(let i=0;i<sweeps;i++){
  const ms=1000+i*1000;
  const items=Array.from({length:rows},(_,j)=>({asset:'asset-'+j,check:'config',answer:j%7===0&&i%2===0?'different':'matches',
    context:D('a'),evidence:digest(i+'/'+j),observed_ms:ms,expires_ms:ms+1000000,cached:false}));
  const statement={schema:SNAPSHOT,assessment:'benchmark',sequence:i,previous:i?fingerprint(snapshots.at(-1)):null,
     at_ms:ms,complete:true,source_digest:digest('snapshot:'+i),rows:items};
  snapshots.push({alg:'ed25519',statement,signature:sign(null,signatureMessage(statement),privateKey).toString('hex')});
 }
 const history=canonical({schema:HISTORY,snapshots});
 const pins=canonical({schema:PINS,assessment:'benchmark',key:keyDigest,head:fingerprint(snapshots.at(-1)),
  baseline:fingerprint(snapshots[0]),cutoff_ms:snapshots.at(-1).statement.at_ms});
 return {history,pins,snapshots};
}
const percentile=(xs,p)=>xs[Math.max(0,Math.ceil(xs.length*p)-1)];
const workloads=[[1,1],[8,125],[40,250],[MAX_SWEEPS,MAX_ROWS]];
const results=[];
for(const [sweeps,rows] of workloads){
 const f=make(sweeps,rows);
 if(Buffer.byteLength(f.history)>MAX_BYTES){results.push({sweeps,rows,observations:sweeps*rows,input_bytes:Buffer.byteLength(f.history),status:'outside byte limit'});continue;}
 const verify=()=>verifyCoverage(f.history,f.pins,key);
 const reference=fingerprint(verify());
 const times=[];
 let rss=process.memoryUsage().rss;
 for(let i=0;i<9;i++){
  const start=performance.now();const result=verify();times.push(performance.now()-start);
  if(fingerprint(result)!==reference)throw Error('Non-deterministic result');
  rss=Math.max(rss,process.memoryUsage().rss);
 }
 times.sort((a,b)=>a-b);
 const tampered=structuredClone(f.snapshots);tampered.at(-1).statement.rows[0].answer='unknown';
 const malformed=[canonical({schema:HISTORY,snapshots:tampered}),canonical({schema:HISTORY,snapshots:[]})];
 let refused=0;
 for(const input of malformed){try{verifyCoverage(input,f.pins,key);}catch{refused++;}}
 if(refused!==malformed.length)throw Error('Invalid input accepted');
 const median=percentile(times,.5);
 results.push({sweeps,rows,observations:sweeps*rows,input_bytes:Buffer.byteLength(f.history),samples:times.length,
   median_ms:+median.toFixed(3),p95_ms:+percentile(times,.95).toFixed(3),observations_per_second:Math.round(sweeps*rows*1000/median),
   max_sampled_rss_bytes:rss,invalid_cases:malformed.length,invalid_rejected:refused,canonical_report:reference});
}
console.log(JSON.stringify({schema:'predator.verify-benchmark/v1',node:process.version,platform:platform(),architecture:arch(),
 cpu:cpus()[0]?.model??'unknown',logical_cpus:cpus().length,host_memory_bytes:totalmem(),
 scope:'Single-process synthetic benchmark; RSS samples are not OS peak; setup/signing excluded; no field or compliance claim.',results},null,2));
