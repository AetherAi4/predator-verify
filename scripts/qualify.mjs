// SPDX-License-Identifier: MIT
// Local qualification; no hosted service required. Evidence records contain digests, not raw logs.
import { readdirSync, existsSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, relative, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
const root=fileURLToPath(new URL('../',import.meta.url));
const digest=s=>'sha256:'+createHash('sha256').update(s).digest('hex');
const args=process.argv.slice(2);
let output=null, strict=false;
for(let i=0;i<args.length;i++){
 if(args[i]==='--strict'&&!strict)strict=true;
 else if(args[i]==='--record'&&output===null&&args[i+1]&&!args[i+1].startsWith('--'))output=resolve(args[++i]);
 else {console.error('Usage: node scripts/qualify.mjs [--strict] [--record NEW_FILE.json]');process.exit(2);}
}
if(output&&existsSync(output)){console.error('Record path already exists; refusing to overwrite');process.exit(2);}
const tests=[];
function walk(dir){
 if(!existsSync(dir))return;
 for(const item of readdirSync(dir,{withFileTypes:true})){
  const path=join(dir,item.name);
  if(item.isDirectory()&&!['node_modules','.git','dist','__pycache__'].includes(item.name))walk(path);
  else if(item.isFile()&&item.name.endsWith('.test.mjs'))tests.push(path);
 }
}
for(const p of ['packages','tests','web','scripts'])walk(join(root,p));
tests.sort();
if(!tests.length){console.error('No qualification tests found');process.exit(1);}
const rel=p=>relative(root,p).replaceAll('\\','/');
console.log('Node '+process.version+' | '+process.platform+' '+process.arch);
console.log('Running '+tests.length+' test files:\n'+tests.map(p=>'  '+rel(p)).join('\n'));
const groups=[['web/build.mjs','--check'],['--test','--test-reporter=tap',...tests.map(rel)],['packages/predator-verify.mjs','fixtures']];
let failed=false;
const commands=[];
for(const command of groups){
 const start=performance.now();
 const r=spawnSync(process.execPath,command,{cwd:root,encoding:'utf8',windowsHide:true,timeout:240000,maxBuffer:16*1024*1024});
 const stdout=r.stdout??'',stderr=r.stderr??'';
 process.stdout.write(stdout);process.stderr.write(stderr);
 const counters={};
 if(command[0]==='--test'){
  for(const label of ['tests','pass','fail','cancelled','skipped','todo']){
   const matches=[...stdout.matchAll(new RegExp('^# '+label+' (\\d+)\\r?$', 'gm'))];
   if(matches.length)counters[label]=Number(matches.at(-1)[1]);
  }
 }
 const tapComplete=command[0]!=='--test'||(['tests','pass','fail','cancelled','skipped','todo'].every(k=>Number.isSafeInteger(counters[k]))&&counters.tests===counters.pass+counters.fail+counters.cancelled+counters.skipped+counters.todo);
 const pass=!r.error&&r.status===0&&tapComplete&&(!strict||command[0]!=='--test'||(counters.skipped===0&&counters.todo===0));
 commands.push({argv:['node',...command],status:r.status??null,signal:r.signal??null,error:r.error?.code??null,duration_ms:Math.round(performance.now()-start),stdout_sha256:digest(stdout),stderr_sha256:digest(stderr),tap:command[0]==='--test'?counters:null,passed:pass});
 if(!pass){failed=true;console.error('Qualification command failed or incomplete',r.error?.code??String(r.status));}
}
const record={schema:'predator.verify-qualification/v1',started_by:'local runner',node:process.version,platform:process.platform,architecture:process.arch,strict,test_files:tests.map(rel),commands,passed:!failed,limitations:'Local runner output; attach separately verified source revision and test logs. No field, witness, compliance or hosted-CI assertion.'};
if(output){try{writeFileSync(output,JSON.stringify(record,null,2)+'\n',{flag:'wx'});console.log('Wrote local qualification record.');}catch(e){failed=true;console.error('Could not write record:',e.code??'error');}}
if(failed)process.exitCode=1;
else console.log('Local command suite finished successfully. Inspect TAP skips separately; this does not certify CI, platform coverage or field qualification.');

