// SPDX-License-Identifier: MIT
// Local qualification runner. Runs every checked-in Node test and the inherited fixture contract without a hosted service.
import { readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
const root=fileURLToPath(new URL('../',import.meta.url));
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
console.log('Node '+process.version+' | '+process.platform+' '+process.arch);
console.log('Running '+tests.length+' test files:\n'+tests.map(p=>'  '+relative(root,p)).join('\n'));
const groups=[['web/build.mjs','--check'],['--test',...tests],['packages/predator-verify.mjs','fixtures']];
let failed=false;
for(const args of groups){
 const r=spawnSync(process.execPath,args,{cwd:root,stdio:'inherit',windowsHide:true,timeout:240000});
 if(r.error||r.status!==0){failed=true;console.error('Qualification command failed or unavailable',r.error?.message??String(r.status));}
}
if(failed)process.exitCode=1;
else console.log('Local command suite finished successfully. Inspect TAP skips separately; this does not certify CI, platform coverage or field qualification.');
