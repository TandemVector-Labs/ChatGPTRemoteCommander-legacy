import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import crypto from 'node:crypto';
const cli=fileURLToPath(new URL('./durable-send.mjs',import.meta.url));
function installedCli(root){
 const file=path.join(root,'durable-send.mjs');
 if(!fs.existsSync(file))fs.copyFileSync(cli,file);
 return file;
}

function race(side){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-swap-'));
 try{
   const jobs=path.join(root,'store','jobs','Linux');
   const staging=path.join(root,'store','staging','Linux');
   const allowed=path.join(root,'allowed');
   fs.mkdirSync(jobs,{recursive:true});
   fs.mkdirSync(staging,{recursive:true});
   fs.mkdirSync(allowed);
   const id='race-qa-001',source=path.join(allowed,'original.bin');
   const payload=Buffer.from('QA_PAYLOAD_NONSECRET_1234567890');
   fs.writeFileSync(source,payload);
   const part=path.join(staging,id+'.part');fs.writeFileSync(part,'');
   const outside=path.join(root,'outside.bin');
   fs.writeFileSync(outside,side==='source'?Buffer.alloc(payload.length,0x52):'');
   const st=fs.statSync(source);
   const job={schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',
     path:source,sourceRoot:allowed,name:path.basename(source),bytes:st.size,
     mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,copiedBytes:0,
     status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'};
   const record=path.join(jobs,id+'.json');
   fs.writeFileSync(record,JSON.stringify(job));
   const target=side==='source'?source:part;
   const hook=path.join(root,'hook.mjs');
   fs.writeFileSync(hook,"import fs from 'node:fs';\n"
      +"const raw=fs.openSync.bind(fs);let swapped=false;\n"
      +"fs.openSync=(file,flags,mode)=>{const f=String(file);if(!swapped&&(f===process.env.TVL_SWAP_FILE||(f.startsWith('/proc/self/fd/')&&f.endsWith('/'+process.env.TVL_SWAP_BASENAME)))){\n"
      +"swapped=true;fs.unlinkSync(file);fs.symlinkSync(process.env.TVL_OUTSIDE,file);\n"
      +"}return raw(file,flags,mode);};\n");
   const p=spawnSync(process.execPath,['--import',hook,installedCli(path.join(root,'store')),'work','--peer','Linux','--id',id],{
     encoding:'utf8',timeout:15000,
     env:{...process.env,COMMANDER_TRANSFER_HOME:path.join(root,'store'),
       TVL_SWAP_FILE:target,TVL_SWAP_BASENAME:path.basename(target),TVL_OUTSIDE:outside}
   });
   assert.equal(p.error,undefined,String(p.error??''));
   assert.equal(p.status,0,p.stderr);
   assert.equal(fs.lstatSync(target).isSymbolicLink(),true,'synthetic open-time swap not exercised');
   assert.equal(JSON.parse(fs.readFileSync(record,'utf8')).status,'FAILED',
     'worker must fail closed after a path-to-descriptor swap');
   assert.equal(fs.readFileSync(outside).equals(
     side==='source'?Buffer.alloc(payload.length,0x52):Buffer.alloc(0)),true,
     'outside file must not be written');
   if(side==='source')assert.equal(fs.readFileSync(part).length,0,
     'forged source cannot be copied into staging');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
}
test('staging symlink swap at open never writes outside file',{skip:process.platform!=='linux'},()=>race('part'));
test('source symlink swap at open never copies outside bytes',{skip:process.platform!=='linux'},()=>race('source'));
test('staging ancestor symlink swap cannot redirect a copy outside root',{skip:process.platform!=='linux'},()=>{
 const work=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-parent-race-'));
 const outside=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-parent-outside-'));
 try{
   const root=path.join(work,'store'),jobs=path.join(root,'jobs','Linux'),
     staging=path.join(root,'staging','Linux'),parent=path.join(root,'staging'),
     allowed=path.join(work,'allowed');
   fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(staging,{recursive:true});
   fs.mkdirSync(allowed);fs.mkdirSync(path.join(outside,'Linux'));
   const id='parent-race-qa-001',source=path.join(allowed,'original.bin');
   const payload=Buffer.from('QA_ONLY_NONSECRET_STAGING_ANCESTOR_SWAP');
   fs.writeFileSync(source,payload);
   const st=fs.statSync(source),record=path.join(jobs,id+'.json');
   fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,
     peer:'Linux',from:'PC',path:source,sourceRoot:allowed,name:path.basename(source),
     bytes:st.size,mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,
     copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
   const part=path.join(staging,id+'.part'),hook=path.join(work,'hook.mjs');
   fs.writeFileSync(hook,
     "import fs from 'node:fs';\n"+
     "const origOpen=fs.openSync.bind(fs),origRename=fs.renameSync.bind(fs);let changed=false;\n"+
     "fs.renameSync=(a,b)=>{if(String(a)===process.env.TVL_PART&&String(b).endsWith('/payload.bin'))throw Object.assign(new Error('QA_STOP_AFTER_COPY'),{code:'EXDEV'});return origRename(a,b);};\n"+
     "fs.openSync=(f,flags,mode)=>{if(!changed&&(String(f)===process.env.TVL_PART||/^\\/proc\\/self\\/fd\\/\\d+\\/staging$/.test(String(f)))){changed=true;fs.renameSync(process.env.TVL_PARENT,process.env.TVL_PARENT+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_PARENT,'dir');}return origOpen(f,flags,mode);};\n");
   const p=spawnSync(process.execPath,['--import',hook,installedCli(root),'work','--peer','Linux','--id',id],{
     encoding:'utf8',timeout:15000,env:{...process.env,COMMANDER_TRANSFER_HOME:root,
       TVL_PART:part,TVL_PARENT:parent,TVL_OUTSIDE:outside}});
   assert.equal(p.status,0,p.stderr||String(p.error));
   assert.equal(fs.lstatSync(parent).isSymbolicLink(),true,'synthetic ancestor swap did not execute');
   assert.equal(JSON.parse(fs.readFileSync(record,'utf8')).status,'FAILED','swap must fail closed');
   assert.equal(fs.existsSync(path.join(outside,'Linux',id+'.part')),false,
     'payload must not be written through redirected staging ancestor');
   assert.equal(fs.readFileSync(source).equals(payload),true,'original source changed');
 }finally{
   fs.rmSync(work,{recursive:true,force:true});fs.rmSync(outside,{recursive:true,force:true});
 }
});
test('staging ancestor swap just before publish cannot substitute forged payload',
  {skip:process.platform!=='linux'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-publish-race-'));
  try{
    const root=path.join(base,'store'),parent=path.join(root,'staging'),
      stageDir=path.join(parent,'Linux'),jobs=path.join(root,'jobs','Linux'),
      allowed=path.join(base,'allowed'),outside=path.join(base,'forged-stage');
    fs.mkdirSync(stageDir,{recursive:true});fs.mkdirSync(jobs,{recursive:true});
    fs.mkdirSync(allowed);fs.mkdirSync(path.join(outside,'Linux'),{recursive:true});
    const id='publish-race-qa-001',source=path.join(allowed,'original.bin');
    const original=Buffer.from('QA_LEGITIMATE_PAYLOAD_0123456789');
    const forged=Buffer.alloc(original.length,0x58);
    fs.writeFileSync(source,original);
    const st=fs.statSync(source),record=path.join(jobs,id+'.json');
    fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,
      peer:'Linux',from:'PC',path:source,sourceRoot:allowed,name:'original.bin',
      bytes:st.size,mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,
      copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
    const part=path.join(stageDir,id+'.part');
    const published=path.join(root,'pairs','Linux','transfers',id,'payload.bin');
    fs.writeFileSync(path.join(outside,'Linux',id+'.part'),forged);
    const hook=path.join(base,'publish-hook.mjs');
    fs.writeFileSync(hook,
      "import fs from 'node:fs';\n"+
      "const rename=fs.renameSync.bind(fs);let hit=false;\n"+
      "fs.renameSync=(from,to)=>{if(!hit&&(String(to)===process.env.TVL_PUBLISH||(String(to).startsWith('/proc/self/fd/')&&String(to).endsWith('/payload.bin')))){hit=true;rename(process.env.TVL_STAGE,process.env.TVL_STAGE+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_STAGE,'dir');}return rename(from,to);};\n");
    const p=spawnSync(process.execPath,['--import',hook,installedCli(root),'work','--peer','Linux','--id',id],{
      encoding:'utf8',timeout:15000,env:{...process.env,COMMANDER_TRANSFER_HOME:root,
      TVL_PART:part,TVL_PUBLISH:published,TVL_STAGE:parent,TVL_OUTSIDE:outside}});
    assert.equal(p.status,0,p.stderr||String(p.error));
    assert.equal(fs.lstatSync(parent).isSymbolicLink(),true,'synthetic publish-time swap did not execute');
    assert.equal(JSON.parse(fs.readFileSync(record,'utf8')).status,'PUBLISHED','normal publication must succeed');
    assert.deepEqual(fs.readFileSync(published),original,'a forged payload was published with a legitimate manifest');
    const manifest=JSON.parse(fs.readFileSync(path.join(path.dirname(published),'manifest.json'),'utf8'));
    assert.equal(manifest.sha256,crypto.createHash('sha256').update(original).digest('hex'),
      'manifest must identify original bytes');
    assert.deepEqual(fs.readFileSync(source),original,'original source changed');
  }finally{fs.rmSync(base,{recursive:true,force:true});}
});
test('destination ancestor swap at publication cannot redirect output outside pairs root',
 {skip:process.platform!=='linux'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-destination-race-'));
  try{
   const root=path.join(base,'store'),jobs=path.join(root,'jobs','Linux'),
     stages=path.join(root,'staging','Linux'),allowed=path.join(base,'allowed');
   const pairs=path.join(root,'pairs'),outside=path.join(base,'outside-pairs');
   const id='destination-race-qa-001',src=path.join(allowed,'original.bin');
   const bytes=Buffer.from('QA_NONSECRET_PUBLISH_DESTINATION');
   fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(stages,{recursive:true});
   fs.mkdirSync(allowed);
   fs.mkdirSync(path.join(outside,'Linux','transfers',id),{recursive:true});
   fs.writeFileSync(src,bytes);
   const st=fs.statSync(src),record=path.join(jobs,id+'.json');
   fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,
     peer:'Linux',from:'PC',path:src,sourceRoot:allowed,name:'original.bin',
     bytes:st.size,mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,
     copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
   const published=path.join(pairs,'Linux','transfers',id,'payload.bin');
   const external=path.join(outside,'Linux','transfers',id,'payload.bin');
   const hook=path.join(base,'destination-hook.mjs');
   fs.writeFileSync(hook,
     "import fs from 'node:fs';\n"+
     "const orig=fs.renameSync.bind(fs);let hit=false;\n"+
     "fs.renameSync=(a,b)=>{if(!hit&&(String(b)===process.env.TVL_PUBLISH||/^\\/proc\\/self\\/fd\\/\\d+\\/payload\\.bin$/.test(String(b)))){hit=true;orig(process.env.TVL_PAIRS,process.env.TVL_PAIRS+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_PAIRS,'dir');}return orig(a,b);};\n");
   const p=spawnSync(process.execPath,['--import',hook,installedCli(root),'work','--peer','Linux','--id',id],{
     encoding:'utf8',timeout:15000,env:{...process.env,COMMANDER_TRANSFER_HOME:root,
      TVL_PUBLISH:published,TVL_PAIRS:pairs,TVL_OUTSIDE:outside}});
   assert.equal(p.status,0,p.stderr||String(p.error));
   assert.equal(fs.lstatSync(pairs).isSymbolicLink(),true,'synthetic destination ancestor swap did not execute');
   assert.equal(fs.existsSync(external),false,'payload was written outside the approved pairs root');
   const job=JSON.parse(fs.readFileSync(record,'utf8'));
   assert.equal(job.status,'FAILED','swapped destination ancestry must fail closed');
   assert.deepEqual(fs.readFileSync(src),bytes,'original source changed');
  }finally{fs.rmSync(base,{recursive:true,force:true});}
});
test('Linux resumed publish must never write a manifest through swapped destination ancestry',{skip:process.platform!=='linux'},()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-recovery-race-'));
 try{
  const root=path.join(base,'transfer-root'),peer='Linux',id='recover-qa-001';
  const jobs=path.join(root,'jobs',peer),staging=path.join(root,'staging',peer);
  const destination=path.join(root,'pairs',peer,'transfers',id);
  const outside=path.join(base,'outside',id),allow=path.join(base,'allowed'),source=path.join(allow,'safe.bin');
  fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(staging,{recursive:true});
  fs.mkdirSync(destination,{recursive:true});fs.mkdirSync(outside,{recursive:true});fs.mkdirSync(allow,{recursive:true});
  const legit=Buffer.from('QA_TRUSTED_ORIGINAL_PAYLOAD'),forged=Buffer.alloc(legit.length,0x58);
  fs.writeFileSync(source,legit);fs.writeFileSync(path.join(destination,'payload.bin'),legit);
  fs.writeFileSync(path.join(outside,'payload.bin'),forged);
  const st=fs.statSync(source),record=path.join(jobs,id+'.json');
  fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,peer,from:'PC',
   path:source,sourceRoot:allow,name:'safe.bin',bytes:st.size,mtimeMs:st.mtimeMs,
   ino:st.ino,dev:st.dev,copiedBytes:st.size,status:'FAILED',createdAt:'2026-11-29T00:00:00.000Z'}));
  const manifest=path.join(destination,'manifest.json'),hook=path.join(base,'recovery-hook.mjs');
  fs.writeFileSync(hook,"import fs from 'node:fs';\n"+
   "const orig=fs.writeFileSync.bind(fs);let hit=false;\n"+
   "fs.writeFileSync=(f,data,opts)=>{if(!hit&&(String(f)===process.env.TVL_MANIFEST||/^\\/proc\\/self\\/fd\\/\\d+\\/manifest\\.json$/.test(String(f)))){hit=true;fs.renameSync(process.env.TVL_DEST,process.env.TVL_DEST+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_DEST,'dir');}return orig(f,data,opts);};\n");
  const p=spawnSync(process.execPath,['--import',hook,installedCli(root),'work','--peer',peer,'--id',id],{
   encoding:'utf8',timeout:15000,env:{...process.env,COMMANDER_TRANSFER_HOME:root,
   TVL_MANIFEST:manifest,TVL_DEST:destination,TVL_OUTSIDE:outside}});
  assert.equal(p.status,0,p.stderr||String(p.error));
  assert.equal(fs.lstatSync(destination).isSymbolicLink(),true,'synthetic recovery-time swap did not execute');
  assert.equal(fs.existsSync(path.join(outside,'manifest.json')),false,
   'recovery wrote a forged manifest outside the approved root');
  const job=JSON.parse(fs.readFileSync(record,'utf8'));
  assert.equal(job.status,'FAILED','swapped recovery destination must fail closed');
  assert.deepEqual(fs.readFileSync(source),legit,'original source changed');
 }finally{fs.rmSync(base,{recursive:true,force:true});}
});

test('Windows native directory guardian holds ancestry during published payload rename',
 {skip:process.platform!=='win32'},()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win32-guardian-qa-'));
 const id='win-guard-race-qa-001',root=path.join(base,'store'),jobs=path.join(root,'jobs','Linux'),
  staging=path.join(root,'staging','Linux'),allow=path.join(base,'allowed'),outside=path.join(base,'outside'),
  pairs=path.join(root,'pairs'),aliasRoot=path.join(base,'short-path-alias'),source=path.join(allow,'safe.bin');
 try{
  fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(staging,{recursive:true});fs.mkdirSync(allow,{recursive:true});
  fs.mkdirSync(path.join(outside,'Linux','transfers',id),{recursive:true});
  // Model GitHub-hosted Windows 8.3 paths: the fixture sees an alias, while
  // the installed worker canonicalizes the real directory.
  fs.symlinkSync(root,aliasRoot,'junction');
  const payload=Buffer.from('QA_ONLY_WINDOWS_DIRECTORY_GUARD');
  fs.writeFileSync(source,payload);const st=fs.statSync(source),record=path.join(jobs,id+'.json');
  fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',
   path:source,sourceRoot:allow,name:'safe.bin',bytes:st.size,mtimeMs:st.mtimeMs,
   ino:st.ino,dev:st.dev,copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
  const published=path.join(pairs,'Linux','transfers',id,'payload.bin');
  const forged=path.join(outside,'Linux','transfers',id,'payload.bin');
  const hook=path.join(base,'hook.mjs'),marker=path.join(base,'attempted.marker');
  fs.writeFileSync(hook,"import fs from 'node:fs';import path from 'node:path';\n"+
   "const orig=fs.renameSync.bind(fs);let triggered=false;\n"+
   "const key=p=>{try{return fs.realpathSync.native(path.dirname(String(p))).toLowerCase()+'|'+path.basename(String(p)).toLowerCase();}catch{return null;}};\n"+
   "fs.renameSync=(a,b)=>{const x=key(b),y=key(process.env.TVL_PUBLISH);if(!triggered&&x!==null&&x===y){triggered=true;fs.writeFileSync(process.env.TVL_MARK,'attempted');orig(process.env.TVL_PAIRS,process.env.TVL_PAIRS+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_PAIRS,'junction');}return orig(a,b);};\n");
  const env={...process.env,COMMANDER_TRANSFER_HOME:root,
   NODE_OPTIONS:'--import='+pathToFileURL(hook).href,
   TVL_PUBLISH:path.join(aliasRoot,'pairs','Linux','transfers',id,'payload.bin'),
   TVL_PAIRS:path.join(aliasRoot,'pairs'),TVL_OUTSIDE:outside,TVL_MARK:marker};
  const p=spawnSync(process.execPath,[installedCli(root),'work','--peer','Linux','--id',id],{
   env,encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(p.status,0,p.stderr||String(p.error));
  assert.equal(fs.existsSync(marker),true,'destination ancestor swap was not attempted');
  assert.equal(fs.existsSync(forged),false,'out-of-root payload was written');
  const j=JSON.parse(fs.readFileSync(record,'utf8'));
  assert.equal(j.status,'PUBLISHED','guarded transfer did not publish normally');
  assert.deepEqual(fs.readFileSync(published),payload);
  assert.deepEqual(fs.readFileSync(source),payload);
 }finally{
  try{if(fs.lstatSync(pairs).isSymbolicLink())fs.unlinkSync(pairs);}catch(e){if(e.code!=='ENOENT')throw e;}
  try{if(fs.lstatSync(aliasRoot).isSymbolicLink())fs.unlinkSync(aliasRoot);}catch(e){if(e.code!=='ENOENT')throw e;}
  fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});
 }
});
test('Windows native guardian denies pre-existing destination reparse point',
 {skip:process.platform!=='win32'},()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win32-reparse-qa-'));
 const id='win-junction-reject-qa-001',root=path.join(base,'store'),jobs=path.join(root,'jobs','Linux'),
  staging=path.join(root,'staging','Linux'),allow=path.join(base,'allowed'),outside=path.join(base,'outside'),
  pairs=path.join(root,'pairs'),source=path.join(allow,'safe.bin');
 try{
  fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(staging,{recursive:true});fs.mkdirSync(allow,{recursive:true});
  fs.mkdirSync(outside,{recursive:true});
  const payload=Buffer.from('QA_NONSECRET_WIN32_REPARSE_REJECT');
  fs.writeFileSync(source,payload);const st=fs.statSync(source),record=path.join(jobs,id+'.json');
  fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',
   path:source,sourceRoot:allow,name:'safe.bin',bytes:st.size,mtimeMs:st.mtimeMs,
   ino:st.ino,dev:st.dev,copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
  fs.symlinkSync(outside,pairs,'junction');
  const p=spawnSync(process.execPath,[installedCli(root),'work','--peer','Linux','--id',id],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:root},encoding:'utf8',timeout:45000,windowsHide:true});
  assert.notEqual(p.status,0,'unsafe initial Windows reparse point must be rejected');
  const j=JSON.parse(fs.readFileSync(record,'utf8'));
  assert.equal(j.status,'FAILED','unsafe reparse point failed to mark job failed');
  assert.equal(j.errorCode,'WINDOWS_DIRECTORY_GUARD_DENIED');
  assert.deepEqual(fs.readdirSync(outside),[],'out-of-root writes were allowed');
  assert.deepEqual(fs.readFileSync(source),payload,'original source changed');
 }finally{
  try{if(fs.lstatSync(pairs).isSymbolicLink())fs.unlinkSync(pairs);}catch(e){if(e.code!=='ENOENT')throw e;}
  fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});
 }
});

test('Windows forged guard acknowledgement without a locked guardian is rejected',
 {skip:process.platform!=='win32'},()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win32-lease-forgery-qa-'));
 const id='win-forged-guardian-qa-001',root=path.join(base,'store'),jobs=path.join(root,'jobs','Linux'),
  staging=path.join(root,'staging','Linux'),allow=path.join(base,'allowed'),outside=path.join(base,'outside'),
  pairs=path.join(root,'pairs'),source=path.join(allow,'safe.bin');
 try{
  fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(staging,{recursive:true});fs.mkdirSync(allow,{recursive:true});
  fs.mkdirSync(outside,{recursive:true});
  const payload=Buffer.from('QA_NONSECRET_WIN32_GUARD_ACKNOWLEDGEMENT');
  fs.writeFileSync(source,payload);const st=fs.statSync(source),record=path.join(jobs,id+'.json');
  fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',
   path:source,sourceRoot:allow,name:'safe.bin',bytes:st.size,mtimeMs:st.mtimeMs,
   ino:st.ino,dev:st.dev,copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
  fs.symlinkSync(outside,pairs,'junction');
  const env={...process.env,COMMANDER_TRANSFER_HOME:root,CTMESH_GUARD_HELD:'1'};
  const run=()=>spawnSync(process.execPath,[installedCli(root),'work','--peer','Linux','--id',id],{
   env,encoding:'utf8',timeout:15000,windowsHide:true});
  let p=run();
  assert.notEqual(p.status,0,'a forged environment acknowledgement bypassed the native supervisor');
  assert.match(p.stderr,/WINDOWS_DIRECTORY_GUARD_LEASE_UNVERIFIED/);
  assert.deepEqual(fs.readdirSync(outside),[],'forged env wrote outside approved scope');
  const marker=path.join(jobs,id+'.guard');
  fs.writeFileSync(marker,'unlocked-forgery');
  p=run();
  assert.notEqual(p.status,0,'an unlocked guard marker bypassed the native supervisor');
  assert.match(p.stderr,/WINDOWS_DIRECTORY_GUARD_LEASE_UNVERIFIED/);
  assert.deepEqual(fs.readdirSync(outside),[],'forged unlocked marker wrote outside approved scope');
  assert.equal(JSON.parse(fs.readFileSync(record,'utf8')).status,'QUEUED');
  assert.deepEqual(fs.readFileSync(source),payload);
 }finally{
  try{if(fs.lstatSync(pairs).isSymbolicLink())fs.unlinkSync(pairs);}catch(e){if(e.code!=='ENOENT')throw e;}
  fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});
 }
});

test('installed backend accepts a canonical alias only for its actual installed root',()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-root-alias-'));
 try{
  const owner=path.join(base,'owner'),alias=path.join(base,'owner-alias');
  fs.mkdirSync(owner);fs.symlinkSync(owner,alias,process.platform==='win32'?'junction':'dir');
  const backend=installedCli(owner);
  assert.notEqual(path.resolve(alias).toLowerCase(),path.resolve(owner).toLowerCase());
  assert.equal(fs.realpathSync.native(alias).toLowerCase(),fs.realpathSync.native(owner).toLowerCase());
  const p=spawnSync(process.execPath,[backend,'job-status','--peer','Linux',
   '--id','alias-job-qa-001'],{
    env:{...process.env,COMMANDER_TRANSFER_HOME:alias},
    encoding:'utf8',timeout:15000,windowsHide:true});
  assert.notEqual(p.status,0,'synthetic job must be absent');
  assert.doesNotMatch(p.stderr,/TRANSFER_ROOT_DECLARATION_MISMATCH/,
   'canonical alias of installed root was wrongly rejected');
  assert.match(p.stderr,/ENOENT/,'accepted canonical root should search its own absent job record');
  assert.equal(fs.existsSync(path.join(owner,'jobs')),false,'alias check must not mutate root');
 }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});}
});

test('installed backend rejects environment override into a different data root',()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-durable-root-binding-'));
 try{
  const owner=path.join(base,'owner'),outside=path.join(base,'outside');
  fs.mkdirSync(owner);fs.mkdirSync(outside);
  const backend=installedCli(owner);
  fs.writeFileSync(path.join(owner,'node.json'),JSON.stringify({alias:'PC'}));
  fs.writeFileSync(path.join(outside,'node.json'),JSON.stringify({alias:'PC'}));
  const allow=path.join(outside,'allowed');fs.mkdirSync(allow);
  const source=path.join(allow,'safe.bin');fs.writeFileSync(source,'QA_NONSECRET_ROOT_SCOPE');
  const env={...process.env,COMMANDER_TRANSFER_HOME:outside};
  const p=spawnSync(process.execPath,[backend,'enqueue','--peer','Linux',
   '--path',source,'--source-root',allow,'--id','scoped-root-qa-001'],{
    env,encoding:'utf8',timeout:15000,windowsHide:true});
  assert.notEqual(p.status,0,'environment redirect unexpectedly accepted');
  assert.match(p.stderr,/TRANSFER_ROOT_DECLARATION_MISMATCH/);
  assert.equal(fs.existsSync(path.join(outside,'jobs')),false,'override root mutated');
  assert.equal(fs.existsSync(path.join(owner,'jobs')),false,'trusted root mutated');
  const probe=spawnSync(process.execPath,[backend,'capabilities'],{
   env,encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(probe.status,0,probe.stderr);
  assert.equal(JSON.parse(probe.stdout).contractVersion,2);
 }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});}
});

test('Windows guardian rejects exact manifest-time junction replacement without false PUBLISHED',
 {skip:process.platform!=='win32'},()=>{
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win32-guardian-manifest-qa-'));
 const root=path.join(base,'store'),peer='Linux',id='manifest-race-qa-001';
 const jobs=path.join(root,'jobs',peer),stage=path.join(root,'staging',peer);
 const destination=path.join(root,'pairs',peer,'transfers',id),allow=path.join(base,'allowed');
 const outside=path.join(base,'forged-destination'),source=path.join(allow,'original.bin');
 const marker=path.join(base,'manifest-hook-attempted.marker'),hook=path.join(base,'manifest-hook.mjs');
 try{
  fs.mkdirSync(jobs,{recursive:true});fs.mkdirSync(stage,{recursive:true});
  fs.mkdirSync(allow,{recursive:true});fs.mkdirSync(outside,{recursive:true});
  const original=Buffer.from('QA_ONLY_TRUSTED_MANIFEST_RACE_NONSECRET');
  const forged=Buffer.alloc(original.length,0x58);
  fs.writeFileSync(source,original);fs.writeFileSync(path.join(outside,'payload.bin'),forged);
  const st=fs.statSync(source),record=path.join(jobs,id+'.json');
  fs.writeFileSync(record,JSON.stringify({schema:'ctmesh-durable-v1',id,peer,from:'PC',
   path:source,sourceRoot:allow,name:'original.bin',bytes:st.size,mtimeMs:st.mtimeMs,
   ino:st.ino,dev:st.dev,copiedBytes:0,status:'QUEUED',createdAt:'2026-11-29T00:00:00.000Z'}));
  fs.writeFileSync(hook,
   "import fs from 'node:fs';\n"+
   "const orig=fs.writeFileSync.bind(fs);let attempted=false;\n"+
   "fs.writeFileSync=(f,data,opts)=>{if(!attempted&&String(f)===process.env.TVL_MANIFEST){attempted=true;orig(process.env.TVL_MARK,'attempted');fs.renameSync(process.env.TVL_DEST,process.env.TVL_DEST+'.old');fs.symlinkSync(process.env.TVL_OUTSIDE,process.env.TVL_DEST,'junction');}return orig(f,data,opts);};\n");
  const p=spawnSync(process.execPath,[installedCli(root),'work','--peer',peer,'--id',id],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:root,
    NODE_OPTIONS:'--import='+pathToFileURL(hook).href,
    TVL_MANIFEST:path.join(fs.realpathSync.native(root),'pairs',peer,'transfers',id,'manifest.json'),
    TVL_DEST:destination,TVL_OUTSIDE:outside,TVL_MARK:marker},
   encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(p.error,undefined,String(p.error||''));
  assert.equal(p.status,0,p.stderr||String(p.signal));
  assert.equal(fs.existsSync(marker),true,'child manifest-time hook was not executed');
  assert.equal(fs.existsSync(path.join(outside,'manifest.json')),false,
   'manifest was written through a swapped destination junction');
  assert.equal(fs.lstatSync(destination).isSymbolicLink(),false,
   'destination directory was displaced despite the Windows guardian');
  const job=JSON.parse(fs.readFileSync(record,'utf8'));
  assert.equal(job.status,'FAILED','failed native rename must never be recorded PUBLISHED');
  assert.deepEqual(fs.readFileSync(path.join(outside,'payload.bin')),forged,'external data changed');
  assert.deepEqual(fs.readFileSync(source),original,'original source changed');
 }finally{
  try{if(fs.lstatSync(destination).isSymbolicLink())fs.unlinkSync(destination);}
  catch(e){if(e.code!=='ENOENT')throw e;}
  fs.rmSync(base,{recursive:true,force:true,maxRetries:30,retryDelay:100});
 }
});
