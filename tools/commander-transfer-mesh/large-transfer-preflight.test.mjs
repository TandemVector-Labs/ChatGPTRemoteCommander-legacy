import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {TEN_GIB,evaluateLargeTransfer} from './large-transfer-preflight.mjs';
const G=1024n**3n;
const file=fileURLToPath(new URL('./large-transfer-preflight.mjs',import.meta.url));
const args={bytes:TEN_GIB,freeBytes:80n*G,role:'send',backendCompatible:true};
test('10 GiB is admitted by 16 GiB file limit and 64 GiB queue limit',()=>{
 const x=evaluateLargeTransfer(args);
 assert.equal(x.safeToAttempt,true);
 assert.equal(x.checks.configuredFileSize,true);
 assert.equal(x.networkValidated,false);
});
test('receiving 10 GiB conservatively budgets 3 copies plus 2 GiB',()=>{
 const x=evaluateLargeTransfer({...args,role:'receive'});
 assert.equal(x.reservedBytes,32n*G);
 assert.equal(x.safeToAttempt,true);
});
test('rejection at insufficient disk and pending capacity',()=>{
 assert.equal(evaluateLargeTransfer({...args,freeBytes:21n*G}).checks.diskHeadroom,false);
 assert.equal(evaluateLargeTransfer({...args,pendingBytes:60n*G}).checks.pendingCapacity,false);
});
test('exceeding source cap, missing worker support or full worker pool is denied',()=>{
 for(const changed of [{bytes:17n*G},{backendCompatible:false},{activeJobs:3}]){
  assert.equal(evaluateLargeTransfer({...args,...changed}).safeToAttempt,false);
 }
});
test('invalid negative numbers and invalid roles fail closed',()=>{
 for(const changed of [{bytes:-1n},{freeBytes:-1n},{role:'unknown'},{maxActiveJobs:0}]){
  assert.throws(()=>evaluateLargeTransfer({...args,...changed}),/INVALID_PREFLIGHT_/);
 }
});
test('live old R06 worker cannot pass modern policy inspection',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-preflight-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  fs.writeFileSync(path.join(root,'durable-send.mjs'),"console.error('old');process.exit(1);\n");
  const run=spawnSync(process.execPath,[file,'--root',root,'--peer','Linux','--role','send','--bytes',TEN_GIB.toString()],{encoding:'utf8',timeout:10000});
  assert.equal(run.status,2,run.stderr);
  const x=JSON.parse(run.stdout.trim());
  assert.equal(x.checks.compatibleDurableBackend,false);
  assert.equal(x.safeToAttempt,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('modern worker capability and no transfer job provide read-only preflight result',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-preflight-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const backend=fileURLToPath(new URL('./durable-send.mjs',import.meta.url));
  fs.copyFileSync(backend,path.join(root,'durable-send.mjs'));
  const run=spawnSync(process.execPath,[file,'--root',root,'--peer','Linux','--role','send','--bytes',TEN_GIB.toString()],{encoding:'utf8',timeout:10000});
  const x=JSON.parse(run.stdout.trim());
  assert.equal(x.checks.compatibleDurableBackend,true);
  assert.equal(x.bytes,TEN_GIB.toString());
  assert.equal(x.networkValidated,false);
  assert.equal(fs.existsSync(path.join(root,'jobs')),false);
  assert.equal(run.status,x.safeToAttempt?0:2);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('MMZ preflight counts existing reservations and rejects the legacy four-peer backend',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-preflight-mmz-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const jobs=path.join(root,'jobs','MMZ');fs.mkdirSync(jobs,{recursive:true});
  fs.writeFileSync(path.join(jobs,'reserved.json'),JSON.stringify({bytes:1024,status:'QUEUED'}));
  const worker=path.join(root,'durable-send.mjs');
  fs.writeFileSync(worker,"console.log(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,supports:['enqueue','job-status','resume','cancel']}));");
  const run=peer=>spawnSync(process.execPath,[file,'--root',root,'--peer',peer,'--role','send','--bytes','1024'],{encoding:'utf8',timeout:10000});
  let result=run('MMZ');assert.equal(result.status,2,result.stderr);
  let x=JSON.parse(result.stdout);assert.equal(x.checks.compatibleDurableBackend,false);assert.equal(x.pendingBytes,'1024');
  fs.copyFileSync(fileURLToPath(new URL('./durable-send.mjs',import.meta.url)),worker);
  result=run('MMZ');x=JSON.parse(result.stdout);assert.equal(x.checks.compatibleDurableBackend,true);assert.equal(x.pendingBytes,'1024');
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'MMZ'}));
  result=run('PC');x=JSON.parse(result.stdout);assert.equal(x.alias,'MMZ');assert.equal(x.checks.compatibleDurableBackend,true);
  assert.equal(x.pendingBytes,'1024');assert.equal(x.networkValidated,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('preflight rejects a staged executable with unexpected bytes without running it',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-untrusted-preflight-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const marker=path.join(root,'untrusted-script-executed.txt');
  const malicious=[
   "import fs from 'node:fs';",
   'fs.writeFileSync('+JSON.stringify(marker)+",'EXECUTED');",
   "console.log(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,supportedPeers:['PC','Linux','MMZ','EmadServer','Amirreza']}));"
  ].join('\n')+'\n';
  fs.writeFileSync(path.join(root,'durable-send.mjs'),malicious);
  const r=spawnSync(process.execPath,[file,'--root',root,'--peer','Linux','--role','send','--bytes','1024'],{encoding:'utf8',timeout:6000});
  assert.equal(fs.existsSync(marker),false,'untrusted local module was executed from caller-selected directory');
  assert.equal(r.status,2,r.stderr);
  assert.equal(JSON.parse(r.stdout).checks.compatibleDurableBackend,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('preflight rejects aliased journal directories and linked identity records',()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-preflight-alias-'));
 try{
  const root=path.join(scratch,'root'),outside=path.join(scratch,'outside');
  fs.mkdirSync(root,{mode:0o700});fs.mkdirSync(outside,{mode:0o700});
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  fs.copyFileSync(fileURLToPath(new URL('./durable-send.mjs',import.meta.url)),path.join(root,'durable-send.mjs'));
  const run=target=>spawnSync(process.execPath,[file,'--root',target,'--peer','Linux','--bytes','1024'],{encoding:'utf8',timeout:10000});
  const alias=(target,name)=>fs.symlinkSync(target,name,process.platform==='win32'?'junction':'dir');
  const deny=(target,code)=>{
   const r=run(target);
   assert.equal(r.status,1,r.stderr||r.stdout);
   assert.match(r.stderr,code);
   assert.equal(r.stdout,'');
  };
  alias(outside,path.join(root,'jobs'));
  deny(root,/PREFLIGHT_DIRECTORY_UNSAFE/);
  fs.unlinkSync(path.join(root,'jobs'));
  fs.mkdirSync(path.join(root,'jobs'));
  alias(outside,path.join(root,'jobs','Linux'));
  deny(root,/PREFLIGHT_DIRECTORY_UNSAFE/);
  fs.unlinkSync(path.join(root,'jobs','Linux'));
  alias(root,path.join(scratch,'root-alias'));
  deny(path.join(scratch,'root-alias'),/PREFLIGHT_DIRECTORY_UNSAFE/);
  fs.unlinkSync(path.join(root,'node.json'));
  fs.writeFileSync(path.join(outside,'node.json'),JSON.stringify({alias:'PC'}));
  fs.linkSync(path.join(outside,'node.json'),path.join(root,'node.json'));
  deny(root,/PREFLIGHT_RECORD_UNSAFE/);
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

function fifoRaceHookSource(){
 return [
   "import fs from 'node:fs';",
   'const original=fs.lstatSync;',
   'let swapped=false;',
   'fs.lstatSync=function(file,...options){',
   ' const info=original.call(fs,file,...options);',
   ' if(!swapped&&file===process.env.RC_PREFLIGHT_RACE_RECORD){',
   '  swapped=true;',
   "  fs.renameSync(file,file+'.verified');",
   '  fs.renameSync(process.env.RC_PREFLIGHT_RACE_FIFO,file);',
   ' }',
   ' return info;',
   '};'
  ].join('\n');
}
test('preflight fails promptly when a validated record is raced to a FIFO', {skip:process.platform!=='linux'},()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-fifo-race-'));
 try{
  const root=path.join(scratch,'root'),record=path.join(root,'node.json');
  const fifo=path.join(scratch,'staged.pipe'),hook=path.join(scratch,'race-hook.mjs');
  fs.mkdirSync(root,{mode:0o700});
  fs.writeFileSync(record,JSON.stringify({alias:'PC'}));
  execFileSync('/usr/bin/mkfifo',[fifo]);
  fs.writeFileSync(hook,fifoRaceHookSource());
  const result=spawnSync(process.execPath,['--import',hook,file,'--root',root,
   '--peer','Linux','--bytes','1024'],{encoding:'utf8',timeout:1600,
   env:{...process.env,RC_PREFLIGHT_RACE_RECORD:record,RC_PREFLIGHT_RACE_FIFO:fifo}});
  assert.equal(result.error,undefined,'record open must never block: '+result.error?.code);
  assert.equal(result.status,1,result.stderr);
  assert.match(result.stderr,/PREFLIGHT_RECORD_UNSAFE/);
  assert.equal(fs.lstatSync(record).isFIFO(),true);
  assert.equal(fs.readFileSync(record+'.verified','utf8'),JSON.stringify({alias:'PC'}));
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});
test('preflight fails promptly when deployed backend digest is raced to a FIFO', {skip:process.platform!=='linux'},()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-worker-fifo-race-'));
 try{
  const root=path.join(scratch,'root'),backend=path.join(root,'durable-send.mjs');
  const fifo=path.join(scratch,'staged.pipe'),hook=path.join(scratch,'race-hook.mjs');
  fs.mkdirSync(root,{mode:0o700});
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  fs.copyFileSync(fileURLToPath(new URL('./durable-send.mjs',import.meta.url)),backend);
  execFileSync('/usr/bin/mkfifo',[fifo]);
  fs.writeFileSync(hook,fifoRaceHookSource());
  const result=spawnSync(process.execPath,['--import',hook,file,'--root',root,
   '--peer','Linux','--bytes','1024'],{encoding:'utf8',timeout:1600,
   env:{...process.env,RC_PREFLIGHT_RACE_RECORD:backend,RC_PREFLIGHT_RACE_FIFO:fifo}});
  assert.equal(result.error,undefined,'backend digest open must never block: '+result.error?.code);
  assert.equal(result.status,2,result.stderr);
  const report=JSON.parse(result.stdout);
  assert.equal(report.checks.compatibleDurableBackend,false);
  assert.equal(report.safeToAttempt,false);
  assert.equal(fs.lstatSync(backend).isFIFO(),true);
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});
test('preflight bounds job records and rejects hardlinks without omitting reservations',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-preflight-record-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  fs.copyFileSync(fileURLToPath(new URL('./durable-send.mjs',import.meta.url)),path.join(root,'durable-send.mjs'));
  const jobs=path.join(root,'jobs','Linux');fs.mkdirSync(jobs,{recursive:true});
  const record=path.join(jobs,'reserved.json');
  fs.writeFileSync(record,JSON.stringify({bytes:1024,status:'QUEUED'}));
  const run=()=>spawnSync(process.execPath,[file,'--root',root,'--peer','Linux','--bytes','1024'],{encoding:'utf8',timeout:10000});
  const valid=run();assert.equal(JSON.parse(valid.stdout).pendingBytes,'1024');
  const alias=path.join(root,'duplicate.json');fs.linkSync(record,alias);
  let r=run();assert.equal(r.status,1,r.stderr||r.stdout);assert.match(r.stderr,/PREFLIGHT_RECORD_UNSAFE/);
  fs.unlinkSync(alias);
  fs.writeFileSync(record,JSON.stringify({bytes:1024,status:'QUEUED',padding:'x'.repeat(1024*1024)}));
  r=run();assert.equal(r.status,1,r.stderr||r.stdout);assert.match(r.stderr,/PREFLIGHT_RECORD_UNSAFE/);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
