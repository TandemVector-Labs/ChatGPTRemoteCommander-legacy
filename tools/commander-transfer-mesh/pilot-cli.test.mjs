import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
const cli=path.resolve(import.meta.dirname,'pilot-cli.mjs');
function create(alias){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'ctmesh-fixture-'));
 fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias,schema:'ctmesh-node-v1'}));
 return root;
}
function run(root,...args){
 return spawnSync(process.execPath,[cli,...args],{
  encoding:'utf8',env:{...process.env,COMMANDER_TRANSFER_HOME:root},timeout:15000
 });
}
function withFixtures(fn){
 const src=create('PC'),dst=create('Linux');
 try{fn(src,dst)}finally{fs.rmSync(src,{recursive:true,force:true});fs.rmSync(dst,{recursive:true,force:true})}
}
function send(src,id,data){
 const file=path.join(src,'sample.bin');
 fs.writeFileSync(file,data);
 const r=run(src,'send','--peer','Linux','--path',file,'--id',id);
 assert.equal(r.status,0,r.stderr);
 return {file,receipt:JSON.parse(r.stdout)};
}
function mirror(src,dst,id){
 const srcDir=path.join(src,'pairs','Linux','transfers',id);
 const dstDir=path.join(dst,'pairs','PC','transfers',id);
 fs.mkdirSync(path.dirname(dstDir),{recursive:true});
 fs.cpSync(srcDir,dstDir,{recursive:true,errorOnExist:true,force:false});
 return dstDir;
}
test('send -> mirror -> receive validates bytes and hash and no overwrite',()=>{
 withFixtures((src,dst)=>{
  const input=crypto.randomBytes(128*1024);
  const {receipt}=send(src,'test-hash-001',input);
  assert.equal(receipt.sha256,crypto.createHash('sha256').update(input).digest('hex'));
  mirror(src,dst,'test-hash-001');
  const st=run(dst,'status','--peer','PC','--id','test-hash-001');
  assert.equal(JSON.parse(st.stdout).status,'RECEIVED_HASH_VERIFIED');
  const dest=path.join(dst,'inbox');
  fs.mkdirSync(dest);
  const recv=run(dst,'receive','--peer','PC','--id','test-hash-001','--dest',dest);
  assert.equal(recv.status,0,recv.stderr);
  assert.deepEqual(fs.readFileSync(path.join(dest,'sample.bin')),input);
  assert.equal(JSON.parse(recv.stdout).status,'DELIVERED_HASH_VERIFIED');
  const repeated=run(dst,'receive','--peer','PC','--id','test-hash-001','--dest',dest);
  assert.notEqual(repeated.status,0);
  assert.match(repeated.stderr,/Destination exists/);
 });
});
test('same transfer ID cannot be silently reused',()=>{
 withFixtures((src)=>{
  send(src,'test-unique-001',Buffer.from('a'));
  const failed=run(src,'send','--peer','Linux','--path',path.join(src,'sample.bin'),'--id','test-unique-001');
  assert.notEqual(failed.status,0);
  assert.match(failed.stderr,/EEXIST/);
 });
});
test('corrupt incoming payload never reaches inbox',()=>{
 withFixtures((src,dst)=>{
  send(src,'test-corrupt-001',crypto.randomBytes(1024));
  const folder=mirror(src,dst,'test-corrupt-001');
  fs.writeFileSync(path.join(folder,'payload.bin'),'not the intended content');
  const result=run(dst,'receive','--peer','PC','--id','test-corrupt-001','--dest',path.join(dst,'inbox'));
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/SHA256\/size mismatch/);
  assert.equal(fs.existsSync(path.join(dst,'inbox','sample.bin')),false);
 });
});
test('untrusted peer and malformed transfer ID rejected',()=>{
 withFixtures((src)=>{
  const input=path.join(src,'source.bin');
  fs.writeFileSync(input,'a');
  for(const opts of [
   ['--peer','Unknown','--path',input,'--id','valid-id'],
   ['--peer','Linux','--path',input,'--id','../escape'],
   ['--peer','PC','--path',input,'--id','valid-id']
  ]){
   const r=run(src,'send',...opts);
   assert.notEqual(r.status,0);
  }
 });
});
test('symlink input cannot be transferred as a regular file',(t)=>{
 withFixtures((src)=>{
  const file=path.join(src,'secret.bin'),link=path.join(src,'link.bin');
  fs.writeFileSync(file,'data');
  try{fs.symlinkSync(file,link);}catch(e){if(e.code==='EPERM'){t.skip('Windows symlink creation requires privilege');return;}throw e;}
  const r=run(src,'send','--peer','Linux','--path',link,'--id','test-link-001');
  assert.notEqual(r.status,0);
  assert.match(r.stderr,/Unsafe source/);
 });
});


test('interrupted final copy resumes only after byte-exact prefix verification',()=>{
 withFixtures((src,dst)=>{
  const data=crypto.randomBytes(512*1024+47),id='resume-prefix-001';
  send(src,id,data);mirror(src,dst,id);
  const folder=path.join(dst,'inbox');fs.mkdirSync(folder);
  const part=path.join(folder,'.ctmesh-'+id+'.part');
  fs.writeFileSync(part,data.subarray(0,131099));
  const result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.equal(result.status,0,result.stderr);
  const receipt=JSON.parse(result.stdout);
  assert.equal(receipt.resumedBytes,131099);
  assert.deepEqual(fs.readFileSync(path.join(folder,'sample.bin')),data);
  assert.equal(fs.existsSync(part),false);
  assert.equal(fs.existsSync(path.join(folder,'.ctmesh-'+id+'.lock')),false);
 });
});
test('corrupt partial prefix fails closed and preserves bytes',()=>{
 withFixtures((src,dst)=>{
  const data=crypto.randomBytes(128*1024),id='resume-corrupt-001';
  send(src,id,data);mirror(src,dst,id);
  const folder=path.join(dst,'inbox');fs.mkdirSync(folder);
  const part=path.join(folder,'.ctmesh-'+id+'.part');
  const bad=Buffer.alloc(7000,0xaa);fs.writeFileSync(part,bad);
  const result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/Partial prefix failed source verification/);
  assert.deepEqual(fs.readFileSync(part),bad);
  assert.equal(fs.existsSync(path.join(folder,'sample.bin')),false);
 });
});
test('oversized partial is retained and never truncated',()=>{
 withFixtures((src,dst)=>{
  const data=crypto.randomBytes(4096),id='resume-oversize-001';
  send(src,id,data);mirror(src,dst,id);
  const folder=path.join(dst,'inbox');fs.mkdirSync(folder);
  const part=path.join(folder,'.ctmesh-'+id+'.part');
  fs.writeFileSync(part,Buffer.alloc(data.length+1,0xbb));
  const result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/Untrusted or oversized partial/);
  assert.equal(fs.statSync(part).size,data.length+1);
  assert.equal(fs.existsSync(path.join(folder,'sample.bin')),false);
 });
});
test('live owner lock blocks concurrent receive without modifying destination',()=>{
 withFixtures((src,dst)=>{
  const data=crypto.randomBytes(8192),id='lock-live-001';
  const {receipt}=send(src,id,data);mirror(src,dst,id);
  const folder=path.join(dst,'inbox');fs.mkdirSync(folder);
  const lock=path.join(folder,'.ctmesh-'+id+'.lock');
  const owner={schema:'ctmesh-receive-lock-v1',host:os.hostname(),peer:'PC',id,
    sha256:receipt.sha256,pid:process.pid};
  fs.writeFileSync(lock,JSON.stringify(owner)+'\n');
  const result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/live or unverified process/);
  assert.deepEqual(JSON.parse(fs.readFileSync(lock,'utf8')),owner);
  assert.equal(fs.existsSync(path.join(folder,'sample.bin')),false);
 });
});
test('verified dead-owner lock is reclaimed, foreign lock is never deleted',()=>{
 withFixtures((src,dst)=>{
  const data=crypto.randomBytes(16*1024),id='lock-stale-001';
  const {receipt}=send(src,id,data);mirror(src,dst,id);
  const folder=path.join(dst,'inbox');fs.mkdirSync(folder);
  const lock=path.join(folder,'.ctmesh-'+id+'.lock');
  const foreign={schema:'ctmesh-receive-lock-v1',host:'another-host',peer:'PC',id,
    sha256:receipt.sha256,pid:2147483647};
  fs.writeFileSync(lock,JSON.stringify(foreign)+'\n');
  let result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/Untrusted receive lock/);
  assert.equal(fs.existsSync(lock),true);
  fs.writeFileSync(lock,JSON.stringify({...foreign,host:os.hostname()})+'\n');
  result=run(dst,'receive','--peer','PC','--id',id,'--dest',folder);
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(fs.readFileSync(path.join(folder,'sample.bin')),data);
  assert.equal(fs.existsSync(lock),false);
 });
});


test('real child-process kill during final receive safely resumes a verified prefix',()=>{
 withFixtures((src,dst)=>{
  const id='killmid-finalcopy-001',data=crypto.randomBytes(8*1024*1024);
  const {receipt}=send(src,id,data);mirror(src,dst,id);
  const dest=path.join(dst,'inbox');fs.mkdirSync(dest);
  const preload=path.join(dst,'killmid.cjs');
  fs.writeFileSync(preload,[
   "const fs=require('node:fs');",
   "const original=fs.writeSync;",
   "fs.writeSync=function(fd,buffer,offset,length,position){",
   " const count=original.apply(this,arguments);",
   " if(Buffer.isBuffer(buffer)&&length>=1048576&&count>0)process.kill(process.pid,'SIGKILL');",
   " return count;",
   "};"
  ].join('\n'));
  const killed=spawnSync(process.execPath,['--require',preload,cli,'receive','--peer','PC','--id',id,'--dest',dest],{
   cwd:src,encoding:'utf8',env:{...process.env,COMMANDER_TRANSFER_HOME:dst},timeout:15000
  });
  const part=path.join(dest,'.ctmesh-'+id+'.part'),lock=path.join(dest,'.ctmesh-'+id+'.lock');
  assert.notEqual(killed.status,0);
  assert.equal(fs.existsSync(part),true);
  assert.equal(fs.existsSync(lock),true);
  const partialSize=fs.statSync(part).size;
  assert.ok(partialSize>=1048576&&partialSize<data.length);
  assert.equal(fs.existsSync(path.join(dest,'sample.bin')),false);
  const done=run(dst,'receive','--peer','PC','--id',id,'--dest',dest);
  assert.equal(done.status,0,done.stderr);
  const verified=JSON.parse(done.stdout);
  assert.equal(verified.status,'DELIVERED_HASH_VERIFIED');
  assert.equal(verified.resumedBytes,partialSize);
  assert.equal(verified.sha256,receipt.sha256);
  assert.deepEqual(fs.readFileSync(path.join(dest,'sample.bin')),data);
  assert.equal(fs.existsSync(part),false);
  assert.equal(fs.existsSync(lock),false);
  const repeated=run(dst,'receive','--peer','PC','--id',id,'--dest',dest);
  assert.notEqual(repeated.status,0);
  assert.match(repeated.stderr,/Destination exists/);
 });
});

test('fifth MMZ peer uses the existing authenticated transfer contract without overwrite',()=>{
 const src=create('MMZ'),dst=create('PC');
 try{
  const id='five-peer-mmz-20261028',data=Buffer.from('commander-mmz-fifth-peer');
  const input=path.join(src,'payload.txt');fs.writeFileSync(input,data);
  const sent=run(src,'send','--peer','PC','--path',input,'--id',id);
  assert.equal(sent.status,0,sent.stderr);
  const receipt=JSON.parse(sent.stdout);
  assert.equal(receipt.from,'MMZ');assert.equal(receipt.to,'PC');
  const source=path.join(src,'pairs','PC','transfers',id);
  const target=path.join(dst,'pairs','MMZ','transfers',id);
  fs.mkdirSync(path.dirname(target),{recursive:true});
  fs.cpSync(source,target,{recursive:true,errorOnExist:true,force:false});
  const observed=run(dst,'status','--peer','MMZ','--id',id);
  assert.equal(observed.status,0,observed.stderr);
  assert.equal(JSON.parse(observed.stdout).status,'RECEIVED_HASH_VERIFIED');
  const output=path.join(dst,'inbox');
  fs.mkdirSync(output);
  const delivered=run(dst,'receive','--peer','MMZ','--id',id,'--dest',output);
  assert.equal(delivered.status,0,delivered.stderr);
  assert.equal(JSON.parse(delivered.stdout).status,'DELIVERED_HASH_VERIFIED');
  assert.deepEqual(fs.readFileSync(path.join(output,'payload.txt')),data);
  const again=run(dst,'receive','--peer','MMZ','--id',id,'--dest',output);
  assert.notEqual(again.status,0,'a duplicate must never overwrite the first delivery');
 }finally{
  fs.rmSync(src,{recursive:true,force:true});fs.rmSync(dst,{recursive:true,force:true});
 }
});

test('send cannot publish through redirected peer transfers directory',()=>{
 const root=create('PC');
 const outside=fs.mkdtempSync(path.join(os.tmpdir(),'ctmesh-pilot-outside-'));
 try{
  const file=path.join(root,'safe-source.bin');fs.writeFileSync(file,'pilot-transfer-guard-fixture');
  const pair=path.join(root,'pairs','Linux');fs.mkdirSync(pair,{recursive:true});
  fs.symlinkSync(outside,path.join(pair,'transfers'),process.platform==='win32'?'junction':'dir');
  const result=run(root,'send','--peer','Linux','--path',file,'--id','pilot-redirect-001');
  assert.notEqual(result.status,0,'redirected peer directory must not publish');
  assert.match(result.stderr,/TRANSFER_DIRECTORY_UNSAFE/,'reject the precise diverted directory, not an arbitrary failure');
  assert.equal(fs.existsSync(path.join(outside,'pilot-redirect-001')),false,'do not create a transfer outside the owner pair root');
 }finally{
  fs.rmSync(root,{recursive:true,force:true});
  fs.rmSync(outside,{recursive:true,force:true});
 }
});
