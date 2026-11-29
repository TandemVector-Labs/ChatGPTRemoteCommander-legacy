import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const candidate=fileURLToPath(new URL('../tools/commander-transfer-mesh/durable-send.mjs',import.meta.url));
const run=(cli,store,command='job-status')=>{
 const env={...process.env,NODE_OPTIONS:'',COMMANDER_TRANSFER_HOME:store};
 return spawnSync(process.execPath,[cli,command,'--peer','Linux','--id','qa-root-bound-001'],
  {encoding:'utf8',timeout:12000,windowsHide:true,env});
};

test('read-only capabilities does not require a mutable or environment-defined root',()=>{
 const r=spawnSync(process.execPath,[candidate,'capabilities'],{
  encoding:'utf8',timeout:10000,windowsHide:true,env:{...process.env,NODE_OPTIONS:'',COMMANDER_TRANSFER_HOME:''}});
 assert.equal(r.status,0,r.stderr);
 const j=JSON.parse(r.stdout);
 assert.equal(j.contractVersion,2);
});

test('direct source CLI refuses an unrelated environment root before reading any job path',()=>{
 const foreign=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-rootbind-deny-'));
 try{
  const r=run(candidate,foreign);
  assert.notEqual(r.status,0,'source CLI must not honor an arbitrary store root');
  assert.match(r.stderr,/DURABLE_STORE_ROOT_NOT_BOUND_TO_EXECUTABLE/);
  assert.deepEqual(fs.readdirSync(foreign),[],'caller-selected directory was modified');
 }finally{fs.rmSync(foreign,{force:true,recursive:true});}
});

test('relocated self-contained backend accepts only its own exact storage root',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-rootbind-valid-'));
 const foreign=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-rootbind-forged-'));
 try{
  const cli=path.join(root,'durable-send.mjs');
  fs.copyFileSync(candidate,cli);
  const id='qa-root-bound-001',jobDir=path.join(root,'jobs','Linux');
  fs.mkdirSync(jobDir,{recursive:true});
  fs.writeFileSync(path.join(jobDir,id+'.json'),JSON.stringify({
   schema:'ctmesh-durable-v1',id,peer:'Linux',from:'PC',bytes:7,copiedBytes:7,
   status:'PUBLISHED',createdAt:'2026-11-29T00:00:00.000Z',sha256:'qa-synthetic-only'
  })+'\n');
  const ok=run(cli,root);
  assert.equal(ok.status,0,ok.stderr);
  assert.equal(JSON.parse(ok.stdout).status,'PUBLISHED');
  const reject=run(cli,foreign);
  assert.notEqual(reject.status,0,'relocated backend must reject a different store');
  assert.match(reject.stderr,/DURABLE_STORE_ROOT_NOT_BOUND_TO_EXECUTABLE/);
  assert.deepEqual(fs.readdirSync(foreign),[]);
 }finally{
  fs.rmSync(root,{recursive:true,force:true,maxRetries:10,retryDelay:80});
  fs.rmSync(foreign,{recursive:true,force:true,maxRetries:10,retryDelay:80});
 }
});
