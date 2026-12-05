import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli=fileURLToPath(new URL('../tools/profile-instance-config.mjs',import.meta.url));
const root=()=>fs.mkdtempSync(path.join(os.tmpdir(),'rc012-profile-cli-'));
function invoke(dir,base,tag){
 const args=[cli,'--profile','isolated-user','--port','47895',
   '--state-dir',path.join(dir,'state'),'--base-config',base,
   '--out-config',path.join(dir,tag+'-config.json'),
   '--out-record',path.join(dir,tag+'-record.json'),'--power'];
 const run=spawnSync(process.execPath,args,{encoding:'utf8',timeout:10000,maxBuffer:16384,windowsHide:true});
 return {...run,config:args[args.indexOf('--out-config')+1],record:args[args.indexOf('--out-record')+1]};
}
function baseConfig(dir){return {host:'127.0.0.1',port:47831,allowedRoots:[dir],allowedPrograms:['node'],
 auditLog:path.join(dir,'audit.jsonl'),
 powerMode:{enabled:true,fullFilesystem:true,allowShell:true,allowProcessControl:true,allowPermanentDelete:false,guiControl:{enabled:false}}};}

test('profile-instance CLI preserves explicit owner Full Power with a regular private base config',()=>{
 const dir=root();
 try{
  const input=path.join(dir,'base.json');
  fs.writeFileSync(input,JSON.stringify(baseConfig(dir)),{mode:0o600});
  const result=invoke(dir,input,'valid');
  assert.equal(result.status,0,result.stderr);
  assert.equal(JSON.parse(fs.readFileSync(result.config,'utf8')).powerMode.enabled,true);
  assert.equal(JSON.parse(fs.readFileSync(result.record,'utf8')).profile,'isolated-user');
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('profile-instance CLI denies symbolic-link base config without writing output',{skip:process.platform==='win32'},()=>{
 const dir=root();
 try{
  const input=path.join(dir,'base.json');
  const alias=path.join(dir,'alias.json');
  fs.writeFileSync(input,JSON.stringify(baseConfig(dir)),{mode:0o600});
  fs.symlinkSync(input,alias);
  const result=invoke(dir,alias,'alias');
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/PROFILE_INSTANCE_BASE_CONFIG_UNTRUSTED/);
  assert.equal(fs.existsSync(result.config),false);
  assert.equal(fs.existsSync(result.record),false);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('profile-instance CLI denies other-user-writable owner configuration',{skip:process.platform==='win32'},()=>{
 const dir=root();
 try{
  const input=path.join(dir,'base.json');
  fs.writeFileSync(input,JSON.stringify(baseConfig(dir)),{mode:0o666});
  fs.chmodSync(input,0o666);
  const result=invoke(dir,input,'writable');
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/PROFILE_INSTANCE_BASE_CONFIG_UNTRUSTED/);
  assert.equal(fs.existsSync(result.config),false);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});