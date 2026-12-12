import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn as realSpawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, renameSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnPinnedCoucouHookLinux, createCoucouBridge } from '../src/coucou-bridge.mjs';

test('Linux pinned Coucou launches verified inode after pathname swap', {skip:process.platform !== 'linux'}, async (t)=>{
 const dir=mkdtempSync(path.join(os.tmpdir(),'tvl-coucou-fd-launch-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const hook=path.join(dir,'coucou-hook'), prior=path.join(dir,'prior'), marker=path.join(dir,'marker');
 const trusted='#!/bin/sh\nprintf TRUSTED > '+JSON.stringify(marker)+'\ncat >/dev/null\n';
 const malicious='#!/bin/sh\nprintf MALICIOUS > '+JSON.stringify(marker)+'\ncat >/dev/null\n';
 writeFileSync(hook,trusted,{mode:0o700});
 const sha=createHash('sha256').update(trusted).digest('hex');
 let calls=0;
 const child=spawnPinnedCoucouHookLinux(hook,sha,['--agent','remote-commander','PostToolUse'],{
   shell:false,windowsHide:true,env:{PATH:process.env.PATH??'/usr/bin:/bin'}
 },(exe,args,options)=>{
   calls++;
   assert.equal(exe,'/proc/self/fd/3');
   assert.equal(options.stdio.length,4);
   assert.ok(Number.isInteger(options.stdio[3]));
   renameSync(hook,prior);
   writeFileSync(hook,malicious,{mode:0o700});
   return realSpawn(exe,args,options);
 });
 assert.ok(child);
 const completed=new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',resolve)});
 child.stdin.end('{}\n');
 assert.equal(await completed,0);
 assert.equal(calls,1);
 assert.equal(readFileSync(marker,'utf8'),'TRUSTED');
 assert.equal(readFileSync(hook,'utf8'),malicious);
});

test('Linux pinned Coucou refuses invalid SHA before spawn', {skip:process.platform !== 'linux'}, ()=>{
 const dir=mkdtempSync(path.join(os.tmpdir(),'tvl-coucou-fd-reject-'));
 try{
   const hook=path.join(dir,'coucou-hook');
   writeFileSync(hook,'#!/bin/sh\nexit 0\n',{mode:0o700});
   const child=spawnPinnedCoucouHookLinux(hook,'0'.repeat(64),[],{},()=>{
     assert.fail('invalid digest must never invoke spawn');
   });
   assert.equal(child,null);
 }finally{rmSync(dir,{recursive:true,force:true})}
});

test('Linux default bridge uses real pinned FD for a synthetic trusted Hook', {skip:process.platform !== 'linux'}, async (t)=>{
 const dir=mkdtempSync(path.join(os.tmpdir(),'tvl-coucou-fd-bridge-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const hook=path.join(dir,'coucou-hook'), marker=path.join(dir,'bridge-marker');
 const script='#!/bin/sh\nprintf VERIFIED > '+JSON.stringify(marker)+'\ncat >/dev/null\n';
 writeFileSync(hook,script,{mode:0o700});
 const sha=createHash('sha256').update(script).digest('hex');
 const bridge=createCoucouBridge({enabled:true,hookPath:hook,hookSha256:sha});
 assert.equal(bridge.status().ready,true);
 assert.equal(bridge.emitTool('workflow_run_start'),true);
 let actual;
 for(let i=0;i<90;i++){
   try{
     actual=readFileSync(marker,'utf8');
     if(actual==='VERIFIED') break;
   }catch{}
   await new Promise(resolve=>setTimeout(resolve,10));
 }
 assert.equal(actual,'VERIFIED');
});
