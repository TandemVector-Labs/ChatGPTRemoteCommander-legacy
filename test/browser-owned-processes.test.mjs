import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import {prepareOwnedChromiumTemp} from '../src/browser-linux-temp.mjs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import {
 browserProfileArgument,
 argvHasExactArgument,
 commandLineHasExactArgument,
 terminateProcessesUsingBrowserProfile,
 waitForBrowserDevToolsPort
} from '../src/browser-owned-processes.mjs';

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function alive(pid){try{process.kill(pid,0);return true;}catch{return false;}}
async function waitForAlive(pid,timeoutMs=3000){const deadline=Date.now()+timeoutMs;while(Date.now()<deadline){if(alive(pid))return true;await sleep(25);}return alive(pid);}

test('profile process matching requires the complete user-data-dir argument',()=>{
 const a=browserProfileArgument('/owned/default');
 assert.equal(argvHasExactArgument(['chrome',a],a),true);
 assert.equal(argvHasExactArgument(['chrome',a+'-other'],a),false);
 assert.equal(commandLineHasExactArgument('chrome '+a+' --flag',a),true);
 assert.equal(commandLineHasExactArgument('chrome '+a+'-other --flag',a),false);
 const win='--user-data-dir=C:\\Owned Profiles\\default';
 assert.equal(commandLineHasExactArgument('chrome.exe "'+win+'" --flag',win),true);
 assert.equal(commandLineHasExactArgument('chrome.exe "'+win+'-other" --flag',win),false);
});

test('terminating one owned profile never terminates a prefix-sibling process',async()=>{
 const root=path.join(os.tmpdir(),'rc-owned-profile-'+process.pid+'-'+Date.now().toString(36));
 const exact=path.join(root,'work'),sibling=path.join(root,'work-other');
 const spawnOwned=profile=>spawn(process.execPath,['-e','setInterval(()=>{},1000)','--',browserProfileArgument(profile)],{stdio:'ignore',windowsHide:true,shell:false});
 const a=spawnOwned(exact),b=spawnOwned(sibling);
 try{
  assert.equal(await waitForAlive(a.pid),true);assert.equal(await waitForAlive(b.pid),true);
  const killed=terminateProcessesUsingBrowserProfile(exact);
  assert.ok(killed.includes(a.pid));
  assert.equal(killed.includes(b.pid),false);
  for(let i=0;i<60&&alive(a.pid);i++)await sleep(25);
  assert.equal(alive(a.pid),false);
  assert.equal(alive(b.pid),true);
 }finally{
  for(const child of [a,b])if(alive(child.pid)){
   try{if(process.platform==='win32')child.kill();else child.kill('SIGKILL');}catch{}
   await Promise.race([once(child,'close'),sleep(500)]).catch(()=>{});
  }
 }
});

test('DevTools handoff tolerates early parent exit only if the owned port file becomes ready',async()=>{
 const { mkdtemp, writeFile, rm }=await import('node:fs/promises');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-handoff-'));
 const file=path.join(root,'DevToolsActivePort');
 try{
  const parent={exitCode:0};
  const pending=waitForBrowserDevToolsPort(file,parent,{waitMs:1400,exitGraceMs:900,pollMs:10});
  await sleep(90);
  await writeFile(file,'2439\n/devtools/browser/test-owned\n','utf8');
  assert.equal(await pending,2439);
 }finally{await rm(root,{recursive:true,force:true});}
});

test('DevTools handoff never accepts malformed port, and dead launcher fails within grace',async()=>{
 const { mkdtemp, writeFile, rm }=await import('node:fs/promises');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-no-port-'));
 const file=path.join(root,'DevToolsActivePort');
 try{
  await writeFile(file,'bad-port\n','utf8');
  await assert.rejects(
   waitForBrowserDevToolsPort(file,{exitCode:0},{waitMs:300,exitGraceMs:70,pollMs:10}),
   /BROWSER_LAUNCH_FAILED/
  );
  await assert.rejects(
   waitForBrowserDevToolsPort(file,{exitCode:null},{waitMs:65,exitGraceMs:30,pollMs:10}),
   /BROWSER_DEVTOOLS_TIMEOUT/
  );
 }finally{await rm(root,{recursive:true,force:true});}
});

test('DevTools distinguishes signal-terminated launcher from live timeout without losing handoff grace',async()=>{
 const {mkdtemp,writeFile,rm}=await import('node:fs/promises');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-signal-'));
 const file=path.join(root,'DevToolsActivePort');
 try{
  await assert.rejects(waitForBrowserDevToolsPort(file,{exitCode:null,signalCode:'SIGABRT'},
   {waitMs:250,exitGraceMs:30,pollMs:5}),/BROWSER_LAUNCH_FAILED/);
  const handed=waitForBrowserDevToolsPort(file,{exitCode:null,signalCode:'SIGTERM'},
   {waitMs:350,exitGraceMs:250,pollMs:5});
  await sleep(20);
  await writeFile(file,'2439\n/devtools/browser/test-owned\n','utf8');
  assert.equal(await handed,2439);
 }finally{await rm(root,{recursive:true,force:true});}
});

test('real signal-exited child is classified as launch failure',{skip:process.platform==='win32'},async()=>{
 const {mkdtemp,rm}=await import('node:fs/promises');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-signal-child-'));
 const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore',shell:false});
 try{
  await once(child,'spawn');
  const done=once(child,'exit');
  child.kill('SIGTERM');
  await done;
  assert.equal(child.exitCode,null);
  assert.equal(child.signalCode,'SIGTERM');
  await assert.rejects(waitForBrowserDevToolsPort(path.join(root,'DevToolsActivePort'),child,
   {waitMs:200,exitGraceMs:25,pollMs:5}),/BROWSER_LAUNCH_FAILED/);
 }finally{
  if(child.exitCode===null&&child.signalCode===null){try{child.kill('SIGKILL');}catch{}}
  await rm(root,{recursive:true,force:true});
 }
});

test('short, non-Linux, persistent and foreground launch keep inherited environment',()=>{
 const env={TMPDIR:'/tmp',KEEP:'unchanged'};
 for(const opts of [{},{platform:'win32',tmpdir:'/long/'.repeat(20)},
  {isolated:false,tmpdir:'/long/'.repeat(20)},{headless:false,tmpdir:'/long/'.repeat(20)}]){
  const r=prepareOwnedChromiumTemp({platform:'linux',isolated:true,headless:true,tmpdir:'/tmp',env,...opts});
  assert.equal(r.env,env);assert.equal(r.policy,'INHERITED');assert.equal(r.privateTempDir,null);r.release();
 }
});
test('long Linux temp creates owned short private directory, does not mutate parent, releases only own directory',{skip:process.platform!=='linux'},()=>{
 const env={TMPDIR:'/long/'.repeat(20),KEEP:'unchanged'};
 const r=prepareOwnedChromiumTemp({platform:'linux',isolated:true,headless:true,tmpdir:env.TMPDIR,env});
 try{
  assert.equal(r.policy,'PRIVATE_SHORT_TEMP');assert.equal(r.env.TMPDIR,r.privateTempDir);
  assert.match(r.privateTempDir,/^\/tmp\/rcb-[A-Za-z0-9]+$/);
  assert.equal(r.env.KEEP,'unchanged');assert.notEqual(r.env,env);
  assert.equal(env.TMPDIR,'/long/'.repeat(20));
  const s=fs.lstatSync(r.privateTempDir);
  assert.ok(s.isDirectory());assert.equal(s.mode&0o777,0o700);assert.equal(s.uid,process.getuid());
  fs.writeFileSync(r.privateTempDir+'/synthetic','test');
 }finally{r.release();}
 assert.equal(fs.existsSync(r.privateTempDir),false);r.release();
});
test('long path threshold is measured in bytes, not JS characters',{skip:process.platform!=='linux'},()=>{
 const env={TMPDIR:'/tmp/'+'é'.repeat(35)};
 const r=prepareOwnedChromiumTemp({platform:'linux',isolated:true,headless:true,tmpdir:env.TMPDIR,env});
 try{assert.equal(r.policy,'PRIVATE_SHORT_TEMP');}finally{r.release();}
});
test('private temp release refuses a replaced path without deleting it',{skip:process.platform!=='linux'},()=>{
 const env={TMPDIR:'/long/'.repeat(20)};
 const r=prepareOwnedChromiumTemp({platform:'linux',isolated:true,headless:true,tmpdir:env.TMPDIR,env});
 const dir=r.privateTempDir,original=dir+'-held';
 fs.renameSync(dir,original);
 try{
  fs.mkdirSync(dir,{mode:0o700});
  fs.writeFileSync(dir+'/sentinel','keep');
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_IDENTITY_CHANGED/);
  assert.equal(fs.readFileSync(dir+'/sentinel','utf8'),'keep');
 }finally{
  fs.rmSync(dir,{recursive:true,force:true});
  fs.renameSync(original,dir);r.release();
 }
 assert.equal(fs.existsSync(dir),false);
});

test('unverified disappearance of owned temp path retains cleanup obligation',{skip:process.platform!=='linux'},()=>{
 const r=prepareOwnedChromiumTemp({platform:'linux',isolated:true,headless:true,
  tmpdir:'/long/'.repeat(20),env:{}});
 const dir=r.privateTempDir,held=dir+'-held';
 const identity=fs.lstatSync(dir);
 try{
  fs.writeFileSync(dir+'/synthetic-marker','inert');
  fs.renameSync(dir,held);
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  assert.equal(fs.readFileSync(held+'/synthetic-marker','utf8'),'inert');
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  fs.renameSync(held,dir);
  r.release();
  assert.equal(fs.existsSync(dir),false);
  r.release();
 }finally{
  // Remove only the original synthetic fixture, never an unrelated path.
  for(const name of [held,dir]){
   if(!fs.existsSync(name))continue;
   const current=fs.lstatSync(name);
   if(current.dev!==identity.dev||current.ino!==identity.ino)throw Error('FIXTURE_IDENTITY_CHANGED');
   fs.rmSync(name,{recursive:true});
  }
 }
});
