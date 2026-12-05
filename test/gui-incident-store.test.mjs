import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {createGuiController} from '../src/gui-tools-windows.mjs';
import {createGuiInputIncidentStore,nativeGuiIncidentFile} from '../src/gui-incident-store.mjs';

const ownFile=async(run)=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'rc-gui-incident-j01-'));
 const file=path.join(root,'gui-input-pending.json');
 try{return await run(file);}
 finally{await fs.rm(root,{recursive:true,force:true});}
};
const image=()=>({
  ok:true,data:Buffer.from('89504e470d0a1a0a00000000','hex').toString('base64'),
  mimeType:'image/png',width:800,height:600,
  snapshot:{screenIndex:0,bounds:{left:0,top:0,width:800,height:600},foreground:'test',processId:42}
});
const config={config:{powerMode:{enabled:true,guiControl:{
 enabled:true,allowScreenshot:true,allowMouse:true,allowKeyboard:true,allowWindowFocus:true
}}}};
function fixtureTakeoverProvider(platform='win32'){
 const providerId='fixture-native-'+platform;
 const session={ownerPrincipal:'fixture-owner',sessionId:'fixture-session',seatId:'fixture-seat',displayId:'fixture-display',interactive:true,ownerAuthenticated:true};
 const grant=async({ttlSeconds=60}={})=>{
  const nowMs=Date.now();
  return {ok:true,takeoverEvidence:{
   provider:{providerId,platform,transport:'synthetic-test-provider',session,
    activityEvidenceSource:'physical',activityEvidenceIncludesSynthetic:false,isolationAuthority:null,
    capabilities:{observe:true,screenshot:true,activityDetection:true,physicalInputProtection:true,emergencyRelease:true,pointer:true,keyboard:true,semanticInvoke:true,isolatedDesktop:false}},
   expectedSession:session,activityEvidence:{source:'physical',reliable:true,excludesSyntheticInput:true,observedAtMs:nowMs,idleMs:60000},
   explicitOwnerApproval:false
  },inputProtectionReceipt:{active:true,kind:'NATIVE_PHYSICAL_INPUT_PROTECTION',providerId,sessionId:session.sessionId,leaseId:'fixture-protection-lease',
   releaseOnAgentExit:true,releaseOnEmergency:true,expiresAtMs:nowMs+ttlSeconds*1000}};
 };
 grant.release=async()=>({ok:true,released:true});
 return grant;
}
function controller(incidentStore,{invoke=async(req)=>(req.action==='screenshot'?image():{ok:true,available:true}),platform='win32'}={}){
 let calls=0;
 const c=createGuiController({
  platform,incidentStore,token:()=>('a'.repeat(48)),isStopped:async()=>false,
  invoke:async req=>{calls++;return invoke(req);},closeInvoke:()=>{},
  takeoverProvider:fixtureTakeoverProvider(platform),now:()=>1000
 });
 return {run:(name,args={})=>c.execute(config,name,args),get calls(){return calls}};
}
async function takeover(c){
 const s=await c.run('gui_session_begin',{mode:'takeover',explicitUserAuthorization:'Disposable fixture permission'});
 const shot=await c.run('gui_screenshot',{lease:s.lease});
 return {lease:s.lease,frame:shot.__structuredContent.frame};
}
test('successful input creates minimum private evidence BEFORE dispatch and clears it on ack',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 let seen;
 const c=controller(store,{invoke:async req=>{
  if(req.action==='status')return {ok:true,available:true};
  if(req.action==='screenshot')return image();
  seen=JSON.parse(await fs.readFile(file,'utf8'));
  return {ok:true};
 }});
 const a=await takeover(c);
 const out=await c.run('gui_key_press',{...a,keys:['A']});
 assert.equal(out.submitted,true);
 assert.equal(out.visualVerificationRequired,true);
 assert.equal(seen.tool,'gui_key_press');
 assert.equal(seen.status,'PENDING_NATIVE_EFFECT');
 assert.deepEqual(Object.keys(seen).sort(),['id','schema','startedUtc','status','tool']);
 await assert.rejects(fs.readFile(file),{code:'ENOENT'});
 assert.equal(await store.pending(),null);
}));
test('unknown native input persists across fresh controller and never replays',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 const c=controller(store,{invoke:async req=>{
  if(req.action==='status')return {ok:true,available:true};
  if(req.action==='screenshot')return image();
  throw Error('GUI_SENDINPUT_FAILED secret-do-not-record');
 }});
 const a=await takeover(c);
 await assert.rejects(c.run('gui_type_text',{...a,text:'PRIVATE-INPUT-MUST-NOT-PERSIST'}),/GUI_SENDINPUT_FAILED/);
 const json=await fs.readFile(file,'utf8');
 assert.equal(json.includes('PRIVATE-INPUT'),false);
 assert.equal(json.includes('secret-do-not-record'),false);
 assert.equal(JSON.parse(json).tool,'gui_type_text');
 const fresh=controller(createGuiInputIncidentStore({file}));
 const status=await fresh.run('gui_status');
 assert.equal(status.uncertain,true);
 assert.equal(status.incidentPending,true);
 assert.equal(status.reason,'GUI_INCIDENT_REVIEW_REQUIRED');
 assert.equal(status.readOnlyAvailable,true);
 assert.equal(status.inputAvailable,false);
 const lease=await fresh.run('gui_session_begin',{mode:'observe'});
 assert.equal(lease.mode,'observe');
 await assert.rejects(fresh.run('gui_key_press',{lease:lease.lease,frame:'ignored',keys:['A']}),/GUI_INCIDENT_REVIEW_REQUIRED/);
 assert.equal(fresh.calls,2);
 assert.equal(await fs.readFile(file,'utf8'),json);
}));
test('strong Linux pre-dispatch no-effect proof clears pending evidence without replay',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 let attempted=0;
 const c=controller(store,{platform:'linux',invoke:async req=>{
  if(req.action==='status')return {ok:true,available:true};
  if(req.action==='screenshot')return image();
  attempted++;
  throw Object.assign(new Error('GUI_FOREGROUND_OR_GEOMETRY_CHANGED'),{
   guiCode:'GUI_FOREGROUND_OR_GEOMETRY_CHANGED',guiNotApplied:true
  });
 }});
 const a=await takeover(c);
 await assert.rejects(c.run('gui_mouse_click',{...a,x:7,y:8}),/GUI_FOREGROUND_OR_GEOMETRY_CHANGED/);
 assert.equal(await store.pending(),null);
 assert.equal(attempted,1);
 assert.equal((await c.run('gui_status')).available,true);
 const again=await c.run('gui_session_begin',{mode:'observe'});
 assert.equal(again.mode,'observe');
}));
test('corrupt incident fails closed; GUI helper is never invoked',()=>ownFile(async file=>{
 await fs.writeFile(file,'not-a-valid-incident');
 const store=createGuiInputIncidentStore({file});
 const c=controller(store);
 const v=await c.run('gui_status');
 assert.equal(v.available,false);
 assert.equal(v.incidentStoreUnavailable,true);
 assert.equal(v.reason,'GUI_INCIDENT_STORAGE_UNAVAILABLE');
 await assert.rejects(c.run('gui_session_begin',{mode:'observe'}),/GUI_INCIDENT_STORAGE_UNAVAILABLE/);
 assert.equal(c.calls,0);
}));
test('incident lstat-to-read symlink substitution fails closed',{skip:process.platform==='win32'},()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 await store.begin('gui_key_press');
 const nativeLstat=fs.lstat;
 let switched=false;
 try{
  fs.lstat=async function(...args){
   const stat=await nativeLstat(...args);
   if(!switched&&args[0]===file){
    switched=true;
    await fs.rename(file,file+'.original');
    await fs.symlink(file+'.original',file);
   }
   return stat;
  };
  await assert.rejects(store.pending(),error=>
   error.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  assert.equal(switched,true);
 }finally{fs.lstat=nativeLstat;}
}));
test('incident lstat-to-read regular-file replacement fails closed',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 await store.begin('gui_mouse_click');
 const nativeLstat=fs.lstat;
 let switched=false;
 try{
  fs.lstat=async function(...args){
   const stat=await nativeLstat(...args);
   if(!switched&&args[0]===file){
    switched=true;
    await fs.rename(file,file+'.original');
    const forged=JSON.parse(await fs.readFile(file+'.original','utf8'));
    forged.id+='-forged-owner-state-replacement';
    await fs.writeFile(file,JSON.stringify(forged)+'\n');
   }
   return stat;
  };
  await assert.rejects(store.pending(),error=>
   error.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  assert.equal(switched,true);
 }finally{fs.lstat=nativeLstat;}
}));
test('wrong incident resolution identifier cannot erase a pending record',()=>ownFile(async file=>{
 const s=createGuiInputIncidentStore({file});
 const a=await s.begin('gui_mouse_click');
 await assert.rejects(s.resolve({...a,id:'different-id'}),/GUI_INCIDENT_RESOLUTION_MISMATCH/);
 assert.equal((await s.pending()).id,a.id);
 await s.resolve(a);
 assert.equal(await s.pending(),null);
}));
test('default GUI incident root uses OS owner and rejects ambient relocation',()=>{
 const home=os.userInfo().homedir;
 const base=path.join(home,
  ...(process.platform==='win32'?['AppData','Local']:['.local','state']));
 const expected=path.join(base,'chatgpt-remote-commander','gui-pending-native-input-v1.json');
 const ambient=process.platform==='win32'?process.env.LOCALAPPDATA:process.env.XDG_STATE_HOME;
 const redirected=ambient!==undefined&&(!path.isAbsolute(ambient)
   ||path.relative(base,ambient)!=='');
 const ownerMismatch=path.relative(home,os.homedir())!=='';
 if(redirected||ownerMismatch){
  // R157 intentionally isolates LOCALAPPDATA under an independent owner-test
  // root; it must exercise rejection without declaring normal install broken.
  assert.throws(()=>nativeGuiIncidentFile(),error=>
   error.guiCode===(ownerMismatch?'GUI_INCIDENT_OWNER_HOME_MISMATCH':
     'GUI_INCIDENT_OWNER_STATE_MISMATCH'));
 }else{
  assert.equal(nativeGuiIncidentFile(),expected);
 }
 const script=[
  'import {nativeGuiIncidentFile} from '+JSON.stringify(
   new URL('../src/gui-incident-store.mjs',import.meta.url).href)+';',
  'try{nativeGuiIncidentFile();process.exitCode=91;}',
  "catch(e){if(!String(e.guiCode).startsWith('GUI_INCIDENT_OWNER_'))process.exitCode=92;}"
 ].join('\n');
 const env={...process.env};
 if(process.platform==='win32')env.LOCALAPPDATA='Z:\\forged\\local';
 else env.XDG_STATE_HOME='/tmp/forged-state-elsewhere';
 const result=spawnSync(process.execPath,['--input-type=module','-e',script],{
  env,encoding:'utf8',timeout:10000,windowsHide:true
 });
 assert.equal(result.status,0,result.stderr);
 if(process.platform!=='win32'){
  const injected=spawnSync(process.execPath,['--input-type=module','-e',script],{
   env:{...process.env,HOME:'/tmp/forged-home-elsewhere'},
   encoding:'utf8',timeout:10000,windowsHide:true
  });
  assert.equal(injected.status,0,injected.stderr);
 }
});
test('unsafe ambient state disables native GUI without preventing optional controller creation',()=>{
 const script=[
  'import {createGuiInputIncidentStore} from '+JSON.stringify(
   new URL('../src/gui-incident-store.mjs',import.meta.url).href)+';',
  'const journal=createGuiInputIncidentStore();',
  'try{await journal.pending();process.exitCode=91;}',
  "catch(e){if(e.guiCode!=='GUI_INCIDENT_STORAGE_UNAVAILABLE')process.exitCode=92;}"
 ].join('\n');
 const env={...process.env};
 if(process.platform==='win32')env.LOCALAPPDATA='Z:\\forged\\local';
 else env.XDG_STATE_HOME='/tmp/forged-state-elsewhere';
 const checked=spawnSync(process.execPath,['--input-type=module','-e',script],{
  env,encoding:'utf8',timeout:10000,windowsHide:true
 });
 assert.equal(checked.status,0,checked.stderr);
});
test('two legitimate GUI stores fence stale resolve before the next incident begins',
 ()=>ownFile(async file=>{
 const first=createGuiInputIncidentStore({file});
 const second=createGuiInputIncidentStore({file});
 const a=await first.begin('gui_key_press');
 const original=fs.unlink;
 let paused=false,release,signal;
 const reached=new Promise(resolve=>signal=resolve);
 let outstanding;
 fs.unlink=async function(target,...args){
   if(target===file&&!paused){
     paused=true;signal();await new Promise(resolve=>release=resolve);
   }
   return original.call(fs,target,...args);
 };
 try{
   outstanding=first.resolve(a);
   await reached;
   await assert.rejects(second.resolve(a),error=>
     error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
   await assert.rejects(second.begin('gui_key_press'),error=>
     error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
   await assert.rejects(second.pending(),error=>
     error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
   release();await outstanding;outstanding=null;
   const b=await second.begin('gui_key_press');
   await assert.rejects(first.resolve(a),error=>
     error?.guiCode==='GUI_INCIDENT_RESOLUTION_MISMATCH');
   assert.equal((await second.pending()).id,b.id);
   await second.resolve(b);
   assert.equal(await first.pending(),null);
 }finally{
   release?.();
   if(outstanding)await outstanding.catch(()=>{});
   fs.unlink=original;
 }
}));
test('a stale on-disk writer guard denies all input until explicit owner recovery',
 ()=>ownFile(async file=>{
  const store=createGuiInputIncidentStore({file});
  const guard=file+'.writer-guard';
  await fs.mkdir(guard,{mode:0o700});
  await assert.rejects(store.pending(),error=>
    error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  await assert.rejects(store.begin('gui_key_press'),error=>
    error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  await assert.rejects(store.resolve({id:'stale-synthetic',tool:'gui_key_press'}),error=>
    error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  assert.equal((await fs.lstat(guard)).isDirectory(),true);
  await assert.rejects(fs.lstat(file),{code:'ENOENT'});
}));
test('a second genuine Node process cannot bypass an active GUI journal writer',
 ()=>ownFile(async file=>{
  const store=createGuiInputIncidentStore({file}),a=await store.begin('gui_key_press');
  const native=fs.unlink;
  let entered,release,paused=false,outstanding;
  const held=new Promise(resolve=>entered=resolve);
  fs.unlink=async function(p,...args){
    if(p===file&&!paused){
      paused=true;entered();await new Promise(resolve=>release=resolve);
    }
    return native.call(fs,p,...args);
  };
  try{
    outstanding=store.resolve(a);
    await held;
    const source=[
      'import {createGuiInputIncidentStore} from '+JSON.stringify(
       new URL('../src/gui-incident-store.mjs',import.meta.url).href)+';',
      'const s=createGuiInputIncidentStore({file:process.argv.at(-1)});',
      "for(const action of [()=>s.pending(),()=>s.begin('gui_key_press')]){",
      "try{await action();process.exitCode=91;break;}",
      "catch(e){if(e.guiCode!=='GUI_INCIDENT_STORAGE_UNAVAILABLE'){process.exitCode=92;break;}}}"
    ].join('\n');
    const child=spawnSync(process.execPath,['--input-type=module','-e',source,file],{
      encoding:'utf8',timeout:10000,windowsHide:true
    });
    assert.equal(child.status,0,'second process must fail closed on active guard');
    release();await outstanding;outstanding=null;
    assert.equal(await store.pending(),null);
  }finally{
    release?.();
    if(outstanding)await outstanding.catch(()=>{});
    fs.unlink=native;
  }
}));
test('two processes cannot begin the same desktop input concurrently',()=>ownFile(async file=>{
 const x=createGuiInputIncidentStore({file}),y=createGuiInputIncidentStore({file});
 const [a,b]=await Promise.allSettled([x.begin('gui_mouse_click'),y.begin('gui_mouse_click')]);
 assert.equal([a,b].filter(z=>z.status==='fulfilled').length,1);
 assert.equal([a,b].filter(z=>z.status==='rejected').length,1);
 assert.ok(await x.pending());
}));
test('real child process termination leaves private pending evidence and blocks fresh controller',()=>ownFile(async file=>{
 const url=pathToFileURL(path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../src/gui-incident-store.mjs')).href;
 const script=[
  'import {createGuiInputIncidentStore} from '+JSON.stringify(url)+';',
  'const s=createGuiInputIncidentStore({file:process.argv.at(-1)});',
  "await s.begin('gui_mouse_click');",
  "process.kill(process.pid,'SIGKILL');"
 ].join('\n');
 const killed=spawnSync(process.execPath,['--input-type=module','-e',script,file],{
  encoding:'utf8',timeout:10000,windowsHide:true
 });
 assert.notEqual(killed.status,0);
 const fresh=controller(createGuiInputIncidentStore({file}));
 const status=await fresh.run('gui_status');
 assert.equal(status.available,false);
 assert.equal(status.inputAvailable,false);
 assert.equal(status.incidentPending,true);
 assert.equal(status.uncertain,true);
 const observed=await fresh.run('gui_session_begin',{mode:'observe'});
 assert.equal(observed.mode,'observe');
 await assert.rejects(fresh.run('gui_mouse_click',{lease:observed.lease,frame:'ignored',x:1,y:1}),/GUI_INCIDENT_REVIEW_REQUIRED/);
 assert.equal(fresh.calls,2);
 assert.equal((await fs.readFile(file,'utf8')).includes('PENDING_NATIVE_EFFECT'),true);
}));
test('read-only status and screenshot do not create a phantom incident',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 const c=controller(store);
 const s=await c.run('gui_status');
 assert.equal(s.available,true);
 const begin=await c.run('gui_session_begin',{mode:'observe'});
 await c.run('gui_screenshot',{lease:begin.lease});
 assert.equal(await store.pending(),null);
 await assert.rejects(fs.lstat(file),{code:'ENOENT'});
}));
test('incident file mode is private on POSIX hosts',()=>ownFile(async file=>{
 const s=createGuiInputIncidentStore({file});
 const receipt=await s.begin('gui_key_press');
 const mode=(await fs.stat(file)).mode;
 if(process.platform!=='win32')assert.equal(mode&0o077,0);
 await s.resolve(receipt);
}));

test('same-inode incident mutation during read fails closed',()=>ownFile(async file=>{
 const store=createGuiInputIncidentStore({file});
 await store.begin('gui_key_press');
 const originalOpen=fs.open;
 let modified=false;
 try{
  fs.open=async function(candidate,...args){
   const fd=await originalOpen(candidate,...args);
   if(candidate===file){
    const originalRead=fd.read.bind(fd);
    fd.read=async (...opts)=>{
     const out=await originalRead(...opts);
     if(!modified){modified=true;await fs.appendFile(file,' ');}
     return out;
    };
   }
   return fd;
  };
  await assert.rejects(store.pending(),/GUI_INCIDENT_STORAGE_UNAVAILABLE/);
  assert.equal(modified,true);
 }finally{fs.open=originalOpen;}
}));

test('pending read serializes with a second legitimate store writer',()=>ownFile(async file=>{
 const first=createGuiInputIncidentStore({file});
 const second=createGuiInputIncidentStore({file});
 let notifyEntered,resumeRead;
 const entered=new Promise(resolve=>{notifyEntered=resolve;});
 const released=new Promise(resolve=>{resumeRead=resolve;});
 const nativeOpen=fs.open;
 let paused=false,read;
 fs.open=async function(...args){
  if(args[0]===file&&!paused){
   paused=true;notifyEntered();await released;
  }
  return nativeOpen(...args);
 };
 try{
  read=first.pending();
  await entered;
  // No second writer may create a new incident while a reader is between
  // its safety check and its descriptor-backed file read.
  await assert.rejects(second.begin('gui_key_press'),
   error=>error?.guiCode==='GUI_INCIDENT_STORAGE_UNAVAILABLE');
  resumeRead();
  assert.equal(await read,null);
 }finally{
  resumeRead();
  if(read)await read.catch(()=>{});
  fs.open=nativeOpen;
 }
}));
