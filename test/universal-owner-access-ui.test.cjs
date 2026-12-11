'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {createOwnerAccessBridge}=require('../packaging/unified/owner-access-bridge.cjs');
const SCRIPT='tools/v012-owner-grant-admin-cli-windows.mjs';
const good=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
 nativeOwnerBound:true,workerActive:false,canaryAllowed:false})+'\n';
function fixture(responses,{packaged=true,valid=true,mixedEnv=false,extraEnv={}}={}){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-ui-'));
 const file=path.join(root,...SCRIPT.split('/'));
 fs.mkdirSync(path.dirname(file),{recursive:true});
 fs.writeFileSync(file,'// immutable owner admin native client\n'+'x'.repeat(160));
 const observed=[];
 const execute=(exe,args,options,callback)=>{
  observed.push({exe,args,options});
  const next=responses.shift();
  if(next?.manual)return next.manual(callback);
  if(next?.error)return callback(Object.assign(Error('rejected'),{code:2}),'',next.error+'\n');
  callback(null,next?.value??good,'');
 };
 const access=createOwnerAccessBridge({platform:'win32',packaged,
  coreRoot:root,validateCore:()=>valid?{
    head:'a'.repeat(40),files:{[SCRIPT]:'b'.repeat(64)}}:null,
  executable:'C:\\Windows\\Remote Commander.exe',run:execute,
  environment:{NODE_OPTIONS:'--require malicious',NODE_PATH:'C:\\untrusted',
    NODE_TLS_REJECT_UNAUTHORIZED:'0',APPDATA:'C:\\Users\\owner\\AppData\\Roaming',
    ...(mixedEnv?{'Node_Options':'--require attacker',
      'node_path':'C:\\hostile','electron_run_as_node':'0',
      'NODE_V8_COVERAGE':'C:\\hostile','Node_Debug':'foo'}:{}),...extraEnv}});
 return {root,access,observed,cleanup:()=>fs.rmSync(root,{recursive:true,force:true})};
}
test('missing installed owner authority never invokes a process',async()=>{
 const f=fixture([],{packaged:false});try{
  await assert.rejects(f.access.enable(),{code:'RC012_OWNER_ACCESS_PACKAGED_WINDOWS_REQUIRED'});
  assert.equal(f.observed.length,0);
 }finally{f.cleanup();}
});
test('read-only status invokes exact pinned owner native CLI with sanitized environment',async()=>{
 const f=fixture([{value:good}]);try{
  const result=await f.access.status();
  assert.equal(result.nativeOwnerBound,true);
  assert.equal(result.currentChatBound,false);
  assert.equal(result.administratorGranted,false);
  assert.equal(f.observed.length,1);
  assert.deepEqual(f.observed[0].args,[
   path.join(f.root,...SCRIPT.split('/')),'--status','chatgpt-remote-commander']);
  assert.equal(f.observed[0].options.shell,false);
  assert.equal(f.observed[0].options.env.ELECTRON_RUN_AS_NODE,'1');
  for(const k of ['NODE_OPTIONS','NODE_PATH','NODE_TLS_REJECT_UNAUTHORIZED'])
   assert.equal(Object.hasOwn(f.observed[0].options.env,k),false);
 }finally{f.cleanup();}
});
test('single owner access click uses Native Core once and checks a new status',async()=>{
 const active=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
   nativeOwnerBound:true,workerActive:true,canaryAllowed:true})+'\n';
 const f=fixture([{value:good},
  {value:'RC012_WINDOWS_ADMIN_ONE_TIME_OWNER_POLICY_APPROVED\n'},
  {value:active}]);try{
  const status=await f.access.enable();
  assert.equal(status.policyApprovalConfirmed,true);
  assert.equal(status.workerActive,true);
  assert.equal(status.currentChatBound,false);
  assert.deepEqual(f.observed.map(x=>x.args[1]),
   ['--status','--enable-once','--status']);
 }finally{f.cleanup();}
});
test('native approval error never returns a grant, with no fallback or second action',async()=>{
 const f=fixture([{value:good},{error:'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNAVAILABLE'}]);try{
  await assert.rejects(f.access.enable(),{code:'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNAVAILABLE'});
  assert.deepEqual(f.observed.map(x=>x.args[1]),['--status','--enable-once']);
 }finally{f.cleanup();}
});
test('a malformed owner receipt cannot claim success',async()=>{
 const f=fixture([{value:good},{value:'SUCCESS\n'}]);try{
  await assert.rejects(f.access.enable(),{code:'RC012_OWNER_ACCESS_RECEIPT_UNTRUSTED'});
 }finally{f.cleanup();}
});
test('owner revocation uses only fixed trusted target and reads back Core status',async()=>{
 const f=fixture([{value:good},{value:'RC012_WINDOWS_ADMIN_POLICY_REVOKED\n'},{value:good}]);try{
  const result=await f.access.revoke();
  assert.equal(result.policyRevocationConfirmed,true);
  assert.equal(result.currentChatBound,false);
  assert.deepEqual(f.observed.map(x=>x.args[1]),[
   '--status','--revoke-policy','--status']);
 }finally{f.cleanup();}
});
test('a competing owner click cannot cause two native requests',async()=>{
 let proceed;
 const f=fixture([{manual:cb=>{proceed=()=>cb(null,good,'');}},
  {value:'RC012_WINDOWS_ADMIN_ONE_TIME_OWNER_POLICY_APPROVED\n'},
  {value:good}]);try{
  const pending=f.access.enable();
  await assert.rejects(f.access.revoke(),{code:'RC012_OWNER_ACCESS_MUTATION_BUSY'});
  proceed();
  await assert.rejects(pending,{code:'RC012_OWNER_ACCESS_POST_EFFECT_NOT_VERIFIED'});
  assert.deepEqual(f.observed.map(x=>x.args[1]),[
   '--status','--enable-once','--status']);
 }finally{f.cleanup();}
});
test('an untrusted or non-owner channel denies effect before enable',async()=>{
 const invalid=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
  nativeOwnerBound:false,workerActive:false,canaryAllowed:false})+'\n';
 const f=fixture([{value:invalid}]);try{
  await assert.rejects(f.access.enable(),{code:'RC012_OWNER_ACCESS_NATIVE_OWNER_NOT_BOUND'});
  assert.deepEqual(f.observed.map(x=>x.args[1]),['--status']);
 }finally{f.cleanup();}
});

test('packaged UI declares the owner-native bridge and fixes the only IPC actions',()=>{
 const base=path.join(__dirname,'..','packaging','unified');
 const manifest=fs.readFileSync(path.join(base,'electron-builder.yml'),'utf8');
 const html=fs.readFileSync(path.join(base,'index.html'),'utf8');
 const main=fs.readFileSync(path.join(base,'main.cjs'),'utf8');
 const preload=fs.readFileSync(path.join(base,'preload.cjs'),'utf8');
 const renderer=fs.readFileSync(path.join(base,'renderer.js'),'utf8');
 assert.match(manifest,/^\s+- owner-access-bridge\.cjs$/m);
 for(const id of ['owner-access-panel','owner-access-enable','owner-access-revoke'])
  assert.match(html,new RegExp('id="'+id+'"'));
 for(const action of ['status','enable','revoke']){
  assert.ok(main.includes("'commander:owner:"+action+"'"));
  assert.ok(preload.includes("'commander:owner:"+action+"'"));
 }
 assert.match(main,/event\.senderFrame!==window\.webContents\.mainFrame/);
 assert.match(renderer,/lastOwnerEffect/);
 assert.ok(!html.includes('<script src="https:'));
});

test('inherited mixed-case Node and Electron injection knobs cannot reach the owner CLI',async()=>{
 const f=fixture([{value:good}],{mixedEnv:true});try{
  const result=await f.access.status();
  assert.equal(result.nativeOwnerBound,true);
  const e=f.observed[0].options.env;
  assert.deepEqual(Object.keys(e).filter(x=>/^(?:NODE_|ELECTRON_)/i.test(x)),
   ['ELECTRON_RUN_AS_NODE']);
  assert.equal(e.ELECTRON_RUN_AS_NODE,'1');
  assert.equal(e.APPDATA,'C:\\Users\\owner\\AppData\\Roaming');
 }finally{f.cleanup();}
});

test('owner CLI environment preserves safe values but rejects reserved key aliases',async()=>{
 const extraEnv=JSON.parse('{"__proto__":"bad","Constructor":"bad","__PROTO__":"bad","constructor":"bad","ELECTRON_RUN_AS_NODE":"0","RC_QA_SAFE":"kept"}');
 const f=fixture([{value:good}],{mixedEnv:true,extraEnv});try{
  await f.access.status();
  const e=f.observed[0].options.env;
  assert.equal(Object.getPrototypeOf(e),null);
  for(const k of Object.keys(e)) assert.ok(!/^(?:__proto__|constructor)$/i.test(k));
  assert.equal(e.RC_QA_SAFE,'kept');
  assert.equal(e.ELECTRON_RUN_AS_NODE,'1');
  assert.deepEqual(Object.keys(e).filter(x=>/^(?:NODE_|ELECTRON_)/i.test(x)),['ELECTRON_RUN_AS_NODE']);
 }finally{f.cleanup();}
});

test('positive enable CLI receipt is not enough if refreshed Canary is still denied',async()=>{
 const denied=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
   nativeOwnerBound:true,workerActive:true,canaryAllowed:false})+'\n';
 const f=fixture([{value:good},
   {value:'RC012_WINDOWS_ADMIN_ONE_TIME_OWNER_POLICY_APPROVED\n'},
   {value:denied}]);try{
  await assert.rejects(f.access.enable(),{code:'RC012_OWNER_ACCESS_POST_EFFECT_NOT_VERIFIED'});
  assert.deepEqual(f.observed.map(x=>x.args[1]),['--status','--enable-once','--status']);
 }finally{f.cleanup();}
});
test('positive revoke CLI receipt is not enough if refreshed Canary remains allowed',async()=>{
 const stillAllowed=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
   nativeOwnerBound:true,workerActive:true,canaryAllowed:true})+'\n';
 const f=fixture([{value:stillAllowed},
   {value:'RC012_WINDOWS_ADMIN_POLICY_REVOKED\n'},
   {value:stillAllowed}]);try{
  await assert.rejects(f.access.revoke(),{code:'RC012_OWNER_ACCESS_POST_EFFECT_NOT_VERIFIED'});
  assert.deepEqual(f.observed.map(x=>x.args[1]),['--status','--revoke-policy','--status']);
 }finally{f.cleanup();}
});
test('revoke confirms denied Canary even when existing signed Worker is active',async()=>{
 const allowed=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
   nativeOwnerBound:true,workerActive:true,canaryAllowed:true})+'\n';
 const denied=JSON.stringify({result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
   nativeOwnerBound:true,workerActive:true,canaryAllowed:false})+'\n';
 const f=fixture([{value:allowed},
   {value:'RC012_WINDOWS_ADMIN_POLICY_REVOKED\n'},
   {value:denied}]);try{
  const result=await f.access.revoke();
  assert.equal(result.policyRevocationConfirmed,true);
  assert.equal(result.workerActive,true);
  assert.equal(result.canaryAllowed,false);
 }finally{f.cleanup();}
});
