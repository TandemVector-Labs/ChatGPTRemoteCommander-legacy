import test from 'node:test';import assert from 'node:assert/strict';
import os from 'node:os';import path from 'node:path';
import {probeLinuxX11OwnerBrowser} from '../src/browser-owner-x11-attestation.mjs';
import {verifyBoundOwnerTargetReceipt} from '../src/hybrid-capability-discovery.mjs';
const home=path.resolve(os.userInfo().homedir);
const env={XDG_SESSION_TYPE:'x11',DISPLAY:':0',XAUTHORITY:path.join(home,'.Xauthority')};
const metadata=(directory,{uid=1000,mode=directory?0o700:0o600,alias=false}={})=>({
 uid,mode,isDirectory:()=>directory,isFile:()=>!directory,isSymbolicLink:()=>alias
});
const ownerStat=async file=>file===home?metadata(true):metadata(false);
const ownerEntries=async file=>file===home?[{name:'.Xauthority',...metadata(false)}]:[];
const out=(pid=6061,klass='firefox_firefox',title='ChatGPT - Mozilla Firefox')=>
 '_NET_WM_PID(CARDINAL) = '+pid+'\nWM_CLASS(STRING) = "Navigator", "'+klass+
 '"\n_NET_WM_NAME(UTF8_STRING) = "'+title+'"\n';
const base={platform:'linux',env,ownerSession:true,pid:6061,windowId:81788951,
 browserFamily:'firefox',userId:()=>1000,fileStat:ownerStat,readDirectory:ownerEntries,
 runXprop:async()=>({stdout:out()}),
 readSnapshot:async()=>({ok:true,valuesRead:false,controls:[{name:'New chat'}]})};
test('attests exact same-owner browser with nontransferable PID/HWND scoped receipt',async()=>{
 const r=await probeLinuxX11OwnerBrowser(base);
 assert.equal(r.ready,true);assert.equal(r.ownerPrincipal,'uid:1000');
 assert.equal(verifyBoundOwnerTargetReceipt({receipt:r,providerId:'linux-atspi-native',
  target:'existing-browser',selector:{pid:6061,windowId:81788951},ownerPrincipal:'uid:1000'}).valid,true);
 assert.equal(verifyBoundOwnerTargetReceipt({receipt:r,providerId:'linux-atspi-native',
  target:'existing-browser',selector:{pid:6061,windowId:81788952},ownerPrincipal:'uid:1000'}).valid,false);
});
test('fails closed on Wayland, wrong browser, different PID, UID, or empty accessible tree',async()=>{
 for(const mod of [
  {env:{...env,XDG_SESSION_TYPE:'wayland'}},{ownerSession:false},{browserFamily:'brave'},
  {runXprop:async()=>({stdout:out(6062)})},{fileStat:async()=>({uid:1001})},
  {readSnapshot:async()=>({ok:true,valuesRead:false,controls:[]})},
  {readSnapshot:async()=>({ok:true,valuesRead:true,controls:[{}]})}
 ])assert.equal((await probeLinuxX11OwnerBrowser({...base,...mod})).ready,false);
});
test('browser title changed during observation invalidates exact-owner receipt',async()=>{
 let i=0;const r=await probeLinuxX11OwnerBrowser({...base,
  runXprop:async()=>({stdout:out(6061,'firefox_firefox',++i===1?'ChatGPT - Mozilla Firefox':'Other tab - Mozilla Firefox')})});
 assert.equal(r.ready,false);assert.equal(r.status,'BROWSER_NATIVE_TARGET_CHANGED_DURING_PROBE');
});

test('owner X11 authority selection refuses spoofed HOME, relative paths and writable or aliased ancestors',async()=>{
 const outside=path.join(path.dirname(home),'rc-foreign-owner','.Xauthority');
 for(const requested of [outside,'.Xauthority',path.join(home,'..','rc-foreign-owner','.Xauthority')]){
  let metadataCalls=0,queries=0;
  const r=await probeLinuxX11OwnerBrowser({...base,env:{...env,HOME:path.dirname(outside),XAUTHORITY:requested},
   fileStat:async file=>{metadataCalls++;return ownerStat(file);},
   runXprop:async()=>{queries++;return {stdout:out()};}});
  assert.equal(r.ready,false);
  assert.equal(r.status,'BROWSER_NATIVE_XAUTHORITY_PATH_UNTRUSTED');
  assert.equal(metadataCalls,0);
  assert.equal(queries,0);
 }
 const nested=path.join(home,'unsafe','.Xauthority');
 for(const bad of [metadata(true,{mode:0o777}),metadata(true,{alias:true}),metadata(true,{uid:1001})]){
  let queries=0;
  const r=await probeLinuxX11OwnerBrowser({...base,env:{...env,XAUTHORITY:nested},
   readDirectory:async()=>[{name:'unsafe',...metadata(true)}],
   fileStat:async file=>file===home?metadata(true):bad,
   runXprop:async()=>{queries++;return {stdout:out()};}});
  assert.equal(r.ready,false);
  assert.equal(r.status,'BROWSER_NATIVE_XAUTHORITY_PATH_UNTRUSTED');
  assert.equal(queries,0);
 }
});
