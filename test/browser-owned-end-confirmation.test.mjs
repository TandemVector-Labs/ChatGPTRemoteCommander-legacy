import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createBrowserController,createBrowserBackendRouter} from '../src/browser-tools.mjs';
import {readBrowserLeaseMarker} from '../src/browser-lease-store.mjs';
import {classifyOwnedBrowserStatus} from '../src/hybrid-capability-discovery.mjs';

function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-end-confirmation-'));
 const calls=[];let clock=0,timer,profile,counter=0;
 const responses=[];
 const ctx={config:{instance:{profile:'default'},powerMode:{enabled:true,browserControl:{
  enabled:true,profileRoot:root,allowNavigate:true,allowInput:true,allowScreenshot:true,
  allowForegroundFallback:true,foregroundFallback:'explicit-current-request-only'
 }}}};
 const ctl=createBrowserController({now:()=>clock,wallNow:()=>1700000000000+clock,
  token:()=> (++counter).toString(16).padStart(12,'0')+'a'.repeat(36),
  scheduleTimeout:fn=>{timer=fn;return {unref(){}};},cancelTimeout:()=>{},
  closeInvoke:()=>{},invoke:async req=>{
   calls.push(req.action);
   if(req.action==='start'){profile=req.profileDir;return {ok:true};}
   if(req.action==='end'){const v=responses.shift();if(v instanceof Error)throw v;return typeof v==='function'?await v():v??{ok:true,closed:true};}
   if(req.action==='status')return {ok:true,available:true};
   throw Error('UNEXPECTED_NATIVE_'+req.action);
  }});
 t.after(()=>{ctl.close();fs.rmSync(root,{recursive:true,force:true});});
 return {ctl,ctx,calls,responses,get profile(){return profile;},
  begin:()=>ctl.execute(ctx,'browser_session_begin',{mode:'isolated',ttlSeconds:30}),
  end:lease=>ctl.execute(ctx,'browser_session_end',{lease}),
  advancePastExpiry:()=>{clock=30001;},expire:()=>{clock=30001;timer();}};
}

for(const response of [new Error('BROWSER_HELPER_TIMEOUT'),{ok:true,closed:false},{ok:false,closed:true},{closed:true}]){
 test('unconfirmed explicit end preserves ownership: '+(response instanceof Error?response.message:JSON.stringify(response)),async t=>{
  const f=fixture(t),{lease}=await f.begin();
  const marker=readBrowserLeaseMarker(f.profile);assert.ok(marker);
  f.responses.push(response);
  await assert.rejects(f.end(lease),/BROWSER_HELPER_TIMEOUT|BROWSER_SESSION_END_UNCONFIRMED/);
  assert.deepEqual(readBrowserLeaseMarker(f.profile),marker);
  assert.equal(f.ctl.readinessSnapshot(f.ctx).leased,true);
  assert.equal(f.ctl.readinessSnapshot(f.ctx).available,false);
  await assert.rejects(f.begin(),/BROWSER_LEASE_BUSY/);
  for(const [name,args] of [['browser_snapshot',{}],['browser_session_renew',{ttlSeconds:60}],['browser_foreground_end',{}],['browser_navigate',{url:'https://example.invalid/'}]]){
   await assert.rejects(f.ctl.execute(f.ctx,name,{lease,...args}),/BROWSER_SESSION_END_UNCONFIRMED/);
  }
  await assert.rejects(f.end('f'.repeat(48)),/BROWSER_LEASE_REQUIRED_OR_EXPIRED/);
  assert.deepEqual(f.calls,['start','end']);
  assert.deepEqual(await f.end(lease),{ok:true,closed:true});
  assert.equal(readBrowserLeaseMarker(f.profile),null);
  assert.equal(f.ctl.readinessSnapshot(f.ctx).leased,false);
  assert.deepEqual(f.calls,['start','end','end']);
 });
}
test('expiry while explicit end is pending does not authorize a new session or a stale lease',async t=>{
 const f=fixture(t),{lease}=await f.begin();const profile=f.profile;
 let finish;f.responses.push(()=>new Promise(resolve=>{finish=resolve;}),{ok:true,closed:false});
 const pending=f.end(lease);await new Promise(r=>setImmediate(r));f.expire();
 finish({ok:true,closed:false});
 await assert.rejects(pending,/BROWSER_SESSION_END_UNCONFIRMED/);
 assert.ok(readBrowserLeaseMarker(profile));
 assert.equal(f.ctl.readinessSnapshot(f.ctx).leased,false);
 await assert.rejects(f.end(lease),/BROWSER_LEASE_REQUIRED_OR_EXPIRED/);
 // The stale lease rejection may trigger owned cleanup only, never a new start.
 assert.equal(f.calls.filter(x=>x==='start').length,1);
 assert.equal(readBrowserLeaseMarker(profile),null);
 const next=await f.begin();assert.notEqual(next.lease,lease);
 await f.end(next.lease);
});
test('expiry cleanup is serialized and blocks new start until confirmed',async t=>{
 const f=fixture(t),{lease}=await f.begin();const profile=f.profile;
 let finish;f.responses.push(()=>new Promise(resolve=>{finish=resolve;}),{ok:true,closed:false});
 f.expire();await new Promise(r=>setImmediate(r));
 await assert.rejects(f.begin(),/BROWSER_BUSY/);
 finish({ok:true,closed:false});await new Promise(r=>setImmediate(r));
 assert.ok(readBrowserLeaseMarker(profile));
 await assert.rejects(f.begin(),/BROWSER_SESSION_END_UNCONFIRMED/);
 assert.ok(readBrowserLeaseMarker(profile));
 await assert.rejects(f.begin(),/BROWSER_SESSION_END_UNCONFIRMED/);
 assert.equal(readBrowserLeaseMarker(profile),null);
 assert.equal(f.calls.filter(x=>x==='start').length,1);
 const next=await f.begin();assert.notEqual(next.lease,lease);
 await f.end(next.lease);
});

test('confirmed end racing expiry releases exactly once',async t=>{
 const f=fixture(t),{lease}=await f.begin();const profile=f.profile;
 let finish;f.responses.push(()=>new Promise(resolve=>{finish=resolve;}));
 const pending=f.end(lease);await new Promise(r=>setImmediate(r));f.expire();
 finish({ok:true,closed:true});
 assert.deepEqual(await pending,{ok:true,closed:true});
 assert.equal(readBrowserLeaseMarker(profile),null);
 assert.equal(f.ctl.readinessSnapshot(f.ctx).leased,false);
 assert.deepEqual(f.calls,['start','end']);
});

test('composed controller keeps Firefox routing and owned lease until cleanup confirmation',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-composed-end-'));
 const calls=[];let profile,ends=0;
 const client=name=>({close(){},async invoke(req){
  calls.push(name+':'+req.action);
  if(req.action==='start'){profile=req.profileDir;return {ok:true};}
  if(req.action==='status')return {ok:true,available:true};
  if(req.action==='end'){assert.equal(name,'firefox');return {ok:true,closed:++ends===2};}
  throw Error('UNEXPECTED_NATIVE_'+req.action);
 }});
 const router=createBrowserBackendRouter({chromiumClient:client('chromium'),firefoxClient:client('firefox')});
 const ctl=createBrowserController({invoke:router.invoke,closeInvoke:router.close});
 const ctx={config:{instance:{profile:'default'},powerMode:{enabled:true,browserControl:{enabled:true,profileRoot:root,executable:'firefox'}}}};
 t.after(()=>{ctl.close();fs.rmSync(root,{recursive:true,force:true});});
 const {lease}=await ctl.execute(ctx,'browser_session_begin',{mode:'isolated'});
 assert.ok(readBrowserLeaseMarker(profile));
 await assert.rejects(ctl.execute(ctx,'browser_session_end',{lease}),/BROWSER_SESSION_END_UNCONFIRMED/);
 assert.ok(readBrowserLeaseMarker(profile));
 await assert.rejects(ctl.execute(ctx,'browser_session_begin',{mode:'isolated'}),/BROWSER_LEASE_BUSY/);
 ctx.config.powerMode.browserControl.executable='chrome';
 await ctl.execute(ctx,'browser_status',{});
 assert.deepEqual(await ctl.execute(ctx,'browser_session_end',{lease}),{ok:true,closed:true});
 assert.equal(readBrowserLeaseMarker(profile),null);
 assert.deepEqual(calls,['firefox:start','firefox:end','chromium:status','firefox:end']);
});

test('read-only readiness distinguishes expired lease awaiting timer and unconfirmed native cleanup from idle',async t=>{
 const f=fixture(t);await f.begin();
 f.advancePastExpiry();
 const before=f.ctl.readinessSnapshot(f.ctx);
 assert.equal(before.cleanupPending,true);
 assert.equal(before.leased,false);
 assert.equal(classifyOwnedBrowserStatus(before).status,'BROWSER_OUTCOME_RECONCILIATION_REQUIRED');
 assert.deepEqual(f.calls,['start'],'readiness never invokes native cleanup');
 let finish;f.responses.push(()=>new Promise(resolve=>{finish=resolve;}));
 f.expire();await new Promise(r=>setImmediate(r));
 const during=f.ctl.readinessSnapshot(f.ctx);
 assert.equal(during.cleanupPending,true);assert.equal(during.busy,true);
 assert.equal(classifyOwnedBrowserStatus(during).status,'BROWSER_OUTCOME_RECONCILIATION_REQUIRED');
 finish({ok:true,closed:false});await new Promise(r=>setImmediate(r));
 const failed=f.ctl.readinessSnapshot(f.ctx);
 assert.equal(failed.uncertain,true);assert.equal(failed.cleanupPending,true);
 assert.equal(classifyOwnedBrowserStatus(failed).status,'BROWSER_OUTCOME_RECONCILIATION_REQUIRED');
 assert.ok(readBrowserLeaseMarker(f.profile));
 assert.deepEqual(f.calls,['start','end']);
 await assert.rejects(f.begin(),/BROWSER_SESSION_END_UNCONFIRMED/);
 const cleared=f.ctl.readinessSnapshot(f.ctx);
 assert.equal(cleared.cleanupPending,false);assert.equal(cleared.uncertain,false);
 assert.equal(classifyOwnedBrowserStatus(cleared).status,'BROWSER_NO_ACTIVE_OWNER_LEASE');
 assert.equal(readBrowserLeaseMarker(f.profile),null);
 assert.deepEqual(f.calls,['start','end','end']);
});

test('failed lease marker after native start retains ownership fence until explicit cleanup confirmation',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-start-marker-fence-'));
 const calls=[];let failMarker=true,ends=0,profile;
 const ctx={config:{instance:{profile:'default'},powerMode:{enabled:true,browserControl:{enabled:true,profileRoot:root}}}};
 const ctl=createBrowserController({wallNow:()=>failMarker?NaN:1700000000000,
  invoke:async req=>{
   calls.push(req.action);
   if(req.action==='start'){profile=req.profileDir;return {ok:true};}
   if(req.action==='end')return {ok:true,closed:++ends>=2};
   throw Error('UNEXPECTED_'+req.action);
  },closeInvoke:()=>{}});
 t.after(()=>{ctl.close();fs.rmSync(root,{recursive:true,force:true});});
 const begin=()=>ctl.execute(ctx,'browser_session_begin',{mode:'isolated'});
 await assert.rejects(begin(),/BROWSER_LEASE_STATE_FAILED/);
 const first=ctl.readinessSnapshot(ctx);
 assert.equal(first.leased,false);
 assert.equal(first.cleanupPending,true);
 assert.equal(first.uncertain,true);
 assert.equal(classifyOwnedBrowserStatus(first).status,'BROWSER_OUTCOME_RECONCILIATION_REQUIRED');
 failMarker=false;
 await assert.rejects(begin(),/BROWSER_SESSION_END_UNCONFIRMED/);
 assert.equal(calls.filter(x=>x==='start').length,1);
 assert.equal(ctl.readinessSnapshot(ctx).cleanupPending,false);
 const {lease}=await begin();
 assert.ok(readBrowserLeaseMarker(profile));
 await ctl.execute(ctx,'browser_session_end',{lease});
});
test('native start exception or negative acknowledgement cannot produce a lease or switch backend before cleanup',async t=>{
 for(const response of [new Error('BROWSER_HELPER_TIMEOUT'),{ok:false},{headless:true}]){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-start-ack-fence-'));
  const calls=[];let starts=0,ends=0;
  const ctx={config:{powerMode:{enabled:true,browserControl:{enabled:true,profileRoot:root,executable:'firefox'}}}};
  const client=kind=>({close(){},async invoke(req){
   calls.push(kind+':'+req.action);
   if(req.action==='start'){
    if(++starts===1){if(response instanceof Error)throw response;return response;}
    return {ok:true};
   }
   if(req.action==='end')return {ok:true,closed:++ends>=2};
   throw Error('UNEXPECTED_'+req.action);
  }});
  const router=createBrowserBackendRouter({chromiumClient:client('chromium'),firefoxClient:client('firefox')});
  const ctl=createBrowserController({invoke:router.invoke,closeInvoke:router.close});
  t.after(()=>{ctl.close();fs.rmSync(root,{recursive:true,force:true});});
  const begin=()=>ctl.execute(ctx,'browser_session_begin',{mode:'isolated'});
  await assert.rejects(begin(),/BROWSER_HELPER_TIMEOUT|BROWSER_SESSION_START_UNCONFIRMED/);
  assert.equal(ctl.readinessSnapshot(ctx).cleanupPending,true);
  ctx.config.powerMode.browserControl.executable='chrome';
  await assert.rejects(begin(),/BROWSER_SESSION_END_UNCONFIRMED/);
  assert.deepEqual(calls,['firefox:start','firefox:end','firefox:end']);
  const {lease}=await begin();
  assert.equal(calls.at(-1),'chromium:start');
  await ctl.execute(ctx,'browser_session_end',{lease});
 }
});
