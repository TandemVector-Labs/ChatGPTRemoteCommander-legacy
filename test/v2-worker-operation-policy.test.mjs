import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';
import {createNativeOwnerAdministrationAuthorizer}
  from '../src/native-owner-administration-authorizer.mjs';

const id=Object.freeze({
 hostId:'host-a',principalId:'owner',profileId:'profile',
 conversationId:'native-pair',bindingId:'a'.repeat(64),
 workerId:'cw_'+'c'.repeat(64),keyId:'1'.repeat(64),
 ownerSidHash:'2'.repeat(64),deviceProvider:'native-key-store',
 deviceIdHash:'3'.repeat(64),tunnelProvider:'openai-secure-mcp-tunnel',
 tunnelIdHash:'4'.repeat(64),capabilityPolicyDigest:'5'.repeat(64)
});
const scopes=Object.freeze([
 {tool:'system_status',target:{kind:'host-shell',id:'core-direct'}},
 {tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}}
]);
const route=(operationId,tool='system_status',target={kind:'host-shell',id:'core-direct'})=>({
 hostId:id.hostId,profileId:id.profileId,principalId:id.principalId,
 conversationId:id.conversationId,operationId,target
});
function fixture(){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-worker-policy-'));
 const state={now:Date.now(),approved:true,events:[]};
 const registry=new V2GrantRegistry({
  directory:path.join(dir,'private'),now:()=>state.now,
  authorizeAdministration:async args=>{
   state.events.push(args);return state.approved;
  }
 });
 return {registry,state,directory:path.join(dir,'private'),cleanup:()=>fs.rmSync(dir,{recursive:true,force:true}),close(){
  registry.close();fs.rmSync(dir,{recursive:true,force:true});
 }};
}
const grant=async f=>f.registry.changeWorkerGrant({
 workerContext:id,status:'ACTIVE',expectedRevision:0,actor:'owner',
 reason:'Explicit owner Worker setup',expiresAtMs:f.state.now+120000
});
const policy=(f,options={})=>f.registry.changeWorkerOperationPolicy({
 workerContext:id,scopes,status:'ENABLED',actor:'owner',
 reason:'Owner allows listed tools/targets',
 expiresAtMs:f.state.now+60000,...options
});
test('atomic owner policy enables multiple unique operations without wildcard tool grants',async()=>{
 const f=fixture();
 try{
  assert.equal(f.registry.isWorkerAllowed(route('one'),id,'system_status'),false);
  await grant(f);
  const changed=await policy(f);
  assert.equal(changed.length,2);
  assert.equal(f.state.events.at(-1).kind,'worker-policy-grant');
  assert.equal(f.state.events.at(-1).scopes.length,2);
  assert.equal(f.registry.isWorkerAllowed(route('read-1'),id,'system_status'),true);
  assert.equal(f.registry.isWorkerAllowed(route('read-2'),id,'system_status'),true);
  assert.equal(f.registry.isWorkerAllowed(route('shell-1'),id,'run_shell'),true);
  assert.equal(f.registry.isWorkerAllowed(route('shell-2'),id,'run_shell'),true);
  assert.equal(f.registry.isWorkerAllowed(route('shell-2'),id,'delete_path'),false);
  assert.equal(f.registry.isWorkerAllowed(route('read-2','system_status',
   {kind:'host-shell',id:'other-host'}),id,'system_status'),false);
  const same=await policy(f);
  assert.ok(same.every(x=>x.unchanged));
 }finally{f.close();}
});
test('explicit per-invocation revoke overrides a broader policy; policy revoke ends all',async()=>{
 const f=fixture();
 try{
  await grant(f);await policy(f);
  const specific=route('dangerous-shell');
  await f.registry.changeWorkerToolGrant({
   route:specific,workerContext:id,tool:'run_shell',status:'ENABLED',
   expectedRevision:0,actor:'owner',reason:'Owner approved one action',
   expiresAtMs:f.state.now+40000
  });
  assert.equal(f.registry.isWorkerAllowed(specific,id,'run_shell'),true);
  await f.registry.changeWorkerToolGrant({
   route:specific,workerContext:id,tool:'run_shell',status:'REVOKED',
   expectedRevision:1,actor:'owner',reason:'Owner revoked exact operation'
  });
  assert.equal(f.registry.isWorkerAllowed(specific,id,'run_shell'),false);
  assert.equal(f.registry.isWorkerAllowed(route('different'),id,'run_shell'),true);
  const revoked=await policy(f,{status:'REVOKED',expiresAtMs:null});
  assert.equal(revoked.length,2);
  assert.equal(f.registry.isWorkerAllowed(route('different'),id,'run_shell'),false);
  assert.equal(f.registry.isWorkerAllowed(route('new-read'),id,'system_status'),false);
 }finally{f.close();}
});
test('owner denial, expired parent, invalid scope or reserved direct writes never create policy',async()=>{
 const f=fixture();
 try{
  await grant(f);
  f.state.approved=false;
  await assert.rejects(policy(f),{code:'V2_WORKER_POLICY_NATIVE_OWNER_REQUIRED'});
  assert.equal(f.registry.isWorkerAllowed(route('x'),id,'run_shell'),false);
  f.state.approved=true;
  await assert.rejects(policy(f,{scopes:[...scopes,scopes[0]]}),
   {code:'V2_WORKER_POLICY_DUPLICATE_SCOPE'});
  await assert.rejects(policy(f,{scopes:[{tool:'*',target:scopes[0].target}]}),
   {code:'V2_WORKER_POLICY_SCOPE_INVALID'});
  await assert.rejects(f.registry.changeWorkerToolGrant({
   route:route('owner-policy-scope-v1'),workerContext:id,tool:'run_shell',
   status:'ENABLED',expectedRevision:0,actor:'owner',
   reason:'Try to bypass broad policy',expiresAtMs:f.state.now+20000
  }),{code:'V2_WORKER_POLICY_REQUIRES_BATCH_OWNER_CONSENT'});
  f.state.now+=120000;
  await assert.rejects(policy(f),{code:'V2_WORKER_POLICY_PARENT_INACTIVE'});
 }finally{f.close();}
});
test('invalid scope properties fail before native consent or database changes',async()=>{
 const f=fixture();
 try{
  await grant(f);
  const before=f.state.events.length;
  const malformed=Object.defineProperty({tool:'run_shell',target:scopes[0].target},
   'constructor',{enumerable:true,value:'injected'});
  await assert.rejects(policy(f,{scopes:[scopes[0],malformed]}),
   {code:'V2_WORKER_POLICY_SCOPE_INVALID'});
  assert.equal(f.state.events.length,before);
  assert.equal(f.registry.isWorkerAllowed(route('q'),id,'system_status'),false);
 }finally{f.close();}
});


// Existing reusable batch grant works without per-command approvals,
// including through a registry restart. It does NOT prove the missing
// full one-click host installation or an indefinite admin/root token.
test('owner batch grant spans operations and registry restart without repeated prompts',async()=>{
 const f=fixture();let reopened=null;
 try{
  await grant(f);await policy(f);
  assert.equal(f.state.events.length,2,'current enrollment and batch policy are two consent callbacks');
  for(let i=0;i<60;i++){
    assert.equal(f.registry.isWorkerAllowed(route('cmd-'+i),id,'run_shell'),true);
    assert.equal(f.registry.isWorkerAllowed(route('read-'+i),id,'system_status'),true);
  }
  assert.equal(f.state.events.length,2);
  f.registry.close();
  reopened=new V2GrantRegistry({
    directory:f.directory,now:()=>f.state.now,
    authorizeAdministration:async request=>{
      f.state.events.push(request);
      return request.kind==='worker-policy-grant' && request.action==='REVOKED';
    }
  });
  assert.equal(reopened.isWorkerAllowed(route('post-restart'),id,'run_shell'),true);
  assert.equal(f.state.events.length,2);
  await reopened.changeWorkerOperationPolicy({
    workerContext:id,scopes,status:'REVOKED',actor:'owner',
    reason:'Owner revoked the paired client',expiresAtMs:null
  });
  assert.equal(reopened.isWorkerAllowed(route('post-revoke'),id,'run_shell'),false);
  assert.equal(f.state.events.length,3);
 }finally{
  if(reopened)reopened.close();else{try{f.registry.close()}catch{}}
  f.cleanup();
 }
});


// This is a true native-authorizer integration (owner/session callback fixture),
// not an MCP flag that can mint grants or a substitute for OS UAC/sudo.
function pairedOwnerFixture(){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-once-'));
 const state={now:Date.now(),approved:true,prompts:[],bindingId:id.bindingId,
   onConsent:null};
 const owner=()=>({
   source:'native-owner-attested',hostId:id.hostId,profileId:id.profileId,
   principalId:id.principalId,conversationId:id.conversationId,
   bindingId:state.bindingId,ownerSidHash:id.ownerSidHash,
   expiresAtMs:state.now+45000
 });
 const seat=()=>({
   ownerSidHash:id.ownerSidHash,osSessionId:'windows-session-1',
   seatId:'console',displayId:'default',sessionType:'win32',leaderPid:550
 });
 const authorization=createNativeOwnerAdministrationAuthorizer({
   now:()=>state.now,
   nativeSessionBindings:{
     resolveNativeOwnerContext:async()=>owner()
   },
   ownerSessionProvider:{
     getOwnerSessionSnapshot:async()=>seat(),
     requestConsent:async request=>{
       state.prompts.push(request);
       state.onConsent?.();
       return state.approved;
     }
   }
 });
 const directory=path.join(dir,'private');
 const registry=new V2GrantRegistry({
   directory,now:()=>state.now,authorizeAdministration:authorization
 });
 return {directory,registry,state,authorization,
   cleanup(){fs.rmSync(dir,{recursive:true,force:true});}};
}
const persistent=async(f,overrides={})=>f.registry.enrollPersistentOwnerPair({
 workerContext:id,scopes,expectedRevision:0,actor:'owner',
 reason:'Owner explicitly enrolled this persistent AI client',...overrides
});
test('ONE real owner consent atomically enables persistent scoped tools across restart, time and revocation',async()=>{
 const f=pairedOwnerFixture();let reopened=null;
 try{
  assert.equal(f.registry.isWorkerAllowed(route('none'),id,'run_shell'),false);
  const grant=await persistent(f);
  assert.equal(grant.status,'ACTIVE');
  assert.equal(grant.persistentUntilRevoked,true);
  assert.equal(grant.toolsApproved,2);
  assert.equal(grant.expiresAtMs,253402300799000);
  assert.equal(f.state.prompts.length,1);
  assert.match(f.state.prompts[0].message,/persistent paired-client approval/i);
  assert.match(f.state.prompts[0].message,/until OWNER REVOCATION/i);
  assert.match(f.state.prompts[0].message,/run_shell/);
  assert.equal(f.registry.workerGrantEvents(id).length,1);
  assert.equal(f.registry.isWorkerAllowed(route('any-1'),id,'run_shell'),true);
  assert.equal(f.registry.isWorkerAllowed(route('any-2'),id,'system_status'),true);
  assert.equal(f.registry.isWorkerAllowed(route('any-3'),id,'delete_path'),false);
  assert.equal(f.state.prompts.length,1,'no extra popup for each tool');
  f.registry.close();
  // The host's own registration and scoped grant survive many 24h windows.
  f.state.now+=120*86400000;
  reopened=new V2GrantRegistry({
    directory:f.directory,now:()=>f.state.now,
    authorizeAdministration:f.authorization
  });
  assert.equal(reopened.isWorkerAllowed(route('later-run'),id,'run_shell'),true);
  assert.equal(reopened.isWorkerAllowed(route('later-read'),id,'system_status'),true);
  assert.equal(f.state.prompts.length,1);
  const before=reopened.readWorkerGrant(id);
  await reopened.changeWorkerGrant({
    workerContext:id,status:'REVOKED',expectedRevision:before.revision,
    actor:'owner',reason:'Owner revoked this persistent device pair'
  });
  assert.equal(f.state.prompts.length,2,'revoke requires explicit owner action');
  assert.equal(reopened.isWorkerAllowed(route('revoked-1'),id,'run_shell'),false);
  assert.equal(reopened.isWorkerAllowed(route('revoked-2'),id,'system_status'),false);
  assert.equal(reopened.workerGrantEvents(id).length,2);
  await assert.rejects(reopened.enrollPersistentOwnerPair({
    workerContext:id,scopes,expectedRevision:2,actor:'owner',
    reason:'Try to reuse already revoked owner binding'
  }),{code:'V2_OWNER_PAIR_BINDING_REUSE'});
  assert.equal(f.state.prompts.length,2);
 }finally{
  if(reopened)reopened.close();else{try{f.registry.close()}catch{}}
  f.cleanup();
 }
});

// A real V2 registry read is tied to the current registered Worker key,
// owner SID and Tunnel/host profile; the client cannot supply an old epoch.
test('persistent owner pair lookup rehydrates only exact live Worker identity and becomes null immediately after revoke',async()=>{
 const f=pairedOwnerFixture();
 try{
  assert.equal(f.registry.readPersistedOwnerPair(
    Object.fromEntries(Object.entries(id).filter(([k])=>k!=='bindingId'))),null);
  await persistent(f);
  const probe=Object.fromEntries(Object.entries(id).filter(([k])=>k!=='bindingId'));
  const current=f.registry.readPersistedOwnerPair(probe);
  assert.deepEqual(current,{bindingId:id.bindingId,
    expiresAtMs:253402300799000});
  for(const key of ['hostId','profileId','principalId','conversationId',
    'workerId','keyId','ownerSidHash','deviceIdHash','tunnelIdHash',
    'capabilityPolicyDigest']){
    const bad={...probe,[key]:
      ['hostId','profileId','principalId','conversationId'].includes(key)
        ?'other-identity' : key==='workerId'
          ? 'cw_'+'f'.repeat(64) : 'f'.repeat(64)};
    assert.equal(f.registry.readPersistedOwnerPair(bad),null,key);
  }
  await f.registry.changeWorkerGrant({
   workerContext:id,status:'REVOKED',expectedRevision:1,
   actor:'owner',reason:'Owner revoked the permanent pair'
  });
  assert.equal(f.registry.readPersistedOwnerPair(probe),null);
 }finally{f.registry.close();f.cleanup();}
});
test('ONE persistent-pair request denies forged scopes, denied prompts and changing native owner seat',async()=>{
 const f=pairedOwnerFixture();
 try{
  await assert.rejects(persistent(f,{
    scopes:[...scopes,{tool:'v2_private_owner_bind',target:scopes[0].target}]
  }),{code:'V2_OWNER_PAIR_RESERVED_SCOPE'});
  assert.equal(f.state.prompts.length,0);
  assert.equal(f.registry.readWorkerGrant(id),null);
  f.state.approved=false;
  await assert.rejects(persistent(f),{code:'V2_OWNER_PAIR_NATIVE_APPROVAL_REQUIRED'});
  assert.equal(f.registry.readWorkerGrant(id),null);
  assert.equal(f.registry.workerGrantEvents(id).length,0);
  f.state.approved=true;
  f.state.onConsent=()=>{f.state.bindingId='b'.repeat(64);};
  await assert.rejects(persistent(f),{code:'V2_OWNER_PAIR_NATIVE_APPROVAL_REQUIRED'});
  assert.equal(f.registry.readWorkerGrant(id),null);
  assert.equal(f.registry.workerGrantEvents(id).length,0);
 }finally{f.close?.();f.registry.close();f.cleanup();}
});

test('revoked persistent scope restores only after new owner consent, never by replay or scope widening',async()=>{
 const f=pairedOwnerFixture();
 try{
  await persistent(f);
  assert.equal(f.registry.isWorkerAllowed(route('first'),id,'run_shell'),true);
  await f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes,status:'REVOKED',actor:'owner',
    reason:'Owner revoked the paired operation policy',expiresAtMs:null
  });
  assert.equal(f.registry.isWorkerAllowed(route('after-revoke'),id,'run_shell'),false);
  assert.equal(f.state.prompts.length,2);
  const restore=()=>f.registry.restoreRevokedPersistentOwnerPair({
    workerContext:id,scopes,expectedRevision:1,actor:'owner',
    reason:'Owner explicitly restored the exact revoked paired-tool policy'
  });
  const denied={
    code:'V2_OWNER_PAIR_NATIVE_APPROVAL_REQUIRED'
  };
  f.state.approved=false;
  await assert.rejects(restore(),denied);
  assert.equal(f.registry.isWorkerAllowed(route('denied'),id,'run_shell'),false);
  assert.equal(f.state.prompts.length,3);
  const before=f.state.prompts.length;
  f.state.approved=true;
  await assert.rejects(f.registry.restoreRevokedPersistentOwnerPair({
    workerContext:id,scopes:[...scopes,{
      tool:'read_text',target:{kind:'host-shell',id:'core-direct'}
    }],expectedRevision:1,actor:'owner',
    reason:'Changed policy must not be silently restored'
  }),{code:'V2_OWNER_PAIR_RESTORE_SCOPE_CHANGED'});
  assert.equal(f.state.prompts.length,before,'scope mismatch must fail before consent');
  const success=await restore();
  assert.equal(success.status,'ACTIVE');
  assert.equal(success.toolsApproved,2);
  assert.equal(f.state.prompts.length,4);
  assert.equal(f.registry.readWorkerGrant(id).revision,1,
    'restoring a policy never reissues or changes its parent grant');
  assert.equal(f.registry.isWorkerAllowed(route('after-restore'),id,'run_shell'),true);
  await assert.rejects(restore(),{code:'V2_OWNER_PAIR_RESTORE_SCOPE_CHANGED'});
  assert.equal(f.state.prompts.length,4,
    'replaying the same restore must not create another owner approval');
  const parent=f.registry.readWorkerGrant(id);
  await f.registry.changeWorkerGrant({
    workerContext:id,status:'REVOKED',expectedRevision:parent.revision,
    actor:'owner',reason:'Owner revoked the entire Worker identity'
  });
  await assert.rejects(restore(),{code:'V2_OWNER_PAIR_RESTORE_EPOCH_CHANGED'});
  assert.equal(f.registry.isWorkerAllowed(route('after-parent-revoke'),id,'run_shell'),false);
 }finally{f.registry.close();f.cleanup();}
});


test('full owner revoke tolerates a previously revoked row and disables signed renewal',async()=>{
 const f=pairedOwnerFixture();
 const fixed={tool:'worker.register',target:{kind:'host-shell',id:'system-status'}};
 const granted=[...scopes,fixed];
 try{
  await persistent(f,{scopes:granted});
  assert.equal(f.registry.isWorkerAllowed(route('r1','worker.register',fixed.target),id,'worker.register'),true);
  const revoke=(list)=>f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes:list,status:'REVOKED',actor:'owner',
    reason:'Owner revoked the entire persisted tool scope',expiresAtMs:null
  });
  await revoke([scopes[0]]);
  const prior=f.registry.workerToolGrantEvents(route('owner-policy-scope-v1'),id,'system_status').length;
  const changed=await revoke(granted);
  const skipped=changed.find(x=>x.tool==='system_status');
  assert.equal(skipped?.unchanged,true);
  assert.equal(f.registry.workerToolGrantEvents(route('owner-policy-scope-v1'),id,'system_status').length,prior);
  for(const entry of granted){
   assert.equal(f.registry.isWorkerAllowed(route('denied',entry.tool,entry.target),id,entry.tool),false,entry.tool);
  }
  const auditBefore=granted.map(x=>f.registry.workerToolGrantEvents(
    route('owner-policy-scope-v1',x.tool,x.target),id,x.tool).length);
  const repeated=await revoke(granted);
  assert.equal(repeated.every(x=>x.unchanged===true),true);
  assert.deepEqual(granted.map(x=>f.registry.workerToolGrantEvents(
    route('owner-policy-scope-v1',x.tool,x.target),id,x.tool).length),auditBefore);
 }finally{f.registry.close();f.cleanup();}
});

test('owner full revoke skips only absent trusted catalog scopes, never preserves active renewal',async()=>{
 const f=pairedOwnerFixture();
 const fixed={tool:'worker.register',target:{kind:'host-shell',id:'system-status'}};
 const granted=[...scopes,fixed];
 const added={tool:'read_text',target:{kind:'host-shell',id:'core-direct'}};
 try{
  await persistent(f,{scopes:granted});
  const changed=await f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes:[...granted,added],status:'REVOKED',actor:'owner',
    reason:'Owner revoked all current and historical trusted tools',expiresAtMs:null
  });
  const skipped=changed.find(x=>x.tool==='read_text');
  assert.equal(skipped?.unchanged,true);
  assert.equal(skipped?.absent,true);
  assert.equal(skipped?.revision,0);
  assert.equal(f.registry.readWorkerToolGrant(route('owner-policy-scope-v1'),id,'read_text'),null);
  for(const entry of [...granted,added]){
   assert.equal(f.registry.isWorkerAllowed(route('after-revoke',entry.tool,entry.target),id,entry.tool),false,entry.tool);
  }
  await assert.rejects(f.registry.restoreRevokedPersistentOwnerPair({
    workerContext:id,scopes:[...granted,added],expectedRevision:1,actor:'owner',
    reason:'Expanded scopes must not inherit previous owner consent'
  }),{code:'V2_OWNER_PAIR_RESTORE_SCOPE_CHANGED'});
 }finally{f.registry.close();f.cleanup();}
});

test('revocation still refuses a row with an untrusted owner-binding identity',async()=>{
 const f=pairedOwnerFixture();
 try{
  await persistent(f);
  f.registry.db.prepare('UPDATE v2_worker_tool_grants SET binding_id=? WHERE tool=?')
    .run('b'.repeat(64),'system_status');
  await assert.rejects(f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes,status:'REVOKED',actor:'owner',
    reason:'Cannot skip mismatched identity while revoking',expiresAtMs:null
  }),{code:'V2_WORKER_POLICY_ACTIVE_EPOCH_CONFLICT'});
  assert.equal(f.registry.isWorkerAllowed(route('prior-valid'),id,'run_shell'),true);
  // A pre-revoked row from a different owner epoch must NOT be treated
  // as an idempotent no-op during a later full revocation.
  f.registry.db.prepare('UPDATE v2_worker_tool_grants SET binding_id=? WHERE tool=?')
    .run(id.bindingId,'system_status');
  await f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes:[scopes[0]],status:'REVOKED',actor:'owner',
    reason:'Revoke the first policy row',expiresAtMs:null
  });
  f.registry.db.prepare('UPDATE v2_worker_tool_grants SET binding_id=? WHERE tool=?')
    .run('b'.repeat(64),'system_status');
  await assert.rejects(f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes,status:'REVOKED',actor:'owner',
    reason:'Reject a revoked row from a different owner epoch',expiresAtMs:null
  }),{code:'V2_WORKER_POLICY_NOT_ACTIVE'});
  assert.equal(f.registry.isWorkerAllowed(route('still-valid'),id,'run_shell'),true);
 }finally{f.registry.close();f.cleanup();}
});

test('generic owner-policy ENABLED cannot mint internal signed Worker registration',async()=>{
 const f=pairedOwnerFixture();
 try{
  await persistent(f);
  const prompts=f.state.prompts.length;
  await assert.rejects(f.registry.changeWorkerOperationPolicy({
    workerContext:id,scopes:[{
      tool:'worker.register',target:{kind:'host-shell',id:'system-status'}
    }],status:'ENABLED',actor:'owner',
    reason:'Attempt to bypass persistent enrollment-only worker registration',
    expiresAtMs:f.state.now+30000
  }),{code:'V2_WORKER_POLICY_NATIVE_OWNER_REQUIRED'});
  assert.equal(f.state.prompts.length,prompts,'invalid request never reaches native owner prompt');
  assert.equal(f.registry.isWorkerAllowed(route('blocked','worker.register',
   {kind:'host-shell',id:'system-status'}),id,'worker.register'),false);
 }finally{f.registry.close();f.cleanup();}
});
test('128 installed native operations plus the single fixed signed-registration capability form one persistent consent, never 129 arbitrary scopes',async()=>{
  const normal=Array.from({length:128},(_,i)=>Object.freeze({
    tool:'owner_tool_'+String(i).padStart(3,'0'),
    target:Object.freeze({kind:'host-shell',id:'core-direct'})
  }));
  const register=Object.freeze({
    tool:'worker.register',
    target:Object.freeze({kind:'host-shell',id:'system-status'})
  });
  const f=pairedOwnerFixture();
  try{
    const approved=await persistent(f,{scopes:[...normal,register]});
    assert.equal(approved.status,'ACTIVE');
    assert.equal(approved.toolsApproved,129);
    assert.equal(f.state.prompts.length,1);
    assert.match(f.state.prompts[0].message,/worker\.register/);
    assert.equal(f.registry.isWorkerAllowed(route('audit',normal[0].tool),id,normal[0].tool),true);
    assert.equal(f.registry.isWorkerAllowed(route('audit','worker.register',
      {kind:'host-shell',id:'system-status'}),id,'worker.register'),true);
    assert.equal(f.registry.isWorkerAllowed(route('audit','unlisted'),id,'unlisted'),false);
  }finally{f.registry.close();f.cleanup();}
  const withoutInternal=pairedOwnerFixture();
  try{
    await assert.rejects(persistent(withoutInternal,{scopes:[
      ...normal,{tool:'extra_native_tool',target:{kind:'host-shell',id:'core-direct'}}
    ]}),/V2_WORKER_POLICY_SCOPE_INVALID/);
    assert.equal(withoutInternal.state.prompts.length,0);
  }finally{withoutInternal.registry.close();withoutInternal.cleanup();}
  const ordinary=fixture();
  try{
    await assert.rejects(ordinary.registry.changeWorkerOperationPolicy({
      workerContext:id,scopes:[...normal,register],status:'ENABLED',
      actor:'owner',reason:'Still must reject ordinary policy expansion',
      expiresAtMs:ordinary.state.now+60000
    }),/V2_WORKER_POLICY_SCOPE_INVALID/);
    assert.equal(ordinary.state.events.length,0);
  }finally{ordinary.close();}
});
