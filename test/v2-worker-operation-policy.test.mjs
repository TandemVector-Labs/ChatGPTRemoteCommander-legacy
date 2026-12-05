import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';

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
 return {registry,state,close(){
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
