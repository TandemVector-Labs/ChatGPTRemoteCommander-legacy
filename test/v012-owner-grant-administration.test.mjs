import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';
import {createNativeOwnerAdministrationAuthorizer}
  from '../src/native-owner-administration-authorizer.mjs';
import {deriveV101PrivatePairSessionHandle}
  from '../src/private-pair-native-owner-stack.mjs';
import {createV012OwnerGrantAdministration,safeSignedWorkerRenewalFailureCode,safeSignedWorkerRenewalFailureStage}
  from '../src/owner-grant-administration.mjs';

const OWNER='a'.repeat(64),TUNNEL='b'.repeat(64),KEY='c'.repeat(64),
  DEVICE='d'.repeat(64),POLICY='e'.repeat(64);
function fixture({withSigner=false,withPolicy=false,withAutoRenew=false,withAtomic=false}={}){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-admin-fixture-'));
  const identity={hostId:'qa-host',profileId:'qa-profile',principalId:'qa-owner',
    expectedTunnelIdHash:TUNNEL,expectedOwnerSidHash:OWNER};
  const pair=deriveV101PrivatePairSessionHandle({
    profileId:identity.profileId,expectedTunnelIdHash:TUNNEL,
    expectedOwnerSidHash:OWNER
  });
  const start=Date.now();
  const state={now:start,bound:true,consent:true,prompts:[],keyId:KEY,
    targetId:'system-status',ownerSidHash:OWNER,ownerExpiresAtMs:start+90000,
    keyTtlMs:80000,approvalDelayMs:0,onConsent:null,signerCalls:0,registrationCalls:0,
    nativeBindingReads:0,atomicReads:0,atomicRouteChanged:false,
    postKeyOwnerReadAdvanceMs:0,
    lastRegistrationExpiryMs:null};
  if(withAutoRenew)state.ownerExpiresAtMs=start+900000;
  const owner=()=>({
    source:'native-owner-attested',hostId:identity.hostId,
    profileId:identity.profileId,principalId:identity.principalId,
    conversationId:pair,bindingId:'f'.repeat(64),
    ownerSidHash:OWNER,expiresAtMs:state.ownerExpiresAtMs
  });
  const snapshot=()=>({ownerSidHash:OWNER,osSessionId:'linux-logind-4',seatId:'seat0',
    displayId:':0',sessionType:'x11',leaderPid:3519});
  const nativeBindings={
    resolveNativeOwnerContext:async()=>{
      if(!state.bound)throw Error('NOT_BOUND');
      state.nativeBindingReads++;
      if(state.nativeBindingReads===2)state.now+=state.postKeyOwnerReadAdvanceMs;
      return owner();
    },
    resolveNativeRoute:async()=>{
      if(!state.bound)throw Error('NOT_BOUND');
      return {hostId:identity.hostId,profileId:identity.profileId,
        principalId:identity.principalId,conversationId:pair,
        operationId:'owner-bind',target:{kind:'desktop-seat',id:'current-owner'}};
    }
  };
  const administration=createNativeOwnerAdministrationAuthorizer({
    now:()=>state.now,nativeSessionBindings:nativeBindings,
    ownerSessionProvider:{
      getOwnerSessionSnapshot:async()=>snapshot(),
      requestConsent:async r=>{
        state.prompts.push(r);
        state.now+=state.approvalDelayMs;
        state.onConsent?.();
        return state.consent;
      }
    }
  });
  const grants=new V2GrantRegistry({directory:path.join(root,'grants'),
    now:()=>state.now,authorizeAdministration:administration});
  const ownerStack={
    nativeSessionBindings:nativeBindings,
    ...(withAtomic?{
      resolveOwnerContextAndRoute:async()=>{
        if(!state.bound)throw Error('NOT_BOUND');
        state.atomicReads++;
        return Object.freeze({
          ownerContext:Object.freeze({...owner(),tunnelIdHash:TUNNEL}),
          nativeRoute:Object.freeze({
            hostId:identity.hostId,profileId:identity.profileId,
            principalId:identity.principalId,conversationId:pair,
            operationId:'owner-bind',target:Object.freeze({
              kind:'desktop-seat',
              id:state.atomicRouteChanged&&state.atomicReads%2===0
                ?'changed-seat':'current-owner'})
          })
        });
      }
    }:{}),
    resolveOwnerContext:async()=>({...owner(),tunnelIdHash:TUNNEL}),
    readCurrentOwnerSidHash:async()=>state.ownerSidHash,
    grantRegistry:grants
  };
  const trusted=()=>({
    source:'native-worker-key-attestor',hostId:identity.hostId,
    profileId:identity.profileId,ownerSidHash:OWNER,
    keyId:state.keyId,deviceProvider:'native-key-store',
    deviceIdHash:DEVICE,capabilityPolicyDigest:POLICY,
    attestedAtMs:state.now-1000,expiresAtMs:state.now+state.keyTtlMs,
    verified:true
  });
  let evidenceProvider=async()=>{
    if(state.postSignKeyError)throw state.postSignKeyError;
    return trusted();
  };
  const controller=createV012OwnerGrantAdministration({
    ownerStack,identity,now:()=>state.now,
    resolveVerifiedWorkerKey:async()=>evidenceProvider(),
    resolvePinnedCanaryRoute:async({nativeRoute})=>({
      ...nativeRoute,operationId:'system-status-canary',
      target:{kind:'host-shell',id:state.targetId}
    }),
    ...(withSigner?{
      resolveSignedWorkerEnvelope:async({workerContext,grantRevision,expiresAtMs})=>{
        state.signerCalls++;
        if(state.rejectPostSignKeyRead)
          state.postSignKeyError=new Error('private native key evidence /secret/path');
        if(state.signerError)throw state.signerError;
        state.lastRegistrationExpiryMs=expiresAtMs;
        if(expiresAtMs-state.now>120000)
          throw Object.assign(new Error('RC012_WORKER_SIGNING_INTENT_INVALID'),
            {code:'RC012_WORKER_SIGNING_INTENT_INVALID'});
        return {claims:{
          workerId:workerContext.workerId,bindingId:workerContext.bindingId,
          grantRevision,expiresAtMs
        }};
      },
      workerAuthority:{
        registerSignedWorker:async({envelope})=>{
          state.registrationCalls++;
          if(state.registryError)throw state.registryError;
          if(withAutoRenew)state.signedRecord=envelope;
          return envelope;
        }
      }
    }:{}),
    ...(withAutoRenew?{
      signedAutoRenew:true,renewIntervalMs:1000,
      workerRegistry:{
        get:async()=>state.signedRecord??null,
        isRevoked:async()=>false
      }
    }:{}),
    ...(withPolicy?{
      resolveTrustedOperationScopes:async()=>state.ownerPolicyScopes??[
        {tool:'system_status',target:{kind:'host-shell',id:'core-direct'}},
        {tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}}
      ]
    }:{})
  });
  return {root,identity,state,controller,grants,
    setEvidence(fn){evidenceProvider=fn;},
    close(){grants.close();fs.rmSync(root,{recursive:true,force:true});}
  };
}

test('batched native owner route and context recheck the same epoch before and after the operation',async()=>{
  const f=fixture({withAtomic:true});
  try{
    const observed=await f.controller.inspect();
    assert.equal(observed.nativeOwnerBound,true);
    assert.equal(f.state.atomicReads,2,
      'two independent native current() checks, not a cached grant');
    assert.equal(f.state.nativeBindingReads,0,
      'no redundant legacy J01 current() calls inside a trusted atomic snapshot');
    f.state.atomicRouteChanged=true;
    await assert.rejects(f.controller.inspect(),
      {code:'V012_OWNER_GRANT_NATIVE_ROUTE_CHANGED'});
    f.state.atomicRouteChanged=false;
    f.state.bound=false;
    await assert.rejects(f.controller.inspect(),/NOT_BOUND/);
    f.state.bound=true;
    f.state.ownerSidHash='9'.repeat(64);
    await assert.rejects(f.controller.inspect(),
      {code:'V012_OWNER_GRANT_OWNER_CHANGED'});
  }finally{f.close();}
});

test('live J01 and fresh native owner consent are required for exact read-only canary',async()=>{
  const f=fixture();
  try{
    assert.deepEqual(await f.controller.inspect(),{
      nativeOwnerBound:true,workerActive:false,exactBaseEnabled:false,
      exactWorkerToolEnabled:false,readOnlyCanaryAllowed:false
    });
    await assert.rejects(f.controller.approveReadOnlyCanary(),
      {code:'V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED'});
    assert.equal(f.state.prompts.length,0);
    f.state.consent=false;
    await assert.rejects(f.controller.approveWorker(),
      {code:'V2_WORKER_GRANT_ADMIN_AUTH_REQUIRED'});
    assert.equal(f.state.prompts.length,1);
    f.state.consent=true;
    const enrolled=await f.controller.approveWorker();
    assert.equal(enrolled.revision,1);
    assert.equal(f.state.prompts.length,2);
    assert.match(f.state.prompts.at(-1).message,/Action: ACTIVE \/ worker-enrollment-grant/);
    const approved=await f.controller.approveReadOnlyCanary();
    assert.equal(approved.canaryAllowed,true);
    assert.equal(f.state.prompts.length,4,'base and exact worker tool require distinct native approvals');
    const status=await f.controller.inspect();
    assert.equal(status.readOnlyCanaryAllowed,true);
    const again=await f.controller.approveWorker();
    assert.equal(again.alreadyActive,true);
    assert.equal(f.state.prompts.length,4);
    f.state.bound=false;
    await assert.rejects(f.controller.inspect());
    f.state.bound=true;
    f.state.ownerSidHash='9'.repeat(64);
    await assert.rejects(f.controller.inspect(),{code:'V012_OWNER_GRANT_OWNER_CHANGED'});
  }finally{f.close();}
});

test('owner-local canary Worker can be revoked under real native consent; exact Worker cannot regain the same J01 epoch',async()=>{
  const f=fixture({withSigner:true});
  try{
    await assert.rejects(f.controller.revokeCanaryWorker(),
      {code:'V012_OWNER_GRANT_REVOKE_NO_CURRENT_WORKER'});
    assert.equal(f.state.prompts.length,0);
    await f.controller.approveWorker();
    await f.controller.approveReadOnlyCanary();
    await f.controller.approveSignedRegistration();
    assert.equal((await f.controller.inspect()).readOnlyCanaryAllowed,true);
    const before=f.state.prompts.length;
    f.state.consent=false;
    await assert.rejects(f.controller.revokeCanaryWorker(),
      {code:'V2_WORKER_GRANT_ADMIN_AUTH_REQUIRED'});
    assert.equal(f.state.prompts.length,before+1);
    assert.equal((await f.controller.inspect()).workerActive,true,
      'denied native approval must never revoke a grant');
    f.state.consent=true;
    f.state.bound=false;
    await assert.rejects(f.controller.revokeCanaryWorker());
    assert.equal(f.state.prompts.length,before+1,
      'missing native owner binding must reject before any prompt');
    f.state.bound=true;
    const revoked=await f.controller.revokeCanaryWorker();
    assert.deepEqual(revoked,{revoked:true,alreadyInactive:false});
    assert.equal(f.state.prompts.length,before+2);
    const inactive=await f.controller.inspect();
    assert.equal(inactive.workerActive,false);
    assert.equal(inactive.readOnlyCanaryAllowed,false);
    assert.deepEqual(await f.controller.revokeCanaryWorker(),
      {revoked:true,alreadyInactive:true});
    assert.equal(f.state.prompts.length,before+2,
      'repeat owner-local revoke is idempotent; no new native grant');
    await assert.rejects(f.controller.approveWorker(),
      {code:'V2_WORKER_GRANT_EPOCH_REUSE'});
    assert.equal((await f.controller.inspect()).workerActive,false);
    assert.equal((await f.controller.inspect()).readOnlyCanaryAllowed,false);
  }finally{f.close();}
});

test('human native approval can outlive ephemeral signed Tunnel witness but must re-attest same key',async()=>{
  const f=fixture();
  try{
    f.state.keyTtlMs=4000;
    f.state.approvalDelayMs=15000;
    const response=await f.controller.approveWorker();
    assert.equal(response.revision,1);
    assert.equal(f.state.prompts.length,1);
    const status=await f.controller.inspect();
    assert.equal(status.workerActive,true,
      'grant is bounded by the owner J01 epoch, not the 4s witness TTL');
    f.state.approvalDelayMs=10000;
    const canary=await f.controller.approveReadOnlyCanary();
    assert.equal(canary.canaryAllowed,true);
    assert.equal(f.state.prompts.length,3);
  }finally{f.close();}
});

test('J01-scoped canary survives 65 seconds of native consent while owner epoch remains valid',async()=>{
  const f=fixture({withSigner:true});
  try{
    await f.controller.approveWorker();
    await f.controller.approveReadOnlyCanary();
    f.state.now+=65000;
    const active=await f.controller.inspect();
    assert.equal(active.workerActive,true,
      'the owner-approved read-only Worker must not expire while J01 remains valid');
    assert.equal(active.readOnlyCanaryAllowed,true);
    await f.controller.approveSignedRegistration();
    const registered=await f.controller.registerSignedWorker();
    assert.equal(registered.registered,true);
    f.state.now=f.state.ownerExpiresAtMs+1;
    await assert.rejects(f.controller.inspect(),{code:'V012_OWNER_GRANT_NATIVE_J01_REQUIRED'});
  }finally{f.close();}
});

test('read-only native canary cannot outlive its five-minute upper bound',async()=>{
  const f=fixture();
  try{
    f.state.ownerExpiresAtMs=f.state.now+600000;
    await f.controller.approveWorker();
    await f.controller.approveReadOnlyCanary();
    f.state.now+=300001;
    const status=await f.controller.inspect();
    assert.equal(status.nativeOwnerBound,true);
    assert.equal(status.workerActive,false);
    assert.equal(status.readOnlyCanaryAllowed,false);
  }finally{f.close();}
});

test('key rotation during native owner dialog denies positive post-approval acceptance',async()=>{
  const f=fixture();
  try{
    f.state.keyTtlMs=4000;
    f.state.onConsent=()=>{f.state.keyId='7'.repeat(64);};
    await assert.rejects(f.controller.approveWorker(),
      {code:'V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED'});
    assert.equal(f.state.prompts.length,1);
    const after=await f.controller.inspect();
    assert.equal(after.workerActive,false,
      'the changed trusted key never inherits the prior native grant');
  }finally{f.close();}
});

test('signed Worker enrollment stays within 120s signer TTL even with longer native J01 grant',async()=>{
  const f=fixture({withSigner:true});
  try{
    f.state.ownerExpiresAtMs=f.state.now+280000;
    await f.controller.approveWorker();
    await f.controller.approveSignedRegistration();
    const now=f.state.now;
    assert.equal((await f.controller.inspect()).workerActive,true);
    const enrolled=await f.controller.registerSignedWorker();
    assert.equal(enrolled.registered,true);
    assert.equal(f.state.lastRegistrationExpiryMs,now+120000,
      'signed enrollment must satisfy signer/authority TTL contract');
    f.state.now+=125000;
    assert.equal((await f.controller.inspect()).workerActive,true,
      'shorter signing receipt does not shorten owner-granted Worker lifetime');
    assert.equal((await f.controller.inspect()).readOnlyCanaryAllowed,false,
      'registration never grants system_status');
  }finally{f.close();}
});

test('signed Worker registration requires separate native approval and exact current Worker epoch',async()=>{
 const f=fixture({withSigner:true});
 try{
   await assert.rejects(f.controller.registerSignedWorker(),
     {code:'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED'});
   assert.equal(f.state.signerCalls,0);
   await f.controller.approveWorker();
   await assert.rejects(f.controller.registerSignedWorker(),
     {code:'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED'});
   assert.equal(f.state.signerCalls,0);
   await f.controller.approveSignedRegistration();
   assert.equal(f.state.prompts.length,3,
     'one Worker, one base register tool and one exact worker.register approval');
   const enrolled=await f.controller.registerSignedWorker();
   assert.equal(enrolled.registered,true);
   assert.equal(f.state.signerCalls,1);
   assert.equal(f.state.registrationCalls,1);
   assert.equal((await f.controller.inspect()).readOnlyCanaryAllowed,false,
     'registering a Worker is not permission to run system_status');
   f.state.keyId='7'.repeat(64);
   await assert.rejects(f.controller.registerSignedWorker(),
     {code:'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED'});
   assert.equal(f.state.registrationCalls,1);
 }finally{f.close();}
});

test('native J01 key change during actual signing prevents registration side effects',async()=>{
 const f=fixture({withSigner:true});
 try{
   await f.controller.approveWorker();
   await f.controller.approveSignedRegistration();
   f.state.signerCalls=0;f.state.registrationCalls=0;
   f.state.keyId='7'.repeat(64);
   await assert.rejects(f.controller.registerSignedWorker(),
     {code:'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED'});
   assert.equal(f.state.registrationCalls,0);
 }finally{f.close();}
});

test('wrong native device key, route target, missing J01 and stale key evidence never create grants',async()=>{
  for(const mode of ['unbound','wrong-route','stale-evidence','wrong-profile','wrong-owner']){
    const f=fixture();
    try{
      if(mode==='unbound')f.state.bound=false;
      if(mode==='wrong-route')f.state.targetId='other-target';
      if(mode==='stale-evidence')f.setEvidence(async()=>({
        source:'native-worker-key-attestor',hostId:f.identity.hostId,
        profileId:f.identity.profileId,ownerSidHash:OWNER,
        keyId:KEY,deviceProvider:'native-key-store',deviceIdHash:DEVICE,
        capabilityPolicyDigest:POLICY,attestedAtMs:f.state.now-70000,
        expiresAtMs:f.state.now+80000,verified:true
      }));
      if(mode==='wrong-profile')f.setEvidence(async()=>({
        source:'native-worker-key-attestor',hostId:f.identity.hostId,
        profileId:'other-profile',ownerSidHash:OWNER,
        keyId:KEY,deviceProvider:'native-key-store',deviceIdHash:DEVICE,
        capabilityPolicyDigest:POLICY,attestedAtMs:f.state.now-1000,
        expiresAtMs:f.state.now+80000,verified:true
      }));
      if(mode==='wrong-owner')f.state.ownerSidHash='9'.repeat(64);
      await assert.rejects(f.controller.approveWorker());
      assert.equal(f.state.prompts.length,0,mode+' must fail before native consent');
    }finally{f.close();}
  }
});

test('one native consent grants and revokes trusted multi-operation policy without MCP arguments',async()=>{
 const f=fixture({withPolicy:true});
 try{
  await f.controller.approveWorker();
  const before=f.state.prompts.length;
  const r=await f.controller.approveOperationPolicy();
  assert.deepEqual(r,{policyAllowed:true,toolCount:2});
  assert.equal(f.state.prompts.length,before+1);
  assert.match(f.state.prompts.at(-1).message,/Exact allowed operations: 2/);
  // An authorized retry must not require the owner to attend the desktop.
  const readback=await f.controller.approveOperationPolicy();
  assert.deepEqual(readback,{policyAllowed:true,toolCount:2});
  assert.equal(f.state.prompts.length,before+1,'existing signed scope has no new consent');
  const revoked=await f.controller.revokeOperationPolicy();
  assert.deepEqual(revoked,{revoked:true,toolCount:2});
  assert.equal(f.state.prompts.length,before+2);
  // Revocation must invalidate the shortcut. Fresh activation needs a prompt.
  assert.deepEqual(await f.controller.approveOperationPolicy(),
    {policyAllowed:true,toolCount:2});
  assert.equal(f.state.prompts.length,before+3);
 }finally{f.close();}
});
test('read-only canary owner controller refuses production policy activation',async()=>{
 const f=fixture();
 try{
  await assert.rejects(f.controller.approveOperationPolicy(),{
   code:'V012_OWNER_OPERATION_POLICY_NOT_CONFIGURED'
  });
 }finally{f.close();}
});

test('renewal journal classifier redacts arbitrary error text and accepts exact stable code',()=>{
 assert.equal(safeSignedWorkerRenewalFailureCode(
   new Error('RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED')),
  'RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED');
 assert.equal(safeSignedWorkerRenewalFailureCode({grantCode:'V2_GRANT_REQUIRED'}),
  'V2_GRANT_REQUIRED');
 assert.equal(safeSignedWorkerRenewalFailureCode({code:'ECONNRESET'}),
  'UNCLASSIFIED');
 assert.equal(safeSignedWorkerRenewalFailureCode(new Error('private /tmp/file')),
  'UNCLASSIFIED');
 // Regex-shaped user input is not an authoritative, enumerated error code.
 for(const code of ["RC012_OWNER_PRIVATE_ACCESSKEY_123","V2_SESSION_SECRET_OWNER_123","WORKFLOW_PRIVATE_SECRET_123","WORKER_IDENTITY_USER_TOKEN_123","ERR_SQLITE_PRIVATE_PATH_123"]){
   assert.equal(safeSignedWorkerRenewalFailureCode({code}),
     'UNCLASSIFIED');
 }
 assert.equal(safeSignedWorkerRenewalFailureStage('SIGNED_REGISTER',
   {code:'RC012_OWNER_PRIVATE_ACCESSKEY_123'}),
   'UNCLASSIFIED_SIGNED_REGISTER');
 assert.equal(safeSignedWorkerRenewalFailureCode({
   get workerIdentityCode(){throw Error('private-key');}
 }), 'UNCLASSIFIED');
});

test('renewal diagnostic stage classification never emits private error text',()=>{
 for(const stage of ['OWNER_EVIDENCE','PARENT_POLICY','SIGNED_REGISTRY_READ','SIGNED_REGISTER']){
   assert.equal(safeSignedWorkerRenewalFailureStage(stage,new Error('secret /tmp/file')),
     'UNCLASSIFIED_'+stage);
 }
 assert.equal(safeSignedWorkerRenewalFailureStage('attacker private',
   new Error('secret /tmp/file')),'UNCLASSIFIED_OTHER');
 assert.equal(safeSignedWorkerRenewalFailureStage('SIGNED_REGISTER',
   {code:'WORKER_IDENTITY_REGISTRY_WRITE_FAILED'}),
   'WORKER_IDENTITY_REGISTRY_WRITE_FAILED');
});

test('signed renewal pinpoints unknown native signer versus registry failures without exposing private text',async()=>{
 const f=fixture({withSigner:true,withAutoRenew:true});
 try{
  await f.controller.approveWorker();
  await f.controller.approveSignedRegistration();
  const prompts=f.state.prompts.length;
  f.state.signerError=new Error('untrusted secret native signer detail /private');
  await assert.rejects(f.controller.registerSignedWorker(),
    {code:'RC012_RENEW_NATIVE_SIGNER_UNCLASSIFIED'});
  assert.equal(f.state.registrationCalls,0);
  f.state.signerError=null;
  f.state.registryError=new Error('untrusted secret SQLite detail /private');
  await assert.rejects(f.controller.registerSignedWorker(),
    {code:'RC012_RENEW_SIGNED_REGISTRY_WRITE_UNCLASSIFIED'});
  f.state.registryError=Object.assign(new Error('native denial'),{code:'V2_GRANT_REQUIRED'});
  await assert.rejects(f.controller.registerSignedWorker(),{code:'V2_GRANT_REQUIRED'});
  assert.equal(f.state.prompts.length,prompts,'no implicit native approvals or grant issuance');
  f.state.registryError=null;
  assert.equal((await f.controller.registerSignedWorker()).registered,true);
 }finally{f.close();}
});

test('production manual signed-registration refusal reports only the fixed failure phase',async()=>{
 const f=fixture({withSigner:true,withAutoRenew:true});
 const original=process.stderr.write;
 const emitted=[];
 try{
  await f.controller.approveWorker();
  await f.controller.approveSignedRegistration();
  const promptCount=f.state.prompts.length;
  f.state.registryError=Object.assign(new Error('private owner context /sensitive/path'),
    {code:'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED'});
  process.stderr.write=function(chunk){emitted.push(String(chunk));return true;};
  await assert.rejects(f.controller.registerSignedWorker(),
    {code:'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED'});
  assert.deepEqual(emitted,['RC012_OWNER_SIGNED_REGISTER_STAGE SIGNED_REGISTRY_WRITE V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED\n']);
  assert.doesNotMatch(emitted.join(''),/private|sensitive|owner context/i);
  assert.equal(f.state.prompts.length,promptCount,'never prompts or changes grants during refusal');
  for(let i=0;i<9;i++)await assert.rejects(f.controller.registerSignedWorker(),
    {code:'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED'});
  assert.equal(emitted.length,8,'bounded manual registration diagnosis per process');
  assert.equal(f.state.prompts.length,promptCount,'never auto-approves a failed registration');
 }finally{process.stderr.write=original;f.close();}
});

test('post-sign native key evidence failure is stage-specific and never implies a Worker grant',async()=>{
 const f=fixture({withSigner:true,withAutoRenew:true});
 try{
  await f.controller.approveWorker();
  await f.controller.approveSignedRegistration();
  const prompts=f.state.prompts.length;
  f.state.rejectPostSignKeyRead=true;
  await assert.rejects(f.controller.registerSignedWorker(),{
   code:'RC012_EVIDENCE_WORKER_KEY_UNCLASSIFIED'
  });
  assert.equal(f.state.registrationCalls,0,'failed proof cannot reach durable signer registration');
  assert.equal(f.state.prompts.length,prompts);
  f.state.rejectPostSignKeyRead=false;
  f.state.postSignKeyError=null;
  assert.equal((await f.controller.registerSignedWorker()).registered,true);
 }finally{f.close();}
});

test('production signed Worker renewal continues only under an already owner-approved current epoch',async()=>{
 const f=fixture({withSigner:true,withAutoRenew:true});
 try{
  await f.controller.approveWorker();
  await f.controller.approveSignedRegistration();
  const first=await f.controller.registerSignedWorker();
  assert.equal(first.registered,true);
  assert.equal(f.state.signerCalls,1);
  assert.equal((await f.controller.registerSignedWorker()).alreadyCurrent,true);
  assert.equal(f.state.signerCalls,1);
  const prompts=f.state.prompts.length;
  f.state.now=first.expiresAtMs-70000;
  // 70s lead covers signer acquisition and a bounded native attestation delay.
  assert.equal(f.controller.startSignedWorkerAutoRenewal(),true);
  assert.equal(f.controller.startSignedWorkerAutoRenewal(),false);
  await new Promise(resolve=>setTimeout(resolve,1250));
  await f.controller.stopSignedWorkerAutoRenewal();
  assert.equal(f.state.signerCalls,2);
  assert.equal(f.state.registrationCalls,2);
  assert.ok(f.state.signedRecord.claims.expiresAtMs>first.expiresAtMs);
  assert.equal(f.state.prompts.length,prompts,
   'a renewal must never auto-consent or create another owner grant');
 }finally{
  await f.controller.stopSignedWorkerAutoRenewal();
  f.close();
 }
});


// This owner-local API accepts no tool, expiry or elevation request from
// the IPC caller: all scopes come from the trusted production bootstrap.
test('owner-local enable-once grants a trusted multi-tool batch with exactly one native prompt',async()=>{
 const f=fixture({withPolicy:true});
 try{
  assert.equal(f.state.prompts.length,0);
  const first=await f.controller.approvePersistentOwnerPair();
  assert.deepEqual(first,{approved:true,alreadyActive:false,toolCount:2});
  assert.equal(f.state.prompts.length,1);
  assert.match(f.state.prompts[0].message,/persistent paired-client approval/i);
  const again=await f.controller.approvePersistentOwnerPair();
  assert.deepEqual(again,{approved:true,alreadyActive:true,toolCount:2});
  assert.equal(f.state.prompts.length,1);
  assert.equal((await f.controller.inspect()).workerActive,true);
 }finally{f.close();}
});
test('owner-local enable-once never prompts when policy source absent',async()=>{
 const f=fixture();
 try{
  await assert.rejects(f.controller.approvePersistentOwnerPair(),
    {code:'V012_OWNER_PERSISTENT_PAIR_NOT_CONFIGURED'});
  assert.equal(f.state.prompts.length,0);
 }finally{f.close();}
});


// Signed Worker auto-registration is part of the one owner decision:
// no second native dialog for a fixed internally signed renewal route.
test('owner-local enable-once includes fixed signed Worker registration, no second approval',async()=>{
 const f=fixture({withPolicy:true,withSigner:true});
 try{
  const result=await f.controller.approvePersistentOwnerPair();
  assert.deepEqual(result,{approved:true,alreadyActive:false,toolCount:3});
  assert.equal(f.state.prompts.length,1);
  assert.match(f.state.prompts[0].message,/worker.register/);
  const registered=await f.controller.registerSignedWorker();
  assert.equal(registered.registered,true);
  assert.equal(f.state.prompts.length,1);
  assert.equal(f.state.registrationCalls,1);
  const again=await f.controller.approvePersistentOwnerPair();
  assert.deepEqual(again,{approved:true,alreadyActive:true,toolCount:3});
  assert.equal(f.state.prompts.length,1);
 }finally{f.close();}
});

test('persistent policy revoke fences signed worker registration and requires fresh owner consent to re-enable',async()=>{
 const f=fixture({withPolicy:true,withSigner:true});
 try{
  assert.deepEqual(await f.controller.approvePersistentOwnerPair(),
    {approved:true,alreadyActive:false,toolCount:3});
  assert.equal((await f.controller.registerSignedWorker()).registered,true);
  assert.equal(f.state.prompts.length,1);
  assert.deepEqual(await f.controller.revokeOperationPolicy(),
    {revoked:true,toolCount:3});
  assert.equal(f.state.prompts.length,2);
  await assert.rejects(f.controller.registerSignedWorker(),
    {code:'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED'});
  f.state.consent=false;
  await assert.rejects(f.controller.approvePersistentOwnerPair(),
    {code:'V2_OWNER_PAIR_NATIVE_APPROVAL_REQUIRED'});
  assert.equal(f.state.prompts.length,3);
  f.state.consent=true;
  assert.deepEqual(await f.controller.approvePersistentOwnerPair(),
    {approved:true,alreadyActive:false,toolCount:3});
  assert.equal(f.state.prompts.length,4);
  assert.deepEqual(await f.controller.approvePersistentOwnerPair(),
    {approved:true,alreadyActive:true,toolCount:3});
  assert.equal(f.state.prompts.length,4);
  assert.equal((await f.controller.registerSignedWorker()).registered,true);
 }finally{f.close();}
});

test('persistent owner reapproval refuses expanded source scopes without fresh enrollment epoch',async()=>{
 const f=fixture({withPolicy:true});
 try{
  await f.controller.approvePersistentOwnerPair();
  await f.controller.revokeOperationPolicy();
  f.state.ownerPolicyScopes=[
   {tool:'system_status',target:{kind:'host-shell',id:'core-direct'}},
   {tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}},
   {tool:'read_text',target:{kind:'host-shell',id:'core-direct'}}
  ];
  const prompts=f.state.prompts.length;
  await assert.rejects(f.controller.approvePersistentOwnerPair(),
    {code:'V2_OWNER_PAIR_EXISTING_ACTIVE'});
  assert.equal(f.state.prompts.length,prompts,'changed scope must not prompt or reactivate prior epoch');
 }finally{f.close();}
});

test('ordinary short-lived policy revoke does not require missing signed-registration grant',async()=>{
 const f=fixture({withPolicy:true,withSigner:true});
 try{
  await f.controller.approveWorker();
  await f.controller.approveOperationPolicy();
  assert.deepEqual(await f.controller.revokeOperationPolicy(),
    {revoked:true,toolCount:2});
  assert.equal(f.state.prompts.length,3);
  assert.equal(f.state.registrationCalls,0);
 }finally{f.close();}
});

test('owner evidence keeps short-lived native Worker witness fresh after slow pre-key J01 verification',async()=>{
 const f=fixture();
 try{
  f.state.keyTtlMs=10000;
  f.state.postKeyOwnerReadAdvanceMs=16000;
  assert.deepEqual(await f.controller.inspect(),{
   nativeOwnerBound:true,workerActive:false,exactBaseEnabled:false,
   exactWorkerToolEnabled:false,readOnlyCanaryAllowed:false
  });
  assert.equal(f.state.prompts.length,0,'no owner prompt or policy change');
 }finally{f.close();}
});

test('native owner evidence must still deny a genuinely expired Worker witness',async()=>{
 const f=fixture();
 try{
  f.setEvidence(async()=>({
   source:'native-worker-key-attestor',hostId:f.identity.hostId,
   profileId:f.identity.profileId,ownerSidHash:OWNER,
   keyId:KEY,deviceProvider:'native-key-store',
   deviceIdHash:DEVICE,capabilityPolicyDigest:POLICY,
   attestedAtMs:f.state.now-1000,expiresAtMs:f.state.now-1,
   verified:true
  }));
  await assert.rejects(f.controller.inspect(),{code:'V012_OWNER_GRANT_EXACT_CANARY_REQUIRED'});
  assert.equal(f.state.prompts.length,0);
 }finally{f.close();}
});
