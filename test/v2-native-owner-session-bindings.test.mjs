import test from 'node:test';
import assert from 'node:assert/strict';
import { createV2NativeOwnerSessionBindings,safeNativeOwnerBindingLossCode } from '../src/v2-native-owner-session-bindings.mjs';

const OWNER='a'.repeat(64),OTHER='b'.repeat(64),TOKEN_SHA='c'.repeat(64);
const route={
  hostId:'qa-host',profileId:'qa-profile',principalId:'qa-owner',
  conversationId:'qa-chat',operationId:'qa-operation',
  target:{kind:'desktop-seat',id:'qa-seat'}
};
function fixture(overrides={}){
  const state={now:1_800_000_000_000,ownerSidHash:OWNER,seat:'qa-seat',
    allowBind:true,allowRevoke:true,bindRequests:[],revokeRequests:[],...overrides};
  const bindings=createV2NativeOwnerSessionBindings({
    attestPlatformSession:async proof=>proof==='platform-proof'?{
      source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA
    }:null,
    resolveOwnerRoute:async handle=>handle==='qa-chat'?route:null,
    observedNativeSession:async()=>state.seat,
    resolveOwnerSidHash:async()=>state.ownerSidHash,
    authorizeBinding:async request=>{state.bindRequests.push(request);return state.allowBind;},
    authorizeRevocation:async request=>{state.revokeRequests.push(request);return state.allowRevoke;},
    now:()=>state.now,ttlMs:60_000
  });
  return{state,bindings,close:()=>bindings.close()};
}

test('native binding loss diagnostics only emit safe fixed codes',()=>{
 assert.equal(safeNativeOwnerBindingLossCode({code:'NATIVE_OWNER_SESSION_NOT_ACTIVE'}),
  'NATIVE_OWNER_SESSION_NOT_ACTIVE');
 assert.equal(safeNativeOwnerBindingLossCode(new Error('V2_SESSION_OWNER_CHANGED')),
  'V2_SESSION_OWNER_CHANGED');
 assert.equal(safeNativeOwnerBindingLossCode(new Error('credential /private/key')),
  'UNKNOWN_CAUSE');
 assert.equal(safeNativeOwnerBindingLossCode({get code(){throw Error('secret')}}),
  'UNKNOWN_CAUSE');
});

test('native owner binding projects a fresh binding epoch and OS owner SID hash',async()=>{
  const f=fixture();
  try{
    const admitted=await f.bindings.bindTrusted('platform-proof');
    assert.match(admitted.bindingId,/^[a-f0-9]{64}$/);
    assert.equal(admitted.ownerSidHash,OWNER);
    assert.equal(admitted.tokenSha256,TOKEN_SHA);
    assert.equal(f.state.bindRequests[0].ownerSidHash,OWNER);
    assert.equal(f.state.bindRequests[0].tokenSha256,TOKEN_SHA);
    assert.equal(f.state.bindRequests[0].bindingId,admitted.bindingId);
    const context=await f.bindings.resolveNativeOwnerContext('qa-chat');
    assert.deepEqual(context,{
      source:'native-owner-attested',hostId:'qa-host',profileId:'qa-profile',
      principalId:'qa-owner',conversationId:'qa-chat',bindingId:admitted.bindingId,
      ownerSidHash:OWNER,expiresAtMs:admitted.expiresAtMs
    });
    assert.equal((await f.bindings.resolveNativeRoute('qa-chat')).conversationId,'qa-chat');
  }finally{f.close();}
});


test('one verified native snapshot returns context and route while preserving revocation checks',async()=>{
  const f=fixture();
  try{
    const first=await f.bindings.bindTrusted('platform-proof');
    const proof=await f.bindings.resolveNativeOwnerEvidence('qa-chat');
    assert.equal(Object.isFrozen(proof),true);
    assert.deepEqual(proof.ownerContext,{
      source:'native-owner-attested',hostId:'qa-host',profileId:'qa-profile',
      principalId:'qa-owner',conversationId:'qa-chat',
      bindingId:first.bindingId,ownerSidHash:OWNER,
      expiresAtMs:first.expiresAtMs
    });
    assert.equal(proof.nativeRoute.conversationId,'qa-chat');
    assert.equal(proof.nativeRoute.target.id,'qa-seat');
    f.state.seat='different-seat';
    await assert.rejects(f.bindings.resolveNativeOwnerEvidence('qa-chat'),
      {code:'V2_SESSION_TRUST_LOST'});
    assert.equal(f.bindings.size,0);
  }finally{f.close();}
});

test('native owner session binding resolves only the exact verified token digest',async()=>{
  const f=fixture();
  try{
    const admitted=await f.bindings.bindTrusted('platform-proof');
    assert.deepEqual(await f.bindings.resolveAttestedTokenBinding(TOKEN_SHA),{
      source:'native-owner-attested',tokenSha256:TOKEN_SHA,sessionHandle:'qa-chat',
      bindingId:admitted.bindingId,ownerSidHash:OWNER,expiresAtMs:admitted.expiresAtMs
    });
    assert.equal(await f.bindings.resolveAttestedTokenBinding('d'.repeat(64)),null);
    assert.equal(await f.bindings.resolveAttestedTokenBinding('not-a-digest'),null);
  }finally{f.close();}
});

test('concurrent owner approvals cannot bind one bearer digest to two native sessions',async()=>{
  const tokenSha256='e'.repeat(64);
  const now=1_800_000_000_000;
  let approvals=0,release;
  const barrier=new Promise(resolve=>{release=resolve;});
  const bindings=createV2NativeOwnerSessionBindings({
    attestPlatformSession:async sessionHandle=>({
      source:'native-platform-session',sessionHandle,tokenSha256
    }),
    resolveOwnerRoute:async sessionHandle=>({
      ...route,conversationId:sessionHandle,
      target:{kind:'desktop-seat',id:'qa-seat'}
    }),
    observedNativeSession:async()=> 'qa-seat',
    resolveOwnerSidHash:async()=>OWNER,
    authorizeBinding:async()=>{
      approvals++;
      if(approvals===2)release();
      await barrier;
      return true;
    },
    authorizeRevocation:async()=>true,
    now:()=>now,ttlMs:60_000,maxBindings:2
  });
  try{
    const results=await Promise.allSettled([
      bindings.bindTrusted('qa-chat-one'),
      bindings.bindTrusted('qa-chat-two')
    ]);
    assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
    assert.equal(results.filter(x=>x.status==='rejected').length,1);
    const denied=results.find(x=>x.status==='rejected');
    assert.match(denied.reason?.message??'',/V2_SESSION_TOKEN_BINDING_EXISTS/);
    assert.equal(bindings.size,1);
    const resolved=await bindings.resolveAttestedTokenBinding(tokenSha256);
    assert.ok(resolved);
    assert.ok(['qa-chat-one','qa-chat-two'].includes(resolved.sessionHandle));
  }finally{bindings.close();}
});

test('owner identity loss removes the token-to-session binding before Router admission',async()=>{
  const f=fixture();
  try{
    await f.bindings.bindTrusted('platform-proof');
    f.state.ownerSidHash=OTHER;
    assert.equal(await f.bindings.resolveAttestedTokenBinding(TOKEN_SHA),null);
    assert.equal(f.bindings.size,0);
  }finally{f.close();}
});

test('platform token binding rejects malformed, accessor and Proxy attestations',async t=>{
  for(const [name,attest] of [
    ['legacy string',async()=> 'qa-chat'],
    ['wrong digest',async()=>({source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:'bad'})],
    ['extra field',async()=>({source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA,accessToken:'secret'})],
    ['accessor',async()=>{
      const value={source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA};
      Object.defineProperty(value,'tokenSha256',{enumerable:true,get(){throw new Error('must not execute');}});
      return value;
    }],
    ['Proxy',async()=>new Proxy({source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA},{})]
  ]){
    await t.test(name,async()=>{
      const f=fixture();
      const b=createV2NativeOwnerSessionBindings({
        attestPlatformSession:attest,resolveOwnerRoute:async()=>route,
        observedNativeSession:async()=>f.state.seat,
        resolveOwnerSidHash:async()=>f.state.ownerSidHash,
        authorizeBinding:async()=>true,authorizeRevocation:async()=>true,
        now:()=>f.state.now,ttlMs:60_000
      });
      try{
        await assert.rejects(b.bindTrusted('platform-proof'),/V2_SESSION_PLATFORM_ATTESTATION_REQUIRED/);
        assert.equal(b.size,0);
      }finally{b.close();f.close();}
    });
  }
});

test('owner identity change while native consent awaits prevents binding creation',async()=>{
  const f=fixture();
  try{
    f.state.allowBind=true;
    f.state.bindRequests=[];
    const original=f.state.ownerSidHash;
    // Change owner after the first native snapshot but during the approval callback.
    f.state.allowBind='change';
    const {bindings,state}=f;
    bindings.close();
    const changed=createV2NativeOwnerSessionBindings({
      attestPlatformSession:async()=>({source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA}),
      resolveOwnerRoute:async()=>route,
      observedNativeSession:async()=>state.seat,
      resolveOwnerSidHash:async()=>state.ownerSidHash,
      authorizeBinding:async()=>{state.ownerSidHash=OTHER;return true;},
      authorizeRevocation:async()=>true,now:()=>state.now,ttlMs:60_000
    });
    await assert.rejects(changed.bindTrusted('platform-proof'),/V2_SESSION_BINDING_CHANGED_DURING_CONSENT/);
    assert.equal(changed.size,0);
    assert.notEqual(state.ownerSidHash,original);
    changed.close();
  }finally{f.close();}
});

test('transient logind observation denies the call without erasing current approved native epoch',async()=>{
 const f=fixture();
 const state=f.state;
 let unavailable=false,invalidCode='NATIVE_OWNER_LOGIND_UNAVAILABLE';
 f.bindings.close();
 const b=createV2NativeOwnerSessionBindings({
  attestPlatformSession:async()=>({
   source:'native-platform-session',sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA
  }),
  resolveOwnerRoute:async()=>route,
  observedNativeSession:async()=>{
   if(unavailable)throw Object.assign(new Error('temporary native probe issue'),
    {code:invalidCode});
   return state.seat;
  },
  resolveOwnerSidHash:async()=>state.ownerSidHash,
  authorizeBinding:async()=>true,authorizeRevocation:async()=>true,
  now:()=>state.now,ttlMs:60_000
 });
 try{
  const initial=await b.bindTrusted('platform-proof');
  for(const code of ['NATIVE_OWNER_LOGIND_UNAVAILABLE',
     'NATIVE_OWNER_LOGIND_RESPONSE_INCOMPLETE',
     'NATIVE_OWNER_LOGIND_RESPONSE_INVALID']){
    invalidCode=code;unavailable=true;
    await assert.rejects(b.resolveNativeOwnerContext('qa-chat'),
      {code:'V2_SESSION_TRUST_OBSERVATION_UNAVAILABLE'});
    assert.equal(b.size,1,
      'malformed/incomplete logind output cannot prove a native seat switch');
  }
  unavailable=false;
  const recovered=await b.resolveNativeOwnerContext('qa-chat');
  assert.equal(recovered.bindingId,initial.bindingId);
  state.seat='different-local-seat';
  await assert.rejects(b.resolveNativeOwnerContext('qa-chat'),{code:'V2_SESSION_TRUST_LOST'});
  assert.equal(b.size,0,'confirmed native seat switch still revokes');
 }finally{b.close();}
});

test('owner SID rotation after admission revokes native owner context and route',async()=>{
  const f=fixture();
  try{
    await f.bindings.bindTrusted('platform-proof');
    f.state.ownerSidHash=OTHER;
    await assert.rejects(f.bindings.resolveNativeOwnerContext('qa-chat'),/V2_SESSION_TRUST_LOST/);
    assert.equal(f.bindings.size,0);
    await assert.rejects(f.bindings.resolveNativeRoute('qa-chat'),/V2_SESSION_NOT_BOUND/);
  }finally{f.close();}
});

test('revocation requires native authorization and every regrant gets a new binding epoch',async()=>{
  const f=fixture();
  try{
    const first=await f.bindings.bindTrusted('platform-proof');
    f.state.allowRevoke=false;
    await assert.rejects(f.bindings.revokeTrusted({sessionHandle:'qa-chat'}),/V2_SESSION_REVOKE_AUTH_REQUIRED/);
    assert.equal(f.bindings.size,1);
    f.state.allowRevoke=true;
    assert.equal(await f.bindings.revokeTrusted({sessionHandle:'qa-chat'}),true);
    const second=await f.bindings.bindTrusted('platform-proof');
    assert.notEqual(second.bindingId,first.bindingId);
    assert.equal(f.bindings.size,1);
  }finally{f.close();}
});

test('missing or malformed native owner SID identity fails closed',async()=>{
  const f=fixture({ownerSidHash:'not-a-digest'});
  try{
    await assert.rejects(f.bindings.bindTrusted('platform-proof'),/V2_SESSION_OWNER_IDENTITY_REQUIRED/);
    assert.equal(f.bindings.size,0);
  }finally{f.close();}
});

test('native owner binding bootstrap requires an independent OS identity provider',()=>{
  assert.throws(()=>createV2NativeOwnerSessionBindings({
    attestPlatformSession:async()=> 'qa-chat',
    resolveOwnerRoute:async()=>route,observedNativeSession:async()=> 'qa-seat',
    authorizeBinding:async()=>true,authorizeRevocation:async()=>true
  }),/V2_SESSION_OWNER_BOOTSTRAP_REQUIRED/);
});


// Existing owner approval can be recovered after restart ONLY with an
// independently re-attested OS owner+seat, genuine pinned mTLS capability,
// and a fresh backend read of the revocable durable approved-pair record.
test('approved owner pair restores automatically across restart and lease expiry, without new owner prompt',async()=>{
 const state={now:1_800_000_000_000,ownerSidHash:OWNER,seat:'qa-seat',
   approved:true,reads:0,ownerPrompts:0,bindingId:'d'.repeat(64)};
 const persistent=async({route:observed,ownerSidHash,sessionHandle})=>{
   state.reads++;
   if(!state.approved||ownerSidHash!==OWNER||observed.hostId!=='qa-host'
     ||sessionHandle!=='qa-chat')return null;
   return {bindingId:state.bindingId,expiresAtMs:253402300799000};
 };
 const mk=()=>createV2NativeOwnerSessionBindings({
   attestPlatformSession:async proof=>proof==='exact-authenticated-private-pair'
     ?{source:'native-platform-session',sessionHandle:'qa-chat',
       tokenSha256:TOKEN_SHA}:null,
   resolveOwnerRoute:async()=>route,
   observedNativeSession:async()=>state.seat,
   resolveOwnerSidHash:async()=>state.ownerSidHash,
   authorizeBinding:async()=>{state.ownerPrompts++;throw Error('NO_NEW_POPUP');},
   authorizeRevocation:async()=>true,
   resolvePersistentPairGrant:persistent,now:()=>state.now,ttlMs:3000
 });
 let b=mk();
 try{
  await assert.rejects(b.restoreTrusted('forged-pair'),
    {code:'V2_SESSION_PLATFORM_ATTESTATION_REQUIRED'});
  assert.equal(b.size,0);
  const approved=await b.restoreTrusted('exact-authenticated-private-pair');
  assert.equal(approved.restoredApprovedPair,true);
  assert.equal(approved.bindingId,state.bindingId);
  assert.equal(state.ownerPrompts,0);
  assert.equal((await b.resolveNativeOwnerContext('qa-chat')).bindingId,state.bindingId);
  assert.equal(b.size,1);
  // A local revocation is NOT merely clearing the in-memory binding:
  // first revoke the durable owner grant through the real native admin path.
  await assert.rejects(b.revokeTrusted({sessionHandle:'qa-chat'}),
    {code:'V2_SESSION_PERSISTENT_REVOKE_GRANT_REGISTRY_REQUIRED'});
  b.close();b=mk(); // Real process restart loses its in-memory map.
  const second=await b.restoreTrusted('exact-authenticated-private-pair');
  assert.equal(second.bindingId,state.bindingId);
  assert.equal(state.ownerPrompts,0);
  state.now+=120*86400000;
  await assert.rejects(b.resolveNativeOwnerContext('qa-chat'),
    {code:'V2_SESSION_BINDING_EXPIRED'});
  const later=await b.restoreTrusted('exact-authenticated-private-pair');
  assert.equal(later.bindingId,state.bindingId);
  assert.equal((await b.resolveNativeRoute('qa-chat')).conversationId,'qa-chat');
  assert.equal(state.ownerPrompts,0);
  state.approved=false; // immediate revocation of persistent parent.
  await assert.rejects(b.resolveNativeOwnerContext('qa-chat'),
    {code:'V2_SESSION_PERSISTENT_GRANT_REVOKED'});
  assert.equal(b.size,0);
  await assert.rejects(b.restoreTrusted('exact-authenticated-private-pair'),
    {code:'V2_SESSION_PERSISTENT_GRANT_ABSENT'});
  assert.equal(b.size,0);
  assert.ok(state.reads>=8);
 }finally{b.close();}
});
test('owner pair restore refuses changed seat/SID or rotated stored binding during asynchronous registry reads',async()=>{
 for(const kind of ['seat','sid','binding','badRecord']){
  const state={now:1_800_000_000_000,seat:'qa-seat',
    ownerSidHash:OWNER,reads:0,bindingId:'d'.repeat(64)};
  const b=createV2NativeOwnerSessionBindings({
    attestPlatformSession:async()=>({source:'native-platform-session',
      sessionHandle:'qa-chat',tokenSha256:TOKEN_SHA}),
    resolveOwnerRoute:async()=>route,
    observedNativeSession:async()=>state.seat,
    resolveOwnerSidHash:async()=>state.ownerSidHash,
    authorizeBinding:async()=>true,authorizeRevocation:async()=>true,
    resolvePersistentPairGrant:async()=>{
      state.reads++;
      if(kind==='badRecord')return {bindingId:'a'.repeat(64),expiresAtMs:12,
        extra:true};
      if(state.reads===1){
        if(kind==='seat')state.seat='different-seat';
        if(kind==='sid')state.ownerSidHash=OTHER;
        if(kind==='binding')state.bindingId='e'.repeat(64);
        return {bindingId:'d'.repeat(64),expiresAtMs:253402300799000};
      }
      return {bindingId:state.bindingId,expiresAtMs:253402300799000};
    },
    now:()=>state.now,ttlMs:3000
  });
  try{
   await assert.rejects(b.restoreTrusted('proof'));
   assert.equal(b.size,0,'no restored owner binding on any mismatch');
  }finally{b.close();}
 }
});
test('legacy native sessions remain short-lived and cannot be auto-restored without a registry resolver',async()=>{
 const f=fixture();
 try{
  await assert.rejects(f.bindings.restoreTrusted('platform-proof'),
    {code:'V2_SESSION_PERSISTENT_RESOLVER_REQUIRED'});
  assert.equal(f.bindings.size,0);
 }finally{f.close();}
});
