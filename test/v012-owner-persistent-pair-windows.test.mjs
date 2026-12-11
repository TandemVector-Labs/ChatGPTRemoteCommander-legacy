import test from 'node:test';
import assert from 'node:assert/strict';
import {deriveWorkerId} from '../src/worker-identity-authority.mjs';
import {createWindowsPersistedOwnerPairResolver}
  from '../src/owner-persistent-pair-windows.mjs';
const winTest=process.platform==='win32'?test:test.skip;
const stamp=Date.parse('2026-12-06T15:00:00.000Z');
const ids=Object.freeze({
  hostId:'rc012-test-host',profileId:'chatgpt-remote-commander',
  principalId:'owner',sessionHandle:'pair-'+'1'.repeat(32),
  expectedOwnerSidHash:'2'.repeat(64),expectedTunnelIdHash:'3'.repeat(64)
});
const route=Object.freeze({
  hostId:ids.hostId,profileId:ids.profileId,principalId:ids.principalId,
  conversationId:ids.sessionHandle,operationId:'owner-bind',
  target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
});
const request=Object.freeze({
  route,osSessionId:'owner-seat-1',ownerSidHash:ids.expectedOwnerSidHash,
  sessionHandle:ids.sessionHandle,tokenSha256:'4'.repeat(64)
});
const persistent=Object.freeze({
  bindingId:'5'.repeat(64),expiresAtMs:253402300799000
});
const key=Object.freeze({
  source:'native-worker-key-attestor',hostId:ids.hostId,
  profileId:ids.profileId,ownerSidHash:ids.expectedOwnerSidHash,
  deviceProvider:'native-key-store',
  keyId:'6'.repeat(64),deviceIdHash:'7'.repeat(64),
  capabilityPolicyDigest:'8'.repeat(64),
  attestedAtMs:stamp-2000,expiresAtMs:stamp+10000,verified:true
});
const transport=Object.freeze({
  source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
  profileId:ids.profileId,ownerSidHash:ids.expectedOwnerSidHash,
  tunnelIdHash:ids.expectedTunnelIdHash,authenticated:true,
  controlPlanePollOk:true,healthzStatus:200,readyzStatus:200,
  lastPollAtMs:stamp-2000,expiresAtMs:stamp+10000
});
function fixture({
  grant=persistent,owner=ids.expectedOwnerSidHash,
  getTransport=async()=>transport,getKey=async()=>key,
  readGrant=null,now=()=>stamp
}={}){
  const probes=[];
  const grantRegistry={
    readPersistedOwnerPair:async probe=>{
      probes.push(probe);
      return readGrant?await readGrant(probes.length,probe):grant;
    }
  };
  const resolver=createWindowsPersistedOwnerPairResolver({
    ...ids,resolveOwnerSidHash:async()=>owner,
    resolveTransportIdentity:getTransport,resolveVerifiedWorkerKey:getKey,
    grantRegistry,now
  });
  return {resolver,probes};
}
winTest('restores ONLY a pinned existing Windows grant with two live trust reads',async()=>{
  const {resolver,probes}=fixture();
  const result=await resolver(request);
  assert.deepEqual(result,persistent);
  assert.ok(Object.isFrozen(result));
  assert.equal(probes.length,2);
  assert.deepEqual(probes[0],probes[1]);
  assert.equal(probes[0].hostId,ids.hostId);
  assert.equal(probes[0].profileId,ids.profileId);
  assert.equal(probes[0].ownerSidHash,ids.expectedOwnerSidHash);
  assert.equal(probes[0].tunnelIdHash,ids.expectedTunnelIdHash);
  assert.equal(probes[0].deviceProvider,'native-key-store');
  assert.equal(probes[0].workerId,deriveWorkerId({
    hostId:ids.hostId,profileId:ids.profileId,
    ownerSidHash:ids.expectedOwnerSidHash,
    deviceProvider:'native-key-store',deviceIdHash:key.deviceIdHash,
    keyId:key.keyId
  }));
});
winTest('slow DPAPI proof cannot expire a freshly reacquired short Tunnel witness',async()=>{
  let clock=stamp;
  const fx=fixture({
    now:()=>clock,
    getKey:async()=>{
      // Simulate native DPAPI/WTS delay exceeding an earlier Tunnel TTL.
      clock+=200;
      return {...key,attestedAtMs:clock-100,expiresAtMs:clock+10000};
    },
    getTransport:async()=>({
      ...transport,lastPollAtMs:clock-50,expiresAtMs:clock+100
    })
  });
  assert.deepEqual(await fx.resolver(request),persistent);
  assert.equal(fx.probes.length,2);
  assert.equal(clock,stamp+400);
});
winTest('missing or newly revoked durable grant cannot be restored',async()=>{
  assert.equal(await fixture({grant:null}).resolver(request),null);
  const {resolver,probes}=fixture({readGrant:n=>n===1?persistent:null});
  assert.equal(await resolver(request),null);
  assert.equal(probes.length,2);
});
winTest('a racing grant replacement is refused without silently choosing an epoch',async()=>{
  await assert.rejects(fixture({readGrant:n=>
    n===1?persistent:{...persistent,bindingId:'9'.repeat(64)}
  }).resolver(request),/RC012_WINDOWS_PERSISTENT_GRANT_CHANGED/);
});
winTest('rotated Worker key and revoked client Tunnel never inherit consent',async()=>{
  let n=0;
  await assert.rejects(fixture({getKey:async()=>{
    n++;
    return n===1?key:{...key,keyId:'9'.repeat(64)};
  }}).resolver(request),/RC012_WINDOWS_PERSISTENT_TRUST_CHANGED/);
  const denied=fixture({getTransport:async()=>({
    ...transport,tunnelIdHash:'9'.repeat(64)
  })});
  await assert.rejects(denied.resolver(request),
    /RC012_WINDOWS_PERSISTENT_TUNNEL_UNVERIFIED/);
  assert.equal(denied.probes.length,0);
});
winTest('revocation and invalid owner/route fail before registry read',async()=>{
  const changedOwner=fixture({owner:'a'.repeat(64)});
  await assert.rejects(changedOwner.resolver(request),
    /RC012_WINDOWS_PERSISTENT_OWNER_CHANGED/);
  assert.equal(changedOwner.probes.length,0);
  for(const field of [
    {route:{...route,hostId:'another-host'}},
    {route:{...route,operationId:'shell'}},
    {route:{...route,target:{kind:'host-shell',id:'system-status'}}},
    {sessionHandle:'pair-'+'b'.repeat(32)},
    {ownerSidHash:'a'.repeat(64)},
    {tokenSha256:'bad'}
  ]){
    const fx=fixture();
    await assert.rejects(fx.resolver({...request,...field}),
      /RC012_WINDOWS_PERSISTENT_(?:ROUTE|REQUEST)_INVALID/);
    assert.equal(fx.probes.length,0);
  }
});
winTest('stale worker and TLS evidence cannot restore a previous owner grant',async()=>{
  for(const fx of [
    fixture({getKey:async()=>({...key,expiresAtMs:stamp})}),
    fixture({getTransport:async()=>({...transport,controlPlanePollOk:false})}),
    fixture({getTransport:async()=>({...transport,lastPollAtMs:stamp-130000})})
  ]){
    await assert.rejects(fx.resolver(request),
      /RC012_WINDOWS_PERSISTENT_(?:WORKER|TUNNEL)_UNVERIFIED/);
    assert.equal(fx.probes.length,0);
  }
});
winTest('request accessor/proxy cannot smuggle a new authorization scope',async()=>{
  const fx=fixture();
  const value={...request};
  Object.defineProperty(value,'route',{enumerable:true,get:()=>route});
  await assert.rejects(fx.resolver(value),
    /RC012_WINDOWS_PERSISTENT_REQUEST_INVALID/);
  await assert.rejects(fx.resolver(new Proxy(request,{})),
    /RC012_WINDOWS_PERSISTENT_REQUEST_INVALID/);
  assert.equal(fx.probes.length,0);
});
winTest('same-pair app restart rechecks and reuses the already enrolled epoch',async()=>{
  const one=await fixture().resolver(request);
  const two=await fixture().resolver(request);
  assert.deepEqual(one,two);
  assert.equal(one.bindingId,persistent.bindingId);
});

winTest('independent delayed Worker/Tunnel attestations must overlap within both short TTLs',async()=>{
  // Deterministic logical delays: serial 25s+18s exceeds a 15s key
  // witness TTL, while overlapping proofs finish within their own TTLs.
  let elapsed=0;
  const later=(cost,make)=>{
    const started=elapsed;
    return Promise.resolve().then(()=>{
      const issued=started+cost;
      elapsed=Math.max(elapsed,issued);
      return make(stamp+issued);
    });
  };
  const fx=fixture({
    now:()=>stamp+elapsed,
    getKey:()=>later(25000,at=>({
      ...key,attestedAtMs:at,expiresAtMs:at+15000
    })),
    getTransport:()=>later(18000,at=>({
      ...transport,lastPollAtMs:at,expiresAtMs:at+15000
    }))
  });
  assert.deepEqual(await fx.resolver(request),persistent);
  assert.equal(fx.probes.length,2);
  assert.equal(elapsed,50000);
});
