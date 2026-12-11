import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createWindowsOwnerWorkerKeyEvidence,createWindowsOwnerDpapiWorkerReader}
  from '../src/owner-worker-key-evidence-windows.mjs';
const winTest=process.platform==='win32'?test:test.skip;
const stamp=Date.parse('2026-12-06T15:00:00Z');
const sha=x=>createHash('sha256').update(x).digest('hex');
const owner='a'.repeat(64),client='b'.repeat(64);
const input=Object.freeze({
  hostId:'rc012-win-qa',profileId:'chatgpt-remote-commander',
  expectedOwnerSidHash:owner,expectedClientLeafDerSha256:client
});
const native=Object.freeze({
  keyId:'c'.repeat(64),hostId:input.hostId,
  profileId:input.profileId,ownerSidHash:owner,
  clientLeafDerSha256:client,verified:true
});
const tunnel=Object.freeze({
  source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
  profileId:input.profileId,ownerSidHash:owner,
  tunnelIdHash:'d'.repeat(64),authenticated:true,
  controlPlanePollOk:true,healthzStatus:200,readyzStatus:200,
  lastPollAtMs:stamp-2000,expiresAtMs:stamp+10000
});
function fixture({
  getOwner=async()=>owner,
  getNative=async()=>native,getTunnel=async()=>tunnel,
  approvedOperationScopes=null,clock=()=>stamp
}={}){
  const read={owner:0,native:0,tunnel:0};
  const evidence=createWindowsOwnerWorkerKeyEvidence({
    ...input,approvedOperationScopes,now:clock,
    resolveOwnerSidHash:async()=>{read.owner++;return getOwner(read.owner);},
    resolveNativeWorkerKey:async()=>{read.native++;return getNative(read.native);},
    resolveTransportIdentity:async()=>{read.tunnel++;return getTunnel(read.tunnel);}
  });
  return {evidence,read};
}
winTest('existing Windows DPAPI key, pinned owner and tunnel produce exact native Worker proof',async()=>{
  const {evidence,read}=fixture();
  const result=await evidence.resolveVerifiedWorkerKey();
  assert.ok(Object.isFrozen(result));
  assert.equal(result.verified,true);
  assert.equal(result.source,'native-worker-key-attestor');
  assert.equal(result.deviceProvider,'native-key-store');
  assert.equal(result.ownerSidHash,owner);
  assert.deepEqual(read,{owner:2,native:1,tunnel:1});
  assert.equal(result.keyId,native.keyId);
  assert.equal(result.deviceIdHash,sha(JSON.stringify([
    'commander.native-owner-key-store.device.v1',
    input.hostId,input.profileId,owner,client,native.keyId
  ])));
  assert.equal(result.capabilityPolicyDigest,sha(JSON.stringify([
    'commander.v012.read-only-canary.policy.v1',
    input.hostId,input.profileId,'system_status','host-shell','system-status'
  ])));
});
winTest('production operation digest is canonical independent of catalog order',async()=>{
  const a=[
    {tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}},
    {tool:'gui_status',target:{kind:'desktop-seat',id:'current-owner'}}
  ];
  const forward=await fixture({
    approvedOperationScopes:a
  }).evidence.resolveVerifiedWorkerKey();
  const backward=await fixture({
    approvedOperationScopes:a.slice().reverse()
  }).evidence.resolveVerifiedWorkerKey();
  assert.equal(forward.capabilityPolicyDigest,backward.capabilityPolicyDigest);
  assert.notEqual(forward.capabilityPolicyDigest,
    (await fixture().evidence.resolveVerifiedWorkerKey()).capabilityPolicyDigest);
});
winTest('duplicate or malformed owner scope never configures an attestor',()=>{
  const scope={tool:'run_shell',target:{kind:'host-shell',id:'core-direct'}};
  for(const list of [[scope,scope],
    [{...scope,tool:'../run_shell'}],
    [{...scope,target:{kind:'host-shell',id:'../escape'}}]]){
    assert.throws(()=>fixture({approvedOperationScopes:list}),
      /RC012_WINDOWS_WORKER_SCOPES_(?:DUPLICATED|INVALID)/);
  }
  assert.throws(()=>fixture({approvedOperationScopes:new Proxy([scope],{})}),
    /RC012_WINDOWS_WORKER_SCOPES_INVALID/);
});
winTest('native key identity changed or unavailable denies before transport',async()=>{
  for(const getNative of [
    async()=>({...native,keyId:'bad'}),
    async()=>({...native,ownerSidHash:'f'.repeat(64)}),
    async()=>({...native,verified:false}),
    async()=>({...native,clientLeafDerSha256:'f'.repeat(64)})
  ]){
    const fx=fixture({getNative});
    await assert.rejects(fx.evidence.resolveVerifiedWorkerKey(),
      /RC012_WINDOWS_WORKER_NATIVE_KEY_UNVERIFIED/);
    assert.equal(fx.read.tunnel,0);
  }
});
winTest('owner mismatch or switch refuses to issue a fresh Worker identity',async()=>{
  const a=fixture({getOwner:async()=> 'f'.repeat(64)});
  await assert.rejects(a.evidence.resolveVerifiedWorkerKey(),
    /RC012_WINDOWS_WORKER_OWNER_CHANGED/);
  assert.equal(a.read.native,0);
  const b=fixture({getOwner:async n=>n===1?owner:'f'.repeat(64)});
  await assert.rejects(b.evidence.resolveVerifiedWorkerKey(),
    /RC012_WINDOWS_WORKER_OWNER_CHANGED/);
});
winTest('unverified tunnel, expired witness, stale heartbeat and wrong client reject',async()=>{
  const edits=[
    {authenticated:false},{controlPlanePollOk:false},
    {lastPollAtMs:stamp-121000},{expiresAtMs:stamp},
    {ownerSidHash:'f'.repeat(64)},{profileId:'another-profile'}
  ];
  for(const edit of edits){
    const fx=fixture({getTunnel:async()=>({...tunnel,...edit})});
    await assert.rejects(fx.evidence.resolveVerifiedWorkerKey(),
      /RC012_WINDOWS_WORKER_TUNNEL_UNVERIFIED/);
  }
});
winTest('clock rollback rejects native evidence',async()=>{
  let t=0;
  const fx=fixture({clock:()=>++t===1?stamp:stamp-1});
  await assert.rejects(fx.evidence.resolveVerifiedWorkerKey(),
    /RC012_WINDOWS_WORKER_OWNER_CHANGED/);
});
winTest('short 30-second attestation never becomes a permanent bearer grant',async()=>{
  const proof=await fixture().evidence.resolveVerifiedWorkerKey();
  assert.equal(proof.expiresAtMs,stamp+10000);
  assert.ok(proof.expiresAtMs-stamp<=30000);
  assert.equal(Object.keys(proof).includes('privateKey'),false);
  assert.equal(Object.keys(proof).includes('grant'),false);
});
winTest('Windows signer refuses malicious intent before any DPAPI key access',async()=>{
  const reader=createWindowsOwnerDpapiWorkerReader({
    appData:'C:\\Users\\Test\\AppData\\Roaming',
    profileId:input.profileId,hostId:input.hostId,
    expectedOwnerSidHash:owner,expectedClientLeafDerSha256:client,
    resolveOwnerSidHash:async()=>owner
  });
  let evidenceCalled=false;
  const verify=async()=>{evidenceCalled=true;throw Error('NOT_CALLED');};
  for(const malformed of [
    {},new Proxy({},{}),{extra:'value'},
    Object.defineProperty({},'hostId',{enumerable:true,get:()=>input.hostId})
  ]){
    await assert.rejects(reader.signTrustedIntent(malformed,verify),
      /RC012_WINDOWS_SIGNER_INTENT_INVALID/);
    assert.equal(evidenceCalled,false);
  }
});winTest('existing named Windows owner profile is selected only by safe identity',()=>{
  const base={appData:'C:\\Users\\Test\\AppData\\Roaming',
    hostId:input.hostId,expectedOwnerSidHash:owner,
    expectedClientLeafDerSha256:client,
    resolveOwnerSidHash:async()=>owner};
  assert.ok(createWindowsOwnerDpapiWorkerReader({
    ...base,profileId:'Emad'
  }).resolveNativeWorkerKey);
  for(const unsafe of ['../escape','name\\other','name/other',
    '..','.','',':drive','contains space']){
    assert.throws(()=>createWindowsOwnerDpapiWorkerReader({
      ...base,profileId:unsafe
    }),/RC012_WINDOWS_DPAPI_(?:READER_BOOTSTRAP_INVALID|PROFILE_NOT_ENROLLED)/);
  }
});