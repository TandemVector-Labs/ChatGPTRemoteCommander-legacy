import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {inspectConnectionStatus}
  from '../tools/universal-install/native-connection-preflight.mjs';

const platform=process.platform==='win32'?'windows':process.platform;
const PROFILE='chatgpt-remote-commander';
const PORT=53202,OLD='a'.repeat(64),NEXT='b'.repeat(64);
function fixture(){
  const calls=[];
  const base={
    schema:'rc-native-connection-preflight-v1',platform,profile:PROFILE,
    sourcePort:47831,protectedPort:PORT,originalChatBindingSha256:OLD,
    targetChatBindingSha256:NEXT,originalProfileConfigUntouched:true,
    activeMainRouteBindingVerified:false,ownerWitnessAuthenticated:true,
    ownerWitnessHealthzStatus:200,ownerWitnessReadyzStatus:200,
    exactSourceAndTargetReadOnlyPlan:true,staticMtlsOnly:true,
    requiredTunnelClientVersion:'0.0.21',currentChatConnectorVerified:false,
    protectedIngressG01Admitted:false,signedReleaseRollbackAdmitted:false,
    ownerConsentGranted:false,workerGrantIssued:false,nativePackageApplied:false,
    mainRouteCutoverApplied:false,noChangesApplied:true,connectionReady:false,
    blockers:['independentPublisherAndRollbackAdmissionRequired',
      'nativeOwnerConsentRequired','authenticatedCurrentChatIngressRequired',
      'mainChatConnectorCutoverRequired']
  };
  const ingress={
    schema:'rc-native-connection-ingress-v1',
    platform,profile:PROFILE,protectedPort:PORT,
    readOnlyPrivateStatusVerified:true,authenticatedOwnerPair:true,
    localPinnedTlsServerVerified:true,
    authenticatedCurrentChatConnectorVerified:false,
    ownerConsentGranted:false,workerGrantIssued:false,
    hostToolExecuted:false,mainRouteChanged:false,
    mainChatCutoverVerified:false,connectionReady:false
  };
  return {
    calls,base,ingress,
    preflightProbe:async request=>{calls.push(['plan',request]);return base;},
    ingressProbe:async request=>{calls.push(['ingress',request]);return ingress;}
  };
}
const params=f=>({
  profile:PROFILE,protectedPort:PORT,platform,
  preflightProbe:f.preflightProbe,ingressProbe:f.ingressProbe
});
test('one exact owner profile/port unifies static-mTLS plan and authenticated MCP evidence',async()=>{
  const f=fixture();
  const result=await inspectConnectionStatus(params(f));
  assert.equal(result.schema,'rc-native-connection-status-v1');
  assert.equal(result.originalChatBindingSha256,OLD);
  assert.equal(result.targetChatBindingSha256,NEXT);
  assert.equal(result.protectedPort,PORT);
  assert.equal(result.pinnedPrivateMcpStatusAuthenticated,true);
  assert.equal(result.ownerNativeTunnelWitnessAuthenticated,true);
  assert.equal(result.ownerPairTlsServerPinned,true);
  assert.equal(result.exactStaticMtlsTargetPlanned,true);
  assert.equal(result.noChangesApplied,true);
  assert.equal(result.connectionReady,false);
  assert.equal(result.authenticatedCurrentChatConnectorVerified,false);
  assert.equal(result.mainChatCutoverVerified,false);
  assert.equal(result.workerGrantIssued,false);
  assert.ok(result.blockers.includes('mainChatConnectorCutoverRequired'));
  assert.ok(!result.blockers.includes('signedWorkerGrantRequired'));
  assert.equal(Object.isFrozen(result),true);
  assert.equal(Object.isFrozen(result.blockers),true);
  assert.deepEqual(f.calls,[
    ['plan',{profile:PROFILE,protectedPort:PORT,platform}],
    ['ingress',{profile:PROFILE,protectedPort:PORT,platform}]
  ]);
  assert.equal(Object.keys(result).some(k=>/privateKey|apiKey|clientCert|yaml|tunnelId/i.test(k)),false);
});
test('candidate configured for wrong port never qualifies even when an ingress listener elsewhere is healthy',async()=>{
  for(const key of ['profile','protectedPort','platform']){
    const f=fixture();
    f.ingress[key]=key==='protectedPort'?52933:
      key==='profile'?'other-profile':platform==='linux'?'windows':'linux';
    await assert.rejects(inspectConnectionStatus(params(f)),
      {code:'CONNECTION_QUALIFICATION_INGRESS_UNTRUSTED'});
    assert.deepEqual(f.calls.map(v=>v[0]),['plan','ingress']);
  }
  const f=fixture();f.base.protectedPort=52934;
  await assert.rejects(inspectConnectionStatus(params(f)),
    {code:'CONNECTION_QUALIFICATION_PREFLIGHT_UNTRUSTED'});
  assert.deepEqual(f.calls.map(v=>v[0]),['plan']);
});
test('owner and worker grant or forged positive chat claim is denied',async()=>{
  for(const field of ['authenticatedCurrentChatConnectorVerified',
    'ownerConsentGranted','workerGrantIssued','hostToolExecuted',
    'mainRouteChanged','mainChatCutoverVerified','connectionReady']){
    const f=fixture();f.ingress[field]=true;
    await assert.rejects(inspectConnectionStatus(params(f)),
      {code:'CONNECTION_QUALIFICATION_INGRESS_UNTRUSTED'},field);
  }
  for(const field of ['currentChatConnectorVerified',
    'protectedIngressG01Admitted','ownerConsentGranted','workerGrantIssued',
    'nativePackageApplied','mainRouteCutoverApplied','connectionReady']){
    const f=fixture();f.base[field]=true;
    await assert.rejects(inspectConnectionStatus(params(f)),
      {code:'CONNECTION_QUALIFICATION_PREFLIGHT_UNTRUSTED'},field);
    assert.deepEqual(f.calls.map(x=>x[0]),['plan']);
  }
});
test('unverified native owner pair, target hash, TLS mode or witness cannot qualify',async()=>{
  for(const [field,value] of [
    ['targetChatBindingSha256',OLD],
    ['targetChatBindingSha256','x'.repeat(64)],
    ['ownerWitnessAuthenticated',false],
    ['ownerWitnessHealthzStatus',404],
    ['ownerWitnessReadyzStatus',503],
    ['staticMtlsOnly',false],
    ['exactSourceAndTargetReadOnlyPlan',false],
    ['originalProfileConfigUntouched',false],
    ['activeMainRouteBindingVerified',true],
    ['noChangesApplied',false]
  ]){
    const f=fixture();f.base[field]=value;
    await assert.rejects(inspectConnectionStatus(params(f)),
      {code:'CONNECTION_QUALIFICATION_PREFLIGHT_UNTRUSTED'},field);
    assert.deepEqual(f.calls.map(x=>x[0]),['plan']);
  }
});
test('invalid inputs rejected before either owner native observation',async()=>{
  for(const [profile,protectedPort,target] of [
    ['../other',PORT,platform],[PROFILE,1023,platform],
    [PROFILE,65536,platform],[PROFILE,PORT,'darwin'],
    ['.',PORT,platform]
  ]){
    const f=fixture();
    await assert.rejects(inspectConnectionStatus({
      ...params(f),profile,protectedPort,platform:target}),
      {code:'CONNECTION_QUALIFICATION_INPUT_INVALID'});
    assert.deepEqual(f.calls,[]);
  }
});
test('qualification CLI rejects all owner effect flags before reading credentials',()=>{
  const cli=path.join(path.dirname(fileURLToPath(import.meta.url)),
    '..','tools','universal-install','native-cli.mjs');
  for(const args of [
    ['--connection-status'],['--connection-status','../other','53202'],
    ['--connection-status',PROFILE,'0'],
    ['--connection-status',PROFILE,'65536'],
    ['--connection-status',PROFILE,'53202','--apply'],
    ['--connection-status',PROFILE,'53202','--gui-approval'],
    ['--connection-status',PROFILE,'53202','--attested-gui-approval']
  ]){
    const r=spawnSync(process.execPath,[cli,...args],{
      encoding:'utf8',timeout:6000,maxBuffer:16384});
    assert.equal(r.status,2,[args,r.stdout,r.stderr].join(' '));
    assert.match((r.stdout||'')+(r.stderr||''),
      /UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID/);
  }
});
