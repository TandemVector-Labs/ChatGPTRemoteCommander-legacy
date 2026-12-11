import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {inspectConnectionPreflight}
  from '../tools/universal-install/native-connection-preflight.mjs';

const H=x=>x.repeat(64),PROFILE='chatgpt-remote-commander';
const checkedPort=53202,sourcePort=47831;
function fixtures(platform='linux'){
  let calls=[],variant='';
  const planned=()=>({
    schema:1,mode:'OFFLINE_PLAN_NO_CUTOVER',
    sourceSha256:H('a'),candidateSha256:H('b'),
    sourcePort,protectedPort:checkedPort,
    originalTunnelControlPlanePreserved:true,
    originalApiKeyReferencePreserved:true,
    ownerNativeConsentRequired:true,rollbackRequired:true,
    activeTunnelChanged:false,oauthDiscoveryMode:'disabled',
    requiredTunnelVersion:'0.0.21',staticMtlsOnly:true,
    profileName:PROFILE,candidateBytes:950,
    originalTlsTarget:false,candidateTlsTarget:true,
    candidateYamlIncluded:false,ownerCredentialsInOutput:false
  });
  const witnessed=()=>({
    schema:'rc012-native-activation-witness-status-v1',
    platform,profile:PROFILE,authenticated:true,
    controlPlanePollOk:true,healthzStatus:200,readyzStatus:200,
    ownerConsentGranted:false,workerGrantIssued:false,
    productionServiceEffectAuthorized:false,
    mainMcpCutover:false,changesApplied:false
  });
  const planProbe=args=>{
    calls.push({type:'plan',args});
    const v=planned();
    if(variant==='plan-secret')v.candidateYaml='private-key-material';
    if(variant==='plan-not-static')v.staticMtlsOnly=false;
    if(variant==='plan-same-target')v.candidateSha256=v.sourceSha256;
    if(variant==='plan-wrong-profile')v.profileName='other-account';
    if(variant==='plan-already-cutover')v.activeTunnelChanged=true;
    return v;
  };
  const witnessProbe=args=>{
    calls.push({type:'witness',args});
    const v=witnessed();
    if(variant==='wrong-profile')v.profile='other-account';
    if(variant==='unauthenticated')v.authenticated=false;
    if(variant==='worker')v.workerGrantIssued=true;
    if(variant==='claimed-cutover')v.mainMcpCutover=true;
    if(variant==='claimed-owner-consent')v.ownerConsentGranted=true;
    if(variant==='wrong-http')v.readyzStatus=404;
    return v;
  };
  return {platform,planProbe,linuxWitnessProbe:witnessProbe,
    windowsWitnessProbe:witnessProbe,calls,
    setVariant:x=>{variant=x;}};
}

for(const platform of ['linux','windows']){
  test(`${platform}: read-only exact owner Tunnel plan + authenticated native Witness`,async()=>{
    const f=fixtures(platform);
    const r=await inspectConnectionPreflight({profile:PROFILE,
      protectedPort:checkedPort,...f});
    assert.equal(r.schema,'rc-native-connection-preflight-v1');
    assert.equal(r.profile,PROFILE);
    assert.equal(r.originalChatBindingSha256,H('a'));
    assert.equal(r.targetChatBindingSha256,H('b'));
    assert.equal(r.ownerWitnessAuthenticated,true);
    assert.equal(r.ownerWitnessHealthzStatus,200);
    assert.equal(r.ownerWitnessReadyzStatus,200);
    assert.equal(r.staticMtlsOnly,true);
    assert.equal(r.requiredTunnelClientVersion,'0.0.21');
    assert.equal(r.originalProfileConfigUntouched,true);
    assert.equal(r.activeMainRouteBindingVerified,false);
    assert.equal(r.noChangesApplied,true);
    assert.equal(r.mainRouteCutoverApplied,false);
    assert.equal(r.nativePackageApplied,false);
    assert.equal(r.currentChatConnectorVerified,false);
    assert.equal(r.protectedIngressG01Admitted,false);
    assert.equal(r.connectionReady,false);
    assert.equal(r.workerGrantIssued,false);
    assert.ok(r.blockers.includes('authenticatedCurrentChatIngressRequired'));
    assert.ok(r.blockers.includes('independentPublisherAndRollbackAdmissionRequired'));
    assert.ok(!r.blockers.includes('signedWorkerGrantRequired'));
    assert.equal(f.calls[0].args.staticMtls,true);
    assert.deepEqual(f.calls[1].args,{profile:PROFILE});
    assert.equal(Object.keys(r).some(x=>/yaml|cert|privateKey|apiKey|tunnelId/i.test(x)),false);
    assert.equal(Object.isFrozen(r),true);
    assert.equal(Object.isFrozen(r.blockers),true);
  });

  test(`${platform}: planner cannot substitute an unsafe/static-disabled or secret-bearing route`,async()=>{
    for(const variant of ['plan-secret','plan-not-static','plan-same-target',
      'plan-wrong-profile','plan-already-cutover']){
      const f=fixtures(platform);f.setVariant(variant);
      await assert.rejects(inspectConnectionPreflight({profile:PROFILE,
        protectedPort:checkedPort,...f}),
        {code:'CONNECTION_PREFLIGHT_PROFILE_UNTRUSTED'});
      assert.equal(f.calls.some(x=>x.type==='witness'),false);
    }
  });

  test(`${platform}: claimant cannot forge owner, chat cutover or Worker evidence`,async()=>{
    for(const variant of ['wrong-profile','unauthenticated','worker',
      'claimed-cutover','claimed-owner-consent','wrong-http']){
      const f=fixtures(platform);f.setVariant(variant);
      await assert.rejects(inspectConnectionPreflight({profile:PROFILE,
        protectedPort:checkedPort,...f}),
        {code:'CONNECTION_PREFLIGHT_WITNESS_UNVERIFIED'});
    }
  });
}
test('reject malformed profile/port/platform before owner file reads or network',async()=>{
  for(const [profile,protectedPort,platform] of [
    ['../other',checkedPort,'linux'],[PROFILE,1023,'linux'],
    [PROFILE,65536,'windows'],[PROFILE,checkedPort,'darwin'],
    ['.',checkedPort,'linux'],[PROFILE,NaN,'windows']
  ]){
    const f=fixtures('linux');
    await assert.rejects(inspectConnectionPreflight({
      profile,protectedPort,platform,planProbe:f.planProbe,
      linuxWitnessProbe:f.linuxWitnessProbe,
      windowsWitnessProbe:f.windowsWitnessProbe
    }),{code:'CONNECTION_PREFLIGHT_INPUT_INVALID'});
    assert.equal(f.calls.length,0);
  }
});
test('new read-only CLI refuses malformed arguments without effect',()=>{
  const root=path.dirname(fileURLToPath(import.meta.url));
  const script=path.join(root,'..','tools','universal-install','native-cli.mjs');
  for(const args of [
    ['--connection-preflight'],['--connection-preflight','../other','53202'],
    ['--connection-preflight','chatgpt-remote-commander','0'],
    ['--connection-preflight','chatgpt-remote-commander','65536'],
    ['--connection-preflight','chatgpt-remote-commander','53202','--gui-approval'],
    ['--connection-preflight','chatgpt-remote-commander','53202','--apply']
  ]){
    const r=spawnSync(process.execPath,[script,...args],{
      encoding:'utf8',timeout:6000,maxBuffer:16384});
    assert.equal(r.status,2,[args,r.stdout,r.stderr].join(' '));
    assert.match((r.stdout||'')+(r.stderr||''),
      /UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID/);
  }
});
