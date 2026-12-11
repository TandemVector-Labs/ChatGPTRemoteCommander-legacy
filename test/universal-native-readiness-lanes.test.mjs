import test from 'node:test';
import assert from 'node:assert/strict';
import {
  partitionNativeDeploymentReadiness,
  inspectNativeActivationReadiness
} from '../tools/universal-install/native-activation-readiness.mjs';

const fullyObserved={
  packageIntegrityVerified:true,
  nativeCandidateServiceObserved:true,
  witnessState:'VERIFIED'
};

test('a healthy installed Core is independently observable without J01/Worker',()=>{
  const r=partitionNativeDeploymentReadiness(fullyObserved);
  assert.equal(r.nativeCanary.ready,true);
  assert.deepEqual(r.nativeCanary.blockers,[]);
  assert.equal(r.packageUpgrade.ready,false);
  assert.equal(r.clientConnection.ready,false);
  assert.equal(r.privilegedTools.ready,false);
  assert.ok(r.clientConnection.blockers.includes('authenticatedCurrentChatIngressRequired'));
  assert.ok(r.privilegedTools.blockers.includes('signedWorkerGrantRequired'));
  for(const name of ['packageUpgrade','nativeCanary','clientConnection'])
    assert.ok(!r[name].blockers.includes('signedWorkerGrantRequired'),
      name+' must not depend on J01/Worker');
});

test('one shared package-upgrade lane does not require J01 on either OS',()=>{
  for(const observed of [
    {...fullyObserved},
    {packageIntegrityVerified:false,nativeCandidateServiceObserved:false,
      witnessState:'NOT_YET_QUALIFIED'},
    {packageIntegrityVerified:true,nativeCandidateServiceObserved:false,
      witnessState:'UNVERIFIED'}
  ]){
    const r=partitionNativeDeploymentReadiness(observed);
    assert.deepEqual(r.packageUpgrade.blockers,[
      'independentPublisherAndRollbackAdmissionRequired','nativeOwnerConsentRequired'
    ]);
    assert.ok(!r.clientConnection.blockers.includes('signedWorkerGrantRequired'));
  }
});

test('missing package, service and witness cannot be disguised as ready',()=>{
  const r=partitionNativeDeploymentReadiness({
    packageIntegrityVerified:false,nativeCandidateServiceObserved:false,
    witnessState:'UNVERIFIED'
  });
  assert.equal(r.nativeCanary.ready,false);
  assert.deepEqual(r.nativeCanary.blockers,[
    'qualifiedNativePackageRequired','ownerCandidateServiceRequired',
    'trustedNativeWitnessRequired'
  ]);
  assert.equal(r.clientConnection.ready,false);
});

test('reject malformed or unqualified lane inputs',()=>{
  for(const bad of [{},{...fullyObserved,witnessState:'FAKE_PASS'},
    {...fullyObserved,packageIntegrityVerified:'true'},
    {...fullyObserved,nativeCandidateServiceObserved:1}]){
    assert.throws(()=>partitionNativeDeploymentReadiness(bad),
      {code:'RC012_READINESS_LANES_INPUT_INVALID'});
  }
});

test('lane descriptions are immutable, with a non-privileged exact installed Core',()=>{
  const r=partitionNativeDeploymentReadiness(fullyObserved);
  assert.ok(Object.isFrozen(r));
  for(const v of Object.values(r)){
    assert.ok(Object.isFrozen(v));
    assert.ok(Object.isFrozen(v.blockers));
  }
});

test('real read-only Linux inspector places J01 only in privileged lane',async()=>{
  let witnessCalled=0;
  const r=await inspectNativeActivationReadiness({
    platform:'linux',
    packageFactory:()=>({snapshot:async()=>({
      product:'ChatGPTRemoteCommander',format:'native',
      registeredInstallCount:1,integrityVerified:true,
      version:'0.12.0-dev.102',runtime:{fingerprint:'b'.repeat(64)}
    })}),
    linuxServiceFactory:()=>({read:()=>({
      scope:'OWNER_PINNED_READ_ONLY_CANARY',
      mainPid:12345,legacyPid:54321,tunnelProfile:'default'
    })}),
    witnessProbe:async({profile})=>{
      witnessCalled++;
      assert.equal(profile,'default');
      return {schema:'rc012-native-activation-witness-status-v1',
        platform:'linux',profile:'default',authenticated:true,
        controlPlanePollOk:true,healthzStatus:200,readyzStatus:200};
    }
  });
  assert.equal(witnessCalled,1);
  assert.equal(r.nativeHealthObserved,true);
  assert.equal(r.readiness.nativeCanary.ready,true);
  assert.equal(r.readiness.clientConnection.ready,false);
  assert.equal(r.readiness.privilegedTools.ready,false);
  assert.ok(r.blockers.includes('signedWorkerGrantRequired')); // legacy aggregate
  assert.ok(!r.readiness.packageUpgrade.blockers.includes('signedWorkerGrantRequired'));
  assert.ok(!r.readiness.clientConnection.blockers.includes('signedWorkerGrantRequired'));
  assert.equal(r.mainChatCutoverVerified,false);
  assert.equal(r.changesApplied,false);
});

test('Windows native task registration is not a canary, J01 or route grant',async()=>{
  const r=await inspectNativeActivationReadiness({
    platform:'windows',
    packageFactory:()=>({snapshot:async()=>({
      registeredInstallCount:1,integrityVerified:true,
      version:'0.12.0-dev.101',runtime:{fingerprint:'a'.repeat(64)}
    })}),
    windowsServiceFactory:()=>({read:()=>({
      scope:'REGISTERED_DISABLED_INERT',taskRegistered:true,
      ownerBound:true,schedulerRunning:false,runtimeVerified:false,
      changesApplied:false
    })})
  });
  assert.equal(r.readiness.nativeCanary.ready,false);
  assert.deepEqual(r.readiness.nativeCanary.blockers,[
    'ownerCandidateServiceRequired','trustedNativeWitnessRequired'
  ]);
  assert.ok(!r.readiness.packageUpgrade.blockers.includes('signedWorkerGrantRequired'));
  assert.equal(r.mainChatCutoverVerified,false);
});

const verifiedWindowsCanary=(delta={})=>({
  schema:'rc-native-owner-canary-attestation-v1',
  platform:'windows',scope:'OWNER_PINNED_READ_ONLY_CANARY',
  installedVersion:'0.12.0-dev.109',profile:'chatgpt-remote-commander',
  nativeOwnerProcessVerified:true,legacyCoreProtected:true,
  trustedOwnerTunnelVerified:true,pinnedPrivateIngressVerified:true,
  currentClientConnectionVerified:false,workerGrantIssued:false,
  ownerConsentGranted:false,mainRouteChanged:false,...delta
});
function windowsObservedFixture(proof){
 return inspectNativeActivationReadiness({
  platform:'windows',
  packageFactory:()=>({snapshot:async()=>({
   product:'ChatGPTRemoteCommander',format:'native',registeredInstallCount:1,
   integrityVerified:true,version:'0.12.0-dev.109',
   runtime:{fingerprint:'b'.repeat(64)}})}),
  windowsServiceFactory:()=>({read:()=>({
   scope:'REGISTERED_READ_ONLY_CANARY',taskRegistered:true,
   ownerBound:true,schedulerRunning:true,runtimeVerified:false,
   changesApplied:false
  })}),
  windowsCanaryProbe:async()=>proof
 });
}
test('Windows verified installed owner Canary requires matching real transport evidence',async()=>{
 const r=await windowsObservedFixture(verifiedWindowsCanary());
 assert.equal(r.nativeCandidateServiceObserved,true);
 assert.equal(r.legacyCoreProtected,true);
 assert.equal(r.witnessState,'VERIFIED');
 assert.equal(r.tunnelProfile,'chatgpt-remote-commander');
 assert.equal(r.readiness.nativeCanary.ready,true);
 assert.equal(r.readiness.packageUpgrade.ready,false);
 assert.equal(r.readiness.clientConnection.ready,false);
 assert.equal(r.readiness.privilegedTools.ready,false);
 assert.equal(r.ownerConsentGranted,false);
 assert.equal(r.signedWorkerGrantVerified,false);
 assert.equal(r.mainChatCutoverVerified,false);
});
test('Windows source, identity, privilege and client claims cannot forge readiness',async()=>{
 for(const delta of [
  {installedVersion:'0.12.0-dev.110'},
  {nativeOwnerProcessVerified:false},
  {legacyCoreProtected:false},
  {trustedOwnerTunnelVerified:false},
  {pinnedPrivateIngressVerified:false},
  {currentClientConnectionVerified:true},
  {workerGrantIssued:true},
  {ownerConsentGranted:true},
  {mainRouteChanged:true},
  {profile:''},
  {schema:'untrusted'},
 ]) {
  const r=await windowsObservedFixture(verifiedWindowsCanary(delta));
  assert.equal(r.nativeCandidateServiceObserved,false,JSON.stringify(delta));
  assert.equal(r.readiness.nativeCanary.ready,false);
  assert.equal(r.readiness.clientConnection.ready,false);
  assert.equal(r.readiness.privilegedTools.ready,false);
 }
});
