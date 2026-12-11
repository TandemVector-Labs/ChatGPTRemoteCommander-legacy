import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {executeNativeTransaction} from '../tools/universal-install/native-transaction.mjs';
import {createNativeFileJournal} from '../tools/universal-install/native-journal.mjs';
import {nativeApprovalDescription,windowsGuiApprovalScript}
  from '../tools/universal-install/native-cli.mjs';

const HASH=x=>x.repeat(64),HEAD='a'.repeat(40);
function fixture(platform='linux'){
  const input={product:'ChatGPTRemoteCommander',platform,architecture:'x64',
    expectedCommit:HEAD,
    previous:{path:'/qa/old.pkg',sha256:HASH('b'),version:'0.12.0-dev.99'},
    candidate:{path:'/qa/new.pkg',sha256:HASH('c'),version:'0.12.0-dev.102'}};
  const calls=[],events=[];
  let installed=input.previous.version,route='LEGACY',routeHash=HASH('d'),
    targetHash=HASH('f'),mode='normal',approvals=0;
  const baseline=()=>({
    schema:'rc-native-connection-baseline-v1',
    platform,previousBindingSha256:routeHash,
    candidateBindingSha256:targetHash,nativeOwnerBound:true,
    legacyRouteHealthy:true,sameAccountPinned:true,activeRouteKind:'LEGACY',
    otherAccountRoutesPreserved:true,workerGrantIssued:false
  });
  const evidence=(restored=false)=>({
    schema:'rc-native-connection-proof-v1',
    platform,sourceCommit:input.expectedCommit,
    nativePackageSha256:input.candidate.sha256,
    packageVersion:input.candidate.version,
    previousBindingSha256:HASH('d'),
    activeBindingSha256:restored||mode==='forged-unchanged-binding'
      ?HASH('d'):mode==='forged-unplanned-binding'?HASH('9'):targetHash,
    activeRouteKind:restored?'LEGACY':'NATIVE_CONNECTION',
    nativeOwnerBound:true,
    currentChatConnectorVerified:restored||mode!=='missing-chat',
    protectedIngressAuthenticated:!restored &&mode!=='missing-ingress',
    rollbackRouteRetained:!restored,
    otherAccountRoutesPreserved:mode!=='other-account-mutated',
    workerGrantIssued:mode==='unauthorized-worker'
  });
  const adapter={
    inspect:async p=>({...p,product:input.product,platform,
      architecture:'x64',format:'native'}),
    snapshot:async()=>({product:input.product,format:'native',
      registeredInstallCount:1,version:installed,integrityVerified:true,
      runtime:{fingerprint:HASH('e'),liveCoreCutover:false,
        ownerGrantIssued:false,existingTunnelModified:false}}),
    install:async()=>{calls.push('install');installed=input.candidate.version;
      if(mode==='native-install-failure')throw Error('native fail');},
    verify:async()=>{calls.push('nativeVerify');
      if(mode==='route-drift-during-native')routeHash=HASH('b');
      if(mode==='target-drift-during-native')targetHash=HASH('c');
      return adapter.snapshot();},
    restore:async()=>{calls.push('packageRollback');installed=input.previous.version;}
  };
  const connectionMigration={
    inspect:async()=>{calls.push('inspectRoute');return baseline();},
    activate:async()=>{calls.push('activateRoute');route='CANDIDATE';},
    verify:async()=>{calls.push('verifyRoute');return evidence();},
    restore:async()=>{calls.push('restoreRoute');
      if(mode==='route-rollback-failure')throw Error('uncertain rollback');
      route='LEGACY';},
    verifyRestored:async()=>{calls.push('verifyRestored');return evidence(true);}
  };
  const journal={claim:async()=>events.push('claim'),
    write:async stage=>events.push(stage),close:async()=>events.push('close')};
  const approve=async plan=>{calls.push('ownerApprove');approvals++;return {
    kind:'native-owner-install-approval',transactionId:plan.transactionId,
    approved:true};};
  return {input,adapter,connectionMigration,journal,approve,events,calls,
    setMode:x=>{mode=x;},changeRouteHash:x=>{routeHash=x;},
    changeTargetHash:x=>{targetHash=x;},
    installed:()=>installed,setInstalled:x=>{installed=x;},
    route:()=>route,approvals:()=>approvals};
}

for(const platform of ['windows','linux']){
  test(`${platform}: ONE package+client connection transaction, one consent, J01 remains off`,async()=>{
    const f=fixture(platform);
    const plan=await executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter,connectionMigration:f.connectionMigration});
    assert.equal(plan.status,'READY_TO_APPLY');
    assert.equal(plan.plan.connectionMigrationRequested,true);
    assert.equal(plan.plan.cutoverRequiresSeparateAuthorization,false);
    assert.equal(plan.packageOnly,false);
    const packageOnly=await executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter});
    assert.notEqual(packageOnly.transactionId,plan.transactionId);
    f.calls.length=0;
    const r=await executeNativeTransaction({action:'apply',...f});
    assert.equal(r.status,'NATIVE_PACKAGE_CONNECTION_MIGRATION_VERIFIED');
    assert.equal(r.packageOnly,false);
    assert.equal(r.connectionMigrationVerified,true);
    assert.equal(r.workerGrantIssued,false);
    assert.equal(r.productionCutover,false,
      'client connection must not be relabeled as privileged production acceptance');
    assert.equal(f.route(),'CANDIDATE');
    assert.equal(f.installed(),f.input.candidate.version);
    assert.equal(f.approvals(),1);
    assert.deepEqual(f.calls,[
      'inspectRoute','ownerApprove','inspectRoute',
      'install','nativeVerify','inspectRoute',
      'activateRoute','verifyRoute']);
    assert.deepEqual(f.events,[
      'claim','INTENT_COMMITTED','NATIVE_EFFECT_STARTED',
      'ROUTE_EFFECT_STARTED','ROUTE_VERIFIED','VERIFIED','close']);
  });

  test(`${platform}: current-chat or ingress failure restores route THEN package`,async()=>{
    for(const mode of ['missing-chat','missing-ingress',
      'forged-unchanged-binding','forged-unplanned-binding']){
      const f=fixture(platform);f.setMode(mode);
      await assert.rejects(executeNativeTransaction({action:'apply',...f}),
        {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
      assert.equal(f.route(),'LEGACY');
      assert.equal(f.installed(),f.input.previous.version);
      assert.equal(f.approvals(),1);
      assert.ok(f.calls.indexOf('restoreRoute')<
        f.calls.indexOf('packageRollback'));
      assert.deepEqual(f.events.slice(-5),[
        'ROUTE_ROLLBACK_STARTED','ROUTE_ROLLBACK_VERIFIED',
        'ROLLBACK_STARTED','ROLLBACK_VERIFIED','close'
      ]);
    }
  });

  test(`${platform}: already-installed route-only is denied without native payload provenance`,async()=>{
    const f=fixture(platform);f.setInstalled(f.input.candidate.version);
    const injected={...f.adapter,verifyInstalledCandidate:async()=>({
      signed:true,sha256:f.input.candidate.sha256,sourceCommit:f.input.expectedCommit
    })};
    for(const action of ['plan','apply']){
      await assert.rejects(executeNativeTransaction({action,...f,adapter:injected}),
        {code:'NATIVE_CONNECTION_INSTALLED_PAYLOAD_IDENTITY_UNVERIFIED'});
    }
    assert.equal(f.route(),'LEGACY');
    assert.equal(f.installed(),f.input.candidate.version);
    assert.equal(f.approvals(),0);
    assert.equal(f.events.includes('claim'),false);
    assert.equal(f.calls.includes('install'),false);
    assert.equal(f.calls.includes('activateRoute'),false);
  });

  test(`${platform}: package metadata cannot self-assert an installed source identity`,async()=>{
    const f=fixture(platform);f.setInstalled(f.input.candidate.version);
    const originalSnapshot=f.adapter.snapshot;
    f.adapter.snapshot=async()=>({...await originalSnapshot(),
      installedArtifactSha256:f.input.candidate.sha256,
      claimedTrustedPublisher:true,claimedCurrentSourceCommit:f.input.expectedCommit
    });
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'NATIVE_CONNECTION_INSTALLED_PAYLOAD_IDENTITY_UNVERIFIED'});
    assert.equal(f.approvals(),0);
    assert.equal(f.route(),'LEGACY');
    assert.equal(f.installed(),f.input.candidate.version);
    assert.equal(f.calls.includes('packageRollback'),false);
    assert.equal(f.calls.includes('activateRoute'),false);
    assert.equal(f.events.includes('claim'),false);
  });

  test(`${platform}: unauthorized Worker and other-account effects remain unresolved`,async()=>{
    for(const mode of ['other-account-mutated','unauthorized-worker']){
      const f=fixture(platform);f.setMode(mode);
      await assert.rejects(executeNativeTransaction({action:'apply',...f}),
        {code:'NATIVE_CONNECTION_ROLLBACK_UNVERIFIED'});
      assert.equal(f.installed(),f.input.candidate.version);
      assert.equal(f.events.includes('ROLLBACK_VERIFIED'),false);
      assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'));
    }
  });

  test(`${platform}: external route drift DURING native install retains candidate and journal lock`,async()=>{
    const f=fixture(platform);f.setMode('route-drift-during-native');
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'NATIVE_CONNECTION_ROUTE_DRIFT_RECONCILE'});
    assert.equal(f.installed(),f.input.candidate.version);
    assert.equal(f.route(),'LEGACY');
    assert.equal(f.calls.includes('activateRoute'),false);
    assert.equal(f.calls.includes('packageRollback'),false);
    assert.equal(f.events.includes('ROLLBACK_VERIFIED'),false);
    assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'));
  });

  test(`${platform}: changed planned destination during install retains lock`,async()=>{
    const f=fixture(platform);f.setMode('target-drift-during-native');
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'NATIVE_CONNECTION_ROUTE_DRIFT_RECONCILE'});
    assert.equal(f.route(),'LEGACY');
    assert.equal(f.installed(),f.input.candidate.version);
    assert.ok(!f.calls.includes('activateRoute'));
    assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'));
  });

  test(`${platform}: an unknown route rollback retains the lock and native candidate`,async()=>{
    const f=fixture(platform);f.setMode('route-rollback-failure');
    const originalVerify=f.connectionMigration.verify;
    f.connectionMigration.verify=async(...args)=>({
      ...await originalVerify(...args),currentChatConnectorVerified:false
    });
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'NATIVE_CONNECTION_ROLLBACK_UNVERIFIED'});
    assert.equal(f.installed(),f.input.candidate.version);
    assert.equal(f.route(),'CANDIDATE');
    assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'));
    assert.equal(f.events.includes('ROLLBACK_VERIFIED'),false);
  });

  test(`${platform}: native failure never touches the selected ChatGPT connector`,async()=>{
    const f=fixture(platform);f.setMode('native-install-failure');
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
    assert.equal(f.route(),'LEGACY');
    assert.equal(f.calls.includes('activateRoute'),false);
    assert.equal(f.installed(),f.input.previous.version);
  });

  test(`${platform}: owner declines and pre-effect route drift deny before install`,async()=>{
    const f=fixture(platform);
    await assert.rejects(executeNativeTransaction({action:'apply',...f,
      approve:async()=>({approved:false})}),
      {code:'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED'});
    assert.equal(f.calls.includes('install'),false);
    const g=fixture(platform);
    await assert.rejects(executeNativeTransaction({action:'apply',...g,
      approve:async plan=>{
        g.changeRouteHash(HASH('b'));
        return g.approve(plan);
      }}),{code:'NATIVE_CONNECTION_PRE_EFFECT_DRIFT'});
    assert.equal(g.calls.includes('install'),false);
    assert.deepEqual(g.events,['claim','PRE_EFFECT_ABORTED','close']);
    const h=fixture(platform);
    await assert.rejects(executeNativeTransaction({action:'apply',...h,
      approve:async plan=>{
        h.changeTargetHash(HASH('c'));
        return h.approve(plan);
      }}),{code:'NATIVE_CONNECTION_PRE_EFFECT_DRIFT'});
    assert.ok(!h.calls.includes('install'));
    assert.deepEqual(h.events,['claim','PRE_EFFECT_ABORTED','close']);
  });
}

test('already-cut-over route cannot impersonate a LEGACY baseline',async()=>{
  for(const platform of ['linux','windows']){
    const f=fixture(platform);
    f.connectionMigration.inspect=async()=>({
      schema:'rc-native-connection-baseline-v1',
      platform,previousBindingSha256:HASH('f'),
      candidateBindingSha256:HASH('c'),
      nativeOwnerBound:true,legacyRouteHealthy:true,sameAccountPinned:true,
      activeRouteKind:'NATIVE_CONNECTION',
      otherAccountRoutesPreserved:true,workerGrantIssued:false
    });
    await assert.rejects(executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter,connectionMigration:f.connectionMigration}),
      {code:'NATIVE_CONNECTION_BASELINE_UNTRUSTED'});
    assert.equal(f.calls.includes('install'),false);
  }
});

test('bad client connection adapter/baseline is denied before package mutation',async()=>{
  for(const platform of ['linux','windows']){
    const f=fixture(platform);
    const bad={...f.connectionMigration,inspect:async()=>({
      ...await f.connectionMigration.inspect(),nativeOwnerBound:false
    })};
    await assert.rejects(executeNativeTransaction({action:'plan',
      input:f.input,adapter:f.adapter,connectionMigration:bad}),
      {code:'NATIVE_CONNECTION_BASELINE_UNTRUSTED'});
    await assert.rejects(executeNativeTransaction({action:'plan',
      input:f.input,adapter:f.adapter,connectionMigration:{}}),
      {code:'NATIVE_CONNECTION_ADAPTER_INCOMPLETE'});
    assert.equal(f.calls.includes('install'),false);
  }
});

test('the exact candidate binding is part of the approval transaction identity',async()=>{
  for(const platform of ['linux','windows']){
    const f=fixture(platform);
    const original=await executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter,connectionMigration:f.connectionMigration});
    assert.equal(original.plan.originalChatBindingSha256,HASH('d'));
    assert.equal(original.plan.targetChatBindingSha256,HASH('f'));
    f.changeTargetHash(HASH('b'));
    const changed=await executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter,connectionMigration:f.connectionMigration});
    assert.notEqual(changed.transactionId,original.transactionId);
    assert.equal(changed.plan.targetChatBindingSha256,HASH('b'));
  }
});

test('one owner approval clearly states package+route and excludes J01',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    const r=await executeNativeTransaction({action:'plan',input:f.input,
      adapter:f.adapter,connectionMigration:f.connectionMigration});
    const p=r.plan;
    const label=nativeApprovalDescription(p,{action:'apply'});
    assert.match(label,/PACKAGE \+ OWNER-PINNED CLIENT CONNECTION CHAT ROUTE \(NO J01\)/);
    assert.ok(label.includes(p.candidate.version));
    const win=windowsGuiApprovalScript(p,'apply');
    assert.ok(win.includes('Approve package + client connection route'));
    assert.ok(!win.includes('No account enrollment, Worker grant or chat binding.'));
    const packageOnly=await executeNativeTransaction({action:'plan',
      input:f.input,adapter:f.adapter});
    assert.match(nativeApprovalDescription(packageOnly.plan,{action:'apply'}),
      /NATIVE PACKAGE ONLY \(NO CHAT ROUTE\)/);
  }
});

test('one REAL journal holds package and route stages under exactly one id',async()=>{
  const f=fixture('linux'),tmp=fs.mkdtempSync(path.join(os.homedir(),
    'rc012-tier-a-shared-journal-'));
  try{
    const j=createNativeFileJournal({directory:path.join(tmp,'journal')});
    const result=await executeNativeTransaction({action:'apply',...f,journal:j});
    assert.equal(result.connectionMigrationVerified,true);
    const ev=fs.readFileSync(path.join(tmp,'journal','events.jsonl'),'utf8')
      .trim().split('\n').map(JSON.parse);
    assert.deepEqual(ev.map(x=>x.stage),[
      'INTENT_COMMITTED','NATIVE_EFFECT_STARTED','ROUTE_EFFECT_STARTED',
      'ROUTE_VERIFIED','VERIFIED']);
    assert.equal(new Set(ev.map(x=>x.txn)).size,1);
    assert.equal(fs.existsSync(path.join(tmp,'journal','install.lock')),false);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});
