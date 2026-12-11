import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createNativeFileJournal} from '../tools/universal-install/native-journal.mjs';
import {ACTIVATION_SCHEMA,planProductionActivation,executeProductionActivation}
  from '../tools/universal-install/production-activation.mjs';
const source='a'.repeat(40),native='b'.repeat(64),tunnel='c'.repeat(64),legacy='d'.repeat(64),baselineDigest='e'.repeat(64);
const fields=['publisherProvenanceVerified','rollbackArtifactVerified',
  'releasePublishedAndAccepted','publicationObservationVerified',
  'ownerInstalledProductionEligible',
  'nativeOwnerSeatReady','oneTunnelPinned','nativeWitnessReady',
  'signedWorkerKeyVerified','productionModuleIntegrityVerified',
  'productionServiceAdapterReady','protectedEndpointReady',
  'originalLegacyServiceActive','originalTunnelPreserved'];
function state(platform){return {schema:ACTIVATION_SCHEMA,publicationState:'PUBLISHED_ACCEPTED',platform,
 architecture:'x64',sourceCommit:source,packageVersion:'0.12.0',
 nativePackageSha256:native,originalTunnelSha256:tunnel,
 originalLegacyRuntimeSha256:legacy,bootstrapScope:'OWNER_PINNED_READ_ONLY_CANARY',
 ...Object.fromEntries(fields.map(k=>[k,true]))};}
function fixture(platform){
 let v=state(platform);const calls=[];
 const adapter={
  inspect:async()=>({...v}),
  captureActivationBaseline:async()=>baselineDigest,
  activate:async plan=>{if(platform==='linux')assert.equal(plan.baselineServiceSha256,baselineDigest);
    calls.push('activate');v={...v,bootstrapScope:'OWNER_PINNED_OPERATIONS_V1'};},
  verify:async()=>{calls.push('verify');return true;},
  restore:async plan=>{if(platform==='linux'&&plan.baselineServiceSha256!==baselineDigest)
    throw Object.assign(Error('RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'),
      {code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
    calls.push('restore');v={...v,bootstrapScope:'OWNER_PINNED_READ_ONLY_CANARY'};},
  verifyRestored:async()=>{calls.push('verifyRestored');return true;}
 };
 let terminal=false;
 const journal={claim:async()=>{calls.push('claim');},
  readActivationBaseline:async()=>baselineDigest,
  write:async(stage)=>{calls.push(stage);if(['VERIFIED','ROLLBACK_VERIFIED','PRE_EFFECT_ABORTED'].includes(stage))terminal=true;},
  close:async()=>{calls.push('close');if(!terminal)calls.push('LOCK_RETAINED');}};
 const authorize=async p=>{calls.push('nativeConsent');return {
   kind:'native-owner-production-approval',transactionId:p.transactionId,approved:true};};
 return {calls,adapter,journal,authorize,read:()=>v,set:x=>{v={...v,...x}}};
}
for(const platform of ['linux','windows']){
 test(`${platform}: shared release-pinned production activate, no automatic main MCP cutover`,async()=>{
  const f=fixture(platform);
  const p=await executeProductionActivation({adapter:f.adapter});
  assert.equal(p.status,'READY');assert.equal(f.calls.length,0);
  const r=await executeProductionActivation({action:'activate',...f});
  assert.equal(r.status,'PRODUCTION_CORE_ACTIVATED');
  assert.equal(r.mainMcpCutover,false);assert.equal(r.signedWorkerRegistered,false);
  assert.deepEqual(f.calls,['nativeConsent','claim','INTENT_COMMITTED','activate','verify','VERIFIED','close']);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_OPERATIONS_V1');
  assert.equal(planProductionActivation(f.read(),{action:'rollback'}).status,'READY');
  const back=await executeProductionActivation({action:'rollback',...f});
  assert.equal(back.status,'ROLLBACK_VERIFIED');
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
  assert.equal(f.read().originalTunnelSha256,tunnel);
 });
 test(`${platform}: candidate, untrusted provenance, legacy absence, missing owner seat fail closed`,async()=>{
  const f=fixture(platform);
  for(const edit of [{packageVersion:'0.12.0-dev.86'},
    {publisherProvenanceVerified:false},{releasePublishedAndAccepted:false,publicationState:'PUBLISHED_UNACCEPTED'},
    {ownerInstalledProductionEligible:false},{nativeOwnerSeatReady:false},
    {originalLegacyServiceActive:false},{signedWorkerKeyVerified:false}]){
    f.set(edit);
    const p=await executeProductionActivation({action:'activate',...f});
    assert.equal(p.status,'BLOCKED');assert.ok(p.blockers.length);
    assert.equal(f.calls.length,0);
    f.set(Object.fromEntries(Object.keys(edit).map(k=>[k,state(platform)[k]])));
  }
 });
 test(`${platform}: consent mismatch and competing service state never activate`,async()=>{
  const f=fixture(platform);
  await assert.rejects(executeProductionActivation({action:'activate',...f,
    authorize:async p=>({kind:'native-owner-production-approval',transactionId:'f'.repeat(64),approved:true})}),
    {code:'RC012_ACTIVATION_EXACT_NATIVE_OWNER_CONSENT_REQUIRED'});
  assert.equal(f.calls.length,0);
  await assert.rejects(executeProductionActivation({action:'activate',...f,
    authorize:async p=>{f.set({originalTunnelSha256:'e'.repeat(64)});return {
      kind:'native-owner-production-approval',transactionId:p.transactionId,approved:true};}}),
    {code:'RC012_ACTIVATION_PRE_EFFECT_STATE_CHANGED'});
  assert.deepEqual(f.calls,['claim','PRE_EFFECT_ABORTED','close']);
 });
 test(`${platform}: post effect refusal restores exact candidate, keeps old Tunnel`,async()=>{
  const f=fixture(platform);
  f.adapter.verify=async()=>{f.calls.push('verify');return false;};
  await assert.rejects(executeProductionActivation({action:'activate',...f}),
    {code:'RC012_ACTIVATION_POST_EFFECT_VERIFICATION_FAILED'});
  assert.deepEqual(f.calls,['nativeConsent','claim','INTENT_COMMITTED','activate','verify',
    'restore','verifyRestored','ROLLBACK_VERIFIED','close']);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
 });
 test(`${platform}: failed rollback retains native journal lock for reconciliation`,async()=>{
  const f=fixture(platform); f.adapter.verify=async()=>false;
  f.adapter.restore=async()=>{throw Error('unknown effect');};
  await assert.rejects(executeProductionActivation({action:'activate',...f}),
    {code:'RC012_ACTIVATION_EFFECT_UNCERTAIN_LOCK_RETAINED'});
  assert.equal(f.calls.at(-1),'LOCK_RETAINED');
 });
}
test('rollback works if stable release later revoked or protected Core unavailable',async()=>{
 const f=fixture('linux');
 await executeProductionActivation({action:'activate',...f});
 f.set({releasePublishedAndAccepted:false,publicationState:'PUBLISHED_UNACCEPTED',protectedEndpointReady:false,
   publisherProvenanceVerified:false});
 const r=await executeProductionActivation({action:'rollback',...f});
 assert.equal(r.status,'ROLLBACK_VERIFIED');
 assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
});
test('reject accessor, extraneous fields, and proxy in untrusted adapter observations',()=>{
 const x=state('linux');
 for(const item of [{...x,unexpected:true},
  Object.defineProperty({...x},'packageVersion',{enumerable:true,get(){throw Error('untrusted getter');}}),
  new Proxy(x,{get(){throw Error('untrusted proxy');}})])
  assert.throws(()=>planProductionActivation(item),{code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
});

test('reject malformed host observation and caller-supplied no-op disguise',()=>{
 for(const bad of [null,{},state('linux')&&{...state('linux'),sourceCommit:'bogus'},
  {...state('linux'),bootstrapScope:'OWNER_PINNED_UNKNOWN'},
  {...state('linux'),signedWorkerKeyVerified:'true'}])
  assert.throws(()=>planProductionActivation(bad),{code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
 assert.throws(()=>planProductionActivation(state('linux'),{action:'publish'}),
   {code:'RC012_ACTIVATION_ACTION_INVALID'});
});

test('active release-train candidate never authorizes live production activation',()=>{
 const c=JSON.parse(fs.readFileSync(new URL('../docs/release-train-0.12.json',import.meta.url)));
 const host={...state('linux'),packageVersion:c.sourceVersion,
   releasePublishedAndAccepted:c.isStable===true
     &&c.publishApproved===true&&c.installedPromotionApproved===true,
   publicationState:'UNPUBLISHED'};
 const p=planProductionActivation(host,{action:'activate'});
 assert.equal(p.status,'BLOCKED');
 assert.ok(p.blockers.includes('stableCoreVersionRequired'));
 assert.ok(p.blockers.includes('releasePublishedAndAccepted'));
});

test('existing shared native journal writes durable activation effect and releases clean lock',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-activation-native-journal-test-'));
 try{
  const f=fixture('linux');
  const journal=createNativeFileJournal({directory:root});
  const out=await executeProductionActivation({action:'activate',adapter:f.adapter,
    authorize:f.authorize,journal});
  assert.equal(out.status,'PRODUCTION_CORE_ACTIVATED');
  const lines=fs.readFileSync(path.join(root,'events.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
  assert.deepEqual(lines.map(l=>l.stage),['INTENT_COMMITTED','VERIFIED']);
  assert.equal(fs.existsSync(path.join(root,'install.lock')),false);
  assert.equal(lines[0].txn,out.transactionId);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('one shared native activation supports later stable 0.13 and 1.0, never historical or prerelease',()=>{
 const fixture=state('linux');
 for(const version of ['0.12.0','0.12.1','0.13.0','0.99.5','1.0.0','2.3.7'])
  assert.equal(planProductionActivation({...fixture,packageVersion:version},
    {action:'activate'}).status,'READY',version);
 for(const version of ['0.11.99','0.12.0-dev.86','0.13.0-dev.1'])
  assert.equal(planProductionActivation({...fixture,packageVersion:version},
    {action:'activate'}).status,'BLOCKED',version);
 for(const version of ['0.12.0-alpha.1','1.0.0+untrusted','100000000000000000000000000000000000.0.0'])
  assert.throws(()=>planProductionActivation({...fixture,packageVersion:version}),
    {code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
});

for(const platform of ['linux','windows']){
 test(`${platform}: privately signed dev candidate may stage protected bootstrap without Stable tag`,async()=>{
  const f=fixture(platform);
  f.set({packageVersion:'0.12.0-dev.86',releasePublishedAndAccepted:false,publicationState:'UNPUBLISHED'});
  const privatePlan=await executeProductionActivation({adapter:f.adapter,channel:'candidate'});
  assert.equal(privatePlan.status,'READY');
  assert.equal(privatePlan.channel,'candidate');
  assert.equal((await executeProductionActivation({adapter:f.adapter,channel:'stable'})).status,'BLOCKED');
  const result=await executeProductionActivation({action:'activate',channel:'candidate',...f});
  assert.equal(result.status,'PRIVATE_CANDIDATE_BOOTSTRAP_ACTIVE');
  assert.equal(result.signedWorkerRegistered,false);
  assert.equal(result.mainMcpCutover,false);
  assert.equal(result.originalTunnelSha256,tunnel);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_OPERATIONS_V1');
  const restored=await executeProductionActivation({action:'rollback',channel:'candidate',...f});
  assert.equal(restored.status,'ROLLBACK_VERIFIED');
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
 });
 test(`${platform}: private candidate still requires independent signed source, old rollback and owner`,async()=>{
  for(const missing of ['publisherProvenanceVerified','rollbackArtifactVerified',
     'ownerInstalledProductionEligible','nativeOwnerSeatReady','oneTunnelPinned',
     'nativeWitnessReady','signedWorkerKeyVerified','productionModuleIntegrityVerified',
     'productionServiceAdapterReady','protectedEndpointReady',
     'originalLegacyServiceActive','originalTunnelPreserved']){
    const f=fixture(platform);
    f.set({packageVersion:'0.12.0-dev.86',releasePublishedAndAccepted:false,publicationState:'UNPUBLISHED',[missing]:false});
    const result=await executeProductionActivation({action:'activate',channel:'candidate',...f});
    assert.equal(result.status,'BLOCKED');
    assert.ok(result.blockers.includes(missing));
    assert.equal(f.calls.length,0);
  }
 });
}
test('stable and candidate consent transaction IDs differ, no public promotion by private proof',()=>{
 const a=state('linux');
 const c=planProductionActivation({...a,packageVersion:'0.12.0-dev.86',
   releasePublishedAndAccepted:false,publicationState:'UNPUBLISHED'},{action:'activate',channel:'candidate'});
 const s=planProductionActivation(a,{action:'activate',channel:'stable'});
 assert.equal(c.status,'READY');assert.equal(s.status,'READY');
 assert.notEqual(c.transactionId,s.transactionId);
 for(const published of [true,false]){
  const illegal=planProductionActivation({...a,packageVersion:'0.12.0-dev.86',
    releasePublishedAndAccepted:published,publicationState:published?'PUBLISHED_ACCEPTED':'PUBLISHED_UNACCEPTED'},{action:'activate',channel:'stable'});
  assert.equal(illegal.status,'BLOCKED');
 }
 const publishedDev=planProductionActivation({...a,packageVersion:'0.12.0-dev.86',
   releasePublishedAndAccepted:true},{channel:'candidate'});
 assert.ok(publishedDev.blockers.includes('candidateMustRemainUnpublished'));
 assert.throws(()=>planProductionActivation(a,{channel:'unknown'}),
   {code:'RC012_ACTIVATION_CHANNEL_INVALID'});
});

test('actual current dev release-train can enter only private evaluation after external source/rollback proof',()=>{
 const c=JSON.parse(fs.readFileSync(new URL('../docs/release-train-0.12.json',import.meta.url)));
 const evidence={...state('linux'),packageVersion:c.sourceVersion,
    releasePublishedAndAccepted:c.publishApproved===true,publicationState:'UNPUBLISHED'};
 const candidate=planProductionActivation(evidence,{action:'activate',channel:'candidate'});
 const publicStable=planProductionActivation(evidence,{action:'activate',channel:'stable'});
 assert.equal(candidate.status,'READY','synthetic trusted evidence proves contract feasibility only');
 assert.equal(publicStable.status,'BLOCKED');
 assert.equal(publicStable.blockers.includes('stableCoreVersionRequired'),true);
 assert.equal(publicStable.blockers.includes('releasePublishedAndAccepted'),true);
 const noSig=planProductionActivation({...evidence,publisherProvenanceVerified:false},
   {action:'activate',channel:'candidate'});
 assert.equal(noSig.status,'BLOCKED');
});

for(const platform of ['linux','windows']){
 test(`${platform}: published but not accepted cannot impersonate an unpublished candidate`,async()=>{
  const base={...state(platform),packageVersion:'0.12.0-dev.86',
   publicationState:'PUBLISHED_UNACCEPTED',releasePublishedAndAccepted:false};
  for(const channel of ['candidate','stable']){
   const p=planProductionActivation(base,{action:'activate',channel});
   assert.equal(p.status,'BLOCKED');
   assert.ok(p.blockers.includes(channel==='candidate'?'candidateMustRemainUnpublished':'publicReleaseNotPublishedAccepted'));
  }
  const f=fixture(platform);
  f.set({packageVersion:'0.12.0-dev.86',publicationState:'PUBLISHED_UNACCEPTED',releasePublishedAndAccepted:false});
  const refused=await executeProductionActivation({action:'activate',channel:'candidate',...f});
  assert.equal(refused.status,'BLOCKED');
  assert.deepEqual(f.calls,[]);
 });
 test(`${platform}: unknown or unverifiable publication evidence blocks both channels`,()=>{
  const s=state(platform);
  for(const value of ['UNKNOWN','PUBLISHED_UNACCEPTED']){
   const p={...s,publicationState:value,releasePublishedAndAccepted:false};
   for(const channel of ['candidate','stable'])
    assert.equal(planProductionActivation(p,{action:'activate',channel}).status,'BLOCKED');
  }
  for(const channel of ['candidate','stable']){
   const p=planProductionActivation({...s,publicationObservationVerified:false},{action:'activate',channel});
   assert.equal(p.status,'BLOCKED');
   assert.ok(p.blockers.includes('publicationObservationVerified'));
  }
  assert.throws(()=>planProductionActivation({...s,publicationState:'UNPUBLISHED',
    releasePublishedAndAccepted:true}),{code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
  assert.throws(()=>planProductionActivation({...s,publicationState:'PUBLISHED_ACCEPTED',
    releasePublishedAndAccepted:false}),{code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
  assert.throws(()=>planProductionActivation({...s,publicationState:'REST_API_NOT_CHECKED'}),
    {code:'RC012_ACTIVATION_INSPECTION_UNTRUSTED'});
 });
 test(`${platform}: publication revocation after native consent aborts before effect`,async()=>{
  const f=fixture(platform);
  const approval=async p=>{
   f.set({publicationState:'PUBLISHED_UNACCEPTED',releasePublishedAndAccepted:false});
   return {kind:'native-owner-production-approval',transactionId:p.transactionId,approved:true};
  };
  await assert.rejects(executeProductionActivation({action:'activate',...f,authorize:approval}),
   {code:'RC012_ACTIVATION_PRE_EFFECT_STATE_CHANGED'});
  assert.deepEqual(f.calls,['claim','PRE_EFFECT_ABORTED','close']);
 });
}

for(const platform of ['linux','windows']){
 test(`${platform}: final observation rejects publication drift during native verify`,async()=>{
  const f=fixture(platform);
  f.adapter.verify=async()=>{
   f.set({publicationState:'PUBLISHED_UNACCEPTED',releasePublishedAndAccepted:false});
   return true;
  };
  await assert.rejects(executeProductionActivation({action:'activate',...f}),
   {code:'RC012_ACTIVATION_POST_EFFECT_VERIFICATION_FAILED'});
  assert.equal(f.calls.includes('VERIFIED'),false);
  assert.equal(f.calls.includes('ROLLBACK_VERIFIED'),true);
 });
 test(`${platform}: final observation rejects legacy loss during explicit rollback verify`,async()=>{
  const f=fixture(platform);
  f.set({bootstrapScope:'OWNER_PINNED_OPERATIONS_V1'});
  f.adapter.verifyRestored=async()=>{
   f.set({originalLegacyServiceActive:false});
   return true;
  };
  await assert.rejects(executeProductionActivation({action:'rollback',...f}),
   {code:'RC012_ACTIVATION_POST_EFFECT_VERIFICATION_FAILED'});
  assert.equal(f.calls.includes('ROLLBACK_VERIFIED'),false);
  assert.equal(f.calls.at(-1),'LOCK_RETAINED');
 });
 test(`${platform}: automatic rescue cannot claim rollback after legacy loss during verify`,async()=>{
  const f=fixture(platform);
  f.adapter.verify=async()=>false;
  f.adapter.verifyRestored=async()=>{
   f.set({originalLegacyServiceActive:false});
   return true;
  };
  await assert.rejects(executeProductionActivation({action:'activate',...f}),
   {code:'RC012_ACTIVATION_EFFECT_UNCERTAIN_LOCK_RETAINED'});
  assert.equal(f.calls.includes('ROLLBACK_VERIFIED'),false);
  assert.equal(f.calls.at(-1),'LOCK_RETAINED');
 });
}

test('linux: separate owner journals recover only the committed, verified activation baseline',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-linux-baseline-binding-'));
 try{
  const f=fixture('linux');
  await executeProductionActivation({action:'activate',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  const records=fs.readFileSync(path.join(root,'events.jsonl'),'utf8')
    .trim().split('\n').map(JSON.parse);
  assert.equal(records[0].stage,'INTENT_COMMITTED');
  assert.equal(records[0].summary.baselineServiceSha256,baselineDigest);
  assert.equal(records[1].stage,'VERIFIED');
  const rollback=await executeProductionActivation({action:'rollback',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  assert.equal(rollback.status,'ROLLBACK_VERIFIED');
  const records2=fs.readFileSync(path.join(root,'events.jsonl'),'utf8')
    .trim().split('\n').map(JSON.parse);
  assert.deepEqual(records2.map(x=>x.stage),[
    'INTENT_COMMITTED','VERIFIED','INTENT_COMMITTED','ROLLBACK_VERIFIED']);
  assert.equal(fs.existsSync(path.join(root,'install.lock')),false);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
  // The retired activation receipt cannot authorize a second rollback.
  const j=createNativeFileJournal({directory:root});
  await j.claim('f'.repeat(64));
  await assert.rejects(j.readActivationBaseline({packageVersion:'0.12.0',
    activationTransactionId:records[0].txn}),
    {code:'UNIVERSAL_NATIVE_JOURNAL_BASELINE_NOT_VERIFIED'});
  await j.write('PRE_EFFECT_ABORTED',{
    action:'rollback',version:'0.12.0',reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
  await j.close();
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('linux: forged or incomplete journal baseline refuses rollback without effect',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-linux-baseline-binding-'));
 try{
  const f=fixture('linux');
  await executeProductionActivation({action:'activate',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  const calls=f.calls.filter(x=>x==='restore').length;
  const records=fs.readFileSync(path.join(root,'events.jsonl'),'utf8').trim().split('\n');
  // Preserve valid JSON but substitute the first digest without changing
  // its linked production bytes; explicit rollback must reject it.
  const tampered=JSON.parse(records[0]);
  tampered.summary.baselineServiceSha256='f'.repeat(64);
  fs.writeFileSync(path.join(root,'events.jsonl'),
    [JSON.stringify(tampered),...records.slice(1)].join('\n')+'\n',{mode:0o600});
  const error=await assert.rejects(executeProductionActivation({
    action:'rollback',adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})}),
    {code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.equal(f.calls.filter(x=>x==='restore').length,calls);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_OPERATIONS_V1');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('linux: same-version source rebind cannot reuse an earlier activation receipt',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-identity-binding-'));
 try{
  const f=fixture('linux');
  await executeProductionActivation({action:'activate',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  f.set({sourceCommit:'f'.repeat(40)});
  const count=f.calls.filter(x=>x==='restore').length;
  await assert.rejects(executeProductionActivation({
    action:'rollback',adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})}),
    {code:'RC012_ACTIVATION_BASELINE_EVIDENCE_REQUIRED'});
  assert.equal(f.calls.filter(x=>x==='restore').length,count);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_OPERATIONS_V1');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('linux: rollback channel cannot borrow the other activation receipt',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-identity-binding-'));
 try{
  const f=fixture('linux');
  f.set({packageVersion:'0.12.0-dev.102',publicationState:'UNPUBLISHED',
    releasePublishedAndAccepted:false});
  await executeProductionActivation({action:'activate',channel:'candidate',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  const count=f.calls.filter(x=>x==='restore').length;
  await assert.rejects(executeProductionActivation({
    action:'rollback',channel:'stable',adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})}),
    {code:'RC012_ACTIVATION_BASELINE_EVIDENCE_REQUIRED'});
  assert.equal(f.calls.filter(x=>x==='restore').length,count);
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_OPERATIONS_V1');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('linux: revoked publication does not prevent same-identity emergency rollback',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'.rc012-identity-binding-'));
 try{
  const f=fixture('linux');
  await executeProductionActivation({action:'activate',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  f.set({publicationState:'UNKNOWN',releasePublishedAndAccepted:false,
    publisherProvenanceVerified:false,publicationObservationVerified:false,
    rollbackArtifactVerified:false});
  const result=await executeProductionActivation({action:'rollback',
    adapter:f.adapter,authorize:f.authorize,
    journal:createNativeFileJournal({directory:root})});
  assert.equal(result.status,'ROLLBACK_VERIFIED');
  assert.equal(f.read().bootstrapScope,'OWNER_PINNED_READ_ONLY_CANARY');
  assert.equal(fs.existsSync(path.join(root,'install.lock')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
