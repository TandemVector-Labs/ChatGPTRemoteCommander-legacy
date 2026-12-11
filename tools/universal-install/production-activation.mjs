// Shared post-install production ACTIVATION transaction; NOT a second installer.
// Same Windows/Linux source and exact existing native install journal. Owner
// adapters supply platform-specific trusted inspection, consent and service
// effects. No credential, owner identity, Tunnel secret or service path is
// ever accepted from an MCP request or printed into a journal.
import {createHash} from 'node:crypto';
import {isProxy} from 'node:util/types';

export const ACTIVATION_SCHEMA='rc012-universal-production-activation-v1';
const SHA=/^[a-f0-9]{40}$/;
const HEX=/^[a-f0-9]{64}$/;
// One release-train stage for 0.12 stable and later stable versions, not
// an ever-expanding per-dev/per-host allowlist.
const VERSION=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-dev\.[1-9]\d*)?$/;
function boundedVersion(value){
  if(typeof value!=='string'||value.length>64)return null;
  const match=VERSION.exec(value);
  if(!match)return null;
  const numbers=match.slice(1,4).map(Number);
  return numbers.every(Number.isSafeInteger)?numbers:null;
}
function stableReleaseEligible(value){
  const numbers=boundedVersion(value);
  return !!numbers&&!value.includes('-')
    &&(numbers[0]>0||numbers[1]>=12);
}
function privateCandidateEligible(value){
  const numbers=boundedVersion(value);
  return !!numbers&&/-dev\.[1-9]\d*$/.test(value)
    &&(numbers[0]>0||numbers[1]>=12);
}
const FAIL=c=>{throw Object.assign(new Error(c),{code:c});};
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const REQUIRED=Object.freeze(['inspect','activate','verify','restore','verifyRestored']);
const ROLLBACK_CHECKS=Object.freeze(['nativeOwnerSeatReady',
  'productionServiceAdapterReady','originalLegacyServiceActive',
  'originalTunnelPreserved']);
const CHECKS=Object.freeze([
  'publisherProvenanceVerified','rollbackArtifactVerified',
  'releasePublishedAndAccepted','publicationObservationVerified',
  'ownerInstalledProductionEligible',
  'nativeOwnerSeatReady','oneTunnelPinned','nativeWitnessReady',
  'signedWorkerKeyVerified','productionModuleIntegrityVerified',
  'productionServiceAdapterReady','protectedEndpointReady',
  'originalLegacyServiceActive','originalTunnelPreserved'
]);
const PRIVATE_CHECKS=Object.freeze(CHECKS.filter(k=>k!=='releasePublishedAndAccepted'));
function snapshot(v){
  const required=['schema','publicationState','platform','architecture','sourceCommit',
    'nativePackageSha256','originalTunnelSha256',
    'originalLegacyRuntimeSha256','packageVersion','bootstrapScope',...CHECKS];
  if(!v||typeof v!=='object'||isProxy(v)
    ||Reflect.ownKeys(v).length!==required.length
    ||required.some(k=>{
      const d=Object.getOwnPropertyDescriptor(v,k);
      return !d||!d.enumerable||!Object.hasOwn(d,'value');
    })||Object.getPrototypeOf(v)!==Object.prototype
    ||v.schema!==ACTIVATION_SCHEMA
    ||!['UNPUBLISHED','PUBLISHED_UNACCEPTED','PUBLISHED_ACCEPTED','UNKNOWN'].includes(v.publicationState)
    ||(v.publicationState==='PUBLISHED_ACCEPTED')!==v.releasePublishedAndAccepted
    ||!['windows','linux'].includes(v.platform)
    ||!['x64','arm64'].includes(v.architecture)
    ||!SHA.test(v.sourceCommit??'')||!HEX.test(v.nativePackageSha256??'')
    ||!HEX.test(v.originalTunnelSha256??'')
    ||!HEX.test(v.originalLegacyRuntimeSha256??'')
    ||!boundedVersion(v.packageVersion)
    ||!['OWNER_PINNED_READ_ONLY_CANARY','OWNER_PINNED_OPERATIONS_V1']
      .includes(v.bootstrapScope)
    ||CHECKS.some(k=>typeof v[k]!=='boolean'))
    FAIL('RC012_ACTIVATION_INSPECTION_UNTRUSTED');
  return Object.freeze({...v});
}
export function planProductionActivation(raw,{action='plan',channel='stable'}={}){
  if(!['stable','candidate'].includes(channel))
    FAIL('RC012_ACTIVATION_CHANNEL_INVALID');
  if(!['plan','activate','rollback'].includes(action))
    FAIL('RC012_ACTIVATION_ACTION_INVALID');
  const s=snapshot(raw);
  const gates=action==='rollback'?ROLLBACK_CHECKS:
    channel==='candidate'?PRIVATE_CHECKS:CHECKS;
  const missing=gates.filter(k=>s[k]!==true);
  if(action!=='rollback'){
    if(channel==='stable'&&!stableReleaseEligible(s.packageVersion))
      missing.push('stableCoreVersionRequired');
    if(channel==='stable'&&s.publicationState!=='PUBLISHED_ACCEPTED')
      missing.push('publicReleaseNotPublishedAccepted');
    if(channel==='candidate'&&!privateCandidateEligible(s.packageVersion))
      missing.push('privateCandidateDevVersionRequired');
    if(channel==='candidate'&&s.publicationState!=='UNPUBLISHED')
      missing.push('candidateMustRemainUnpublished');
  }
  if(s.bootstrapScope==='OWNER_PINNED_OPERATIONS_V1'&&action!=='rollback')
    missing.push('alreadyProduction');
  if(s.bootstrapScope==='OWNER_PINNED_READ_ONLY_CANARY'&&action==='rollback')
    missing.push('productionNotActive');
  const desired=action==='rollback'
    ?'OWNER_PINNED_READ_ONLY_CANARY':'OWNER_PINNED_OPERATIONS_V1';
  const transactionId=hash([ACTIVATION_SCHEMA,s.platform,s.architecture,
    s.sourceCommit,s.packageVersion,s.nativePackageSha256,
    s.originalTunnelSha256,s.originalLegacyRuntimeSha256,
    s.bootstrapScope,desired,action,channel,s.publicationState]);
  return Object.freeze({schema:ACTIVATION_SCHEMA,action,channel,transactionId,
    publicationState:s.publicationState,
    platform:s.platform,architecture:s.architecture,
    sourceCommit:s.sourceCommit,packageVersion:s.packageVersion,
    originalTunnelSha256:s.originalTunnelSha256,
    originalLegacyRuntimeSha256:s.originalLegacyRuntimeSha256,
    baselineBootstrapScope:s.bootstrapScope,desiredBootstrapScope:desired,
    status:missing.length?'BLOCKED':'READY',blockers:Object.freeze(missing),
    nativeOwnerApprovalRequired:action!=='plan',
    packageEffect:false,mainMcpCutover:false,workerGrantIssued:false,
    originalTunnelChangeAllowed:false});
}
function unchangedCore(previous,current){
  return current.sourceCommit===previous.sourceCommit
    &&current.packageVersion===previous.packageVersion
    &&current.nativePackageSha256===previous.nativePackageSha256
    &&current.originalTunnelSha256===previous.originalTunnelSha256
    &&current.originalLegacyRuntimeSha256===previous.originalLegacyRuntimeSha256
    &&current.platform===previous.platform
    &&current.architecture===previous.architecture;
}
export async function executeProductionActivation({
  action='plan',channel='stable',adapter,journal=null,authorize=null
}={}){
  if(!adapter||REQUIRED.some(name=>typeof adapter[name]!=='function'))
    FAIL('RC012_ACTIVATION_NATIVE_ADAPTER_REQUIRED');
  const baseline=snapshot(await adapter.inspect());
  const plan=planProductionActivation(baseline,{action,channel});
  if(action==='plan'||plan.status!=='READY')return plan;
  // The owner UI must be the existing native owner approval authority; a
  // caller-supplied `approved: true` from a manifest is never sufficient.
  if(typeof authorize!=='function'||!journal
    ||['claim','write','close'].some(k=>typeof journal[k]!=='function'))
    FAIL('RC012_ACTIVATION_OWNER_JOURNAL_REQUIRED');
  if(baseline.platform==='linux'&&
    (typeof adapter.captureActivationBaseline!=='function'||
      (action==='rollback'&&typeof journal.readActivationBaseline!=='function')))
    FAIL('RC012_ACTIVATION_BASELINE_IO_REQUIRED');
  const approval=await authorize(plan);
  if(approval?.kind!=='native-owner-production-approval'
    ||approval.transactionId!==plan.transactionId||approval.approved!==true)
    FAIL('RC012_ACTIVATION_EXACT_NATIVE_OWNER_CONSENT_REQUIRED');
  await journal.claim(plan.transactionId);
  let effectEntered=false;
  let scopedPlan=plan;
  try{
    const current=snapshot(await adapter.inspect());
    if(!unchangedCore(baseline,current)
      ||current.bootstrapScope!==baseline.bootstrapScope
      ||planProductionActivation(current,{action,channel}).status!=='READY'){
      await journal.write('PRE_EFFECT_ABORTED',{
        action,version:baseline.packageVersion,reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
      FAIL('RC012_ACTIVATION_PRE_EFFECT_STATE_CHANGED');
    }
    if(baseline.platform==='linux'){
      let pinned;
      try{
        pinned=action==='rollback'
          ?await journal.readActivationBaseline({
            packageVersion:baseline.packageVersion,
            // Recover only the original *activation* transaction for the
            // same immutable source, package, legacy and Tunnel identity.
            // Rollback must remain possible if a previously published
            // release becomes unavailable after activation.
            activationTransactionId:planProductionActivation({
              ...baseline,
              bootstrapScope:'OWNER_PINNED_READ_ONLY_CANARY',
              publicationState:channel==='stable'?'PUBLISHED_ACCEPTED':'UNPUBLISHED',
              releasePublishedAndAccepted:channel==='stable'
            },{action:'activate',channel}).transactionId
          })
          :await adapter.captureActivationBaseline();
        if(typeof pinned!=='string'||!HEX.test(pinned))
          FAIL('RC012_ACTIVATION_BASELINE_EVIDENCE_REQUIRED');
      }catch{
        await journal.write('PRE_EFFECT_ABORTED',{action,
          version:baseline.packageVersion,reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
        FAIL('RC012_ACTIVATION_BASELINE_EVIDENCE_REQUIRED');
      }
      scopedPlan=Object.freeze({...plan,baselineServiceSha256:pinned});
    }
    await journal.write('INTENT_COMMITTED',{action,
      version:baseline.packageVersion,
      ...(baseline.platform==='linux'&&action==='activate'
        ?{transactionId:plan.transactionId,
          baselineServiceSha256:scopedPlan.baselineServiceSha256}:{})});
    effectEntered=true;
    if(action==='rollback')await adapter.restore(scopedPlan);
    else await adapter.activate(scopedPlan);
    const matches=after=>unchangedCore(baseline,after)
      &&after.bootstrapScope===plan.desiredBootstrapScope
      &&(action==='rollback'
        ?ROLLBACK_CHECKS.every(k=>after[k]===true)
        :planProductionActivation(
          {...after,bootstrapScope:'OWNER_PINNED_READ_ONLY_CANARY'},
          {action:'activate',channel}).status==='READY');
    if(!matches(snapshot(await adapter.inspect()))
      ||(action==='activate'?await adapter.verify(plan):await adapter.verifyRestored(plan))!==true
      // An async native verifier is not a lease on the observed state.
      ||!matches(snapshot(await adapter.inspect())))
      FAIL('RC012_ACTIVATION_POST_EFFECT_VERIFICATION_FAILED');
    await journal.write(action==='rollback'?'ROLLBACK_VERIFIED':'VERIFIED',{
      action,version:baseline.packageVersion});
    return Object.freeze({...plan,status:action==='rollback'?'ROLLBACK_VERIFIED':
      channel==='candidate'?'PRIVATE_CANDIDATE_BOOTSTRAP_ACTIVE':
      'PRODUCTION_CORE_ACTIVATED',
      // The signed Worker and ChatGPT main channel need separate real proof.
      signedWorkerRegistered:false,mainMcpCutover:false});
  }catch(error){
    if(effectEntered&&action==='activate'){
      // In the same owner-approved transaction restore only the candidate
      // service. NEVER restore by overwriting a Tunnel or another profile.
      try{
        await adapter.restore(scopedPlan);
        const restoredMatches=restored=>unchangedCore(baseline,restored)
          &&restored.bootstrapScope===baseline.bootstrapScope
          &&ROLLBACK_CHECKS.every(k=>restored[k]===true);
        if(!restoredMatches(snapshot(await adapter.inspect()))
          ||await adapter.verifyRestored(plan)!==true
          ||!restoredMatches(snapshot(await adapter.inspect())))
          FAIL('RC012_ACTIVATION_ROLLBACK_NOT_VERIFIED');
        await journal.write('ROLLBACK_VERIFIED',{
          action,version:baseline.packageVersion});
      }catch{
        FAIL('RC012_ACTIVATION_EFFECT_UNCERTAIN_LOCK_RETAINED');
      }
    }
    throw error;
  }finally{await journal.close();}
}
