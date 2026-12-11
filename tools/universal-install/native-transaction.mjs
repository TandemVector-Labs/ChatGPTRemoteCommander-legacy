// One shared native-install transaction for every owner host and OS.
// Windows/DEB adapters implement only OS APIs; policy, journal, reconciliation,
// exact SHA/version checks and rollback are identical. No profile/Tunnel/Worker
// mutations and no implicit privilege escalation are permitted here.
import {createHash} from 'node:crypto';

export const TRANSACTION_SCHEMA='rc-universal-native-transaction-v1';
const HASH=/^[a-f0-9]{64}$/;
const SHA=/^[a-f0-9]{40}$/;
// Unified release train supports future stable releases and dev.N, not a
// particular machine or a hard-coded 0.12 patch.
const VERSION=/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-dev\.([1-9][0-9]*))?$/;
function releaseParts(value){
  const m=VERSION.exec(value??'');
  if(!m)return null;
  const numbers=m.slice(1,4).map(Number),dev=m[4]?Number(m[4]):0;
  if(!numbers.every(Number.isSafeInteger)||!Number.isSafeInteger(dev))return null;
  return [...numbers,m[4]?0:1,dev];
}
function increasingRelease(candidate,previous){
  const a=releaseParts(candidate),b=releaseParts(previous);
  if(!a||!b)return false;
  for(let i=0;i<a.length;i++){
    if(a[i]>b[i])return true;
    if(a[i]<b[i])return false;
  }
  return false;
}
const PRODUCT='ChatGPTRemoteCommander';
const fail=(code)=>{throw Object.assign(new Error(code),{code});};
const assert=(condition,code)=>{if(!condition)fail(code);};
const sha=value=>createHash('sha256').update(value).digest('hex');
// Persist only source-defined failure identifiers, never OS messages, paths,
// external error.code strings, private receipts, or native command output.
// One bounded phase/code pair is journaled before rollback can obscure
// the first failure. Unknown codes always collapse to one static label.
const DIAGNOSTIC_NATIVE_FAILURE_CODES=new Set([
  'NATIVE_CONNECTION_POST_EFFECT_UNVERIFIED',
  'NATIVE_CONNECTION_PRE_EFFECT_DRIFT',
  'NATIVE_CONNECTION_ROLLBACK_UNVERIFIED',
  'RC012_CANARY_TRANSITION_ALREADY_FINAL',
  'RC012_CANARY_TRANSITION_BACKUP_COLLISION',
  'RC012_CANARY_TRANSITION_BACKUP_DRIFT',
  'RC012_CANARY_TRANSITION_BACKUP_UNVERIFIED',
  'RC012_CANARY_TRANSITION_CAS_MISMATCH',
  'RC012_CANARY_TRANSITION_CONCURRENT_CONFIG_CHANGE',
  'RC012_CANARY_TRANSITION_CONFIG_CHANGED',
  'RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED',
  'RC012_CANARY_TRANSITION_FILE_UNTRUSTED',
  'RC012_CANARY_TRANSITION_INPUT_UNTRUSTED',
  'RC012_CANARY_TRANSITION_INSTALLED_SOURCE_DRIFT',
  'RC012_CANARY_TRANSITION_INSTALLED_SOURCE_MISSING',
  'RC012_CANARY_TRANSITION_NATIVE_ADAPTER_REQUIRED',
  'RC012_CANARY_TRANSITION_NATIVE_WITNESS_DENIED',
  'RC012_CANARY_TRANSITION_NEW_BINDING_DENIED',
  'RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT',
  'RC012_CANARY_TRANSITION_ORPHAN_OWNER_CONFIG',
  'RC012_CANARY_TRANSITION_ORPHAN_RECONCILE_UNVERIFIED',
  'RC012_CANARY_TRANSITION_OWNER_BINDING_UNQUALIFIED',
  'RC012_CANARY_TRANSITION_OWNER_CONFIG_ALIAS',
  'RC012_CANARY_TRANSITION_OWNER_TASK_CHANGED',
  'RC012_CANARY_TRANSITION_OWNER_TASK_UNQUALIFIED',
  'RC012_CANARY_TRANSITION_OWNER_WINDOWS_REQUIRED',
  'RC012_CANARY_TRANSITION_PINNED_PROCESS_REQUIRED',
  'RC012_CANARY_TRANSITION_POST_INSTALL_UNVERIFIED',
  'RC012_CANARY_TRANSITION_READBACK_INVALID',
  'RC012_CANARY_TRANSITION_RECOVERY_AMBIGUOUS',
  'RC012_CANARY_TRANSITION_RECOVERY_COLLISION',
  'RC012_CANARY_TRANSITION_RECOVERY_CONFIG_DRIFT',
  'RC012_CANARY_TRANSITION_RECOVERY_INVALID',
  'RC012_CANARY_TRANSITION_RECOVERY_PACKAGE_CHANGED',
  'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED',
  'RC012_CANARY_TRANSITION_RECOVERY_WITNESS_DENIED',
  'RC012_CANARY_TRANSITION_REPLACE_FAILED',
  'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED',
  'RC012_CANARY_TRANSITION_SOURCE_HEAD_DRIFT',
  'RC012_CANARY_TRANSITION_SOURCE_PIN_EFFECT_UNVERIFIED',
  'RC012_CANARY_TRANSITION_SOURCE_PIN_AMBIGUOUS',
  'RC012_CANARY_TRANSITION_SOURCE_PIN_INVALID',
  'RC012_CANARY_TRANSITION_STARTUP_LISTENERS_NOT_VERIFIED',
  'RC012_CANARY_TRANSITION_STARTUP_PROCESS_UNTRUSTED',
  'RC012_CANARY_TRANSITION_TASK_ACTION_INVALID',
  'RC012_CANARY_TRANSITION_TASK_CHANGED_DURING_STOP',
  'RC012_CANARY_TRANSITION_TASK_EFFECT_UNVERIFIED',
  'RC012_CANARY_TRANSITION_TASK_NOT_READY',
  'RC012_CANARY_TRANSITION_TASK_NOT_RUNNING',
  'RC012_CANARY_TRANSITION_TASK_NOT_SUSPENDED',
  'RC012_CANARY_TRANSITION_TASK_STATE_UNVERIFIED',
  'RC012_CANARY_TRANSITION_UNRESOLVED_RECOVERY_PRESENT',
  'UNIVERSAL_NATIVE_NSIS_EFFECT_FAILED',
  'UNIVERSAL_NATIVE_POST_EFFECT_VERIFICATION_FAILED',
  'UNIVERSAL_NATIVE_ROLLBACK_VERIFICATION_FAILED',
  'EACCES','EPERM','ENOENT',
]);
function classifiedNativeFailure(code){
  return typeof code==='string'&&DIAGNOSTIC_NATIVE_FAILURE_CODES.has(code)
    ?code:'FAILED_VERIFICATION';
}

// Preserve owner-A caller semantics while admitting only explicit source-defined codes.
const journalFailureCode=classifiedNativeFailure;
const required=['inspect','snapshot','install','verify','restore'];
const CONNECTION_BASELINE_SCHEMA='rc-native-connection-baseline-v1';
const CONNECTION_PROOF_SCHEMA='rc-native-connection-proof-v1';
// Only a trusted, owner-native route adapter may supply these records.
// In particular, localhost /health alone does NOT prove the current ChatGPT
// connector, trusted ingress or the identity of the owner-selected Tunnel.
const sameKeys=(x,keys)=>x&&Object.getPrototypeOf(x)===Object.prototype
  &&Object.keys(x).sort().join(',')===keys.slice().sort().join(',');
function connectionBaseline(v,platform){
  assert(sameKeys(v,['schema','platform','previousBindingSha256',
    'candidateBindingSha256',
    'nativeOwnerBound','legacyRouteHealthy','sameAccountPinned',
    'activeRouteKind','otherAccountRoutesPreserved','workerGrantIssued']),
    'NATIVE_CONNECTION_BASELINE_UNTRUSTED');
  assert(v.schema===CONNECTION_BASELINE_SCHEMA&&v.platform===platform
    &&HASH.test(v.previousBindingSha256)
    &&HASH.test(v.candidateBindingSha256)
    &&v.candidateBindingSha256!==v.previousBindingSha256
    &&v.nativeOwnerBound===true&&v.legacyRouteHealthy===true
    &&v.activeRouteKind==='LEGACY'
    &&v.sameAccountPinned===true&&v.otherAccountRoutesPreserved===true
    &&v.workerGrantIssued===false,
    'NATIVE_CONNECTION_BASELINE_UNTRUSTED');
  return Object.freeze({...v});
}
function connectionProof(v,plan,baseline,{restored=false}={}){
  const keys=['schema','platform','sourceCommit','nativePackageSha256',
    'packageVersion','previousBindingSha256','activeBindingSha256',
    'activeRouteKind','nativeOwnerBound',
    'currentChatConnectorVerified','protectedIngressAuthenticated',
    'rollbackRouteRetained','otherAccountRoutesPreserved','workerGrantIssued'];
  assert(sameKeys(v,keys)&&v.schema===CONNECTION_PROOF_SCHEMA
    &&v.platform===plan.platform
    &&v.previousBindingSha256===baseline.previousBindingSha256
    &&HASH.test(v.activeBindingSha256)
    &&(restored?v.activeRouteKind==='LEGACY'
      &&v.activeBindingSha256===baseline.previousBindingSha256
      :v.activeRouteKind==='NATIVE_CONNECTION'
        &&v.activeBindingSha256===baseline.candidateBindingSha256)
    &&v.nativeOwnerBound===true&&v.currentChatConnectorVerified===true
    &&v.otherAccountRoutesPreserved===true&&v.workerGrantIssued===false
    &&v.sourceCommit===plan.expectedCommit
    // Route rollback precedes package rollback. The exact candidate package
    // remains installed until the route is independently restored.
    &&v.nativePackageSha256===plan.candidate.sha256
    &&v.packageVersion===plan.candidate.version
    &&(restored?v.rollbackRouteRetained===false
      &&v.protectedIngressAuthenticated===false
      :v.rollbackRouteRetained===true
        &&v.protectedIngressAuthenticated===true),
    restored?'NATIVE_CONNECTION_ROLLBACK_UNVERIFIED':
      'NATIVE_CONNECTION_POST_EFFECT_UNVERIFIED');
  return Object.freeze({...v});
}

const safeString=v=>typeof v==='string'&&v.length>0&&v.length<=256
  &&!/[\u0000-\u001f\u007f]/.test(v);

export function verifyNativePlanInput(value){
  assert(value&&Object.getPrototypeOf(value)===Object.prototype
    &&[6,7].includes(Object.keys(value).length)
    &&Object.keys(value).sort().join(',')===
      (Object.keys(value).length===6
        ? 'architecture,candidate,expectedCommit,platform,previous,product'
        : 'architecture,candidate,expectedCommit,installationKind,platform,previous,product')
      .split(',').sort().join(','),
    'UNIVERSAL_NATIVE_PLAN_SHAPE_INVALID');
  assert(value.product===PRODUCT&&['linux','windows'].includes(value.platform)
    &&['x64','arm64'].includes(value.architecture)&&SHA.test(value.expectedCommit),
    'UNIVERSAL_NATIVE_PLAN_IDENTITY_INVALID');
  const installationKind=value.installationKind??'upgrade';
  assert(['fresh','upgrade'].includes(installationKind),
    'UNIVERSAL_NATIVE_INSTALLATION_KIND_INVALID');
  if(installationKind==='upgrade')
    assert(value.previous!==null,
      'UNIVERSAL_NATIVE_UPGRADE_PREVIOUS_REQUIRED');
  for(const which of ['candidate','previous']){
    const item=value[which];
    if(which==='previous'&&installationKind==='fresh'&&item===null)continue;
    assert(item&&Object.getPrototypeOf(item)===Object.prototype
      &&Object.keys(item).sort().join(',')==='path,sha256,version',
      'UNIVERSAL_NATIVE_ARTIFACT_SHAPE_INVALID');
    assert(safeString(item.path)&&HASH.test(item.sha256)
      &&releaseParts(item.version)!==null,
      'UNIVERSAL_NATIVE_ARTIFACT_ID_INVALID');
  }
  if(value.previous!==null){
    assert(increasingRelease(value.candidate.version,value.previous.version),
      'UNIVERSAL_NATIVE_VERSION_ORDER_INVALID');
    assert(value.candidate.path!==value.previous.path
      &&value.candidate.sha256!==value.previous.sha256,
      'UNIVERSAL_NATIVE_ROLLBACK_IDENTITY_COLLISION');
  }
  return Object.freeze({
    product:PRODUCT,platform:value.platform,architecture:value.architecture,
    installationKind,expectedCommit:value.expectedCommit,
    candidate:Object.freeze({...value.candidate}),
    previous:value.previous===null?null:Object.freeze({...value.previous})
  });
}
function exactSnapshot(value){
  assert(value&&Object.getPrototypeOf(value)===Object.prototype,
    'UNIVERSAL_NATIVE_SNAPSHOT_INVALID');
  const hasPackage=value.registeredInstallCount===1
    &&safeString(value.version)&&VERSION.test(value.version);
  const empty=value.registeredInstallCount===0&&value.version===null;
  assert((hasPackage||empty)
    &&value.product===PRODUCT&&value.format==='native'
    &&value.integrityVerified===true,
    'UNIVERSAL_NATIVE_BASELINE_NOT_ADMITTED');
  assert(value.runtime&&Object.getPrototypeOf(value.runtime)===Object.prototype
    &&value.runtime.liveCoreCutover===false
    &&value.runtime.ownerGrantIssued===false
    &&value.runtime.existingTunnelModified===false,
    'UNIVERSAL_NATIVE_RUNTIME_SCOPE_INVALID');
  assert(typeof value.runtime.fingerprint==='string'
    &&HASH.test(value.runtime.fingerprint),
    'UNIVERSAL_NATIVE_RUNTIME_FINGERPRINT_INVALID');
  return value;
}
function identity(spec,before){
  const values=[
    TRANSACTION_SCHEMA,spec.product,spec.platform,spec.architecture,
    spec.installationKind,spec.expectedCommit,spec.candidate.version,spec.candidate.sha256,
    spec.previous?.version??'NATIVE_ABSENCE',
    spec.previous?.sha256??'NO_ROLLBACK_ARTIFACT',
    // Distinct pre-effect package states must never share an approval ID.
    // Planning at baseline retains exactly the APPLY ID; at candidate, the
    // same manifest plans a distinct ROLLBACK ID.
    before.version??'NATIVE_ABSENCE',before.registeredInstallCount,
    before.runtime.fingerprint
  ];
  return sha(values.join('\0'));
}
function sameRuntime(before,after){
  return before.runtime.fingerprint===after.runtime.fingerprint
    &&after.runtime.liveCoreCutover===false
    &&after.runtime.ownerGrantIssued===false
    &&after.runtime.existingTunnelModified===false;
}
function compatibleObserved(observed,spec){
  return observed.product===PRODUCT&&observed.format==='native'
    &&observed.integrityVerified===true
    &&(observed.registeredInstallCount===1
      &&typeof observed.version==='string'
      ||observed.registeredInstallCount===0&&observed.version===null);
}
const outcome=(status,plan,extra={})=>Object.freeze({
  schema:TRANSACTION_SCHEMA,status,transactionId:plan.transactionId,
  product:PRODUCT,platform:plan.platform,
  beforeVersion:plan.installedVersion,candidateVersion:plan.candidate.version,
  ...extra,
  productionCutover:false,workerGrantIssued:false,
  otherAccountTunnelChanged:false
});
/**
 * Adapter: inspect(artifact) -> metadata {product,platform,architecture,
 *   version,sha256,format:'native'} after OS-native package inspection;
 * snapshot() -> exactSnapshot(), install(candidate,plan),
 * verify(candidate,plan) -> exactSnapshot(), restore(previous,plan).
 *
 * Journal: claim(id) (exclusive, no auto stale-lock removal), write(stage,details),
 * close() releases only the owned lock. A failed/uncertain effect is reconciled
 * BEFORE another install; retries are intentionally not automatic.
 *
 * approve(plan) must perform owner-visible authorization before ANY native
 * effect. An approved package upgrade is NOT a J01 Worker grant or cutover.
 */
export async function executeNativeTransaction({
  action='plan',input,adapter,journal,approve,connectionMigration=null
}={}){
  assert(['plan','apply','rollback'].includes(action),
    'UNIVERSAL_NATIVE_ACTION_INVALID');
  const spec=verifyNativePlanInput(input);
  assert(adapter&&required.every(k=>typeof adapter[k]==='function'),
    'UNIVERSAL_NATIVE_ADAPTER_INCOMPLETE');
  if(spec.installationKind==='fresh'
    &&typeof adapter.uninstall!=='function')
    fail('UNIVERSAL_NATIVE_FRESH_UNINSTALL_ADAPTER_REQUIRED');
  if(connectionMigration!==null){
    assert(action!=='rollback'&&spec.installationKind==='upgrade'
      &&connectionMigration&&['inspect','activate','verify','restore','verifyRestored']
      .every(k=>typeof connectionMigration[k]==='function'),
      'NATIVE_CONNECTION_ADAPTER_INCOMPLETE');
  }
  const [candidate,previous,before]=await Promise.all([
    adapter.inspect(spec.candidate),
    spec.previous===null?Promise.resolve(null):adapter.inspect(spec.previous),
    adapter.snapshot()
  ]);
  for(const [given,seen] of [[spec.candidate,candidate],
    ...(spec.previous===null?[]:[[spec.previous,previous]])]){
    assert(seen&&seen.product===spec.product&&seen.platform===spec.platform
      &&seen.architecture===spec.architecture&&seen.format==='native'
      &&seen.version===given.version&&seen.sha256===given.sha256,
      'UNIVERSAL_NATIVE_OS_PACKAGE_IDENTITY_MISMATCH');
  }
  exactSnapshot(before);
  assert(compatibleObserved(before,spec),'UNIVERSAL_NATIVE_STATE_UNTRUSTED');
  const atBaseline=spec.installationKind==='fresh'
    ?before.version===null&&before.registeredInstallCount===0
    :before.version===spec.previous?.version&&before.registeredInstallCount===1;
  const atCandidate=before.version===spec.candidate.version
    &&before.registeredInstallCount===1;
  assert(atBaseline||atCandidate,'UNIVERSAL_NATIVE_INSTALLED_VERSION_DRIFT');
  // Local package-manager integrity + matching version do not authenticate
  // installed bytes against the signed candidate and source commit. Until a
  // trusted OS-native installed-payload attestation is implemented, even an
  // injected adapter's own claimed receipt cannot authorize route-only reuse.
  // Deny before route inspection, approval, journal claim or any effect.
  if(connectionMigration!==null&&atCandidate)
    fail('NATIVE_CONNECTION_INSTALLED_PAYLOAD_IDENTITY_UNVERIFIED');
  const routeBaseline=connectionMigration===null?null:connectionBaseline(
    await connectionMigration.inspect(),spec.platform);
  const transactionId=routeBaseline===null?identity(spec,before):
    sha([identity(spec,before),'OWNER_TIER_A_CUTOVER_V1',
      routeBaseline.previousBindingSha256,
      routeBaseline.candidateBindingSha256].join('\\0'));
  const plan=Object.freeze({
    ...spec,transactionId,
    baselineRuntimeFingerprint:before.runtime.fingerprint,
    installedVersion:before.version,
    rollbackArtifactVerified:spec.previous!==null,
    rollbackExecutionVerified:false,
    rollbackTarget:spec.installationKind==='fresh'
      ?'NATIVE_ABSENCE':spec.previous.version,
    expectedCommitIsAssertionOnly:true,
    crossAccountMutation:false,
    ownerConsentRequired:action!=='plan',
    cutoverRequiresSeparateAuthorization:routeBaseline===null,
    connectionMigrationRequested:routeBaseline!==null,
    ...(routeBaseline?{
      originalChatBindingSha256:routeBaseline.previousBindingSha256,
      targetChatBindingSha256:routeBaseline.candidateBindingSha256
    }:{})
  });
  if(action==='plan')return outcome(atCandidate
    ?routeBaseline?'READY_TO_ROUTE_CUTOVER':'ALREADY_INSTALLED'
    :spec.installationKind==='fresh'?'READY_TO_FIRST_INSTALL':'READY_TO_APPLY',plan,{
    plan,packageOnly:routeBaseline===null,approvalIssued:false,
    connectionMigrationVerified:false,
    sourceCommitVerified:false,independentReleaseProvenanceVerified:false
  });
  assert(journal&&['claim','write','close'].every(k=>typeof journal[k]==='function')
    &&typeof approve==='function',
    'UNIVERSAL_NATIVE_EFFECT_AUTHORITY_REQUIRED');
  assert(action==='apply'
    ?atBaseline||(routeBaseline!==null&&atCandidate):atCandidate,
    'UNIVERSAL_NATIVE_ACTION_BASELINE_MISMATCH');
  // Avoid a caller supplying an async "yes" without an owner approval contract.
  const granted=await approve(plan);
  assert(granted?.kind==='native-owner-install-approval'
    &&granted.transactionId===plan.transactionId
    &&granted.approved===true,
    'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED');
  await journal.claim(plan.transactionId);
  try{
    // A failure before INTENT_COMMITTED cannot have invoked a native effect.
    // Persist that distinct terminal state; do not claim the external runtime is unchanged.
    try{
      const fresh=exactSnapshot(await adapter.snapshot());
      assert(fresh.version===before.version&&sameRuntime(before,fresh),
        'UNIVERSAL_NATIVE_PRE_EFFECT_DRIFT');
      if(routeBaseline){
        const latest=connectionBaseline(await connectionMigration.inspect(),spec.platform);
        assert(latest.previousBindingSha256===routeBaseline.previousBindingSha256
          &&latest.candidateBindingSha256===routeBaseline.candidateBindingSha256,
          'NATIVE_CONNECTION_PRE_EFFECT_DRIFT');
      }
    }catch(error){
      await journal.write('PRE_EFFECT_ABORTED',{action,reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
      throw error;
    }
    const primary=action==='apply'||spec.installationKind==='fresh'
      ?spec.candidate:spec.previous;
    const desiredVersion=action==='rollback'&&spec.installationKind==='fresh'
      ?null:primary.version;
    await journal.write('INTENT_COMMITTED',{
      transactionId:plan.transactionId,action,version:desiredVersion
    });
    let primaryFailureReason='FAILED_VERIFICATION',routeEffectStarted=false,
      routeBaselineDriftObserved=false,phase='NATIVE_EFFECT';
    const nativeEffectNeeded=!(routeBaseline&&atCandidate);
    try{
      if(nativeEffectNeeded){
        await journal.write('NATIVE_EFFECT_STARTED',{action,version:desiredVersion});
        if(action==='apply')await adapter.install(primary,plan);
        else if(spec.installationKind==='fresh')await adapter.uninstall(spec.candidate,plan);
        else await adapter.restore(primary,plan);
      }else{
        // Already-installed 0.12 is the baseline. Do not reinstall it merely
        // because ChatGPT has not yet been routed to the proven Native Core.
        await journal.write('NATIVE_PACKAGE_REUSED',{action:'apply',
          version:desiredVersion});
      }
      phase='POST_EFFECT_VERIFY';
      const after=exactSnapshot(await adapter.verify(primary,plan));
      assert(after.version===desiredVersion&&compatibleObserved(after,spec)
        &&after.registeredInstallCount===(desiredVersion===null?0:1)
        &&sameRuntime(before,after),
        'UNIVERSAL_NATIVE_POST_EFFECT_VERIFICATION_FAILED');
      if(routeBaseline){
        phase='ROUTE_EFFECT';
        // A route that drifted DURING package installation may already be
        // owned by another transaction. Do not roll back its package behind
        // that route: preserve the native lock for owner reconciliation.
        try{
          const current=connectionBaseline(await connectionMigration.inspect(),spec.platform);
          assert(current.previousBindingSha256===routeBaseline.previousBindingSha256
            &&current.candidateBindingSha256===routeBaseline.candidateBindingSha256,
            'NATIVE_CONNECTION_PRE_EFFECT_DRIFT');
        }catch{
          routeBaselineDriftObserved=true;
          await journal.write('NEEDS_MANUAL_RECONCILIATION',{action:'apply',
            reason:'ROUTE_BASELINE_DRIFT'});
          fail('NATIVE_CONNECTION_ROUTE_DRIFT_RECONCILE');
        }
        // Package and client connection route share this ONE native journal, transaction
        // identity and owner-visible approval. J01/Worker is never granted.
        await journal.write('ROUTE_EFFECT_STARTED',{action:'apply',version:desiredVersion});
        routeEffectStarted=true;
        await connectionMigration.activate({plan,baseline:routeBaseline});
        connectionProof(await connectionMigration.verify({plan,baseline:routeBaseline}),
          plan,routeBaseline);
        await journal.write('ROUTE_VERIFIED',{action:'apply',version:desiredVersion});
      }
      await journal.write('VERIFIED',{action,version:desiredVersion});
      return outcome(action==='apply'
        ?spec.installationKind==='fresh'
          ?'NATIVE_PACKAGE_FIRST_INSTALLED':routeBaseline
            ?nativeEffectNeeded?'NATIVE_PACKAGE_CONNECTION_MIGRATION_VERIFIED':
              'NATIVE_INSTALLED_CONNECTION_MIGRATION_VERIFIED'
            :'NATIVE_PACKAGE_UPGRADED'
        :'NATIVE_PACKAGE_ROLLED_BACK',plan,{
        packageOnly:routeBaseline===null,approvalIssued:true,
        connectionMigrationVerified:routeBaseline!==null,
        nativePackageEffectPerformed:nativeEffectNeeded,
        observedVersion:after.version,reversible:action==='apply'
      });
    }catch(error){
      // A caller-controlled code getter may change or throw: read it once.
      let primaryCode=null;
      try{primaryCode=error?.code;}catch{}
      primaryFailureReason=journalFailureCode(primaryCode);
      // Persist bounded public phase and exact allowlisted code only.
      await journal.write('NATIVE_EFFECT_FAILURE_CLASSIFIED',{
        action,reason:phase+':'+primaryFailureReason
      });
      // Owner Canary recovery is a separate protected runtime invariant.
      // An unchanged NSIS version or generic process digest cannot prove it.
      // Do not release the journal lock or replay an uncertain package effect.
      if(primaryCode==='RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'){
        await journal.write('NEEDS_MANUAL_RECONCILIATION',{
          action,reason:'CANARY_RECOVERY_UNVERIFIED'
        });
        throw error;
      }
      // The exact route was externally changed before our route effect.
      // No automatic package rollback is safe until that drift is reconciled.
      if(routeBaselineDriftObserved)
        throw error;
      if(routeEffectStarted){
        try{
          await journal.write('ROUTE_ROLLBACK_STARTED',{action:'apply',
            reason:'ROUTE_VERIFICATION_FAILED'});
          await connectionMigration.restore({plan,baseline:routeBaseline});
          connectionProof(await connectionMigration.verifyRestored({plan,baseline:routeBaseline}),
            plan,routeBaseline,{restored:true});
          // Re-observe the baseline independently before old-package recovery.
          const now=connectionBaseline(await connectionMigration.inspect(),spec.platform);
          assert(now.previousBindingSha256===routeBaseline.previousBindingSha256
            &&now.candidateBindingSha256===routeBaseline.candidateBindingSha256,
            'NATIVE_CONNECTION_ROLLBACK_UNVERIFIED');
          await journal.write('ROUTE_ROLLBACK_VERIFIED',{action:'apply'});
        }catch{
          await journal.write('NEEDS_MANUAL_RECONCILIATION',{action:'apply',
            reason:'ROUTE_ROLLBACK_UNVERIFIED'});
          fail('NATIVE_CONNECTION_ROLLBACK_UNVERIFIED');
        }
      }
    }
    // An installer error does NOT establish that installation did not occur.
    // Reconcile once, do not re-run an unknown native effect. For apply only,
    // restore the exact old package when candidate state is positively proven.
    let observed;
    try{observed=exactSnapshot(await adapter.snapshot());}
    catch{await journal.write('NEEDS_MANUAL_RECONCILIATION',{
      action,reason:'OBSERVATION_UNAVAILABLE'
    });fail('UNIVERSAL_NATIVE_EFFECT_OUTCOME_UNKNOWN');}
    if(observed.version===before.version&&compatibleObserved(observed,spec)
      &&sameRuntime(before,observed)){
      await journal.write('NO_CHANGE_VERIFIED',{
        action,reason:primaryFailureReason
      });
      fail('UNIVERSAL_NATIVE_EFFECT_FAILED_BASELINE_PRESERVED');
    }
    if(action==='apply'&&observed.version===spec.candidate.version
      &&compatibleObserved(observed,spec)&&sameRuntime(before,observed)){
      await journal.write('ROLLBACK_STARTED',{
        reason:primaryFailureReason
      });
      try{
        if(spec.installationKind==='fresh')
          await adapter.uninstall(spec.candidate,plan);
        else await adapter.restore(spec.previous,plan);
        const restored=exactSnapshot(await adapter.verify(spec.previous,plan));
        assert(restored.version===before.version
          &&restored.registeredInstallCount===before.registeredInstallCount
          &&sameRuntime(before,restored),
          'UNIVERSAL_NATIVE_ROLLBACK_VERIFICATION_FAILED');
        await journal.write('ROLLBACK_VERIFIED',{
          reason:primaryFailureReason
        });
      }catch{
        await journal.write('NEEDS_MANUAL_RECONCILIATION',{
          action,reason:'ROLLBACK_UNVERIFIED'
        });fail('UNIVERSAL_NATIVE_ROLLBACK_UNVERIFIED');
      }
      fail('UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK');
    }
    await journal.write('NEEDS_MANUAL_RECONCILIATION',{
      action,reason:'UNKNOWN_NATIVE_STATE'
    });
    fail('UNIVERSAL_NATIVE_EFFECT_OUTCOME_UNKNOWN');
  }finally{
    await journal.close();
  }
}
