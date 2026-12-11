// Fixed-scope owner-local Worker grant administration for ONE read-only canary.
// This is NOT a network endpoint, automatic permission grant, or production
// bootstrap by itself. Each mutation enters V2GrantRegistry's real native
// owner-consent authorizer, with a matching live J01 binding. No caller-supplied
// worker/owner identity, target, tool, or grant expiry is accepted.
import {isProxy} from 'node:util/types';
import {deriveWorkerId} from './worker-identity-authority.mjs';
import {deriveV101PrivatePairSessionHandle} from './private-pair-native-owner-stack.mjs';
import {normalizeV2Route} from './v2-routing-contract.mjs';

const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_OWNER_CANARY_GRANT_MS=5*60_000; // bounded by the exact native J01 epoch
// A signed registration cannot outlive the narrower, 120s signer policy.
// This does not extend or silently alter the parent native-owner grant.
const MAX_SIGNED_WORKER_REGISTRATION_MS=120_000;
// Conservative lead for the separately attested native signer path.
const SIGNED_WORKER_RENEW_BEFORE_MS=75_000;
// Only source-owned, literal native security codes can enter a diagnostic.
// Caller-supplied prefix-shaped codes and unexpected runtime values are redacted.
const SAFE_SIGNED_WORKER_RENEWAL_CODES=new Set([
  'NATIVE_OWNER_ADMIN_BOOTSTRAP_REQUIRED',
  'NATIVE_OWNER_ADMIN_CONTEXT_INVALID',
  'NATIVE_OWNER_ADMIN_POLICY_TOO_LARGE',
  'NATIVE_OWNER_ADMIN_REQUEST_INVALID',
  'NATIVE_OWNER_ADMIN_WORKER_INVALID',
  'NATIVE_OWNER_LOGIND_RESPONSE_INCOMPLETE',
  'NATIVE_OWNER_LOGIND_RESPONSE_INVALID',
  'NATIVE_OWNER_LOGIND_UNAVAILABLE',
  'RC012_ADMIN_DESCRIPTOR_ATOMIC_MOVED',
  'RC012_EVIDENCE_WORKER_KEY_UNCLASSIFIED',
  'RC012_RENEW_NATIVE_SIGNER_UNCLASSIFIED',
  'RC012_RENEW_SIGNED_REGISTRY_WRITE_UNCLASSIFIED',
  'RC012_WINDOWS_ADMIN_ACTION_DENIED',
  'RC012_WINDOWS_ADMIN_ALREADY_STARTED',
  'RC012_WINDOWS_ADMIN_BOOTSTRAP_INVALID',
  'RC012_WINDOWS_ADMIN_CHANNEL_FILE_UNTRUSTED',
  'RC012_WINDOWS_ADMIN_CHANNEL_OWNERSHIP_UNCERTAIN',
  'RC012_WINDOWS_ADMIN_CLIENT_ARGUMENTS_INVALID',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_ABSENT',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_CHANGED',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNAVAILABLE',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNTRUSTED',
  'RC012_WINDOWS_ADMIN_CLIENT_MULTIPLE_LIVE_CHANNELS',
  'RC012_WINDOWS_ADMIN_CLIENT_TOO_MANY_CHANNELS',
  'RC012_WINDOWS_ADMIN_CLOSED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_CHANGED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_OWNER_UNPROVEN',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_SCOPE_INVALID',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_UNSAFE',
  'RC012_WINDOWS_ADMIN_OWNER_CHANGED',
  'RC012_WINDOWS_ADMIN_REQUEST_INVALID',
  'RC012_WINDOWS_ADMIN_REQUEST_UNAUTHENTICATED',
  'RC012_WINDOWS_ADMIN_SIGNED_REGISTRATION_REQUIRED',
  'RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED',
  'RC012_WORKER_SIGNING_INTENT_INVALID',
  'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED',
  'V012_OWNER_GRANT_BATCH_UNTRUSTED',
  'V012_OWNER_GRANT_BOOTSTRAP_REQUIRED',
  'V012_OWNER_GRANT_CLOCK_INVALID',
  'V012_OWNER_GRANT_EXACT_CANARY_REQUIRED',
  'V012_OWNER_GRANT_NATIVE_J01_REQUIRED',
  'V012_OWNER_GRANT_NATIVE_ROUTE_CHANGED',
  'V012_OWNER_GRANT_OWNER_CHANGED',
  'V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED',
  'V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_GRANT_RECORD_INVALID',
  'V012_OWNER_GRANT_REVOKE_NO_CURRENT_WORKER',
  'V012_OWNER_GRANT_REVOKE_POST_CONSENT_UNVERIFIED',
  'V012_OWNER_GRANT_SIGNED_REGISTRATION_AUTHORITY_REQUIRED',
  'V012_OWNER_GRANT_SIGNED_REGISTRATION_INVALID',
  'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED',
  'V012_OWNER_OPERATION_POLICY_EMPTY',
  'V012_OWNER_OPERATION_POLICY_NOT_CONFIGURED',
  'V012_OWNER_OPERATION_POLICY_OWNER_CHANGED',
  'V012_OWNER_OPERATION_POLICY_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_OPERATION_POLICY_REVOKE_UNVERIFIED',
  'V012_OWNER_PERSISTENT_PAIR_EMPTY_POLICY',
  'V012_OWNER_PERSISTENT_PAIR_NOT_CONFIGURED',
  'V012_OWNER_PERSISTENT_PAIR_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_PERSISTENT_PAIR_RESTORE_NOT_CONFIGURED',
  'V012_OWNER_POLICY_SCOPE_PROVIDER_INVALID',
  'V012_OWNER_SIGNED_RENEWAL_BOOTSTRAP_REQUIRED',
  'V012_OWNER_SIGNED_RENEWAL_NOT_CONFIGURED',
  'V2_GRANT_ABSOLUTE_DIRECTORY_REQUIRED',
  'V2_GRANT_ADMIN_AUTH_REQUIRED',
  'V2_GRANT_ADMIN_PROVIDER_REQUIRED',
  'V2_GRANT_ALIAS_NOT_ALLOWED',
  'V2_GRANT_EXPECTED_REVISION_REQUIRED',
  'V2_GRANT_IDENTIFIER_INVALID',
  'V2_GRANT_JOURNAL_MODE',
  'V2_GRANT_NOT_FOUND',
  'V2_GRANT_REASON_REQUIRED',
  'V2_GRANT_REQUIRED',
  'V2_GRANT_REVISION_CONFLICT',
  'V2_GRANT_SCHEMA_MIGRATION_REQUIRED',
  'V2_GRANT_SCHEMA_TOO_NEW',
  'V2_GRANT_STATUS_INVALID',
  'V2_GRANT_TOOL_INVALID',
  'V2_OWNER_PAIR_BINDING_REUSE',
  'V2_OWNER_PAIR_CLOCK_INVALID',
  'V2_OWNER_PAIR_ENROLLMENT_INVALID',
  'V2_OWNER_PAIR_EPOCH_CHANGED',
  'V2_OWNER_PAIR_EXISTING_ACTIVE',
  'V2_OWNER_PAIR_EXISTING_OR_REPLAYED',
  'V2_OWNER_PAIR_NATIVE_APPROVAL_REQUIRED',
  'V2_OWNER_PAIR_POLICY_ACTIVE_EPOCH_CONFLICT',
  'V2_OWNER_PAIR_POLICY_IDENTITY_CHANGED',
  'V2_OWNER_PAIR_RESERVED_SCOPE',
  'V2_OWNER_PAIR_RESTORE_EPOCH_CHANGED',
  'V2_OWNER_PAIR_RESTORE_INVALID',
  'V2_OWNER_PAIR_RESTORE_SCOPE_CHANGED',
  'V2_OWNER_PAIR_WORKER_IDENTITY_CHANGED',
  'V2_PERSISTENT_PAIR_IDENTITY_INVALID',
  'V2_SESSION_BINDING_CHANGED',
  'V2_SESSION_BINDING_CHANGED_DURING_CONSENT',
  'V2_SESSION_BINDING_EXISTS',
  'V2_SESSION_BINDING_EXPIRED',
  'V2_SESSION_BINDING_REVOKED',
  'V2_SESSION_CAPACITY_REACHED',
  'V2_SESSION_CLOCK_INVALID',
  'V2_SESSION_HANDLE_REQUIRED',
  'V2_SESSION_NATIVE_SEAT_REQUIRED',
  'V2_SESSION_NOT_BOUND',
  'V2_SESSION_OWNER_BOOTSTRAP_REQUIRED',
  'V2_SESSION_OWNER_CHANGED',
  'V2_SESSION_OWNER_CONSENT_REQUIRED',
  'V2_SESSION_OWNER_IDENTITY_REQUIRED',
  'V2_SESSION_PERSISTENT_GRANT_ABSENT',
  'V2_SESSION_PERSISTENT_GRANT_CHANGED',
  'V2_SESSION_PERSISTENT_GRANT_INVALID',
  'V2_SESSION_PERSISTENT_GRANT_REVOKED',
  'V2_SESSION_PERSISTENT_RESOLVER_REQUIRED',
  'V2_SESSION_PERSISTENT_REVOKE_GRANT_REGISTRY_REQUIRED',
  'V2_SESSION_PLATFORM_ATTESTATION_REQUIRED',
  'V2_SESSION_REVOKE_AUTH_REQUIRED',
  'V2_SESSION_TOKEN_BINDING_EXISTS',
  'V2_SESSION_TRUST_LOST',
  'V2_SESSION_TRUST_OBSERVATION_UNAVAILABLE',
  'V2_WORKER_GRANT_ACTIVE_EPOCH_CONFLICT',
  'V2_WORKER_GRANT_ADMIN_AUTH_REQUIRED',
  'V2_WORKER_GRANT_CLOCK_INVALID',
  'V2_WORKER_GRANT_EPOCH_REUSE',
  'V2_WORKER_GRANT_EXPECTED_REVISION_REQUIRED',
  'V2_WORKER_GRANT_EXPIRY_INVALID',
  'V2_WORKER_GRANT_IDENTITY_INVALID',
  'V2_WORKER_GRANT_NOT_ACTIVE',
  'V2_WORKER_GRANT_NOT_FOUND',
  'V2_WORKER_GRANT_REASON_REQUIRED',
  'V2_WORKER_GRANT_REVISION_CONFLICT',
  'V2_WORKER_GRANT_ROUTE_MISMATCH',
  'V2_WORKER_GRANT_STATUS_INVALID',
  'V2_WORKER_GRANT_WORKER_IDENTITY_CHANGED',
  'V2_WORKER_POLICY_ACTIVE_EPOCH_CONFLICT',
  'V2_WORKER_POLICY_ADMIN_REQUEST_INVALID',
  'V2_WORKER_POLICY_DUPLICATE_SCOPE',
  'V2_WORKER_POLICY_EXPIRY_INVALID',
  'V2_WORKER_POLICY_IDENTITY_CHANGED',
  'V2_WORKER_POLICY_NATIVE_OWNER_REQUIRED',
  'V2_WORKER_POLICY_NOT_ACTIVE',
  'V2_WORKER_POLICY_PARENT_CHANGED',
  'V2_WORKER_POLICY_PARENT_INACTIVE',
  'V2_WORKER_POLICY_REQUIRES_BATCH_OWNER_CONSENT',
  'V2_WORKER_POLICY_SCOPE_INVALID',
  'V2_WORKER_TOOL_GRANT_ACTIVE_EPOCH_CONFLICT',
  'V2_WORKER_TOOL_GRANT_ADMIN_AUTH_REQUIRED',
  'V2_WORKER_TOOL_GRANT_EXPECTED_REVISION_REQUIRED',
  'V2_WORKER_TOOL_GRANT_EXPIRY_INVALID',
  'V2_WORKER_TOOL_GRANT_IDENTITY_CHANGED',
  'V2_WORKER_TOOL_GRANT_NOT_ACTIVE',
  'V2_WORKER_TOOL_GRANT_NOT_FOUND',
  'V2_WORKER_TOOL_GRANT_REASON_REQUIRED',
  'V2_WORKER_TOOL_GRANT_REVISION_CONFLICT',
  'V2_WORKER_TOOL_GRANT_STATUS_INVALID',
  'WORKER_IDENTITY_REGISTRY_WRITE_FAILED',
]);
// Fixed machine code even for legacy Error(message) throw sites.
export function safeSignedWorkerRenewalFailureCode(error){
 try{
  const c=error?.code??error?.workerIdentityCode??error?.workflowCode
    ??error?.grantCode??error?.message;
  return typeof c==='string'&&SAFE_SIGNED_WORKER_RENEWAL_CODES.has(c)
    ?c:'UNCLASSIFIED';
 }catch{return 'UNCLASSIFIED';}
}
const RENEW_STAGES=new Set(['OWNER_EVIDENCE','PARENT_POLICY',
  'SIGNED_REGISTRY_READ','SIGNED_REGISTER']);
const REGISTER_STAGES=new Set(['OWNER_EVIDENCE','PARENT_GRANT',
  'SIGNED_REGISTRY_READ','NATIVE_SIGNER','POST_SIGN_EVIDENCE',
  'SIGNED_REGISTRY_WRITE']);
// Only fixed, nonsecret stage names. Never log arbitrary error messages,
// error objects, request inputs, native witnesses, identities or keys.
export function safeSignedWorkerRenewalFailureStage(stage,error){
  const code=safeSignedWorkerRenewalFailureCode(error);
  return code==='UNCLASSIFIED'
    ?'UNCLASSIFIED_'+(RENEW_STAGES.has(stage)?stage:'OTHER')
    :code;
}
const OWNER_FIELDS=['source','hostId','profileId','principalId',
  'conversationId','bindingId','ownerSidHash','expiresAtMs'];
const EVIDENCE_FIELDS=['source','hostId','profileId','ownerSidHash',
  'keyId','deviceProvider','deviceIdHash','capabilityPolicyDigest',
  'attestedAtMs','expiresAtMs','verified'];
const fail=code=>{throw Object.assign(new Error(code),{code});};
const id=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const sha=x=>typeof x==='string'&&HEX.test(x);
function exact(value,fields){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==fields.length)fail('V012_OWNER_GRANT_RECORD_INVALID');
  return Object.freeze(Object.fromEntries(fields.map(k=>{
    const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))
      fail('V012_OWNER_GRANT_RECORD_INVALID');
    return [k,d.value];
  })));
}
function ownerMatches(a,b){return OWNER_FIELDS.every(k=>a[k]===b[k]);}

/**
 * This controller is callable only by the locally authenticated owner
 * administration interface (not MCP or Worker). The bootstrap must inject
 * real native key evidence, not a fixture or caller-selected device.
 * Consent is handled by the actual V2GrantRegistry native authorizer.
 */
export function createV012OwnerGrantAdministration({
  ownerStack,identity,resolveVerifiedWorkerKey,
  resolvePinnedCanaryRoute,workerAuthority,workerRegistry=null,
  resolveSignedWorkerEnvelope,resolveTrustedOperationScopes,
  maxOwnerGrantMs=MAX_OWNER_CANARY_GRANT_MS,
  signedAutoRenew=false,renewIntervalMs=15_000,now=Date.now
}={}){
  if(!identity||![identity.hostId,identity.profileId,identity.principalId].every(id)
    ||![identity.expectedTunnelIdHash,identity.expectedOwnerSidHash].every(sha)
    ||typeof resolveVerifiedWorkerKey!=='function'
    ||typeof resolvePinnedCanaryRoute!=='function'
    ||typeof now!=='function'
    ||!Number.isSafeInteger(maxOwnerGrantMs)
    ||maxOwnerGrantMs<1000||maxOwnerGrantMs>3600000
    ||typeof ownerStack?.nativeSessionBindings?.resolveNativeOwnerContext!=='function'
    ||typeof ownerStack.nativeSessionBindings.resolveNativeRoute!=='function'
    ||typeof ownerStack?.resolveOwnerContext!=='function'
    ||typeof ownerStack?.readCurrentOwnerSidHash!=='function'
    ||typeof ownerStack?.grantRegistry?.changeWorkerGrant!=='function'
    ||typeof ownerStack.grantRegistry.change!=='function'
    ||typeof ownerStack.grantRegistry.changeWorkerToolGrant!=='function')
    fail('V012_OWNER_GRANT_BOOTSTRAP_REQUIRED');
  if(resolveTrustedOperationScopes!==undefined
    &&typeof resolveTrustedOperationScopes!=='function')
    fail('V012_OWNER_POLICY_SCOPE_PROVIDER_INVALID');
  if((workerAuthority!==undefined||resolveSignedWorkerEnvelope!==undefined)
    &&(typeof workerAuthority?.registerSignedWorker!=='function'
      ||typeof resolveSignedWorkerEnvelope!=='function'))
    fail('V012_OWNER_GRANT_SIGNED_REGISTRATION_AUTHORITY_REQUIRED');
  if(signedAutoRenew&&(typeof workerRegistry?.get!=='function'
    ||typeof workerRegistry?.isRevoked!=='function'
    ||typeof workerAuthority?.registerSignedWorker!=='function'
    ||typeof resolveSignedWorkerEnvelope!=='function'
    ||!Number.isSafeInteger(renewIntervalMs)
    ||renewIntervalMs<1000||renewIntervalMs>30000))
    fail('V012_OWNER_SIGNED_RENEWAL_BOOTSTRAP_REQUIRED');
  const pair=deriveV101PrivatePairSessionHandle({
    profileId:identity.profileId,expectedTunnelIdHash:identity.expectedTunnelIdHash,
    expectedOwnerSidHash:identity.expectedOwnerSidHash
  });
  const registry=ownerStack.grantRegistry;
  const clock=()=>{
    const t=now();
    if(!Number.isSafeInteger(t)||t<0)fail('V012_OWNER_GRANT_CLOCK_INVALID');
    return t;
  };
  async function evidenceRead(stage,read){
    try{return await read();}
    catch(error){
      // Read-only native attestation can fail at several independent boundaries.
      // Never log arbitrary error contents, private witnesses, user/host IDs,
      // key material or OS session identifiers. Do not retry/approve implicitly.
      if(signedAutoRenew&&safeSignedWorkerRenewalFailureCode(error)==='UNCLASSIFIED')
        fail('RC012_EVIDENCE_'+stage+'_UNCLASSIFIED');
      throw error;
    }
  }
  // Only the trusted native owner-stack factory supplies this atomic route
  // plus owner-context projection. It still performs the FULL current J01,
  // persistent grant, OS seat, DPAPI and Tunnel verification on EACH call.
  // Never reuse a snapshot across actions, and independently sample again
  // after determining the exact permitted route.
  function projectOwnerAndRoute(batch){
    if(!batch||Object.getPrototypeOf(batch)!==Object.prototype
      ||Object.keys(batch).sort().join(',')!=='nativeRoute,ownerContext'
      ||!Object.isFrozen(batch))
      fail('V012_OWNER_GRANT_BATCH_UNTRUSTED');
    const context=batch.ownerContext;
    if(!context||Object.getPrototypeOf(context)!==Object.prototype
      ||!Object.isFrozen(context)
      ||Object.keys(context).sort().join(',')!==
        [...OWNER_FIELDS,'tunnelIdHash'].sort().join(','))
      fail('V012_OWNER_GRANT_BATCH_UNTRUSTED');
    const owner=exact(Object.fromEntries(OWNER_FIELDS.map(field=>{
      const descriptor=Object.getOwnPropertyDescriptor(context,field);
      if(!descriptor?.enumerable||!Object.hasOwn(descriptor,'value'))
        fail('V012_OWNER_GRANT_BATCH_UNTRUSTED');
      return [field,descriptor.value];
    })),OWNER_FIELDS);
    return Object.freeze({owner,context,
      route:normalizeV2Route(batch.nativeRoute)});
  }
  async function evidence(){
    const t=clock();
    const beforeSid=await evidenceRead('OWNER_SID_PRE',
      ()=>ownerStack.readCurrentOwnerSidHash());
    if(beforeSid!==identity.expectedOwnerSidHash)fail('V012_OWNER_GRANT_OWNER_CHANGED');
    const atomic=typeof ownerStack.resolveOwnerContextAndRoute==='function';
    const initial=atomic
      ?projectOwnerAndRoute(await evidenceRead('OWNER_BINDING_PRE',
        ()=>ownerStack.resolveOwnerContextAndRoute(pair)))
      :null;
    const before=initial?initial.owner:
      exact(await evidenceRead('OWNER_BINDING_PRE',
        ()=>ownerStack.nativeSessionBindings.resolveNativeOwnerContext(pair)),
        OWNER_FIELDS);
    if(before.source!=='native-owner-attested'
      ||before.hostId!==identity.hostId||before.profileId!==identity.profileId
      ||before.principalId!==identity.principalId||before.conversationId!==pair
      ||!sha(before.ownerSidHash)||before.ownerSidHash!==beforeSid
      ||typeof before.bindingId!=='string'||!/^[a-f0-9]{32,64}$/.test(before.bindingId)
      ||!Number.isSafeInteger(before.expiresAtMs)||before.expiresAtMs<=t)
      fail('V012_OWNER_GRANT_NATIVE_J01_REQUIRED');
    // Complete potentially slow native owner/route rechecks before obtaining
    // the short-lived Worker/Tunnel witness. The Worker attestor itself
    // rechecks the OS owner SID and pinned Tunnel after reading DPAPI.
    // Keep the same strict expiry, owner, route and binding comparisons.
    // In production one verified read binds route and context to the SAME
    // native epoch; legacy/fixture owners retain their old independent path.
    const [context,routeRaw]=initial?[initial.context,initial.route]:
      await Promise.all([
        evidenceRead('OWNER_CONTEXT',()=>ownerStack.resolveOwnerContext(pair)),
        evidenceRead('OWNER_ROUTE',()=>ownerStack.nativeSessionBindings.resolveNativeRoute(pair))
      ]);
    const route=normalizeV2Route(await evidenceRead('CANARY_ROUTE',
      ()=>resolvePinnedCanaryRoute(Object.freeze({
        nativeRoute:routeRaw,ownerContext:before,
        tool:'system_status',arguments:Object.freeze({})}))));
    const final=atomic
      ?projectOwnerAndRoute(await evidenceRead('OWNER_BINDING_POST',
        ()=>ownerStack.resolveOwnerContextAndRoute(pair)))
      :null;
    const after=final?final.owner:
      exact(await evidenceRead('OWNER_BINDING_POST',
        ()=>ownerStack.nativeSessionBindings.resolveNativeOwnerContext(pair)),
        OWNER_FIELDS);
    // The independently re-attested route cannot silently change target,
    // owner, account or session between the two security snapshots.
    if(final&&JSON.stringify(initial.route)!==JSON.stringify(final.route))
      fail('V012_OWNER_GRANT_NATIVE_ROUTE_CHANGED');
    const afterSid=await evidenceRead('OWNER_SID_POST',
      ()=>ownerStack.readCurrentOwnerSidHash());
    const key=exact(await evidenceRead('WORKER_KEY',
      ()=>resolveVerifiedWorkerKey()),EVIDENCE_FIELDS);
    const updated=clock();
    if(afterSid!==beforeSid||!ownerMatches(before,after)
      ||before.expiresAtMs<=updated
      ||context?.tunnelIdHash!==identity.expectedTunnelIdHash
      ||OWNER_FIELDS.some(k=>context[k]!==before[k])
      ||key.source!=='native-worker-key-attestor'||key.verified!==true
      ||key.hostId!==before.hostId||key.profileId!==before.profileId
      ||key.ownerSidHash!==beforeSid
      ||key.deviceProvider!=='native-key-store'
      ||![key.keyId,key.deviceIdHash,key.capabilityPolicyDigest].every(sha)
      ||!Number.isSafeInteger(key.attestedAtMs)||key.attestedAtMs>updated
      ||updated-key.attestedAtMs>60000
      ||!Number.isSafeInteger(key.expiresAtMs)||key.expiresAtMs<=updated
      ||route.hostId!==before.hostId||route.profileId!==before.profileId
      ||route.principalId!==before.principalId||route.conversationId!==before.conversationId
      ||route.target.kind!=='host-shell'||route.target.id!=='system-status'
      ||route.operationId!=='system-status-canary')
      fail('V012_OWNER_GRANT_EXACT_CANARY_REQUIRED');
    const workerId=deriveWorkerId({
      hostId:before.hostId,profileId:before.profileId,ownerSidHash:beforeSid,
      deviceProvider:key.deviceProvider,deviceIdHash:key.deviceIdHash,keyId:key.keyId
    });
    const workerContext=Object.freeze({
      hostId:before.hostId,profileId:before.profileId,
      principalId:before.principalId,conversationId:before.conversationId,
      bindingId:before.bindingId,workerId,keyId:key.keyId,
      ownerSidHash:beforeSid,deviceProvider:key.deviceProvider,
      deviceIdHash:key.deviceIdHash,tunnelProvider:'openai-secure-mcp-tunnel',
      tunnelIdHash:identity.expectedTunnelIdHash,
      capabilityPolicyDigest:key.capabilityPolicyDigest
    });
    return Object.freeze({workerContext,route,
      // A 4s signed Tunnel witness attests key identity at THIS instant.
      // It is not the lifetime of the owner-approved grant: a human native
      // confirmation may last longer than the attestation TTL. Every later
      // Worker action must freshly re-attest this exact owner+Tunnel+key.
      expiresAtMs:Math.min(after.expiresAtMs,updated+maxOwnerGrantMs)});
  }
  function sameWorkerGrant(grant,c,t){
    return grant?.status==='ACTIVE'&&grant.bindingId===c.bindingId
      &&grant.workerId===c.workerId&&grant.keyId===c.keyId
      &&grant.expiresAtMs>t;
  }
  const sameCanary=(before,after)=>after.workerContext.bindingId===before.workerContext.bindingId
    &&after.workerContext.workerId===before.workerContext.workerId
    &&after.workerContext.deviceIdHash===before.workerContext.deviceIdHash
    &&after.workerContext.capabilityPolicyDigest===before.workerContext.capabilityPolicyDigest
    &&after.route.operationId===before.route.operationId;
  async function approveExactTool(e,tool){
    const base=registry.read(e.route,tool);
    if(base?.status!=='ENABLED')await registry.change({
      route:e.route,tool,status:'ENABLED',
      expectedRevision:base?.revision??0,actor:identity.principalId,
      reason:'Owner-requested read-only Core migration canary'
    });
    const parent=registry.readWorkerGrant(e.workerContext);
    if(!sameWorkerGrant(parent,e.workerContext,clock()))
      fail('V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED');
    const grant=registry.readWorkerToolGrant(e.route,e.workerContext,tool);
    if(grant?.status!=='ENABLED'||grant.bindingId!==e.workerContext.bindingId
      ||grant.expiresAtMs<=clock())await registry.changeWorkerToolGrant({
      route:e.route,workerContext:e.workerContext,tool,status:'ENABLED',
      expectedRevision:grant?.revision??0,actor:identity.principalId,
      reason:'Owner-requested read-only Core migration canary',
      expiresAtMs:Math.min(e.expiresAtMs,parent.expiresAtMs)
    });
  }
  let autoRenewTimer=null;
  let autoRenewFlight=null;
  let renewDiagnosticsRemaining=12;
  let registerDiagnosticsRemaining=8;
  function reportRenewal(code){
    if(renewDiagnosticsRemaining<=0)return;
    renewDiagnosticsRemaining--;
    // Journal-only fixed, bounded reason; no owner, signer or request data.
    try{process.stderr.write('RC012_SIGNED_WORKER_RENEWAL '+code+'\n');}catch{}
  }
  const controller=Object.freeze({
    startSignedWorkerAutoRenewal(){
      if(!signedAutoRenew)fail('V012_OWNER_SIGNED_RENEWAL_NOT_CONFIGURED');
      if(autoRenewTimer)return false;
      autoRenewTimer=setInterval(()=>{
        if(autoRenewFlight)return;
        let stage='OWNER_EVIDENCE';
        autoRenewFlight=(async()=>{
          // Never issue grants, consent dialogs or Worker registration
          // before the owner explicitly approved and signed an enrollment.
          const e=await evidence();
          stage='PARENT_POLICY';
          const parent=registry.readWorkerGrant(e.workerContext);
          if(!sameWorkerGrant(parent,e.workerContext,clock())
            ||registry.isWorkerAllowed(e.route,e.workerContext,'worker.register')!==true)
            return;
          stage='SIGNED_REGISTRY_READ';
          const signed=await workerRegistry.get(e.workerContext.workerId);
          if(!signed||signed.claims?.bindingId!==e.workerContext.bindingId
            ||signed.claims?.grantRevision!==parent.revision
            ||await workerRegistry.isRevoked(e.workerContext.workerId,
              signed.claims.bindingId)
            ||signed.claims.expiresAtMs>clock()+SIGNED_WORKER_RENEW_BEFORE_MS)
            return;
          stage='SIGNED_REGISTER';
          const result=await controller.registerSignedWorker();
          if(result.registered===true&&!result.alreadyCurrent)
            reportRenewal('PASS');
        })().catch(error=>{
          // Continue fail-closed; classify only fixed machine codes.
          reportRenewal(safeSignedWorkerRenewalFailureStage(stage,error));
        }).finally(()=>{autoRenewFlight=null;});
      },renewIntervalMs);
      autoRenewTimer.unref?.();
      return true;
    },
    async stopSignedWorkerAutoRenewal(){
      if(autoRenewTimer)clearInterval(autoRenewTimer);
      autoRenewTimer=null;
      await autoRenewFlight;
    },
    async inspect(){
      const e=await evidence();
      const worker=registry.readWorkerGrant(e.workerContext);
      const base=registry.read(e.route,'system_status');
      const tool=registry.readWorkerToolGrant(e.route,e.workerContext,'system_status');
      return Object.freeze({nativeOwnerBound:true,workerActive:sameWorkerGrant(worker,e.workerContext,clock()),
        exactBaseEnabled:base?.status==='ENABLED',exactWorkerToolEnabled:tool?.status==='ENABLED',
        readOnlyCanaryAllowed:registry.isWorkerAllowed(e.route,e.workerContext,'system_status')});
    },
    async approveWorker(){
      const e=await evidence(),before=registry.readWorkerGrant(e.workerContext);
      if(sameWorkerGrant(before,e.workerContext,clock()))
        return Object.freeze({alreadyActive:true,revision:before.revision});
      const result=await registry.changeWorkerGrant({
        workerContext:e.workerContext,status:'ACTIVE',expectedRevision:before?.revision??0,
        actor:identity.principalId,reason:'Owner-requested read-only Core migration canary',
        expiresAtMs:e.expiresAtMs
      });
      // The visible native dialog may outlast the initial short-lived
      // transport proof. Re-sample exactly the SAME owner, Worker and scope
      // before reporting approval as available.
      const after=await evidence();
      if(after.workerContext.workerId!==e.workerContext.workerId
        ||after.workerContext.bindingId!==e.workerContext.bindingId
        ||after.workerContext.deviceIdHash!==e.workerContext.deviceIdHash
        ||after.workerContext.capabilityPolicyDigest!==e.workerContext.capabilityPolicyDigest
        ||after.route.operationId!==e.route.operationId
        ||!sameWorkerGrant(registry.readWorkerGrant(after.workerContext),
          after.workerContext,clock()))
        fail('V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED');
      return Object.freeze({alreadyActive:false,revision:result.revision});
    },
    async revokeCanaryWorker(){
      // Revoke only the SAME currently J01-bound canary Worker. The durable
      // Worker grant registry requests genuine fresh native owner consent.
      // No client-supplied identity, tool, expiry or target can broaden this.
      const e=await evidence(),before=registry.readWorkerGrant(e.workerContext);
      if(!sameWorkerGrant(before,e.workerContext,clock())){
        if(before&&before.bindingId===e.workerContext.bindingId
          &&before.workerId===e.workerContext.workerId
          &&before.keyId===e.workerContext.keyId
          &&(before.status==='REVOKED'||before.expiresAtMs<=clock())
          &&registry.isWorkerAllowed(e.route,e.workerContext,'system_status')!==true
          &&registry.isWorkerAllowed(e.route,e.workerContext,'worker.register')!==true)
          return Object.freeze({revoked:true,alreadyInactive:true});
        fail('V012_OWNER_GRANT_REVOKE_NO_CURRENT_WORKER');
      }
      const result=await registry.changeWorkerGrant({
        workerContext:e.workerContext,status:'REVOKED',
        expectedRevision:before.revision,actor:identity.principalId,
        reason:'Owner-requested revocation of one scoped Core migration canary'
      });
      // Re-evaluate the exact native owner+Worker binding after consent.
      // A changed J01 or a racing grant reactivation is never reported as
      // a successful revocation.
      const after=await evidence();
      if(!sameCanary(e,after)
        ||result.status!=='REVOKED'||result.bindingId!==e.workerContext.bindingId
        ||result.revision!==before.revision+1
        ||registry.readWorkerGrant(after.workerContext)?.status!=='REVOKED'
        ||registry.isWorkerAllowed(after.route,after.workerContext,'system_status')!==false
        ||registry.isWorkerAllowed(after.route,after.workerContext,'worker.register')!==false)
        fail('V012_OWNER_GRANT_REVOKE_POST_CONSENT_UNVERIFIED');
      return Object.freeze({revoked:true,alreadyInactive:false});
    },
    // One fixed-scope owner-local ONBOARDING action. No HTTP/MCP client
    // controls the tool list, host, AI identity, or permanent expiry.
    // The durable V2 registry gets ONE real native-owner consent and commits
    // both Worker enrollment and bounded operation policy atomically.
    async approvePersistentOwnerPair(){
      if(typeof resolveTrustedOperationScopes!=='function'
        ||typeof registry.enrollPersistentOwnerPair!=='function')
        fail('V012_OWNER_PERSISTENT_PAIR_NOT_CONFIGURED');
      const first=await evidence();
      const trusted=await resolveTrustedOperationScopes(Object.freeze({
        workerContext:first.workerContext,route:first.route
      }));
      if(!Array.isArray(trusted)||trusted.length<1)
        fail('V012_OWNER_PERSISTENT_PAIR_EMPTY_POLICY');
      // When a real native signer exists, explicitly include only its
      // fixed internal worker.register capability in this SAME initial
      // consent; signed registrations can then auto-renew without
      // additional popups while the current host/client pair is trusted.
      const scopes=workerAuthority&&resolveSignedWorkerEnvelope
        ?[...trusted,Object.freeze({tool:'worker.register',
          target:Object.freeze({kind:'host-shell',id:'system-status'})})]
        :trusted;
      const parent=registry.readWorkerGrant(first.workerContext);
      // A repeated CLI request to a fully active pair is read-only and
      // does not generate another owner-confirmation dialog.
      const expiration=253402300799000;
      const currentScopes=scopes.map(item=>{
        const route=normalizeV2Route({
          hostId:first.workerContext.hostId,
          profileId:first.workerContext.profileId,
          principalId:first.workerContext.principalId,
          conversationId:first.workerContext.conversationId,
          operationId:'owner-policy-scope-v1',target:item.target
        });
        return {item,route,grant:registry.readWorkerToolGrant(
          route,first.workerContext,item.tool)};
      });
      const sameParent=parent?.status==='ACTIVE'
        &&parent.bindingId===first.workerContext.bindingId
        &&parent.expiresAtMs===expiration;
      const allCurrent=sameParent&&currentScopes.every(({item,route,grant})=>
        grant?.status==='ENABLED'
          &&grant.bindingId===first.workerContext.bindingId
          &&grant.expiresAtMs===expiration
          &&registry.isWorkerAllowed(route,first.workerContext,item.tool)===true);
      if(allCurrent)return Object.freeze({
        approved:true,alreadyActive:true,toolCount:scopes.length
      });
      // Re-enable only the EXACT previously enrolled and fully revoked
      // persistent policy. Newly added scopes, a different owner epoch or
      // a partially active set must remain fail-closed. A fresh native owner
      // approval is performed by the registry before any policy write.
      const allRevoked=sameParent&&currentScopes.every(({item,route,grant})=>
        grant?.status==='REVOKED'
          &&grant.bindingId===first.workerContext.bindingId
          &&grant.expiresAtMs===expiration
          &&registry.isWorkerAllowed(route,first.workerContext,item.tool)===false);
      if(allRevoked){
        if(typeof registry.restoreRevokedPersistentOwnerPair!=='function')
          fail('V012_OWNER_PERSISTENT_PAIR_RESTORE_NOT_CONFIGURED');
        await registry.restoreRevokedPersistentOwnerPair({
          workerContext:first.workerContext,scopes,
          expectedRevision:parent.revision,actor:identity.principalId,
          reason:'Owner explicitly restored the exact revoked paired-tool policy'
        });
        const after=await evidence();
        if(!sameCanary(first,after)||currentScopes.some(({item})=>{
          const route=normalizeV2Route({
            hostId:after.workerContext.hostId,profileId:after.workerContext.profileId,
            principalId:after.workerContext.principalId,
            conversationId:after.workerContext.conversationId,
            operationId:'owner-policy-audit-probe',target:item.target
          });
          return registry.isWorkerAllowed(route,after.workerContext,item.tool)!==true;
        }))fail('V012_OWNER_PERSISTENT_PAIR_POST_APPROVAL_UNVERIFIED');
        return Object.freeze({
          approved:true,alreadyActive:false,toolCount:scopes.length
        });
      }
      const result=await registry.enrollPersistentOwnerPair({
        workerContext:first.workerContext,
        scopes,expectedRevision:parent?.revision??0,
        actor:identity.principalId,
        reason:'Owner explicitly enabled one persistent paired AI and tools'
      });
      const after=await evidence();
      if(!sameCanary(first,after)
        ||result.status!=='ACTIVE'
        ||result.persistentUntilRevoked!==true
        ||result.toolsApproved!==scopes.length)
        fail('V012_OWNER_PERSISTENT_PAIR_POST_APPROVAL_UNVERIFIED');
      for(const item of scopes){
        const route=normalizeV2Route({
          hostId:after.workerContext.hostId,
          profileId:after.workerContext.profileId,
          principalId:after.workerContext.principalId,
          conversationId:after.workerContext.conversationId,
          operationId:'owner-policy-audit-probe',target:item.target
        });
        if(registry.isWorkerAllowed(route,after.workerContext,item.tool)!==true)
          fail('V012_OWNER_PERSISTENT_PAIR_POST_APPROVAL_UNVERIFIED');
      }
      return Object.freeze({
        approved:true,alreadyActive:false,toolCount:scopes.length
      });
    },
    async approveOperationPolicy(){
      if(typeof resolveTrustedOperationScopes!=='function'
        ||typeof registry.changeWorkerOperationPolicy!=='function')
        fail('V012_OWNER_OPERATION_POLICY_NOT_CONFIGURED');
      const first=await evidence();
      const parent=registry.readWorkerGrant(first.workerContext);
      if(!sameWorkerGrant(parent,first.workerContext,clock()))
        fail('V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED');
      // The trusted bootstrap owns the complete operation policy. This
      // interface accepts NO tool/route/target or grant request from IPC.
      const scopes=await resolveTrustedOperationScopes(Object.freeze({
        workerContext:first.workerContext,route:first.route
      }));
      if(!Array.isArray(scopes)||scopes.length<1)
        fail('V012_OWNER_OPERATION_POLICY_EMPTY');
      const expiresAtMs=Math.min(first.expiresAtMs,parent.expiresAtMs);
      // An exact, still-current owner-approved policy is not a new grant.
      // Avoid reopening the native consent dialog on a safe CLI retry.
      // Read the real policy rows: an unrelated exact tool grant must never
      // masquerade as approval of the complete trusted capability manifest.
      const current=scopes.every(item=>{
        const route=normalizeV2Route({
          hostId:first.workerContext.hostId,
          profileId:first.workerContext.profileId,
          principalId:first.workerContext.principalId,
          conversationId:first.workerContext.conversationId,
          operationId:'owner-policy-scope-v1',target:item.target
        });
        const grant=registry.readWorkerToolGrant(route,first.workerContext,item.tool);
        return grant?.status==='ENABLED'
          &&grant.bindingId===first.workerContext.bindingId
          &&grant.expiresAtMs===expiresAtMs
          &&grant.expiresAtMs>clock()
          &&registry.isWorkerAllowed(route,first.workerContext,item.tool)===true;
      });
      if(!current)await registry.changeWorkerOperationPolicy({
        workerContext:first.workerContext,scopes,status:'ENABLED',
        actor:identity.principalId,
        reason:'Owner approved one explicit Core operation capability policy',
        expiresAtMs
      });
      const after=await evidence();
      if(!sameCanary(first,after))
        fail('V012_OWNER_OPERATION_POLICY_OWNER_CHANGED');
      for(const item of scopes){
        const route=normalizeV2Route({
          hostId:after.workerContext.hostId,
          profileId:after.workerContext.profileId,
          principalId:after.workerContext.principalId,
          conversationId:after.workerContext.conversationId,
          operationId:'owner-policy-audit-probe',
          target:item.target
        });
        if(registry.isWorkerAllowed(route,after.workerContext,item.tool)!==true)
          fail('V012_OWNER_OPERATION_POLICY_POST_APPROVAL_UNVERIFIED');
      }
      return Object.freeze({policyAllowed:true,toolCount:scopes.length});
    },
    async revokeOperationPolicy(){
      if(typeof resolveTrustedOperationScopes!=='function'
        ||typeof registry.changeWorkerOperationPolicy!=='function')
        fail('V012_OWNER_OPERATION_POLICY_NOT_CONFIGURED');
      const before=await evidence();
      const trusted=await resolveTrustedOperationScopes(Object.freeze({
        workerContext:before.workerContext,route:before.route
      }));
      if(!Array.isArray(trusted)||trusted.length<1)
        fail('V012_OWNER_OPERATION_POLICY_EMPTY');
      // Revoke the internal signed Worker renewal grant if actually enrolled,
      // including after restart when the signer dependency is unavailable.
      // Never require a nonexistent registration grant merely because this
      // process has a signer configured for a shorter-lived policy.
      const registrationTarget=Object.freeze({kind:'host-shell',id:'system-status'});
      const registrationRoute=normalizeV2Route({
        hostId:before.workerContext.hostId,profileId:before.workerContext.profileId,
        principalId:before.workerContext.principalId,
        conversationId:before.workerContext.conversationId,
        operationId:'owner-policy-scope-v1',target:registrationTarget
      });
      const registrationGrant=registry.readWorkerToolGrant(
        registrationRoute,before.workerContext,'worker.register');
      const scopes=registrationGrant?.status==='ENABLED'
        ?[...trusted,Object.freeze({tool:'worker.register',
          target:registrationTarget})]:trusted;
      await registry.changeWorkerOperationPolicy({
        workerContext:before.workerContext,scopes,status:'REVOKED',
        actor:identity.principalId,
        reason:'Owner revoked Core operation capability policy',
        expiresAtMs:null
      });
      const after=await evidence();
      if(!sameCanary(before,after))
        fail('V012_OWNER_OPERATION_POLICY_OWNER_CHANGED');
      for(const item of scopes){
        const route=normalizeV2Route({
          hostId:after.workerContext.hostId,
          profileId:after.workerContext.profileId,
          principalId:after.workerContext.principalId,
          conversationId:after.workerContext.conversationId,
          operationId:'owner-policy-audit-probe',
          target:item.target
        });
        if(registry.isWorkerAllowed(route,after.workerContext,item.tool)!==false)
          fail('V012_OWNER_OPERATION_POLICY_REVOKE_UNVERIFIED');
      }
      return Object.freeze({revoked:true,toolCount:scopes.length});
    },
    async approveReadOnlyCanary(){
      const e=await evidence();
      const parent=registry.readWorkerGrant(e.workerContext);
      if(!sameWorkerGrant(parent,e.workerContext,clock()))
        fail('V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED');
      await approveExactTool(e,'system_status');
      const after=await evidence();
      if(after.workerContext.bindingId!==e.workerContext.bindingId
        ||after.workerContext.workerId!==e.workerContext.workerId
        ||after.workerContext.deviceIdHash!==e.workerContext.deviceIdHash
        ||after.workerContext.capabilityPolicyDigest!==e.workerContext.capabilityPolicyDigest
        ||after.route.operationId!==e.route.operationId
        ||registry.isWorkerAllowed(after.route,after.workerContext,'system_status')!==true)
        fail('V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED');
      return Object.freeze({canaryAllowed:true,expiresAtMs:e.expiresAtMs});
    },
    async approveSignedRegistration(){
      if(!workerAuthority||!resolveSignedWorkerEnvelope)
        fail('V012_OWNER_GRANT_SIGNED_REGISTRATION_AUTHORITY_REQUIRED');
      const e=await evidence();
      const parent=registry.readWorkerGrant(e.workerContext);
      if(!sameWorkerGrant(parent,e.workerContext,clock()))
        fail('V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED');
      await approveExactTool(e,'worker.register');
      const after=await evidence();
      if(!sameCanary(e,after)
        ||registry.isWorkerAllowed(after.route,after.workerContext,'worker.register')!==true)
        fail('V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED');
      return Object.freeze({registrationAllowed:true});
    },
    async registerSignedWorker(){
      // A renewal can cross several independent native evidence, signing and
      // durable-registry boundaries. Classify an otherwise opaque failure by
      // its observed stage, without recording private exception text.
      let phase='OWNER_EVIDENCE';
      try{
      if(!workerAuthority||!resolveSignedWorkerEnvelope)
        fail('V012_OWNER_GRANT_SIGNED_REGISTRATION_AUTHORITY_REQUIRED');
      const e=await evidence();
      phase='PARENT_GRANT';
      const parent=registry.readWorkerGrant(e.workerContext);
      if(!sameWorkerGrant(parent,e.workerContext,clock())
        ||registry.isWorkerAllowed(e.route,e.workerContext,'worker.register')!==true)
        fail('V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED');
      if(signedAutoRenew){
        phase='SIGNED_REGISTRY_READ';
        const current=await workerRegistry.get(e.workerContext.workerId);
        if(current?.claims?.bindingId===e.workerContext.bindingId
          &&current.claims.grantRevision===parent.revision
          &&current.claims.expiresAtMs>clock()+SIGNED_WORKER_RENEW_BEFORE_MS
          &&await workerRegistry.isRevoked(e.workerContext.workerId,
            current.claims.bindingId)===false)
          return Object.freeze({registered:true,
            expiresAtMs:current.claims.expiresAtMs,alreadyCurrent:true});
      }
      phase='NATIVE_SIGNER';
      const envelope=await resolveSignedWorkerEnvelope(Object.freeze({
        workerContext:e.workerContext,grantRevision:parent.revision,
        expiresAtMs:Math.min(e.expiresAtMs,parent.expiresAtMs,
          clock()+MAX_SIGNED_WORKER_REGISTRATION_MS)
      }));
      phase='POST_SIGN_EVIDENCE';
      const after=await evidence();
      if(!sameCanary(e,after)
        ||registry.isWorkerAllowed(after.route,after.workerContext,'worker.register')!==true)
        fail('V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED');
      phase='SIGNED_REGISTRY_WRITE';
      const stored=await workerAuthority.registerSignedWorker({envelope});
      if(stored?.claims?.workerId!==e.workerContext.workerId
        ||stored.claims.bindingId!==e.workerContext.bindingId
        ||stored.claims.grantRevision!==parent.revision)
        fail('V012_OWNER_GRANT_SIGNED_REGISTRATION_INVALID');
      return Object.freeze({registered:true,
        expiresAtMs:stored.claims.expiresAtMs});
      }catch(error){
        // Emit only a bounded fixed stage for a REAL production signing
        // refusal. Never expose exception text, identity, grant or keys.
        if(signedAutoRenew&&registerDiagnosticsRemaining>0){
          registerDiagnosticsRemaining--;
          const stage=REGISTER_STAGES.has(phase)?phase:'OTHER';
          try{process.stderr.write('RC012_OWNER_SIGNED_REGISTER_STAGE '+stage+' '+safeSignedWorkerRenewalFailureCode(error)+'\n');}
          catch{}
        }
        // Existing safe refusal codes are authoritative; only unknown causes
        // receive a fixed stage identifier. No exception contents leave Core.
        if(signedAutoRenew
          &&safeSignedWorkerRenewalFailureCode(error)==='UNCLASSIFIED')
          fail('RC012_RENEW_'+phase+'_UNCLASSIFIED');
        throw error;
      }
    }
  });
  return controller;
}
