import {createHash} from 'node:crypto';
import {isProxy} from 'node:util/types';
import {normalizeV2Route} from './v2-routing-contract.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH=/^[a-f0-9]{64}$/;
const BINDING=/^[a-f0-9]{32,64}$/;
const WORKER=/^cw_[a-f0-9]{64}$/;
const PERSISTENT_OWNER_EXPIRY_MS=253402300799000;
const TOOL=/^(?=.{1,80}$)[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$/;
const OWNER_FIELDS=Object.freeze([
  'source','hostId','profileId','principalId','conversationId',
  'bindingId','ownerSidHash','expiresAtMs'
]);
const WORKER_FIELDS=Object.freeze([
  'hostId','principalId','profileId','conversationId','bindingId','workerId',
  'keyId','ownerSidHash','deviceProvider','deviceIdHash','tunnelProvider',
  'tunnelIdHash','capabilityPolicyDigest'
]);
const fail=code=>{throw Object.assign(new Error(code),{code});};

function exact(value,fields,code){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value)))fail(code);
  const keys=Reflect.ownKeys(value);
  if(keys.length!==fields.length||keys.some(k=>typeof k!=='string'||!fields.includes(k)))fail(code);
  const out=Object.create(null);
  for(const key of fields){
    const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d||!Object.hasOwn(d,'value')||d.enumerable!==true)fail(code);
    out[key]=d.value;
  }
  return out;
}
function safeId(value){return typeof value==='string'&&ID.test(value)&&value!=='.'&&value!=='..';}
function literalMatch(value,pattern){
  return typeof value==='string'&&pattern.test(value);
}
// A reason is explanatory text, not a way to insert new identity/action lines.
// Allow ordinary Persian/Arabic joining characters while rejecting other
// formatting controls, line separators and invalid Unicode surrogates.
function safeReason(value){
  return typeof value==='string'&&value.trim().length>=5&&value.length<=400
    &&!/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)
    &&![...value].some(c=>/\p{Cf}/u.test(c)&&c!=='\u200c'&&c!=='\u200d');
}
function ownerOf(value){
  const o=exact(value,OWNER_FIELDS,'NATIVE_OWNER_ADMIN_CONTEXT_INVALID');
  if(o.source!=='native-owner-attested'
    ||!safeId(o.hostId)||!safeId(o.profileId)||!safeId(o.principalId)
    ||!safeId(o.conversationId)||!literalMatch(o.bindingId,BINDING)
    ||!literalMatch(o.ownerSidHash,HASH)||!Number.isSafeInteger(o.expiresAtMs))
    fail('NATIVE_OWNER_ADMIN_CONTEXT_INVALID');
  return Object.freeze(o);
}
function workerOf(value){
  const w=exact(value,WORKER_FIELDS,'NATIVE_OWNER_ADMIN_WORKER_INVALID');
  for(const key of ['hostId','profileId','principalId','conversationId'])
    if(!safeId(w[key]))fail('NATIVE_OWNER_ADMIN_WORKER_INVALID');
  if(!literalMatch(w.bindingId,BINDING)||!literalMatch(w.workerId,WORKER)
    ||!literalMatch(w.keyId,HASH)||!literalMatch(w.ownerSidHash,HASH)
    ||!['tailscale','native-key-store'].includes(w.deviceProvider)
    ||!literalMatch(w.deviceIdHash,HASH)||w.tunnelProvider!=='openai-secure-mcp-tunnel'
    ||!literalMatch(w.tunnelIdHash,HASH)||!literalMatch(w.capabilityPolicyDigest,HASH))
    fail('NATIVE_OWNER_ADMIN_WORKER_INVALID');
  return Object.freeze(w);
}
function sameOwner(a,b){
  return a.source===b.source&&a.hostId===b.hostId&&a.profileId===b.profileId
    &&a.principalId===b.principalId&&a.conversationId===b.conversationId
    &&a.bindingId===b.bindingId&&a.ownerSidHash===b.ownerSidHash
    &&a.expiresAtMs===b.expiresAtMs;
}
function routeMatchesOwner(route,owner){
  return route.hostId===owner.hostId&&route.profileId===owner.profileId
    &&route.principalId===owner.principalId
    &&route.conversationId===owner.conversationId;
}
function policyScopeSummary(scopes){
  const groups=new Map();
  for(const scope of scopes){
    const k=scope.target.kind+'/'+scope.target.id;
    if(!groups.has(k))groups.set(k,[]);
    groups.get(k).push(scope.tool);
  }
  return [...groups].map(([key,tools])=>key+': '+tools.join(', ')).join('\n');
}
function normalizeRequest(value,now){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value))fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
  const kind=Object.getOwnPropertyDescriptor(value,'kind');
  if(kind&&(!Object.hasOwn(kind,'value')||kind.enumerable!==true))
    fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
  if(!kind){
    const r=exact(value,['actor','route','tool','status'],'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const route=normalizeV2Route(r.route);
    if(!safeId(r.actor)||r.actor!==route.principalId||typeof r.tool!=='string'
      ||!TOOL.test(r.tool)||!['ENABLED','REVOKED'].includes(r.status))
      fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    return Object.freeze({kind:'base-route-tool-grant',actor:r.actor,route,tool:r.tool,
      status:r.status,reason:null,expiresAtMs:null,workerContext:null});
  }
  if(kind.value==='worker-enrollment-grant'){
    const r=exact(value,[
      'kind','action','status','actor','workerContext','reason','expiresAtMs'
    ],'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const workerContext=workerOf(r.workerContext);
    if(r.action!==r.status||!['ACTIVE','REVOKED'].includes(r.status)
      ||!safeId(r.actor)||r.actor!==workerContext.principalId
      ||!safeReason(r.reason)
      ||(r.status==='ACTIVE'
        ?!Number.isSafeInteger(r.expiresAtMs)||r.expiresAtMs<=now
        :r.expiresAtMs!==null))
      fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    return Object.freeze({kind:r.kind,actor:r.actor,status:r.status,
      reason:r.reason.trim(),expiresAtMs:r.expiresAtMs,workerContext,route:null,tool:null});
  }
  if(kind.value==='worker-tool-grant'){
    const r=exact(value,[
      'kind','action','status','actor','route','tool','workerContext','reason','expiresAtMs'
    ],'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const route=normalizeV2Route(r.route),workerContext=workerOf(r.workerContext);
    if(r.action!==r.status||!['ENABLED','REVOKED'].includes(r.status)
      ||!safeId(r.actor)||r.actor!==workerContext.principalId
      ||!routeMatchesOwner(route,workerContext)||typeof r.tool!=='string'||!TOOL.test(r.tool)
      ||!safeReason(r.reason)
      ||(r.status==='ENABLED'
        ?!Number.isSafeInteger(r.expiresAtMs)||r.expiresAtMs<=now
        :r.expiresAtMs!==null))
      fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    return Object.freeze({kind:r.kind,actor:r.actor,status:r.status,
      reason:r.reason.trim(),expiresAtMs:r.expiresAtMs,workerContext,route,tool:r.tool});
  }
  if(kind.value==='worker-policy-grant'||kind.value==='owner-paired-persistent-grant'){
    const persistent=kind.value==='owner-paired-persistent-grant';
    const r=exact(value,[
      'kind','action','status','actor','workerContext','scopes','reason','expiresAtMs'
    ],'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const workerContext=workerOf(r.workerContext);
    if(r.action!==r.status
      ||(persistent?r.status!=='ACTIVE':!['ENABLED','REVOKED'].includes(r.status))
      ||!safeId(r.actor)||r.actor!==workerContext.principalId
      ||!safeReason(r.reason)
      ||(persistent?r.expiresAtMs!==PERSISTENT_OWNER_EXPIRY_MS:
        (r.status==='ENABLED'
          ?!Number.isSafeInteger(r.expiresAtMs)||r.expiresAtMs<=now
          :r.expiresAtMs!==null))
      ||!Array.isArray(r.scopes)||isProxy(r.scopes)
      ||Object.getPrototypeOf(r.scopes)!==Array.prototype
      ||r.scopes.length<1||r.scopes.length>(persistent?129:128))
      fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const scopes=[],seen=new Set();
    for(const item of r.scopes){
      const x=exact(item,['tool','target'],'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
      if(typeof x.tool!=='string'||!TOOL.test(x.tool)
        ||['v2_private_owner_bind','v2_workflow_step'].includes(x.tool)
        ||(!persistent&&x.tool==='worker.register'&&r.status!=='REVOKED'))
        fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
      const route=normalizeV2Route({
        hostId:workerContext.hostId,profileId:workerContext.profileId,
        principalId:workerContext.principalId,
        conversationId:workerContext.conversationId,
        operationId:'owner-policy-scope-v1',target:x.target
      });
      // Automatic signed Worker renewal is exclusively internal and
      // bound to the exact fixed native canary target. Never allow a
      // network/CLI caller to choose a registration route or scope.
      // Only persistent enrollment can ENABLE signed registration. A policy
      // revocation may disable its exact pinned scope; normal policy approval
      // can never re-enable or redirect that privileged internal capability.
      if(x.tool==='worker.register'
        &&(route.target.kind!=='host-shell'
          ||route.target.id!=='system-status'))
        fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
      const key=JSON.stringify([x.tool,route.target.kind,route.target.id]);
      if(seen.has(key))fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
      seen.add(key);
      scopes.push(Object.freeze({tool:x.tool,target:route.target}));
    }
    // 128 installed normal tools plus only the one source-owned internal
    // worker.register capability. The ordinary policy stays capped at 128.
    if(scopes.length>128&&!(persistent&&scopes.length===129
      &&scopes.filter(x=>x.tool==='worker.register'
        &&x.target.kind==='host-shell'&&x.target.id==='system-status').length===1))
      fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
    const summary=policyScopeSummary(scopes);
    if(Buffer.byteLength(summary,'utf8')>3100)
      fail('NATIVE_OWNER_ADMIN_POLICY_TOO_LARGE');
    return Object.freeze({kind:r.kind,actor:r.actor,status:r.status,
      reason:r.reason.trim(),expiresAtMs:r.expiresAtMs,
      workerContext,route:null,tool:null,scopes:Object.freeze(scopes)});
  }
  fail('NATIVE_OWNER_ADMIN_REQUEST_INVALID');
}
// The native approval dialog is intentionally compact. Actual authority still
// checks the complete exact owner/worker/route/scopes before and after consent.
// The policy fingerprint commits to every member of the approved scope list.
export function compactNativeOwnerGrantPrompt(request,owner,snapshot){
  const lines=[
    'Commander access request',
    'Action: '+request.status+' / '+request.kind,
    'Device: '+owner.hostId,
    'Profile: '+owner.profileId,
    'OS seat: '+snapshot.seatId,
    'Owner binding: '+owner.bindingId.slice(0,12)
  ];
  if(request.kind==='owner-paired-persistent-grant')
    lines.push('One-time persistent paired-client approval: valid until OWNER REVOCATION.',
      'This allows the exact listed normal host-user tools without repeat Commander prompts.');
  if(request.scopes){
    lines.push('Exact allowed operations: '+request.scopes.length);
    // Consistent fingerprint: no truncation of the authorization scope itself.
    const fingerprint=createHash('sha256').update(
      JSON.stringify(request.scopes.map(x=>[x.tool,x.target.kind,x.target.id]))
    ).digest('hex');
    lines.push('Scope fingerprint: '+fingerprint.slice(0,16));
    if(request.kind==='owner-paired-persistent-grant')
      lines.push('Approved tools and targets:',policyScopeSummary(request.scopes),
        'A stolen AI/API client credential can control these approved host tools until revoked.');
  }
  if(request.route)lines.push('Operation: '+request.route.operationId.slice(0,64));
  if(request.tool)lines.push('Tool: '+request.tool);
  if(request.workerContext)
    lines.push('Signed Worker: '+request.workerContext.workerId.slice(0,15));
  if(request.expiresAtMs!==null)
    lines.push('Expires (UTC): '+new Date(request.expiresAtMs).toISOString().slice(0,16));
  lines.push('This does not grant OS administrator privileges.',
    'Deny if you did not request this access.');
  return lines.join('\n');
}

/** Async native owner consent for V2GrantRegistry's grant mutations. */
export function createNativeOwnerAdministrationAuthorizer({
  ownerSessionProvider,nativeSessionBindings,now=Date.now
}={}){
  if(typeof ownerSessionProvider?.getOwnerSessionSnapshot!=='function'
    ||typeof ownerSessionProvider?.requestConsent!=='function'
    ||typeof nativeSessionBindings?.resolveNativeOwnerContext!=='function'
    ||typeof now!=='function')fail('NATIVE_OWNER_ADMIN_BOOTSTRAP_REQUIRED');
  return async function authorizeAdministration(raw){
    try{
      const t=now();
      if(!Number.isSafeInteger(t)||t<0)return false;
      const request=normalizeRequest(raw,t);
      const conversationId=request.workerContext?.conversationId
        ??request.route?.conversationId;
      if(!safeId(conversationId))return false;
      const before=ownerOf(await nativeSessionBindings.resolveNativeOwnerContext(conversationId));
      const snapshot=await ownerSessionProvider.getOwnerSessionSnapshot();
      if(before.expiresAtMs<=t||before.ownerSidHash!==snapshot.ownerSidHash
        ||(request.workerContext&&(
          request.workerContext.hostId!==before.hostId
          ||request.workerContext.profileId!==before.profileId
          ||request.workerContext.principalId!==before.principalId
          ||request.workerContext.conversationId!==before.conversationId
          ||request.workerContext.bindingId!==before.bindingId
          ||request.workerContext.ownerSidHash!==before.ownerSidHash
        ))||(request.route&&!routeMatchesOwner(request.route,before)))
        return false;
      // A one-time persistent profile intentionally outlives the short
      // owner-session proof, but is allowed only after real native consent.
      if(request.kind!=='owner-paired-persistent-grant'
        &&request.expiresAtMs!==null&&request.expiresAtMs>before.expiresAtMs)return false;
      const approved=await ownerSessionProvider.requestConsent({
        title:request.kind==='owner-paired-persistent-grant'
          ?'Commander — Enable trusted AI access until revoked'
          :'Commander — Confirm exact access grant',
        message:compactNativeOwnerGrantPrompt(request,before,snapshot),
        expectedOwnerSidHash:before.ownerSidHash,
        expectedOsSessionId:snapshot.osSessionId
      });
      if(approved!==true)return false;
      const after=ownerOf(await nativeSessionBindings.resolveNativeOwnerContext(conversationId));
      const afterSnapshot=await ownerSessionProvider.getOwnerSessionSnapshot();
      const afterTime=now();
      return Number.isSafeInteger(afterTime)&&afterTime>=t
        &&after.expiresAtMs>afterTime
        &&(request.expiresAtMs===null||request.expiresAtMs>afterTime)
        &&sameOwner(before,after)
        &&afterSnapshot.ownerSidHash===snapshot.ownerSidHash
        &&afterSnapshot.osSessionId===snapshot.osSessionId
        &&afterSnapshot.seatId===snapshot.seatId
        &&afterSnapshot.displayId===snapshot.displayId
        &&afterSnapshot.sessionType===snapshot.sessionType
        &&afterSnapshot.leaderPid===snapshot.leaderPid;
    }catch{return false;}
  };
}
