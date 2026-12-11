// Windows reboot-persistent owner-pair grant resolver. This is a source-only
// trusted bootstrap dependency, NEVER an MCP method, enrollment, or consent.
// Missing/revoked/rotated grants fail closed. The Windows native owner, live
// pinned Tunnel and independently verified DPAPI Worker key are re-attested
// before and after each durable registry read.
import {isProxy} from 'node:util/types';
import {deriveWorkerId} from './worker-identity-authority.mjs';
import {normalizeV2Route} from './v2-routing-contract.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const PERSISTENT_EXPIRY=253402300799000;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ident=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const hash=x=>typeof x==='string'&&HEX.test(x);
function exactRecord(value,fields){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==fields.length)
    fail('RC012_WINDOWS_PERSISTENT_REQUEST_INVALID');
  const out=Object.create(null);
  for(const field of fields){
    const d=Object.getOwnPropertyDescriptor(value,field);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value'))
      fail('RC012_WINDOWS_PERSISTENT_REQUEST_INVALID');
    out[field]=d.value;
  }
  return out;
}
function currentTime(now){
  const t=now();
  if(!Number.isSafeInteger(t)||t<1)
    fail('RC012_WINDOWS_PERSISTENT_CLOCK_INVALID');
  return t;
}
/**
 * Only the trusted native Core bootstrap may construct these callbacks.
 * The current route is independently supplied by V2NativeOwnerSessionBindings,
 * not by a client or a previously stored receipt. No caller-supplied value
 * can select another owner, client pair, Worker key or tool scope.
 */
export function createWindowsPersistedOwnerPairResolver({
  hostId,profileId,principalId,sessionHandle,
  expectedOwnerSidHash,expectedTunnelIdHash,
  resolveOwnerSidHash,resolveTransportIdentity,resolveVerifiedWorkerKey,
  grantRegistry,now=Date.now
}={}){
  if(process.platform!=='win32'
    ||![hostId,profileId,principalId,sessionHandle].every(ident)
    ||!hash(expectedOwnerSidHash)||!hash(expectedTunnelIdHash)
    ||[resolveOwnerSidHash,resolveTransportIdentity,
      resolveVerifiedWorkerKey,now].some(x=>typeof x!=='function')
    ||typeof grantRegistry?.readPersistedOwnerPair!=='function')
    fail('RC012_WINDOWS_PERSISTENT_BOOTSTRAP_INVALID');
  const ownerRoute=Object.freeze({
    hostId,profileId,principalId,conversationId:sessionHandle,
    operationId:'owner-bind',target:Object.freeze({
      kind:'desktop-seat',id:'current-owner'
    })
  });
  async function snapshot(){
    const initial=currentTime(now);
    const before=await resolveOwnerSidHash();
    if(before!==expectedOwnerSidHash)
      fail('RC012_WINDOWS_PERSISTENT_OWNER_CHANGED');
    // Collect these independent, read-only proofs concurrently: a sequential
    // Tunnel poll can consume the short expiry of an already-attested Worker
    // key (and vice versa) without any change in the owner or credentials.
    // The enclosing pre/post owner SID and the two independent expiry checks
    // below remain mandatory; this never extends or overrides a witness TTL.
    const [key,transport]=await Promise.all([
      resolveVerifiedWorkerKey(),resolveTransportIdentity()
    ]);
    const after=await resolveOwnerSidHash();
    const t=currentTime(now);
    if(after!==before||t<initial)
      fail('RC012_WINDOWS_PERSISTENT_OWNER_CHANGED');
    if(transport?.source!=='native-tunnel-attestor'
      ||transport.provider!=='openai-secure-mcp-tunnel'
      ||transport.profileId!==profileId
      ||transport.ownerSidHash!==expectedOwnerSidHash
      ||transport.tunnelIdHash!==expectedTunnelIdHash
      ||transport.authenticated!==true
      ||transport.controlPlanePollOk!==true
      ||transport.healthzStatus!==200||transport.readyzStatus!==200
      ||!Number.isSafeInteger(transport.lastPollAtMs)
      ||transport.lastPollAtMs>t||t-transport.lastPollAtMs>120000
      ||!Number.isSafeInteger(transport.expiresAtMs)
      ||transport.expiresAtMs<=t)
      fail('RC012_WINDOWS_PERSISTENT_TUNNEL_UNVERIFIED');
    if(key?.source!=='native-worker-key-attestor'
      ||key.verified!==true||key.hostId!==hostId||key.profileId!==profileId
      ||key.ownerSidHash!==expectedOwnerSidHash
      ||key.deviceProvider!=='native-key-store'
      ||![key.keyId,key.deviceIdHash,key.capabilityPolicyDigest].every(hash)
      ||!Number.isSafeInteger(key.attestedAtMs)
      ||key.attestedAtMs>t||t-key.attestedAtMs>30000
      ||!Number.isSafeInteger(key.expiresAtMs)||key.expiresAtMs<=t)
      fail('RC012_WINDOWS_PERSISTENT_WORKER_UNVERIFIED');
    const workerId=deriveWorkerId({
      hostId,profileId,ownerSidHash:expectedOwnerSidHash,
      deviceProvider:key.deviceProvider,
      deviceIdHash:key.deviceIdHash,keyId:key.keyId
    });
    return Object.freeze({
      hostId,profileId,principalId,conversationId:sessionHandle,
      workerId,keyId:key.keyId,ownerSidHash:expectedOwnerSidHash,
      deviceProvider:key.deviceProvider,deviceIdHash:key.deviceIdHash,
      tunnelProvider:transport.provider,tunnelIdHash:transport.tunnelIdHash,
      capabilityPolicyDigest:key.capabilityPolicyDigest
    });
  }
  return async request=>{
    const v=exactRecord(request,[
      'route','osSessionId','ownerSidHash','sessionHandle','tokenSha256'
    ]);
    if(!ident(v.osSessionId)||v.ownerSidHash!==expectedOwnerSidHash
      ||v.sessionHandle!==sessionHandle||!hash(v.tokenSha256))
      fail('RC012_WINDOWS_PERSISTENT_REQUEST_INVALID');
    let route;
    try{route=normalizeV2Route(v.route);}
    catch{fail('RC012_WINDOWS_PERSISTENT_ROUTE_INVALID');}
    if(route.hostId!==ownerRoute.hostId
      ||route.profileId!==ownerRoute.profileId
      ||route.principalId!==ownerRoute.principalId
      ||route.conversationId!==ownerRoute.conversationId
      ||route.operationId!=='owner-bind'
      ||route.target.kind!=='desktop-seat'
      ||route.target.id!=='current-owner')
      fail('RC012_WINDOWS_PERSISTENT_ROUTE_INVALID');
    const first=await snapshot();
    const previous=await grantRegistry.readPersistedOwnerPair(first);
    // Re-check the OS owner, live process/socket/Tunnel and native DPAPI key
    // after the registry read. A revocation racing the first read is denied.
    const second=await snapshot();
    if(JSON.stringify(first)!==JSON.stringify(second))
      fail('RC012_WINDOWS_PERSISTENT_TRUST_CHANGED');
    const latest=await grantRegistry.readPersistedOwnerPair(second);
    if(!previous||!latest)return null;
    if(!hash(previous.bindingId)
      ||!hash(latest.bindingId)
      ||previous.bindingId!==latest.bindingId
      ||previous.expiresAtMs!==PERSISTENT_EXPIRY
      ||latest.expiresAtMs!==PERSISTENT_EXPIRY)
      fail('RC012_WINDOWS_PERSISTENT_GRANT_CHANGED');
    return Object.freeze({
      bindingId:latest.bindingId,expiresAtMs:latest.expiresAtMs
    });
  };
}
