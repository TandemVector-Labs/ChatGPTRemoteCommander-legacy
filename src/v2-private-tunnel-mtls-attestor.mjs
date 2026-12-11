// G1 private Secure MCP Tunnel: independently pins the *local* tunnel-client
// mTLS leaf, not OpenAI's direct connector CA. No socket opened on import.
// The host must additionally attest the exact running tunnel-client instance;
// neither bearer headers nor model-supplied session metadata prove transport.
import {createHash} from 'node:crypto';
import {isProxy} from 'node:util/types';

const SHA=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_AUTH_OID='1.3.6.1.5.5.7.3.2';
const DENIED=Object.freeze({authenticated:false});
const fail=code=>{throw Object.assign(new Error(code),{code});};
// Fixed, non-sensitive reason labels; never expose Tunnel identity or
// native exception details to MCP callers.
export function safeNativePairTransportFailureCode(error){
 try{
  const c=error?.code??error?.message;
  return typeof c==='string'
    &&/^(?:RC012_|V2_|NATIVE_OWNER_|WORKER_IDENTITY_)[A-Z0-9_]{1,80}$/.test(c)
    ?c:'UNCLASSIFIED';
 }catch{return 'UNCLASSIFIED';}
}


// Certificate identity alone never authorizes discovery, binding, or effects.
export function isV2PinnedTunnelClientCertificate(request,expectedClientLeafDerSha256,timestamp){
  const socket=request?.socket;
  if(!socket||socket.encrypted!==true||socket.authorized!==true
    ||typeof socket.getPeerCertificate!=='function')return false;
  let cert;
  try{cert=socket.getPeerCertificate(true);}catch{return false;}
  if(!cert||!Buffer.isBuffer(cert.raw)
    ||cert.ca!==false
    ||!Array.isArray(cert.ext_key_usage)
    ||!cert.ext_key_usage.includes(CLIENT_AUTH_OID)
    ||createHash('sha256').update(cert.raw).digest('hex')!==expectedClientLeafDerSha256)
    return false;
  const notBefore=Date.parse(cert.valid_from),notAfter=Date.parse(cert.valid_to);
  if(!Number.isSafeInteger(timestamp)||!Number.isFinite(notBefore)
    ||!Number.isFinite(notAfter)
    ||notBefore>timestamp||notAfter<=timestamp)return false;
  return true;
}

export function createV2PrivateTunnelMtlsAttestor({
  expectedClientLeafDerSha256,profileId,resolveTransportIdentity,now=Date.now,
  onNativeDenial=null
}={}){
  if(typeof expectedClientLeafDerSha256!=='string'
    ||!SHA.test(expectedClientLeafDerSha256)||typeof profileId!=='string'
    ||!ID.test(profileId)||typeof resolveTransportIdentity!=='function'
    ||typeof now!=='function'
    ||(onNativeDenial!==null&&typeof onNativeDenial!=='function'))
    fail('V2_TUNNEL_MTLS_TRUSTED_BOOTSTRAP_REQUIRED');
  return async request=>{
    const timestamp=now();
    if(!isV2PinnedTunnelClientCertificate(request,expectedClientLeafDerSha256,timestamp))return DENIED;
    let t;
    try{t=await resolveTransportIdentity();}
    catch(error){
      onNativeDenial?.(safeNativePairTransportFailureCode(error));
      return DENIED;
    }
    const after=now();
    if(!Number.isSafeInteger(after)||after<timestamp
      ||t?.source!=='native-tunnel-attestor'
      ||t.provider!=='openai-secure-mcp-tunnel'
      ||t.profileId!==profileId
      ||typeof t.ownerSidHash!=='string'||!SHA.test(t.ownerSidHash)
      ||typeof t.tunnelIdHash!=='string'||!SHA.test(t.tunnelIdHash)
      ||t.authenticated!==true||t.controlPlanePollOk!==true
      ||t.healthzStatus!==200||t.readyzStatus!==200
      ||!Number.isSafeInteger(t.lastPollAtMs)||t.lastPollAtMs>after
      ||after-t.lastPollAtMs>120000
      ||!Number.isSafeInteger(t.expiresAtMs)||t.expiresAtMs<=after){
      onNativeDenial?.('NATIVE_TRANSPORT_EVIDENCE_INVALID');
      return DENIED;
    }
    return Object.freeze({
      authenticated:true,peerType:'openai-tunnel-client-mtls',
      sessionSource:'openai/session'
    });
  };
}


/**
 * PRIVATE per-(ChatGPT account, host) tunnel admission, distinct from
 * optional public OAuth / G1. This is an identity precondition only:
 * it does NOT issue an owner grant, authorize tools, or open an ingress.
 *
 * Expected hashes are loaded from owner-enrolled local configuration. The
 * current OS owner is sampled independently on both sides of each awaited
 * native tunnel observation to reject owner switches / stale pair bindings.
 */
export function createV2OwnerPinnedPrivatePairAttestor({
  expectedClientLeafDerSha256,profileId,expectedTunnelIdHash,
  expectedOwnerSidHash,resolveTransportIdentity,resolveCurrentOwnerSidHash,
  now=Date.now
}={}){
  if(typeof expectedTunnelIdHash!=='string'||!SHA.test(expectedTunnelIdHash)
    ||typeof expectedOwnerSidHash!=='string'||!SHA.test(expectedOwnerSidHash)
    ||typeof resolveTransportIdentity!=='function'
    ||typeof resolveCurrentOwnerSidHash!=='function')
    fail('V2_PRIVATE_PAIR_TRUSTED_BOOTSTRAP_REQUIRED');
  let nativeDenialsRemaining=32;
  function reportNativeDenial(code){
    if(process.env.RC012_OWNER_BOOTSTRAP_SCOPE!=='OWNER_PINNED_OPERATIONS_V1'
      ||nativeDenialsRemaining<=0)return;
    nativeDenialsRemaining--;
    // A constant reason string only, no credentials, route or peer identity.
    try{process.stderr.write('RC012_NATIVE_TUNNEL_DENIED '+code+'\n');}catch{}
  }
  const attest=createV2PrivateTunnelMtlsAttestor({
    expectedClientLeafDerSha256,profileId,now,
    onNativeDenial:reportNativeDenial,
    resolveTransportIdentity:async()=>{
      try{
        const before=await resolveCurrentOwnerSidHash();
        if(before!==expectedOwnerSidHash){
          reportNativeDenial('NATIVE_OWNER_HASH_CHANGED');
          return null;
        }
        const observed=await resolveTransportIdentity();
        // Native sources are trusted providers, but avoid invoking accessor
        // properties or Proxy traps when checking their output.
        if(!observed||typeof observed!=='object'||Array.isArray(observed)
          ||isProxy(observed)
          ||![Object.prototype,null].includes(Object.getPrototypeOf(observed))){
          reportNativeDenial('NATIVE_TUNNEL_EVIDENCE_SHAPE_INVALID');
          return null;
        }
        for(const field of Reflect.ownKeys(observed)){
          if(typeof field!=='string'){
            reportNativeDenial('NATIVE_TUNNEL_EVIDENCE_SHAPE_INVALID');
            return null;
          }
          const d=Object.getOwnPropertyDescriptor(observed,field);
          if(!d||!Object.hasOwn(d,'value')){
            reportNativeDenial('NATIVE_TUNNEL_EVIDENCE_SHAPE_INVALID');
            return null;
          }
        }
        const after=await resolveCurrentOwnerSidHash();
        if(after!==before||observed.tunnelIdHash!==expectedTunnelIdHash
          ||observed.ownerSidHash!==expectedOwnerSidHash){
          reportNativeDenial('NATIVE_TUNNEL_OR_OWNER_PIN_CHANGED');
          return null;
        }
        return observed;
      }catch(error){
        reportNativeDenial(safeNativePairTransportFailureCode(error));
        return null;
      }
    }
  });
  return async request=>{
    const result=await attest(request);
    if(result.authenticated!==true)return result;
    // Deliberately NOT the older G1 peerType: until native J01, per-action
    // grants and revocation are wired, existing privileged ingress must deny.
    return Object.freeze({
      authenticated:true,peerType:'owner-pinned-private-tunnel-mtls',
      sessionSource:'native-owner-private-pair'
    });
  };
}
