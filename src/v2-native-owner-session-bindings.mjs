// V2-G2: owner-process-only, short-lived ChatGPT conversation to OS seat binding.
// The OS owner identity is read independently on every admission and is never
// accepted from platform proof, HTTP/MCP input, model arguments or browser data.
// This table is deliberately non-durable: restart requires fresh native owner
// attestation and consent. It does not replace OAuth, V2GrantRegistry or leases.
import { randomBytes } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { normalizeV2Route } from './v2-routing-contract.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH=/^[a-f0-9]{64}$/;
const PERSISTENT_OWNER_GRANT_EXPIRES_AT_MS=253402300799000;
function exactPersistentGrant(v){
  if(v===null)return null;
  if(!v||typeof v!=='object'||Array.isArray(v)||isProxy(v)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(v))
    ||Reflect.ownKeys(v).length!==2)
    fail('V2_SESSION_PERSISTENT_GRANT_INVALID');
  const o=Object.create(null);
  for(const k of ['bindingId','expiresAtMs']){
    const d=Object.getOwnPropertyDescriptor(v,k);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value'))
      fail('V2_SESSION_PERSISTENT_GRANT_INVALID');
    o[k]=d.value;
  }
  if(typeof o.bindingId!=='string'||!HASH.test(o.bindingId)
    ||o.expiresAtMs!==PERSISTENT_OWNER_GRANT_EXPIRES_AT_MS)
    fail('V2_SESSION_PERSISTENT_GRANT_INVALID');
  return Object.freeze(o);
}

const fail=code=>{throw Object.assign(new Error(code),{code});};
// Only fixed categorical reasons may reach the owner-local service Journal.
export function safeNativeOwnerBindingLossCode(error){
 try{
  const x=error?.code??error?.message;
  return typeof x==='string'
    &&/^(?:V2_|NATIVE_OWNER_|RC012_)[A-Z0-9_]{1,80}$/.test(x)
    ?x:'UNKNOWN_CAUSE';
 }catch{return 'UNKNOWN_CAUSE';}
}
const valid=v=>typeof v==='string'&&ID.test(v)&&v!=='.'&&v!=='..';
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function exactPlatformSession(value){
  const fields=['source','sessionHandle','tokenSha256'];
  if(value===null||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||Object.getPrototypeOf(value)!==Object.prototype
    ||Reflect.ownKeys(value).length!==fields.length)
    fail('V2_SESSION_PLATFORM_ATTESTATION_REQUIRED');
  const out=Object.create(null);
  for(const field of fields){
    const descriptor=Object.getOwnPropertyDescriptor(value,field);
    if(!descriptor||!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))
      fail('V2_SESSION_PLATFORM_ATTESTATION_REQUIRED');
    out[field]=descriptor.value;
  }
  if(out.source!=='native-platform-session'||!valid(out.sessionHandle)
    ||typeof out.tokenSha256!=='string'||!HASH.test(out.tokenSha256))
    fail('V2_SESSION_PLATFORM_ATTESTATION_REQUIRED');
  return Object.freeze(out);
}

export function createV2NativeOwnerSessionBindings({
  attestPlatformSession,resolveOwnerRoute,observedNativeSession,
  resolveOwnerSidHash,authorizeBinding,authorizeRevocation,
  resolvePersistentPairGrant=null,now=Date.now,
  ttlMs=300000,maxBindings=256
}={}){
  if([attestPlatformSession,resolveOwnerRoute,observedNativeSession,
      resolveOwnerSidHash,authorizeBinding,authorizeRevocation,now]
      .some(v=>typeof v!=='function')
    ||!Number.isSafeInteger(ttlMs)||ttlMs<1000||ttlMs>3600000
    ||!Number.isSafeInteger(maxBindings)||maxBindings<1||maxBindings>10000
    ||(resolvePersistentPairGrant!==null
      &&typeof resolvePersistentPairGrant!=='function'))
    fail('V2_SESSION_OWNER_BOOTSTRAP_REQUIRED');
  const active=new Map();
  let lossDiagnosticsRemaining=12;
  function reportOwnerLoss(reason){
    if(process.env.RC012_OWNER_BOOTSTRAP_SCOPE!=='OWNER_PINNED_OPERATIONS_V1'
      ||lossDiagnosticsRemaining<=0)return;
    lossDiagnosticsRemaining--;
    // Machine-readable category only; never log a peer ID, SID or token.
    try{process.stderr.write('RC012_NATIVE_OWNER_BINDING_LOST '+reason+'\n');}catch{}
  }
  function timestamp(){
    const t=now();
    if(!Number.isSafeInteger(t)||t<0)fail('V2_SESSION_CLOCK_INVALID');
    return t;
  }
  async function trustedState(handle){
    // Read identity on both sides of the route/seat observation. A user switch
    // during any awaited lookup invalidates the entire native snapshot.
    const ownerBefore=await resolveOwnerSidHash();
    if(typeof ownerBefore!=='string'||!HASH.test(ownerBefore))
      fail('V2_SESSION_OWNER_IDENTITY_REQUIRED');
    const route=normalizeV2Route(await resolveOwnerRoute(handle));
    const seat=await observedNativeSession(route);
    if(!valid(seat))fail('V2_SESSION_NATIVE_SEAT_REQUIRED');
    const ownerAfter=await resolveOwnerSidHash();
    if(ownerAfter!==ownerBefore)fail('V2_SESSION_OWNER_CHANGED');
    return Object.freeze({route,seat,ownerSidHash:ownerBefore});
  }
  function expire(handle,record,t){
    if(record.expiresAtMs<=t){
      if(active.get(handle)===record)active.delete(handle);
      fail('V2_SESSION_BINDING_EXPIRED');
    }
  }
  async function current(handle){
    if(!valid(handle))fail('V2_SESSION_HANDLE_REQUIRED');
    const record=active.get(handle);
    if(!record)fail('V2_SESSION_NOT_BOUND');
    expire(handle,record,timestamp());
    let observed;
    try{observed=await trustedState(handle);}
    catch(error){
      // A transient native logind observation failure is not evidence of
      // an owner/seat switch. Deny THIS request, retain the old epoch only
      // for a fresh full recheck; no effect or automatic regrant occurs.
      if(['NATIVE_OWNER_LOGIND_UNAVAILABLE',
          'NATIVE_OWNER_LOGIND_RESPONSE_INCOMPLETE',
          'NATIVE_OWNER_LOGIND_RESPONSE_INVALID'].includes(error?.code))
        fail('V2_SESSION_TRUST_OBSERVATION_UNAVAILABLE');
      if(active.get(handle)===record){
        active.delete(handle);
        reportOwnerLoss(safeNativeOwnerBindingLossCode(error));
      }
      fail('V2_SESSION_TRUST_LOST');
    }
    if(active.get(handle)!==record)fail('V2_SESSION_BINDING_REVOKED');
    expire(handle,record,timestamp());
    if(record.persisted===true){
      let grant=null;
      try{grant=exactPersistentGrant(await resolvePersistentPairGrant(
        Object.freeze({route:observed.route,osSessionId:observed.seat,
          ownerSidHash:observed.ownerSidHash,sessionHandle:handle,
          tokenSha256:record.tokenSha256})));}
      catch(error){
        active.delete(handle);
        throw error;
      }
      if(!grant||grant.bindingId!==record.bindingId){
        active.delete(handle);
        fail('V2_SESSION_PERSISTENT_GRANT_REVOKED');
      }
      // A revoked or rotated key is never re-authorized by a previously
      // observed OS seat, especially while registry resolution awaited.
      const last=await trustedState(handle);
      if(!same(last.route,observed.route)
        ||last.seat!==observed.seat
        ||last.ownerSidHash!==observed.ownerSidHash){
        active.delete(handle);
        fail('V2_SESSION_TRUST_LOST');
      }
    }
    if(!same(observed.route,record.route)||observed.seat!==record.seat
      ||observed.ownerSidHash!==record.ownerSidHash){
      const reason=observed.ownerSidHash!==record.ownerSidHash?'OWNER_CHANGED'
        :observed.seat!==record.seat?'NATIVE_SEAT_CHANGED':'NATIVE_ROUTE_CHANGED';
      active.delete(handle);
      reportOwnerLoss(reason);
      fail('V2_SESSION_TRUST_LOST');
    }
    return Object.freeze({record,observed});
  }
  function ownerContext(record){
    const route=record.route;
    return Object.freeze({
      source:'native-owner-attested',hostId:route.hostId,profileId:route.profileId,
      principalId:route.principalId,conversationId:route.conversationId,
      bindingId:record.bindingId,ownerSidHash:record.ownerSidHash,
      expiresAtMs:record.expiresAtMs
    });
  }
  return Object.freeze({
    async bindTrusted(platformProof){
      // The platform adapter authenticates the transport/session handle.
      // It does not supply the OS owner identity or the binding epoch.
      const platform=exactPlatformSession(await attestPlatformSession(platformProof));
      const handle=platform.sessionHandle,tokenSha256=platform.tokenSha256;
      const first=await trustedState(handle),start=timestamp();
      for(const [existingHandle,existing] of active){
        if(existing.tokenSha256===tokenSha256&&existing.expiresAtMs>start)
          fail('V2_SESSION_TOKEN_BINDING_EXISTS');
        if(existing.expiresAtMs<=start)active.delete(existingHandle);
      }
      if(active.has(handle)){
        const existing=active.get(handle);
        if(existing.expiresAtMs>start)fail('V2_SESSION_BINDING_EXISTS');
        active.delete(handle);
      }
      const bindingId=randomBytes(32).toString('hex');
      const approved=await authorizeBinding(Object.freeze({
        sessionHandle:handle,tokenSha256,route:first.route,osSessionId:first.seat,
        ownerSidHash:first.ownerSidHash,bindingId
      }));
      if(approved!==true)fail('V2_SESSION_OWNER_CONSENT_REQUIRED');
      // Owner, route and seat must still match after native consent returns.
      const second=await trustedState(handle),end=timestamp();
      if(!same(first.route,second.route)||first.seat!==second.seat
        ||first.ownerSidHash!==second.ownerSidHash)
        fail('V2_SESSION_BINDING_CHANGED_DURING_CONSENT');
      for(const [oldHandle,oldRecord] of active)
        if(oldRecord.expiresAtMs<=end)active.delete(oldHandle);
      // Consent is asynchronous: another distinct session may have completed
      // a binding for this same bearer while this owner prompt was open.
      // Enforce digest uniqueness again at the commit point, not only before
      // asking for consent, so a bearer cannot resolve ambiguously.
      for(const [otherHandle,otherRecord] of active)
        if(otherHandle!==handle&&otherRecord.tokenSha256===tokenSha256
          &&otherRecord.expiresAtMs>end)
          fail('V2_SESSION_TOKEN_BINDING_EXISTS');
      if(active.has(handle))fail('V2_SESSION_BINDING_EXISTS');
      if(active.size>=maxBindings)fail('V2_SESSION_CAPACITY_REACHED');
      if(!Number.isSafeInteger(end+ttlMs))fail('V2_SESSION_CLOCK_INVALID');
      const record=Object.freeze({
        route:second.route,seat:second.seat,ownerSidHash:second.ownerSidHash,
        tokenSha256,bindingId,expiresAtMs:end+ttlMs
      });
      active.set(handle,record);
      return Object.freeze({
        sessionHandle:handle,tokenSha256,bindingId,ownerSidHash:record.ownerSidHash,
        expiresAtMs:record.expiresAtMs
      });
    },
    // Refresh only an already owner-enrolled, durable grant after restart
    // or native binding expiry. This internal source-controlled resolver
    // MUST read the real V2 grant registry under currently trusted host
    // owner + signed Worker key + pinned tunnel; it is NOT caller JSON.
    // No OS owner prompt is needed for a still-active approved grant.
    async restoreTrusted(platformProof){
      if(resolvePersistentPairGrant===null)
        fail('V2_SESSION_PERSISTENT_RESOLVER_REQUIRED');
      const platform=exactPlatformSession(await attestPlatformSession(platformProof));
      const handle=platform.sessionHandle,tokenSha256=platform.tokenSha256;
      if(active.has(handle))fail('V2_SESSION_BINDING_EXISTS');
      const first=await trustedState(handle),t=timestamp();
      const request=Object.freeze({
        route:first.route,osSessionId:first.seat,
        ownerSidHash:first.ownerSidHash,sessionHandle:handle,tokenSha256
      });
      const grant=exactPersistentGrant(await resolvePersistentPairGrant(request));
      if(!grant)fail('V2_SESSION_PERSISTENT_GRANT_ABSENT');
      const second=await trustedState(handle);
      const again=exactPersistentGrant(await resolvePersistentPairGrant(Object.freeze({
        route:second.route,osSessionId:second.seat,
        ownerSidHash:second.ownerSidHash,sessionHandle:handle,tokenSha256
      })));
      const end=timestamp();
      if(!again||grant.bindingId!==again.bindingId
        ||!same(first.route,second.route)||first.seat!==second.seat
        ||first.ownerSidHash!==second.ownerSidHash
        ||end<t||!Number.isSafeInteger(end+ttlMs))
        fail('V2_SESSION_PERSISTENT_GRANT_CHANGED');
      if(active.size>=maxBindings)fail('V2_SESSION_CAPACITY_REACHED');
      if(active.has(handle))fail('V2_SESSION_BINDING_EXISTS');
      // Keep short in-memory leases to re-observe current OS seat and
      // revocation; rehydrate automatically with the same durable epoch.
      const record=Object.freeze({route:second.route,
        seat:second.seat,ownerSidHash:second.ownerSidHash,
        tokenSha256,bindingId:grant.bindingId,
        expiresAtMs:end+ttlMs,persisted:true});
      active.set(handle,record);
      return Object.freeze({
        sessionHandle:handle,bindingId:grant.bindingId,
        ownerSidHash:record.ownerSidHash,expiresAtMs:record.expiresAtMs,
        restoredApprovedPair:true
      });
    },
    async resolveAttestedTokenBinding(tokenSha256){
      if(typeof tokenSha256!=='string'||!HASH.test(tokenSha256))return null;
      const candidates=[...active.entries()].filter(([,record])=>
        record.tokenSha256===tokenSha256);
      if(candidates.length!==1)return null;
      const [sessionHandle,expected]=candidates[0];
      try{
        const {record}=await current(sessionHandle);
        if(record!==expected||record.tokenSha256!==tokenSha256)return null;
        return Object.freeze({
          source:'native-owner-attested',tokenSha256,sessionHandle,
          bindingId:record.bindingId,ownerSidHash:record.ownerSidHash,
          expiresAtMs:record.expiresAtMs
        });
      }catch{return null;}
    },
    // One independently validated native owner epoch can supply both the
    // immutable route and its owner context. Callers MUST take a fresh second
    // snapshot after the work; this method never caches a security decision.
    async resolveNativeOwnerEvidence(sessionHandle){
      const {record}=await current(sessionHandle);
      return Object.freeze({
        ownerContext:ownerContext(record),
        nativeRoute:record.route
      });
    },
    async resolveNativeOwnerContext(sessionHandle){
      const {record}=await current(sessionHandle);
      return ownerContext(record);
    },
    async resolveNativeRoute(sessionHandle){
      const {record}=await current(sessionHandle);
      return record.route;
    },
    async revokeTrusted({sessionHandle,adminProof}={}){
      const {record}=await current(sessionHandle);
      // Revoking only the ephemeral map would let a persistent grant
      // reappear on the next authenticated request. Revoke the durable
      // V2 worker grant first using its owner-approved admin path.
      if(record.persisted===true)
        fail('V2_SESSION_PERSISTENT_REVOKE_GRANT_REGISTRY_REQUIRED');
      const approved=await authorizeRevocation(Object.freeze({
        sessionHandle,route:record.route,osSessionId:record.seat,
        ownerSidHash:record.ownerSidHash,bindingId:record.bindingId,adminProof
      }));
      if(approved!==true)fail('V2_SESSION_REVOKE_AUTH_REQUIRED');
      const latest=await trustedState(sessionHandle);
      if(active.get(sessionHandle)!==record||!same(latest.route,record.route)
        ||latest.seat!==record.seat||latest.ownerSidHash!==record.ownerSidHash)
        fail('V2_SESSION_BINDING_CHANGED');
      active.delete(sessionHandle);
      return true;
    },
    get size(){return active.size;},
    close(){active.clear();}
  });
}
