// Owner-host J01 verification bridge: prepare one exact native operation,
// accept a *separately obtained* independently enrolled WebAuthn assertion,
// and atomically archive its signed public evidence in the EXISTING V2 registry.
// This is NOT a signer, HTTPS RP, protected display, Worker grant or UI.
// Callbacks must be from an OS-protected independent owner authority.
// No remote MCP field is allowed to supply a trusted owner session or route.
import {randomUUID,createHash,timingSafeEqual} from 'node:crypto';
import {snapshotJ01GrantPayload,snapshotJ01ExpectedContext,
  snapshotJ01PlainData,canonicalJ01Grant}
  from './gui-j01-owner-grant-verifier.mjs';
import {createJ01WebAuthnVerifier,j01WebAuthnChallenge}
  from './gui-j01-webauthn-verifier.mjs';
import {createV012J01AtomicNonceJournal}
  from './owner-authorization-nonce-journal.mjs';

const MAX_PENDING=32;
const MAX_PENDING_MS=30_000;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const deny=code=>Object.freeze({
  verified:false,cryptographicProofVerified:false,code,workerGrantIssued:false,
  protectedExactOperationDisplayProven:false
});
function boundContext(raw){
  const c=snapshotJ01ExpectedContext(raw);
  if(c.source!=='native-owner-attested'
    ||c.session.interactive!==true
    ||c.session.ownerAuthenticated!==true)
    fail('RC012_J01_NATIVE_OWNER_CONTEXT_REQUIRED');
  const fixed=Object.freeze({
    source:c.source,incidentId:c.incidentId,
    operationId:c.operationId,callerPrincipal:c.callerPrincipal,
    ownerPrincipal:c.session.ownerPrincipal,sessionId:c.session.sessionId,
    seatId:c.session.seatId,displayId:c.session.displayId,
    consentNonce:c.consentNonce,
    requestedInput:c.requestedInput,ttlSeconds:c.ttlSeconds
  });
  return Object.freeze({value:c,
    digest:createHash('sha256').update(JSON.stringify(fixed)).digest('hex')});
}
function matches(p,c){
  const e=c.value;
  return p.incidentId===e.incidentId&&p.operationId===e.operationId
    &&p.callerPrincipal===e.callerPrincipal
    &&p.ownerPrincipal===e.session.ownerPrincipal
    &&p.sessionId===e.session.sessionId
    &&p.seatId===e.session.seatId
    &&p.displayId===e.session.displayId
    &&p.consentNonce===e.consentNonce
    &&p.ttlSeconds===e.ttlSeconds
    &&p.requestedInput.pointer===e.requestedInput.pointer
    &&p.requestedInput.keyboard===e.requestedInput.keyboard;
}

/**
 * The trusted resolvers must be injected by the *native owner* boundary,
 * not by a ChatGPT request body. Their result is re-observed before AND
 * after checking a separately obtained WebAuthn assertion. This crypto
 * bridge deliberately does not call any Worker/grant administration API.
 *
 * The current J01 protocol is exact GUI pointer/keyboard scope ONLY;
 * system_status requires its own reviewed signed ACTION contract.
 */
export function createV012OwnerJ01VerificationBridge({
  grantRegistry,pinnedEnrollment,enrolledPublicKey,
  rpId,origin,signerPrincipal,keyId,
  resolveNativeOwnerPayload,resolveNativeExpectedContext,
  now=Date.now,maxPending=MAX_PENDING
}={}){
  if(typeof resolveNativeOwnerPayload!=='function'
    ||typeof resolveNativeExpectedContext!=='function'
    ||typeof now!=='function'
    ||!Number.isSafeInteger(maxPending)||maxPending<1||maxPending>64)
    fail('RC012_J01_PROTECTED_OWNER_BRIDGE_BOOTSTRAP_REQUIRED');
  const journal=createV012J01AtomicNonceJournal({
    grantRegistry,pinnedEnrollment,now
  });
  const verifySigned=createJ01WebAuthnVerifier({
    enrolledPublicKey,enrolledCredentialId:pinnedEnrollment?.credentialId,
    rpId,origin,signerPrincipal,keyId,
    consumeNonce:journal.consumeNonce,
    archiveExactGrant:journal.archiveExactGrant,
    clock:now
  });
  const pending=new Map();
  let preparing=0;
  function timestamp(){
    const t=now();
    if(!Number.isSafeInteger(t)||t<0)
      fail('RC012_J01_CLOCK_INVALID');
    return t;
  }
  function purge(t){
    for(const [nonce,p] of pending){
      if(p.expiresAtMs<=t)pending.delete(nonce);
    }
  }
  async function current(consentNonce){
    // No HTTP/MCP object is forwarded into either of these resolvers.
    const expected=boundContext(await resolveNativeExpectedContext(
      Object.freeze({consentNonce})
    ));
    return expected;
  }
  async function prepare(){
    const t=timestamp();
    purge(t);
    if(pending.size+preparing>=maxPending)
      fail('RC012_J01_TOO_MANY_PENDING_OWNER_REQUESTS');
    if(journal.inspect().current!==true)
      fail('RC012_J01_INDEPENDENT_ENROLLMENT_MISSING');
    preparing++;
    try{
      const consentNonce=randomUUID();
      const p=snapshotJ01GrantPayload(await resolveNativeOwnerPayload(
        Object.freeze({consentNonce})
      ));
      const expected=await current(consentNonce);
      if(p.consentNonce!==consentNonce||!matches(p,expected)
        ||p.issuedAtMs>t+3000||p.issuedAtMs<t-30_000
        ||p.expiresAtMs<=t||p.expiresAtMs>t+MAX_PENDING_MS)
        fail('RC012_J01_PROPOSED_OWNER_CONTEXT_MISMATCH');
      const canonical=canonicalJ01Grant(p);
      const digest=createHash('sha256').update(canonical).digest();
      const expiresAtMs=Math.min(p.expiresAtMs,t+MAX_PENDING_MS);
      if(expiresAtMs<=timestamp())
        fail('RC012_J01_PREPARED_PROPOSAL_EXPIRED');
      if(journal.inspect().current!==true)
        fail('RC012_J01_INDEPENDENT_ENROLLMENT_MISSING');
      pending.set(consentNonce,Object.freeze({
        digest,expectedDigest:expected.digest,expiresAtMs
      }));
      // This is a signing PROPOSAL, not an actual owner approval. The phone RP
      // must independently display the exact request and obtain a fresh UV
      // WebAuthn assertion. No approval is implied by displaying this object.
      return Object.freeze({
        proposal:'RC012_J01_WEBAUTHN_PROPOSAL_NOT_AUTHORIZATION',
        consentNonce,challenge:j01WebAuthnChallenge(p),
        payload:p,expiresAtMs,workerGrantIssued:false
      });
    }finally{preparing--;}
  }
  async function verify({signedOwnerGrant}={}){
    let envelope,p;
    try{
      envelope=snapshotJ01PlainData(signedOwnerGrant,
        ['payload','webAuthnAssertion'],'RC012_J01_ASSERTION_REQUIRED');
      p=snapshotJ01GrantPayload(envelope.payload);
    }catch{return deny('RC012_J01_ASSERTION_REQUIRED')}
    const attempt=pending.get(p.consentNonce);
    if(!attempt)return deny('RC012_J01_UNPREPARED_OR_REPLAYED_PROPOSAL');
    // Consume this *local* one-shot proposal before any potentially
    // asynchronous native I/O. The SQLite claim remains the durable replay
    // authority even across process restarts.
    pending.delete(p.consentNonce);
    if(attempt.expiresAtMs<=timestamp())
      return deny('RC012_J01_PREPARED_PROPOSAL_EXPIRED');
    let canonical;
    try{canonical=canonicalJ01Grant(p);}
    catch{return deny('RC012_J01_PROPOSAL_CHANGED')}
    const digest=createHash('sha256').update(canonical).digest();
    if(!timingSafeEqual(digest,attempt.digest))
      return deny('RC012_J01_PROPOSAL_CHANGED');
    let before;
    try{before=await current(p.consentNonce);}
    catch{return deny('RC012_J01_NATIVE_OWNER_CONTEXT_LOST')}
    if(!matches(p,before)||before.digest!==attempt.expectedDigest
      ||journal.inspect().current!==true)
      return deny('RC012_J01_NATIVE_OWNER_CONTEXT_CHANGED');
    let verified;
    try{verified=await verifySigned({
      signedOwnerGrant,expected:before.value
    });}catch{return deny('RC012_J01_VERIFIER_UNAVAILABLE')}
    if(verified?.verified!==true||verified?.archiveConfirmed!==true)
      return deny(verified?.code??'RC012_J01_VERIFIER_REJECTED');
    let after;
    try{after=await current(p.consentNonce);}
    catch{return deny('RC012_J01_NATIVE_OWNER_CONTEXT_LOST')}
    if(!matches(p,after)||after.digest!==before.digest
      ||journal.inspect().current!==true)
      return deny('RC012_J01_NATIVE_OWNER_CONTEXT_CHANGED_AFTER_PROOF');
    const receipt=journal.readSignedReceipt(verified.grantSha256);
    if(!receipt||receipt.activeOwnerCredential!==true
      ||receipt.operationId!==p.operationId
      ||receipt.consentNonce!==p.consentNonce)
      return deny('RC012_J01_DURABLE_SIGNED_RECEIPT_MISSING');
    return Object.freeze({
      verified:false,cryptographicProofVerified:true,
      code:'RC012_J01_CRYPTO_PROOF_ARCHIVED_NO_TRANSACTION_AUTHORIZATION',
      grantSha256:verified.grantSha256,
      evidenceSha256:receipt.evidenceSha256,
      consentNonce:p.consentNonce,
      assurance:'WEBAUTHN_UV_CRYPTO_ONLY_NOT_PROTECTED_OPERATION_DISPLAY',
      workerGrantIssued:false,
      protectedExactOperationDisplayProven:false
    });
  }
  return Object.freeze({
    prepare,verify,
    // Observability only; no Worker/OS rights can be granted here.
    readSignedReceipt:journal.readSignedReceipt,
    status:()=>Object.freeze({
      enrolledCredentialCurrent:journal.inspect().current,
      pendingProposalCount:pending.size,
      workerGrantIssued:false
    })
  });
}
