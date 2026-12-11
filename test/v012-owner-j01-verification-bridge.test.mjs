// Synthetic independent-authority contract tests, NEVER real phone enrollment.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';
import {createV012J01AtomicNonceJournal}
  from '../src/owner-authorization-nonce-journal.mjs';
import {createV012OwnerJ01VerificationBridge}
  from '../src/owner-authorization-verification-bridge.mjs';

const RP='review.owner.example';
const CRED=Buffer.alloc(32,5).toString('base64url');
function fixture(t,{enrolled=true,ownerChangesAt=Infinity}={}){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-proof-'));
  let timestamp=Date.now(),reads=0;
  let changed=false;
  const keys=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const registry=new V2GrantRegistry({
    directory:dir,authorizeAdministration:async()=>false,now:()=>timestamp
  });
  const pin=Object.freeze({
    issuer:'independent-owner-rp',ownerAccountId:'qa-owner-only',
    hostId:'qa-host',profileId:'default',chatPrincipal:'qa-chat-principal',
    credentialId:CRED,rpId:RP,
    publicKeyFingerprint:createHash('sha256')
      .update(keys.publicKey.export({format:'der',type:'spki'})).digest('hex'),
    policyDigest:'a'.repeat(64),revocationEpoch:1
  });
  createV012J01AtomicNonceJournal({
    grantRegistry:registry,pinnedEnrollment:pin,now:()=>timestamp
  });
  if(enrolled){
    registry.db.prepare('INSERT INTO v2_j01_protected_credentials '+
      '(issuer,owner_account,host,profile,chat_principal,credential_id,'+
      'rp_id,public_key_fingerprint,policy_digest,revocation_epoch,sign_count,status) '+
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
        pin.issuer,pin.ownerAccountId,pin.hostId,pin.profileId,pin.chatPrincipal,
        pin.credentialId,pin.rpId,pin.publicKeyFingerprint,
        pin.policyDigest,1,0,'ACTIVE');
  }
  t.after(()=>{registry.close();fs.rmSync(dir,{recursive:true,force:true});});
  const session=()=>({
    ownerPrincipal:changed?'ANOTHER_QA_OWNER':'QA_OWNER',
    sessionId:'session-1',seatId:'seat-1',displayId:'display-1',
    interactive:true,ownerAuthenticated:true
  });
  const resolveNativeOwnerPayload=({consentNonce})=>({
    protocol:'Commander-J01-OS-OWNER-GRANT-V1',
    origin:'OS_PROTECTED_OWNER_SIGNER',
    signerPrincipal:'qa-j01-signer',keyId:'qa-j01-key',
    incidentId:'case-1',operationId:'gui-pointer-once',
    callerPrincipal:pin.chatPrincipal,
    ownerPrincipal:session().ownerPrincipal,
    sessionId:session().sessionId,seatId:session().seatId,
    displayId:session().displayId,
    consentNonce,requestedInput:{pointer:true,keyboard:false},
    ttlSeconds:15,issuedAtMs:timestamp,expiresAtMs:timestamp+14_000,
    ownerInteracted:true
  });
  const resolveNativeExpectedContext=({consentNonce})=>{
    if(++reads>=ownerChangesAt)changed=true;
    return {
      source:'native-owner-attested',incidentId:'case-1',
      operationId:'gui-pointer-once',callerPrincipal:pin.chatPrincipal,
      session:session(),consentNonce,
      requestedInput:{pointer:true,keyboard:false},ttlSeconds:15
    };
  };
  const make=(options={})=>createV012OwnerJ01VerificationBridge({
    grantRegistry:registry,pinnedEnrollment:pin,enrolledPublicKey:keys.publicKey,
    rpId:RP,origin:'https://'+RP,signerPrincipal:'qa-j01-signer',
    keyId:'qa-j01-key',resolveNativeOwnerPayload,
    resolveNativeExpectedContext,now:()=>timestamp,...options
  });
  function signed(proposal,{flags=0x05,signCount=1,otherRP=false,otherKey=false}={}){
    const auth=Buffer.alloc(37);
    createHash('sha256').update(otherRP?'evil.example':RP).digest().copy(auth,0);
    auth[32]=flags;auth.writeUInt32BE(signCount,33);
    const client=Buffer.from(JSON.stringify({
      type:'webauthn.get',challenge:proposal.challenge,
      origin:'https://'+RP,crossOrigin:false
    }));
    const wrong=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
    const signature=sign('sha256',Buffer.concat([
      auth,createHash('sha256').update(client).digest()
    ]),otherKey?wrong.privateKey:keys.privateKey);
    return {payload:proposal.payload,webAuthnAssertion:{
      credentialId:CRED,authenticatorData:auth.toString('base64url'),
      clientDataJSON:client.toString('base64url'),
      signature:signature.toString('base64url')
    }};
  }
  return {make,registry,pin,signed,get now(){return timestamp;},
    advance:ms=>{timestamp+=ms;},
    changeOwner:()=>{changed=true;},
    get nativeReads(){return reads;}};
}

test('real ES256 arithmetic, host-only prepare, durable signed receipt and one-shot replay denial',async t=>{
  const f=fixture(t),bridge=f.make();
  const proposal=await bridge.prepare();
  assert.equal(proposal.proposal,
    'RC012_J01_WEBAUTHN_PROPOSAL_NOT_AUTHORIZATION');
  assert.match(proposal.challenge,/^[A-Za-z0-9_-]+$/);
  assert.equal(proposal.workerGrantIssued,false);
  const approved=f.signed(proposal);
  const result=await bridge.verify({signedOwnerGrant:approved});
  assert.equal(result.verified,false);
  assert.equal(result.cryptographicProofVerified,true);
  assert.equal(result.code,'RC012_J01_CRYPTO_PROOF_ARCHIVED_NO_TRANSACTION_AUTHORIZATION');
  assert.equal(result.workerGrantIssued,false);
  assert.equal(result.protectedExactOperationDisplayProven,false);
  assert.equal(result.assurance,
    'WEBAUTHN_UV_CRYPTO_ONLY_NOT_PROTECTED_OPERATION_DISPLAY');
  const receipt=bridge.readSignedReceipt(result.grantSha256);
  assert.equal(receipt.consentNonce,proposal.consentNonce);
  assert.equal(receipt.operationId,'gui-pointer-once');
  assert.equal(JSON.parse(receipt.signedEvidenceJson)
    .webAuthnAssertion.signature,approved.webAuthnAssertion.signature);
  assert.equal((await bridge.verify({signedOwnerGrant:approved})).code,
    'RC012_J01_UNPREPARED_OR_REPLAYED_PROPOSAL');
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_grants').get().n,0);
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_tool_grants').get().n,0);
});
test('missing independently enrolled owner credential refuses even prepare',async t=>{
  const f=fixture(t,{enrolled:false}),bridge=f.make();
  await assert.rejects(bridge.prepare(),
    /RC012_J01_INDEPENDENT_ENROLLMENT_MISSING/);
  assert.equal(bridge.status().pendingProposalCount,0);
});
test('no remote-provided signing payload can be verified without a native prepared nonce',async t=>{
  const f=fixture(t),bridge=f.make();
  const p=await bridge.prepare(),g=f.signed(p);
  assert.equal((await bridge.verify({signedOwnerGrant:{
    ...g,payload:{...g.payload,operationId:'forged-input'}
  }})).code,'RC012_J01_PROPOSAL_CHANGED');
  assert.equal(bridge.readSignedReceipt('a'.repeat(64)),null);
  assert.equal(bridge.status().pendingProposalCount,0);
});
test('missing authenticator user verification is denied and proposal cannot retry',async t=>{
  const f=fixture(t),bridge=f.make();
  const p=await bridge.prepare(),g=f.signed(p,{flags:0x01});
  const bad=await bridge.verify({signedOwnerGrant:g});
  assert.equal(bad.verified,false);
  assert.equal(bad.code,'J01_WEBAUTHN_USER_VERIFICATION_REQUIRED');
  assert.equal((await bridge.verify({signedOwnerGrant:f.signed(p)})).verified,false);
});
test('wrong RP hash and invalid signature fail before a replay ledger claim',async t=>{
  const f=fixture(t),bridge=f.make();
  for(const opts of [{otherRP:true},{otherKey:true}]){
    const p=await bridge.prepare();
    const bad=await bridge.verify({signedOwnerGrant:f.signed(p,opts)});
    assert.equal(bad.verified,false);
  }
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_j01_nonce_claims').get().n,0);
});
test('native OS owner changed before assertion denies without a nonce claim',async t=>{
  const f=fixture(t),bridge=f.make();
  const p=await bridge.prepare();
  f.changeOwner();
  assert.equal((await bridge.verify({signedOwnerGrant:f.signed(p)})).code,
    'RC012_J01_NATIVE_OWNER_CONTEXT_CHANGED');
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_j01_nonce_claims').get().n,0);
});
test('native OS owner changed after crypto proof still returns NO authorization',async t=>{
  const f=fixture(t,{ownerChangesAt:3}),bridge=f.make();
  const p=await bridge.prepare();
  const response=await bridge.verify({signedOwnerGrant:f.signed(p)});
  assert.equal(response.verified,false);
  assert.equal(response.code,
    'RC012_J01_NATIVE_OWNER_CONTEXT_CHANGED_AFTER_PROOF');
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_j01_signed_receipts').get().n,1);
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_grants').get().n,0);
});
test('proposal expires locally without cryptographic or worker effects',async t=>{
  const f=fixture(t),bridge=f.make();
  const p=await bridge.prepare();
  f.advance(15000);
  assert.equal((await bridge.verify({signedOwnerGrant:f.signed(p)})).code,
    'RC012_J01_PREPARED_PROPOSAL_EXPIRED');
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_j01_nonce_claims').get().n,0);
});
test('two concurrent verifications on one prepared challenge have at most one winner',async t=>{
  const f=fixture(t),bridge=f.make();
  const p=await bridge.prepare(),signed=f.signed(p);
  const results=await Promise.all(
    Array.from({length:6},()=>bridge.verify({signedOwnerGrant:signed}))
  );
  assert.equal(results.filter(x=>x.cryptographicProofVerified===true).length,1);
  assert.equal(results.filter(x=>x.verified===true).length,0);
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_j01_signed_receipts').get().n,1);
});

test('parallel prepare calls cannot exceed the pending bound',async t=>{
  const f=fixture(t),b=f.make({maxPending:1});
  const result=await Promise.allSettled(Array.from({length:6},()=>b.prepare()));
  assert.equal(result.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(b.status().pendingProposalCount,1);
});
test('failed native prepare releases the reserved slot',async t=>{
  const f=fixture(t),b=f.make({maxPending:1,resolveNativeOwnerPayload:async()=>{throw Error('fixture denial');}});
  for(let i=0;i<2;i++)await assert.rejects(b.prepare(),/fixture denial/);
  assert.equal(b.status().pendingProposalCount,0);
});
test('prepared proposal is not returned if time expired during native context lookup',async t=>{
  const f=fixture(t);
  let reads=0;
  const b=f.make({now:()=>f.now+(++reads>1?16000:0)});
  await assert.rejects(b.prepare(),/RC012_J01_PREPARED_PROPOSAL_EXPIRED/);
  assert.equal(b.status().pendingProposalCount,0);
});
