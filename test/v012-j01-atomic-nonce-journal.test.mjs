import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {canonicalJ01Grant} from '../src/gui-j01-owner-grant-verifier.mjs';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';
import {createV012J01AtomicNonceJournal}
  from '../src/owner-authorization-nonce-journal.mjs';

const RP='review.owner.example';
const CRED=Buffer.alloc(32,47).toString('base64url');
function fixture(t,pinOverrides={}){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-j01-ledger-'));
  let now=Date.now();
  const registry=new V2GrantRegistry({directory:dir,
    authorizeAdministration:async()=>false,now:()=>now});
  t.after(()=>{try{registry.close();}catch(e){if(e.code!=='ERR_INVALID_STATE')throw e;}fs.rmSync(dir,{recursive:true,force:true});});
  const pin=Object.freeze({
    issuer:'owner-rp',ownerAccountId:'real-owner-placeholder',
    hostId:'owner-host',profileId:'default',chatPrincipal:'chat-owner',
    credentialId:CRED,rpId:RP,
    publicKeyFingerprint:'a'.repeat(64),policyDigest:'b'.repeat(64),
    revocationEpoch:1,...pinOverrides
  });
  const seed=()=>{
    // ONLY the TEST fixture may seed. No production code exports enrollment.
    registry.db.prepare('INSERT INTO v2_j01_protected_credentials '+
      '(issuer,owner_account,host,profile,chat_principal,credential_id,'+
      'rp_id,public_key_fingerprint,policy_digest,revocation_epoch,sign_count,status) '+
      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
        pin.issuer,pin.ownerAccountId,pin.hostId,pin.profileId,pin.chatPrincipal,
        pin.credentialId,pin.rpId,pin.publicKeyFingerprint,pin.policyDigest,
        pin.revocationEpoch,0,'ACTIVE'
      );
  };
  const make=()=>createV012J01AtomicNonceJournal({
    grantRegistry:registry,pinnedEnrollment:pin,now:()=>now});
  let lastEvidence=null,lastDigest=null;
  function claim(overrides={}){
    const requested={consentNonce:randomUUID(),
      operationId:'system-status-canary',incidentId:'case-1',
      credentialId:CRED,signCount:1,
      expiresAtMs:now+60_000,...overrides};
    // Fake bytes for STORAGE tests only; full integration uses real ES256.
    const p={
      protocol:'Commander-J01-OS-OWNER-GRANT-V1',
      origin:'OS_PROTECTED_OWNER_SIGNER',
      signerPrincipal:'qa-j01-signer',keyId:'qa-j01-key',
      incidentId:requested.incidentId,operationId:requested.operationId,
      callerPrincipal:pin.chatPrincipal,ownerPrincipal:'QA_OWNER',
      sessionId:'session',seatId:'seat',displayId:'display',
      consentNonce:requested.consentNonce,
      requestedInput:{pointer:true,keyboard:false},
      ttlSeconds:60,issuedAtMs:now,expiresAtMs:requested.expiresAtMs,
      ownerInteracted:true
    };
    const canonical=canonicalJ01Grant(p);
    const auth=Buffer.alloc(37);
    createHash('sha256').update(RP).digest().copy(auth,0);
    auth[32]=0x05;auth.writeUInt32BE(requested.signCount,33);
    const client=Buffer.from(JSON.stringify({
      type:'webauthn.get',origin:'https://'+RP,
      challenge:createHash('sha256').update(canonical).digest('base64url'),
      crossOrigin:false
    }));
    const sig=Buffer.alloc(64,1); // deliberately UNVERIFIED synthetic fixture
    lastEvidence={payload:p,webAuthnAssertion:{
      credentialId:CRED,clientDataJSON:client.toString('base64url'),
      authenticatorData:auth.toString('base64url'),
      signature:sig.toString('base64url')
    }};
    lastDigest=createHash('sha256')
      .update(Buffer.concat([canonical,client,auth,sig])).digest('hex');
    return {...requested,grantSha256:overrides.grantSha256??lastDigest};
  }
  function archive(sha=lastDigest,overrides={}){
    return {grant:lastEvidence??{},grantSha256:sha??'c'.repeat(64),
      enrolledPublicKeyFingerprint:pin.publicKeyFingerprint,
      rpId:RP,origin:'https://'+RP,attestedCaller:pin.chatPrincipal,
      ...overrides};
  }
  return {registry,pin,seed,make,claim,archive,get now(){return now;},
    advance:ms=>{now+=ms;}};
}

test('reuses existing protected V2 SQLite file with NO second auth DB or implicit enrollment',t=>{
  const f=fixture(t),j=f.make();
  assert.equal(f.registry.db.prepare('PRAGMA user_version').get().user_version,3);
  assert.deepEqual(fs.readdirSync(f.registry.directory).filter(n=>n.endsWith('.sqlite')),
    ['v2-access.sqlite']);
  assert.equal(j.inspect().current,false);
  assert.deepEqual(j.consumeNonce(f.claim()),
    {consumed:false,counterAccepted:false});
  assert.equal(j.inspect().claimed,0);
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_grants').get().n,0);
});

test('one signed-verifier-bound nonce and monotonic counter is consumed once and archived once',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const request=f.claim();
  assert.deepEqual(j.consumeNonce(request),{consumed:true,counterAccepted:true});
  assert.equal(j.inspect().counter,1);
  assert.equal(j.inspect().claimed,1);
  assert.deepEqual(j.consumeNonce(request),{consumed:false,counterAccepted:false});
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:false});
  assert.equal(f.registry.db.prepare(
    'SELECT COUNT(*) AS n FROM v2_worker_tool_grants').get().n,0);
  assert.throws(()=>f.registry.db.exec(
    "DELETE FROM v2_j01_nonce_claims"),/APPEND_ONLY/);
});

test('nonzero counter cannot repeat or decrease; increasing counter succeeds',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.consumeNonce(f.claim()).consumed,true);
  assert.equal(j.consumeNonce(f.claim({
    grantSha256:'d'.repeat(64),signCount:1})).consumed,false);
  assert.equal(j.consumeNonce(f.claim({
    grantSha256:'e'.repeat(64),signCount:0})).consumed,false);
  assert.equal(j.consumeNonce(f.claim({
    grantSha256:'f'.repeat(64),signCount:2})).consumed,true);
  assert.equal(j.inspect().counter,2);
});
test('passkey zero counter is allowed ONLY with unique one-time nonces',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const first=f.claim({signCount:0});
  assert.equal(j.consumeNonce(first).consumed,true);
  assert.equal(j.consumeNonce(first).consumed,false);
  assert.equal(j.consumeNonce(f.claim({
    grantSha256:'f'.repeat(64),signCount:0})).consumed,true);
  assert.equal(j.inspect().counter,0);
});
test('fresh nonce cannot reuse a signed grant digest, even for other operation',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const first=f.claim();
  assert.equal(j.consumeNonce(first).consumed,true);
  assert.equal(j.consumeNonce(f.claim({
    operationId:'another-read',signCount:2,grantSha256:first.grantSha256
  })).consumed,false);
  assert.equal(j.inspect().claimed,1);
});
test('revocation epoch invalidates unarchived signature and every later nonce',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.consumeNonce(f.claim()).consumed,true);
  f.registry.db.exec(
    "UPDATE v2_j01_protected_credentials "+
    "SET status='REVOKED',revocation_epoch=revocation_epoch+1");
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:false});
  assert.deepEqual(j.consumeNonce(f.claim({
    grantSha256:'d'.repeat(64),signCount:2})),{
      consumed:false,counterAccepted:false
    });
  assert.equal(j.inspect().current,false);
});
test('policy digest rotation denies stale pin until separately accepted',t=>{
  const f=fixture(t),j=f.make();f.seed();
  f.registry.db.prepare('UPDATE v2_j01_protected_credentials SET policy_digest=?')
    .run('e'.repeat(64));
  assert.equal(j.consumeNonce(f.claim()).consumed,false);
  assert.equal(j.inspect().claimed,0);
});
test('stale claim expires and cannot be archived after expiration',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const first=f.claim({expiresAtMs:f.now+10});
  assert.equal(j.consumeNonce(first).consumed,true);
  f.advance(20);
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:false});
  assert.equal(j.consumeNonce(f.claim({
    expiresAtMs:f.now-1,grantSha256:'e'.repeat(64),signCount:2})).consumed,false);
});
test('parallel eight same-nonce submissions win exactly once',async t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim({signCount:0});
  const results=await Promise.all(Array.from({length:8},()=>j.consumeNonce(claim)));
  assert.equal(results.filter(x=>x.consumed).length,1);
  assert.equal(j.inspect().claimed,1);
});
test('forged credential/operation and unsafe getters/proxies are rejected before writes',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.consumeNonce(f.claim({credentialId:'other-id'})).consumed,false);
  assert.equal(j.consumeNonce(f.claim({operationId:'x;DROP TABLE'})).consumed,false);
  assert.throws(()=>j.consumeNonce(new Proxy(f.claim(),{})),
    /RC012_J01_NONCE_CLAIM_INVALID/);
  const x=f.claim();Object.defineProperty(x,'consentNonce',{get(){throw Error('SIDE_EFFECT')}});
  assert.throws(()=>j.consumeNonce(x),/RC012_J01_NONCE_CLAIM_INVALID/);
  assert.equal(j.inspect().claimed,0);
});
test('archive requires pinned rp, credential fingerprint and current claimed digest',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.archiveExactGrant(f.archive()).archived,false);
  assert.equal(j.consumeNonce(f.claim()).consumed,true);
  assert.equal(j.archiveExactGrant(f.archive('d'.repeat(64))).archived,false);
  assert.equal(j.archiveExactGrant(f.archive(undefined,{rpId:'evil.example'})).archived,false);
  assert.equal(j.archiveExactGrant(f.archive(undefined,{
    enrolledPublicKeyFingerprint:'f'.repeat(64)})).archived,false);
  assert.equal(j.archiveExactGrant(f.archive()).archived,true);
});
test('closed existing registry refuses further writes rather than minting a new DB',t=>{
  const f=fixture(t);const j=f.make();f.seed();
  f.registry.close();
  assert.throws(()=>j.consumeNonce(f.claim()));
});

import {generateKeyPairSync,sign} from 'node:crypto';
import {createJ01WebAuthnVerifier,j01WebAuthnChallenge}
  from '../src/gui-j01-webauthn-verifier.mjs';

test('full synthetic ES256 verifier writes nonce and counter into SAME V2 registry and denies replay',async t=>{
  // The key pair and owner-screen flag are TEST INPUTS, not real WebAuthn
  // enrollment, protected display, ChatGPT account proof or Worker approval.
  const key=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const fingerprint=createHash('sha256')
    .update(key.publicKey.export({type:'spki',format:'der'})).digest('hex');
  const f=fixture(t,{publicKeyFingerprint:fingerprint});
  const journal=f.make();f.seed();
  const nonce=randomUUID(),issuedAtMs=f.now;
  const p={
    protocol:'Commander-J01-OS-OWNER-GRANT-V1',
    origin:'OS_PROTECTED_OWNER_SIGNER',
    signerPrincipal:'qa-j01-signer',keyId:'qa-j01-key',
    incidentId:'case-1',operationId:'system-status-canary',
    callerPrincipal:f.pin.chatPrincipal,
    ownerPrincipal:'QA_OWNER',sessionId:'1',seatId:'seat',
    displayId:'display',consentNonce:nonce,
    requestedInput:{pointer:true,keyboard:false},ttlSeconds:15,
    issuedAtMs,expiresAtMs:issuedAtMs+14_000,ownerInteracted:true
  };
  const expected={
    incidentId:p.incidentId,operationId:p.operationId,
    callerPrincipal:p.callerPrincipal,
    session:{ownerPrincipal:p.ownerPrincipal,sessionId:p.sessionId,
      seatId:p.seatId,displayId:p.displayId},
    consentNonce:nonce,requestedInput:p.requestedInput,
    ttlSeconds:p.ttlSeconds
  };
  const auth=Buffer.alloc(37);
  createHash('sha256').update(RP).digest().copy(auth,0);
  auth[32]=0x05;auth.writeUInt32BE(1,33);
  const c=Buffer.from(JSON.stringify({
    type:'webauthn.get',challenge:j01WebAuthnChallenge(p),
    origin:'https://'+RP,crossOrigin:false
  }));
  const signature=sign('sha256',
    Buffer.concat([auth,createHash('sha256').update(c).digest()]),
    key.privateKey);
  const signedOwnerGrant={payload:p,webAuthnAssertion:{
    credentialId:CRED,clientDataJSON:c.toString('base64url'),
    authenticatorData:auth.toString('base64url'),
    signature:signature.toString('base64url')
  }};
  const verify=createJ01WebAuthnVerifier({
    enrolledPublicKey:key.publicKey,enrolledCredentialId:CRED,
    rpId:RP,origin:'https://'+RP,
    signerPrincipal:p.signerPrincipal,keyId:p.keyId,
    consumeNonce:journal.consumeNonce,
    archiveExactGrant:journal.archiveExactGrant,
    clock:()=>f.now
  });
  const result=await verify({signedOwnerGrant,expected});
  assert.equal(result.verified,true);
  assert.equal(result.grantConsumed,true);
  assert.equal(result.archiveConfirmed,true);
  assert.equal(journal.inspect().claimed,1);
  assert.equal(journal.inspect().counter,1);
  const receipt=journal.readSignedReceipt(result.grantSha256);
  assert.equal(receipt.grantSha256,result.grantSha256);
  assert.equal(receipt.operationId,'system-status-canary');
  assert.equal(receipt.activeOwnerCredential,true);
  assert.equal(receipt.workerGrantIssued,false);
  const signed=JSON.parse(receipt.signedEvidenceJson);
  assert.equal(signed.webAuthnAssertion.signature,
    signedOwnerGrant.webAuthnAssertion.signature);
  assert.equal(signed.assurance,
    'SIGNED_WEBAUTHN_ASSERTION_VERIFIER_CALLBACK_NOT_DISPLAY_ATTESTATION');
  const replay=await verify({signedOwnerGrant,expected});
  assert.equal(replay.verified,false);
  assert.equal(replay.code,'J01_REPLAY_OR_COUNTER_NOT_RESERVED');
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_grants').get().n,0);
  assert.equal(f.registry.db.prepare('SELECT COUNT(*) AS n FROM v2_worker_tool_grants').get().n,0);
});

test('noncanonical credentials and RP IDs cannot bootstrap a journal',t=>{
  const f=fixture(t);
  for(const rpId of ['localhost','bad.example/evil','Bad.Example','-bad.example','bad..example']){
    assert.throws(()=>createV012J01AtomicNonceJournal({
      grantRegistry:f.registry,pinnedEnrollment:{...f.pin,rpId}
    }),/RC012_J01_PIN_INVALID/);
  }
  assert.throws(()=>createV012J01AtomicNonceJournal({
    grantRegistry:f.registry,
    pinnedEnrollment:{...f.pin,credentialId:'A'.repeat(21)+'B'}
  }),/RC012_J01_PIN_INVALID/);
});
test('archive refuses untrusted HTTPS origin even if caller claims pinned RP',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.consumeNonce(f.claim()).consumed,true);
  assert.deepEqual(j.archiveExactGrant(f.archive(undefined,{
    origin:'https://phishing.owner.example'
  })),{archived:false});
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
});
test('claim journal rejects UPDATE of identity fields even before archival',t=>{
  const f=fixture(t),j=f.make();f.seed();
  assert.equal(j.consumeNonce(f.claim()).consumed,true);
  assert.throws(()=>f.registry.db.exec(
    "UPDATE v2_j01_nonce_claims SET grant_sha256='"+'f'.repeat(64)+"'"
  ),/APPEND_ONLY/);
  assert.equal(j.inspect().claimed,1);
});

test('archived signed public receipt is append-only, verifiable and survives owner revocation',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const c=f.claim();
  assert.equal(j.consumeNonce(c).consumed,true);
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
  const receipt=j.readSignedReceipt(c.grantSha256);
  assert.ok(receipt?.signedEvidenceJson.includes('webAuthnAssertion'));
  assert.equal(receipt.workerGrantIssued,false);
  assert.equal(receipt.evidenceSha256,
    createHash('sha256').update(receipt.signedEvidenceJson).digest('hex'));
  assert.throws(()=>f.registry.db.exec(
    "UPDATE v2_j01_signed_receipts SET operation_id='forged'"),/APPEND_ONLY/);
  assert.throws(()=>f.registry.db.exec(
    'DELETE FROM v2_j01_signed_receipts'),/APPEND_ONLY/);
  f.registry.db.exec(
    "UPDATE v2_j01_protected_credentials SET status='REVOKED',revocation_epoch=revocation_epoch+1");
  assert.equal(j.readSignedReceipt(c.grantSha256).activeOwnerCredential,false);
  assert.equal(j.inspect().claimed,1);
});
test('storage refuses empty envelopes and a valid nonce with mismatched signed bytes',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const c=f.claim();
  assert.equal(j.consumeNonce(c).consumed,true);
  assert.deepEqual(j.archiveExactGrant({
    ...f.archive(),grant:{}
  }),{archived:false});
  const wrong=f.archive();
  wrong.grant={
    ...wrong.grant,webAuthnAssertion:{
      ...wrong.grant.webAuthnAssertion,
      signature:Buffer.alloc(64,7).toString('base64url')
    }
  };
  assert.deepEqual(j.archiveExactGrant(wrong),{archived:false});
  assert.equal(j.readSignedReceipt(c.grantSha256),null);
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
});
test('claim operation, incident, nonce and expiration must match the signed evidence',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const c=f.claim();
  assert.equal(j.consumeNonce(c).consumed,true);
  for(const field of ['operationId','incidentId','consentNonce','expiresAtMs']){
    const wrong=f.archive();
    wrong.grant={...wrong.grant,payload:{
      ...wrong.grant.payload,[field]:field==='expiresAtMs'
        ?wrong.grant.payload[field]+1:'unexpected-other'
    }};
    assert.deepEqual(j.archiveExactGrant(wrong),{archived:false});
  }
  assert.equal(j.readSignedReceipt(c.grantSha256),null);
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
});

test('signed evidence receipt survives a real database close and reopen without a new authority',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim();
  assert.equal(j.consumeNonce(claim).consumed,true);
  assert.equal(j.archiveExactGrant(f.archive()).archived,true);
  const original=j.readSignedReceipt(claim.grantSha256);
  const location=f.registry.directory;
  f.registry.close();
  const reopened=new V2GrantRegistry({
    directory:location,authorizeAdministration:async()=>false,now:()=>f.now
  });

  const recovered=createV012J01AtomicNonceJournal({
    grantRegistry:reopened,pinnedEnrollment:f.pin,now:()=>f.now
  });
  const result=recovered.readSignedReceipt(claim.grantSha256);
  assert.equal(result.evidenceSha256,original.evidenceSha256);
  assert.equal(result.signedEvidenceJson,original.signedEvidenceJson);
  assert.equal(recovered.consumeNonce(claim).consumed,false);
  assert.equal(reopened.db.prepare(
    'SELECT COUNT(*) AS n FROM v2_worker_grants').get().n,0);
  reopened.close();
});
test('owner signature count and presented signed counter must exactly agree at archive',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim({signCount:1});
  assert.equal(j.consumeNonce({...claim,signCount:2}).consumed,true);
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:false});
  assert.equal(j.readSignedReceipt(claim.grantSha256),null);
});
test('a failed signed receipt insertion rolls back the original nonce archival marker',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim();
  assert.equal(j.consumeNonce(claim).consumed,true);
  // Simulate a conflicting receipt from an independently recovered process.
  f.registry.db.prepare('INSERT INTO v2_j01_signed_receipts '+
    '(issuer,grant_sha256,consent_nonce,credential_id,operation_id,'+
    'incident_id,revocation_epoch,evidence_json,evidence_sha256,archived_at_ms) '+
    'VALUES(?,?,?,?,?,?,?,?,?,?)').run(
      f.pin.issuer,claim.grantSha256,claim.consentNonce,
      claim.credentialId,claim.operationId,claim.incidentId,
      f.pin.revocationEpoch,'{}','0'.repeat(64),f.now
    );
  assert.throws(()=>j.archiveExactGrant(f.archive()));
  assert.equal(f.registry.db.prepare(
    'SELECT archived_at_ms FROM v2_j01_nonce_claims WHERE issuer=? AND consent_nonce=?'
  ).get(f.pin.issuer,claim.consentNonce).archived_at_ms,null);
  assert.throws(()=>j.readSignedReceipt(claim.grantSha256),
    /RC012_J01_RECEIPT_INTEGRITY_FAILURE/);
});
test('direct archive rejects wrong WebAuthn challenge and foreign RP hash',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim();
  assert.equal(j.consumeNonce(claim).consumed,true);
  const a=f.archive();
  const oldClient=JSON.parse(Buffer.from(
    a.grant.webAuthnAssertion.clientDataJSON,'base64url'));
  const cross={
    ...a,grant:{...a.grant,webAuthnAssertion:{
      ...a.grant.webAuthnAssertion,clientDataJSON:
        Buffer.from(JSON.stringify({...oldClient,challenge:'forged'}))
          .toString('base64url')
    }}
  };
  assert.deepEqual(j.archiveExactGrant(cross),{archived:false});
  const auth=Buffer.from(a.grant.webAuthnAssertion.authenticatorData,'base64url');
  createHash('sha256').update('attacker.example').digest().copy(auth,0);
  const foreign={...a,grant:{...a.grant,webAuthnAssertion:{
    ...a.grant.webAuthnAssertion,
    authenticatorData:auth.toString('base64url')
  }}};
  assert.deepEqual(j.archiveExactGrant(foreign),{archived:false});
  assert.deepEqual(j.archiveExactGrant(f.archive()),{archived:true});
});

// Regression re-integrated from the concurrently accepted PR851 head
// 6e8c8fc; preserve the other writer's security fix on the SAME branch.
test('nonprimitive claim scalar fields never invoke coercion hooks',tt=>{
  const f=fixture(tt),j=f.make();f.seed();
  let called=0;
  const hostile={toString(){called++;return 'c'.repeat(64);}};
  assert.deepEqual(j.consumeNonce(f.claim({grantSha256:hostile})),
    {consumed:false,counterAccepted:false});
  assert.equal(called,0);
  assert.equal(j.inspect().claimed,0);
});
test('nonce expiry is evaluated while the registry write transaction is held',tt=>{
  const f=fixture(tt);f.make();f.seed();
  assert.equal(typeof f.registry.db.isTransaction,'boolean');
  const j=createV012J01AtomicNonceJournal({
    grantRegistry:f.registry,pinnedEnrollment:f.pin,
    now:()=>f.now+(f.registry.db.isTransaction?20:0)
  });
  assert.deepEqual(j.consumeNonce(f.claim({expiresAtMs:f.now+10})),
    {consumed:false,counterAccepted:false});
  assert.equal(j.inspect().claimed,0);
});

test('journal and receipts reject conflicting replacement even with recursive triggers disabled',t=>{
  const f=fixture(t),j=f.make();f.seed();
  const c=f.claim();
  assert.equal(j.consumeNonce(c).consumed,true);
  assert.equal(j.archiveExactGrant(f.archive()).archived,true);
  f.registry.db.exec('PRAGMA recursive_triggers=OFF');
  for(const table of ['v2_j01_nonce_claims','v2_j01_signed_receipts']){
    const before=f.registry.db.prepare('SELECT * FROM '+table).all();
    assert.throws(()=>f.registry.db.exec('INSERT OR REPLACE INTO '+table+
      ' SELECT * FROM '+table),/APPEND_ONLY/);
    assert.deepEqual(f.registry.db.prepare('SELECT * FROM '+table).all(),before);
  }
  assert.equal(j.consumeNonce(c).consumed,false);
});
import {spawn} from 'node:child_process';
test('four independent processes sharing one synthetic registry accept one nonce exactly once',{timeout:15000},async t=>{
  const f=fixture(t),j=f.make();f.seed();
  const claim=f.claim({signCount:0});
  const code=[
    "import {V2GrantRegistry} from "+JSON.stringify(new URL('../src/v2-grant-registry.mjs',import.meta.url).href)+";",
    "import {createV012J01AtomicNonceJournal} from "+JSON.stringify(new URL('../src/owner-authorization-nonce-journal.mjs',import.meta.url).href)+";",
    "const v=JSON.parse(process.argv[1]);",
    "const r=new V2GrantRegistry({directory:v.directory,authorizeAdministration:async()=>false,now:()=>v.now});",
    "try {const journal=createV012J01AtomicNonceJournal({grantRegistry:r,pinnedEnrollment:v.pin,now:()=>v.now});",
    "console.log('READY');await new Promise(resolve=>process.stdin.once('data',resolve));process.stdin.pause();",
    "console.log(JSON.stringify(journal.consumeNonce(v.claim)));}finally{r.close();}"
  ].join('\n');
  const children=[];
  t.after(()=>{for(const child of children)if(child.exitCode===null&&child.signalCode===null)child.kill();});
  const input=JSON.stringify({directory:f.registry.directory,pin:f.pin,now:f.now,claim});
  const handles=Array.from({length:4},()=>{
    const child=spawn(process.execPath,['--input-type=module','-e',code,input],{stdio:['pipe','pipe','pipe'],windowsHide:true});
    children.push(child);let out='',err='';
    let readyResolve,readyReject;
    const ready=new Promise((resolve,reject)=>{readyResolve=resolve;readyReject=reject;});
    const result=new Promise((resolve,reject)=>{
      child.on('error',e=>{readyReject(e);reject(e);});
      child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
      child.stdout.on('data',chunk=>{out+=chunk;if(out.includes('READY'))readyResolve();});
      child.stderr.on('data',chunk=>{err+=chunk;});
      child.on('close',code=>{
        if(code!==0){const e=new Error('child failed '+code+' '+err);readyReject(e);reject(e);return;}
        try{resolve(JSON.parse(out.trim().split(/\r?\n/).at(-1)));}catch(e){reject(e);}
      });
    });
    result.catch(()=>{});return {child,ready,result};
  });
  await Promise.all(handles.map(x=>x.ready));
  for(const x of handles)x.child.stdin.end('GO');
  const results=await Promise.all(handles.map(x=>x.result));
  assert.equal(results.filter(x=>x.consumed===true).length,1);
  assert.equal(results.filter(x=>x.consumed===false&&x.counterAccepted===false).length,3);
  assert.equal(j.inspect().claimed,1);
});
