// Atomic WebAuthn replay/counter ledger using the EXISTING V2GrantRegistry SQLite authority.
// This is a storage/verification adapter, NOT owner enrollment, protected transaction
// display, a J01 grant issuer or permission to operate a Worker. A separately
// qualified OS-protected authority must provision/revoke enrolled credential rows.
// Never use the QA fixture's self-declared "protected display" label as evidence.
import {isProxy} from 'node:util/types';
import {createHash,timingSafeEqual} from 'node:crypto';
import {canonicalJ01Grant,snapshotJ01PlainData,snapshotJ01GrantPayload}
  from './gui-j01-owner-grant-verifier.mjs';

import {V2GrantRegistry} from './v2-grant-registry.mjs';

const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const CREDENTIAL=/^[A-Za-z0-9_-]{22,1366}$/;
const RP=/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const BASE64URL=/^[A-Za-z0-9_-]+$/;
const sha256=value=>createHash('sha256').update(value).digest();
function decodeCanonical(value,min,max){
  if(typeof value!=='string'||value.length>max*2||
    !BASE64URL.test(value))return null;
  const bytes=Buffer.from(value,'base64url');
  return bytes.length>=min&&bytes.length<=max&&
    bytes.toString('base64url')===value?bytes:null;
}
const PIN_FIELDS=Object.freeze([
  'issuer','ownerAccountId','hostId','profileId','chatPrincipal',
  'credentialId','rpId','publicKeyFingerprint','policyDigest','revocationEpoch'
]);
const fail=code=>{throw Object.assign(new Error(code),{code});};
function exact(value,fields,code){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==fields.length)fail(code);
  const out=Object.create(null);
  for(const field of fields){
    const d=Object.getOwnPropertyDescriptor(value,field);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value'))fail(code);
    out[field]=d.value;
  }
  return Object.freeze(out);
}
const id=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
function pinOf(value){
  const p=exact(value,PIN_FIELDS,'RC012_J01_PIN_INVALID');
  if(![p.issuer,p.ownerAccountId,p.hostId,p.profileId,p.chatPrincipal].every(id)
    ||typeof p.credentialId!=='string'||!CREDENTIAL.test(p.credentialId)
    ||Buffer.from(p.credentialId,'base64url').toString('base64url')!==p.credentialId
    ||typeof p.publicKeyFingerprint!=='string'||!HEX.test(p.publicKeyFingerprint)
    ||typeof p.policyDigest!=='string'||!HEX.test(p.policyDigest)
    ||typeof p.rpId!=='string'||!RP.test(p.rpId)
    ||!Number.isSafeInteger(p.revocationEpoch)||p.revocationEpoch<1)
    fail('RC012_J01_PIN_INVALID');
  return p;
}
function same(row,p){
  return Boolean(row)&&row.issuer===p.issuer&&row.owner_account===p.ownerAccountId
    &&row.host===p.hostId&&row.profile===p.profileId
    &&row.chat_principal===p.chatPrincipal&&row.credential_id===p.credentialId
    &&row.rp_id===p.rpId&&row.public_key_fingerprint===p.publicKeyFingerprint
    &&row.policy_digest===p.policyDigest
    &&row.revocation_epoch===p.revocationEpoch&&row.status==='ACTIVE';
}
function transaction(db,fn){
  db.exec('BEGIN IMMEDIATE');
  try{const value=fn();db.exec('COMMIT');return value;}
  catch(error){try{db.exec('ROLLBACK');}catch{}throw error;}
}


/**
 * Attach only to the same authoritative v2-access.sqlite connection already
 * owned by V2GrantRegistry. There is no second permission database or issuer.
 *
 * Enrollments are NEVER created here. An independent, OS-protected owner
 * enrollment service must populate v2_j01_protected_credentials and enforce
 * its ACL, origin, trusted-transaction display and epoch/revocation policy.
 * An ordinary Commander/ChatGPT request cannot write that trust root.
 */
export function createV012J01AtomicNonceJournal({
  grantRegistry,pinnedEnrollment,now=Date.now
}={}){
  if(!(grantRegistry instanceof V2GrantRegistry)
    ||typeof grantRegistry.db?.exec!=='function'
    ||typeof now!=='function')
    fail('RC012_J01_EXISTING_GRANT_REGISTRY_REQUIRED');
  const pin=pinOf(pinnedEnrollment);
  const db=grantRegistry.db;
  // Additive tables in the EXISTING v2-access.sqlite; do not modify version
  // or make a separate writable file. Trust provisioning is intentionally
  // unavailable through this module.
  transaction(db,()=>{
    db.exec("CREATE TABLE IF NOT EXISTS v2_j01_protected_credentials ("+
      "issuer TEXT NOT NULL, owner_account TEXT NOT NULL, host TEXT NOT NULL,"+
      "profile TEXT NOT NULL, chat_principal TEXT NOT NULL,"+
      "credential_id TEXT NOT NULL, rp_id TEXT NOT NULL,"+
      "public_key_fingerprint TEXT NOT NULL, policy_digest TEXT NOT NULL,"+
      "revocation_epoch INTEGER NOT NULL CHECK(revocation_epoch>=1),"+
      "sign_count INTEGER NOT NULL CHECK(sign_count>=0),"+
      "status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED')),"+
      "PRIMARY KEY(issuer,credential_id))");
    db.exec("CREATE TABLE IF NOT EXISTS v2_j01_nonce_claims ("+
      "issuer TEXT NOT NULL, consent_nonce TEXT NOT NULL, credential_id TEXT NOT NULL,"+
      "operation_id TEXT NOT NULL, incident_id TEXT NOT NULL,"+
      "grant_sha256 TEXT NOT NULL, revocation_epoch INTEGER NOT NULL,"+
      "counter INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,"+
      "claimed_at_ms INTEGER NOT NULL, archived_at_ms INTEGER,"+
      "PRIMARY KEY(issuer,consent_nonce), UNIQUE(issuer,grant_sha256))");
    // Signed public assertion evidence is durable, not merely a success flag.
    // Append-only receipts live in THE SAME existing V2GrantRegistry SQLite DB.
    db.exec("CREATE TABLE IF NOT EXISTS v2_j01_signed_receipts ("+
      "issuer TEXT NOT NULL, grant_sha256 TEXT NOT NULL,"+
      "consent_nonce TEXT NOT NULL, credential_id TEXT NOT NULL,"+
      "operation_id TEXT NOT NULL, incident_id TEXT NOT NULL,"+
      "revocation_epoch INTEGER NOT NULL, evidence_json TEXT NOT NULL,"+
      "evidence_sha256 TEXT NOT NULL, archived_at_ms INTEGER NOT NULL,"+
      "PRIMARY KEY(issuer,grant_sha256), UNIQUE(issuer,consent_nonce))");
    // Guard both unique identities before SQLite conflict resolution.
    for(const table of ['v2_j01_nonce_claims','v2_j01_signed_receipts']){
      db.exec('CREATE TRIGGER IF NOT EXISTS '+table+'_no_conflicting_insert '+
        'BEFORE INSERT ON '+table+' WHEN EXISTS(SELECT 1 FROM '+table+
        ' WHERE issuer=NEW.issuer AND (consent_nonce=NEW.consent_nonce OR '+
        "grant_sha256=NEW.grant_sha256)) BEGIN SELECT RAISE(ABORT,'APPEND_ONLY'); END");
    }
    for(const action of ['UPDATE','DELETE']){
      db.exec('CREATE TRIGGER IF NOT EXISTS v2_j01_signed_receipts_no_'+
        action.toLowerCase()+' BEFORE '+action+
        " ON v2_j01_signed_receipts BEGIN SELECT RAISE(ABORT,'APPEND_ONLY'); END");
    }
    for(const kind of ['update','delete']){
      db.exec('CREATE TRIGGER IF NOT EXISTS v2_j01_nonce_no_'+kind+' '+
        'BEFORE '+kind.toUpperCase()+' ON v2_j01_nonce_claims '+
        // Archive timestamp is a single, controlled transition, not mutable
        // trust. An explicit delete is forbidden, as are all other updates.
        (kind==='update'
          ? "WHEN NEW.archived_at_ms IS OLD.archived_at_ms OR "+
            "OLD.archived_at_ms IS NOT NULL OR NEW.archived_at_ms IS NULL OR "+
            "NEW.issuer<>OLD.issuer OR NEW.consent_nonce<>OLD.consent_nonce OR "+
            "NEW.credential_id<>OLD.credential_id OR "+
            "NEW.operation_id<>OLD.operation_id OR NEW.incident_id<>OLD.incident_id OR "+
            "NEW.grant_sha256<>OLD.grant_sha256 OR "+
            "NEW.revocation_epoch<>OLD.revocation_epoch OR NEW.counter<>OLD.counter OR "+
            "NEW.expires_at_ms<>OLD.expires_at_ms OR NEW.claimed_at_ms<>OLD.claimed_at_ms "
          : '')+
        "BEGIN SELECT RAISE(ABORT,'APPEND_ONLY'); END");
    }
  });
  const read=()=>db.prepare('SELECT * FROM v2_j01_protected_credentials '+
    'WHERE issuer=? AND credential_id=?').get(pin.issuer,pin.credentialId);
  function time(){
    const t=now();
    if(!Number.isSafeInteger(t)||t<0)fail('RC012_J01_CLOCK_INVALID');
    return t;
  }
  // Returns safe data only, never private signing material or a permission.
  function inspect(){
    const row=read();
    return Object.freeze({current:same(row,pin),revocationEpoch:row?.revocation_epoch??null,
      counter:row?.sign_count??null,claimed:db.prepare(
        'SELECT COUNT(*) AS n FROM v2_j01_nonce_claims WHERE issuer=? AND credential_id=?'
      ).get(pin.issuer,pin.credentialId).n});
  }
  function consumeNonce(value){
    const claim=exact(value,[
      'consentNonce','operationId','incidentId','credentialId',
      'signCount','grantSha256','expiresAtMs'
    ],'RC012_J01_NONCE_CLAIM_INVALID');
    if(typeof claim.consentNonce!=='string'||!UUID.test(claim.consentNonce)||!id(claim.operationId)
      ||!id(claim.incidentId)||claim.credentialId!==pin.credentialId
      ||!Number.isSafeInteger(claim.signCount)||claim.signCount<0
      ||claim.signCount>0xffffffff||typeof claim.grantSha256!=='string'||!HEX.test(claim.grantSha256)
      ||!Number.isSafeInteger(claim.expiresAtMs))
      return Object.freeze({consumed:false,counterAccepted:false});
    return transaction(db,()=>{
      // Check TTL under the SAME SQLite write lock as nonce and counter.
      const t=time();
      if(claim.expiresAtMs<=t||claim.expiresAtMs>t+120_000)
        return Object.freeze({consumed:false,counterAccepted:false});
      const enrolled=read();
      // The CURRENT protected credential policy/epoch is checked under
      // the same SQLite write lock as nonce and sign-count reservation.
      if(!same(enrolled,pin))return Object.freeze({consumed:false,counterAccepted:false});
      const previous=enrolled.sign_count;
      if(previous>0&&claim.signCount<=previous)
        return Object.freeze({consumed:false,counterAccepted:false});
      // The write lock serializes the replay lookup with insertion.
      if(db.prepare('SELECT 1 FROM v2_j01_nonce_claims WHERE issuer=? AND '+
        '(consent_nonce=? OR grant_sha256=?)').get(
          pin.issuer,claim.consentNonce,claim.grantSha256))
        return Object.freeze({consumed:false,counterAccepted:false});
      const spent=db.prepare('INSERT INTO v2_j01_nonce_claims '+
        '(issuer,consent_nonce,credential_id,operation_id,incident_id,'+
        'grant_sha256,revocation_epoch,counter,expires_at_ms,claimed_at_ms) '+
        'VALUES(?,?,?,?,?,?,?,?,?,?)').run(
          pin.issuer,claim.consentNonce,pin.credentialId,claim.operationId,
          claim.incidentId,claim.grantSha256,pin.revocationEpoch,
          claim.signCount,claim.expiresAtMs,t
        );
      if(spent.changes!==1)return Object.freeze({consumed:false,counterAccepted:false});
      const wrote=db.prepare('UPDATE v2_j01_protected_credentials '+
        'SET sign_count=? WHERE issuer=? AND credential_id=? AND '+
        'revocation_epoch=? AND sign_count=? AND status=?').run(
          claim.signCount,pin.issuer,pin.credentialId,pin.revocationEpoch,
          previous,'ACTIVE'
        );
      if(wrote.changes!==1)fail('RC012_J01_ATOMIC_COUNTER_CONFLICT');
      return Object.freeze({consumed:true,counterAccepted:true});
    });
  }
  // Must only be called after createJ01WebAuthnVerifier accepts the exact
  // signed ES256 assertion. Recompute the immutable signed digest so a caller
  // cannot archive a harmless {} envelope under a real nonce reservation.
  // This storage callback is NOT a WebAuthn signature-verification API.
  function archiveExactGrant(value){
    const input=exact(value,[
      'grant','grantSha256','enrolledPublicKeyFingerprint',
      'rpId','origin','attestedCaller'
    ],'RC012_J01_ARCHIVE_INVALID');
    if(typeof input.grantSha256!=='string'||!HEX.test(input.grantSha256)
      ||input.enrolledPublicKeyFingerprint!==pin.publicKeyFingerprint
      ||input.rpId!==pin.rpId||input.attestedCaller!==pin.chatPrincipal
      ||input.origin!=='https://'+pin.rpId)
      return Object.freeze({archived:false});
    let payload,assertion,rawClient,rawAuth,rawSig,evidenceJson,evidenceDigest;
    try{
      const envelope=snapshotJ01PlainData(input.grant,
        ['payload','webAuthnAssertion'],'RC012_J01_ARCHIVE_INVALID');
      payload=snapshotJ01GrantPayload(envelope.payload);
      assertion=snapshotJ01PlainData(envelope.webAuthnAssertion,
        ['credentialId','clientDataJSON','authenticatorData','signature'],
        'RC012_J01_ARCHIVE_INVALID');
      if(assertion.credentialId!==pin.credentialId
        ||payload.callerPrincipal!==pin.chatPrincipal)
        return Object.freeze({archived:false});
      rawClient=decodeCanonical(assertion.clientDataJSON,10,8192);
      rawAuth=decodeCanonical(assertion.authenticatorData,37,8192);
      rawSig=decodeCanonical(assertion.signature,16,1024);
      if(!rawClient||!rawAuth||!rawSig||rawAuth.length!==37)
        return Object.freeze({archived:false});
      const canonical=canonicalJ01Grant(payload);
      const clientData=JSON.parse(rawClient.toString('utf8'));
      if(clientData?.type!=='webauthn.get'
        ||clientData.origin!==input.origin||clientData.crossOrigin===true
        ||Object.hasOwn(clientData,'topOrigin')
        ||clientData.challenge!==sha256(canonical).toString('base64url'))
        return Object.freeze({archived:false});
      const rpHash=sha256(Buffer.from(pin.rpId,'utf8'));
      if(!timingSafeEqual(rpHash,rawAuth.subarray(0,32))
        ||(rawAuth[32]&0x05)!==0x05)
        return Object.freeze({archived:false});
      const digest=sha256(Buffer.concat([canonical,rawClient,rawAuth,rawSig]))
        .toString('hex');
      if(digest!==input.grantSha256)return Object.freeze({archived:false});
      evidenceJson=JSON.stringify({
        version:'RC012_SIGNED_J01_EVIDENCE_V1',
        payload,webAuthnAssertion:assertion,
        rpId:input.rpId,origin:input.origin,
        enrolledPublicKeyFingerprint:pin.publicKeyFingerprint,
        attestedCaller:pin.chatPrincipal,
        assurance:'SIGNED_WEBAUTHN_ASSERTION_VERIFIER_CALLBACK_NOT_DISPLAY_ATTESTATION'
      });
      if(Buffer.byteLength(evidenceJson,'utf8')>32768)
        return Object.freeze({archived:false});
      evidenceDigest=sha256(Buffer.from(evidenceJson,'utf8')).toString('hex');
    }catch{return Object.freeze({archived:false})}
    return transaction(db,()=>{
      if(!same(read(),pin))return Object.freeze({archived:false});
      const t=time();
      const saved=db.prepare('SELECT * FROM v2_j01_nonce_claims '+
        'WHERE issuer=? AND grant_sha256=? AND credential_id=?').get(
          pin.issuer,input.grantSha256,pin.credentialId);
      if(!saved||saved.revocation_epoch!==pin.revocationEpoch
        ||saved.archived_at_ms!==null||saved.expires_at_ms<=t
        ||saved.consent_nonce!==payload.consentNonce
        ||saved.operation_id!==payload.operationId
        ||saved.incident_id!==payload.incidentId
        ||saved.expires_at_ms!==payload.expiresAtMs
        ||saved.counter!==rawAuth.readUInt32BE(33))
        return Object.freeze({archived:false});
      db.prepare('INSERT INTO v2_j01_signed_receipts '+
        '(issuer,grant_sha256,consent_nonce,credential_id,'+
        'operation_id,incident_id,revocation_epoch,evidence_json,'+
        'evidence_sha256,archived_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(pin.issuer,input.grantSha256,payload.consentNonce,pin.credentialId,
          payload.operationId,payload.incidentId,pin.revocationEpoch,
          evidenceJson,evidenceDigest,t);
      const updated=db.prepare('UPDATE v2_j01_nonce_claims SET archived_at_ms=? '+
        'WHERE issuer=? AND grant_sha256=? AND archived_at_ms IS NULL')
        .run(t,pin.issuer,input.grantSha256);
      if(updated.changes!==1)fail('RC012_J01_RECEIPT_ATOMICITY_ERROR');
      return Object.freeze({archived:true});
    });
  }
  // Owner-local forensic read, never a live Worker permission or J01 proof.
  // A past receipt remains observable after revocation without re-enabling it.
  function readSignedReceipt(grantSha256){
    if(typeof grantSha256!=='string'||!HEX.test(grantSha256))
      fail('RC012_J01_RECEIPT_HASH_REQUIRED');
    const row=db.prepare('SELECT * FROM v2_j01_signed_receipts '+
      'WHERE issuer=? AND grant_sha256=?').get(pin.issuer,grantSha256);
    if(!row)return null;
    const digest=sha256(Buffer.from(row.evidence_json,'utf8')).toString('hex');
    if(digest!==row.evidence_sha256)
      fail('RC012_J01_RECEIPT_INTEGRITY_FAILURE');
    return Object.freeze({
      grantSha256:row.grant_sha256,consentNonce:row.consent_nonce,
      operationId:row.operation_id,incidentId:row.incident_id,
      revocationEpoch:row.revocation_epoch,
      evidenceSha256:row.evidence_sha256,
      signedEvidenceJson:row.evidence_json,
      archivedAtMs:row.archived_at_ms,
      activeOwnerCredential:same(read(),pin),workerGrantIssued:false
    });
  }
  return Object.freeze({consumeNonce,archiveExactGrant,readSignedReceipt,inspect,
    // Verification callbacks only; never create or change an owner enrollment.
    source:'existing-v2-access-sqlite-no-enrollment'});
}
