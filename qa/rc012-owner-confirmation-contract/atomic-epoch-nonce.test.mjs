// Isolated Issue 704 QA: SQLite serialization, not owner authorization.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { canonicalChallenge, verifyOwnerConfirmation, CHALLENGE_SCHEMA } from './owner-challenge-verifier.mjs';
import {
  seedQaOnly, consumeQaOnly, readQaOnly, revokeQaOnly, rotatePolicyQaOnly, spentCountQaOnly
} from './atomic-epoch-nonce-store.mjs';

const nowMs=1_800_000_000_000;
const ownerId='owner-1',deviceId='dev-1';
const keys=generateKeyPairSync('ed25519'); // ephemeral synthetic key, not trusted hardware
const publicKey=keys.publicKey.export({format:'pem',type:'spki'});
const hex=ch=>ch.repeat(64);
function makeChallenge(nonce='c'.repeat(32)){
  return {schema:CHALLENGE_SCHEMA,nonce,issuer:'owner-confirmation.example',
    keyId:'owner-device-1',ownerAccountId:ownerId,deviceId,hostId:'host-1',
    profileId:'profile-1',chatPrincipal:'chat-1',capabilityDigest:hex('a'),
    policyDigest:hex('b'),operationDigest:hex('d'),revocationEpoch:5,
    issuedAtMs:nowMs-1000,expiresAtMs:nowMs+60000};
}
function makeAuthority(c=makeChallenge()){
  return {...c,status:'ACTIVE',
    transactionReviewAssurance:'EXTERNAL_PROTECTED_DISPLAY_ATTESTED',publicKey};
}
function freshDb(){
  const directory=mkdtempSync(join(tmpdir(),'issue704-qa-atomic-'));
  const file=join(directory,'private-qa.sqlite3');
  seedQaOnly(file,makeAuthority());
  return {file,close:()=>rmSync(directory,{recursive:true,force:true})};
}
function payload(c=makeChallenge()){
  const challengeJson=canonicalChallenge(c);
  const challengeHash=createHash('sha256').update(challengeJson).digest('hex');
  return {challengeJson,challengeHash,
    signature:sign(null,Buffer.from(challengeJson),keys.privateKey).toString('base64url'),
    record:{...c,challengeHash,publicKey}};
}
async function verifyFixture(file,c=makeChallenge()){
  const {challengeJson,signature,record}=payload(c);
  const snapshot=readQaOnly(file,ownerId,deviceId,nowMs);
  return verifyOwnerConfirmation({
    challengeJson,signature,nowMs, ...snapshot,
    consumeNonce: async signedNonce=>{
      assert.equal(signedNonce.challengeHash,record.challengeHash);
      assert.equal(signedNonce.nonce,c.nonce);
      return consumeQaOnly(file,record,nowMs);
    },
    readCurrentTrust:async()=>readQaOnly(file,ownerId,deviceId,nowMs)
  });
}
function runChild(program,args){
  return new Promise((resolve,reject)=>{
    const child=spawn(process.execPath,['--input-type=module','-e',program,...args],
      {stdio:['ignore','pipe','pipe']});
    let stdout='',stderr='';
    child.stdout.on('data',x=>stdout+=x);
    child.stderr.on('data',x=>stderr+=x);
    child.on('error',reject);
    child.on('close',(code,signal)=>resolve({code,signal,stdout:stdout.trim(),stderr:stderr.trim()}));
  });
}
const moduleUrl=new URL('./atomic-epoch-nonce-store.mjs',import.meta.url).href;
const redeemWorker=
  'import{consumeQaOnly}from '+JSON.stringify(moduleUrl)+';'+
  'const file=process.argv[1],record=JSON.parse(process.argv[2]),now=Number(process.argv[3]);'+
  'console.log(consumeQaOnly(file,record,now)?"ADMITTED_QA":"DENIED_QA");';
const revokeWorker=
  'import{revokeQaOnly}from '+JSON.stringify(moduleUrl)+';'+
  'revokeQaOnly(process.argv[1],'+JSON.stringify(ownerId)+','+JSON.stringify(deviceId)+');'+
  'console.log("REVOKED_QA");';

test('verified synthetic signature + same-transaction nonce/epoch permits exactly one spend',async()=>{
  const f=freshDb();try{
    const r=await verifyFixture(f.file);
    assert.equal(r.status,'QA_CRYPTOGRAPHIC_CHECK_ONLY');
    assert.equal(spentCountQaOnly(f.file),1);
    await assert.rejects(verifyFixture(f.file),{code:'OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE'});
    assert.equal(spentCountQaOnly(f.file),1);
  }finally{f.close();}
});
test('revocation committed before signature-verified spend rejects and persists epoch',async()=>{
  const f=freshDb();try{
    revokeQaOnly(f.file,ownerId,deviceId);
    await assert.rejects(verifyFixture(f.file),{code:'OWNER_QA_REVOKED'});
    const s=readQaOnly(f.file,ownerId,deviceId,nowMs);
    assert.equal(s.enrollment.revocationEpoch,6);
    assert.equal(spentCountQaOnly(f.file),0);
  }finally{f.close();}
});
test('policy changed after signed challenge rejects from same authoritative transaction',async()=>{
  const f=freshDb();try{
    const initial=readQaOnly(f.file,ownerId,deviceId,nowMs);
    rotatePolicyQaOnly(f.file,ownerId,deviceId,hex('e'));
    const {challengeJson,signature,record}=payload();
    await assert.rejects(verifyOwnerConfirmation({
      challengeJson,signature,nowMs,...initial,
      consumeNonce:async()=>consumeQaOnly(f.file,record,nowMs),
      readCurrentTrust:async()=>readQaOnly(f.file,ownerId,deviceId,nowMs)
    }),{code:'OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE'});
    assert.equal(spentCountQaOnly(f.file),0);
  }finally{f.close();}
});
test('eight independent OS processes competing for same signed nonce have one durable winner',async()=>{
  const f=freshDb();try{
    const record=payload().record;
    const entries=await Promise.all(Array.from({length:8},()=>
      runChild(redeemWorker,[f.file,JSON.stringify(record),String(nowMs)])));
    assert.ok(entries.every(e=>e.code===0&&e.signal===null),JSON.stringify(entries));
    assert.equal(entries.filter(e=>e.stdout==='ADMITTED_QA').length,1);
    assert.equal(entries.filter(e=>e.stdout==='DENIED_QA').length,7);
    assert.equal(spentCountQaOnly(f.file),1);
  }finally{f.close();}
});
test('concurrent cross-process revocation and spend serialize without post-revocation reuse',async()=>{
  const f=freshDb();try{
    const record=payload().record;
    const [a,b]=await Promise.all([
      runChild(redeemWorker,[f.file,JSON.stringify(record),String(nowMs)]),
      runChild(revokeWorker,[f.file])
    ]);
    assert.equal(a.code,0,JSON.stringify(a)); assert.equal(b.code,0,JSON.stringify(b));
    assert.ok(['ADMITTED_QA','DENIED_QA'].includes(a.stdout));
    assert.equal(b.stdout,'REVOKED_QA');
    assert.equal(spentCountQaOnly(f.file),a.stdout==='ADMITTED_QA'?1:0);
    assert.equal(readQaOnly(f.file,ownerId,deviceId,nowMs).enrollment.revocationEpoch,6);
    assert.equal(consumeQaOnly(f.file,record,nowMs),false);
  }finally{f.close();}
});
test('uncommitted write in killed child rolls back; nonce may then be consumed once',async()=>{
  const f=freshDb();try{
    const record=payload().record;
    const worker='import{DatabaseSync}from"node:sqlite";'+
      'const db=new DatabaseSync(process.argv[1]);'+
      'db.exec("BEGIN IMMEDIATE");'+
      'db.prepare("INSERT INTO qa_nonce_spent(issuer,nonce,challengeHash,revocationEpoch,ownerAccountId) VALUES (?,?,?,?,?)").run(...JSON.parse(process.argv[2]));'+
      'process.exit(93);';
    const a=await runChild(worker,[f.file,JSON.stringify([
      record.issuer,record.nonce,record.challengeHash,record.revocationEpoch,ownerId
    ])]);
    assert.equal(a.code,93,JSON.stringify(a));
    assert.equal(spentCountQaOnly(f.file),0);
    assert.equal(consumeQaOnly(f.file,record,nowMs),true);
    assert.equal(spentCountQaOnly(f.file),1);
  }finally{f.close();}
});
test('signed audience/key mismatch cannot be marked spent',()=>{
  const f=freshDb();try{
    const record=payload().record;
    assert.equal(consumeQaOnly(f.file,{...record,chatPrincipal:'other-chat'},nowMs),false);
    assert.equal(consumeQaOnly(f.file,{...record,publicKey:'forged'},nowMs),false);
    assert.equal(spentCountQaOnly(f.file),0);
  }finally{f.close();}
});
test('expired nonce, unknown owner and missing store fail closed',()=>{
  const f=freshDb();try{
    const record=payload().record;
    assert.equal(consumeQaOnly(f.file,record,record.expiresAtMs),false);
    assert.equal(consumeQaOnly(f.file,{...record,ownerAccountId:'other'},nowMs),false);
    assert.equal(spentCountQaOnly(f.file),0);
  }finally{f.close();}
  assert.throws(()=>consumeQaOnly('/nonexistent/qa-private-missing.sqlite3',payload().record,nowMs),/QA_STORE_MISSING/);
});
