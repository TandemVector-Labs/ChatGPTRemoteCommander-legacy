import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { canonicalChallenge, verifyOwnerConfirmation, CHALLENGE_SCHEMA } from './owner-challenge-verifier.mjs';

const digest = ch => ch.repeat(64);
const keys = generateKeyPairSync('ed25519'); // Synthetic QA keys; never register in Commander.
const otherKeys = generateKeyPairSync('ed25519');
const epoch = 5, nowMs = 1800000000000;
function challenge() { return {
  schema: CHALLENGE_SCHEMA, nonce: 'c'.repeat(32), issuer: 'owner-confirmation.example',
  keyId: 'owner-device-1', ownerAccountId: 'owner-1', deviceId: 'dev-1',
  hostId: 'host-1', profileId: 'profile-1', chatPrincipal: 'chat-1',
  capabilityDigest: digest('a'), policyDigest: digest('b'), operationDigest: digest('d'),
  revocationEpoch: epoch, issuedAtMs: nowMs - 1000, expiresAtMs: nowMs + 60000
}; }
function enrollment() { return {
  keyId:'owner-device-1', ownerAccountId:'owner-1',deviceId:'dev-1',
  revocationEpoch: epoch, status:'ACTIVE',
  transactionReviewAssurance:'EXTERNAL_PROTECTED_DISPLAY_ATTESTED',
  publicKey: keys.publicKey.export({format:'pem',type:'spki'})
}; }
function expected() { const c=challenge(); return {
  issuer:c.issuer,keyId:c.keyId,ownerAccountId:c.ownerAccountId,
  deviceId:c.deviceId,hostId:c.hostId,profileId:c.profileId,
  chatPrincipal:c.chatPrincipal,capabilityDigest:c.capabilityDigest,
  policyDigest:c.policyDigest,operationDigest:c.operationDigest,
  revocationEpoch:c.revocationEpoch
}; }
function signed(overrides={}, signer=keys.privateKey) {
  const payload = canonicalChallenge({...challenge(),...overrides});
  return {challengeJson:payload,signature:signBytes(null,Buffer.from(payload),signer).toString('base64url')};
}
function ledger() { const used = new Set();return async ({nonce})=>{
  if(used.has(nonce))return false;used.add(nonce);return true;
}; }
function setup(overrides={}, signer=keys.privateKey) {
  const input={...signed(overrides,signer),enrollment:enrollment(),expected:expected(),
    nowMs,consumeNonce:ledger()};
  input.readCurrentTrust=async()=>({
    expected:{...input.expected},enrollment:{...input.enrollment},nowMs:input.nowMs
  });
  return input;
}
const rejects = async (input, code) => assert.rejects(verifyOwnerConfirmation(input),{code});

test('synthetic pinned owner signature authenticates exact one-time challenge only',async()=>{
  const input=setup();const res=await verifyOwnerConfirmation(input);
  assert.equal(res.status,'QA_CRYPTOGRAPHIC_CHECK_ONLY');
  assert.equal(res.challengeHash.length,64);
  await rejects(input,'OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE');
});
test('atomic durable nonce simulation admits at most one concurrent result', async()=>{
  const input=setup();const v=await Promise.allSettled(Array.from({length:10},()=>verifyOwnerConfirmation(input)));
  assert.equal(v.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(v.filter(x=>x.status==='rejected'&&x.reason.code==='OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE').length,9);
});
test('forged/unregistered signing key fails without invoking nonce journal', async()=>{
  let calls=0; const input=setup({},otherKeys.privateKey);
  input.consumeNonce=async()=>{calls++;return true;};
  await rejects(input,'OWNER_QA_SIGNATURE_INVALID');assert.equal(calls,0);
});
for(const key of ['issuer','keyId','ownerAccountId','deviceId','hostId','profileId','chatPrincipal',
  'capabilityDigest','policyDigest','operationDigest']){
  test('signed change of exact owner/device/route/scope '+key+' is denied',async()=>{
    const value=key.endsWith('Digest')?digest('e'):'changed-'+key;
    await rejects(setup({[key]:value}),'OWNER_QA_SCOPE_MISMATCH');
  });
}
test('revoked or changed epoch denies despite valid signature', async()=>{
  const input=setup();input.enrollment.revocationEpoch++;
  await rejects(input,'OWNER_QA_REVOKED');
  await rejects(setup({revocationEpoch:epoch+1}),'OWNER_QA_REVOKED');
});
test('not-enrolled or unsupported protected review assurance fails closed',async()=>{
  let x=setup();x.enrollment.status='PENDING';await rejects(x,'OWNER_QA_PROTECTED_REVIEW_UNAVAILABLE');
  x=setup();x.enrollment.transactionReviewAssurance='GENERIC_FIDO_PRESENCE';
  await rejects(x,'OWNER_QA_PROTECTED_REVIEW_UNAVAILABLE');
});
test('pinned device/public key must match enrollment',async()=>{
  let x=setup();x.enrollment.deviceId='untrusted-device';await rejects(x,'OWNER_QA_ENROLLMENT_MISMATCH');
  x=setup();x.enrollment.publicKey=otherKeys.publicKey.export({format:'pem',type:'spki'});
  await rejects(x,'OWNER_QA_SIGNATURE_INVALID');
});
test('expired, early and unreasonably long challenge fail closed',async()=>{
  let x=setup();x.nowMs=nowMs+120000;await rejects(x,'OWNER_QA_CHALLENGE_EXPIRED');
  x=setup();x.nowMs=nowMs-2000;await rejects(x,'OWNER_QA_CHALLENGE_EXPIRED');
  assert.throws(()=>setup({expiresAtMs:nowMs+121000}),{code:'OWNER_QA_CHALLENGE_INVALID'});
});
test('malformed/noncanonical bytes and duplicate JSON properties cannot be signed as ambiguous scope',async()=>{
  let x=setup();x.challengeJson=' '+x.challengeJson;await rejects(x,'OWNER_QA_NONCANONICAL_CHALLENGE');
  x=setup();x.challengeJson='{"nonce":"d".repeat(32),'+x.challengeJson.slice(1);
  await rejects(x,'OWNER_QA_CHALLENGE_ENCODING');
  x=setup();x.challengeJson='{"nonce":"'+('f'.repeat(32))+'",'+x.challengeJson.slice(1);
  await rejects(x,'OWNER_QA_NONCANONICAL_CHALLENGE');
  x=setup();x.challengeJson='{"extra":"UNREVIEWED",'+x.challengeJson.slice(1);
  await rejects(x,'OWNER_QA_SCHEMA_INVALID');
});
test('signature swapped after payload alteration is denied',async()=>{
  const x=setup();x.challengeJson=canonicalChallenge({...challenge(),nonce:'e'.repeat(32)});
  await rejects(x,'OWNER_QA_SIGNATURE_INVALID');
});
test('missing or uncertain durable consumption does not approve',async()=>{
  let x=setup();delete x.consumeNonce;await rejects(x,'OWNER_QA_DURABLE_NONCE_STORE_MISSING');
  x=setup();x.consumeNonce=async()=>{throw new Error('IO_UNCERTAIN');};await rejects(x,'OWNER_QA_NONCE_CONSUME_UNCERTAIN');
  x=setup();x.consumeNonce=async()=>false;await rejects(x,'OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE');
});
test('invalid nonce, unsafe times and extra fields rejected',async()=>{
  assert.throws(()=>setup({nonce:'short'}),{code:'OWNER_QA_CHALLENGE_INVALID'});
  assert.throws(()=>setup({issuedAtMs:Number.MAX_SAFE_INTEGER+1}),{code:'OWNER_QA_CHALLENGE_INVALID'});
  let x=setup();x.challengeJson='{"extra":1,'+x.challengeJson.slice(1);
  await rejects(x,'OWNER_QA_SCHEMA_INVALID');
});
test('no caller-controlled trust root supplied: reject', async()=>{
  let x=setup();delete x.enrollment;await rejects(x,'OWNER_QA_TRUST_ANCHOR_MISSING');
  x=setup();delete x.expected;await rejects(x,'OWNER_QA_TRUST_ANCHOR_MISSING');
});

test('revocation during asynchronous nonce consumption rejects before QA success',async()=>{
  const input=setup();input.consumeNonce=async()=>{
    input.enrollment.revocationEpoch++;return true;
  };
  await rejects(input,'OWNER_QA_POSTCONSUME_CHANGED');
});
test('owner policy drift while nonce is consumed rejects before QA success',async()=>{
  const input=setup();input.consumeNonce=async()=>{
    input.expected.policyDigest=digest('f');return true;
  };
  await rejects(input,'OWNER_QA_POSTCONSUME_CHANGED');
});
test('trusted key rotation during nonce consumption rejects',async()=>{
  const input=setup();input.consumeNonce=async()=>{
    input.enrollment.publicKey=otherKeys.publicKey.export({format:'pem',type:'spki'});
    return true;
  };
  await rejects(input,'OWNER_QA_POSTCONSUME_CHANGED');
});
test('no fresh post-consumption authority read or uncertain read fails closed',async()=>{
  let input=setup();delete input.readCurrentTrust;
  await rejects(input,'OWNER_QA_LIVE_RECHECK_REQUIRED');
  input=setup();input.readCurrentTrust=async()=>{throw new Error('IO_UNAVAILABLE');};
  await rejects(input,'OWNER_QA_LIVE_RECHECK_UNAVAILABLE');
});
test('challenge expiry while nonce is being consumed rejects',async()=>{
  const input=setup();input.consumeNonce=async()=>{input.nowMs+=61_000;return true;};
  await rejects(input,'OWNER_QA_POSTCONSUME_CHANGED');
});


test('QA exact-record rejects root Proxy before getPrototypeOf trap execution',()=>{
 let called=0;
 const root=new Proxy(challenge(),{getPrototypeOf(){called++;return Object.prototype;}});
 assert.throws(()=>canonicalChallenge(root),{code:'OWNER_QA_SCHEMA_INVALID'});
 assert.equal(called,0);
});
test('QA exact-record rejects unexpected Symbol and hidden own keys',()=>{
 const sym=challenge();sym[Symbol('extraUnreviewedScope')]=1;
 assert.throws(()=>canonicalChallenge(sym),{code:'OWNER_QA_SCHEMA_INVALID'});
 const hidden=challenge();Object.defineProperty(hidden,'secretExtra',{value:1});
 assert.throws(()=>canonicalChallenge(hidden),{code:'OWNER_QA_SCHEMA_INVALID'});
});
test('trusted expected Proxy is denied with zero getPrototypeOf traps',async()=>{
 let called=0;const input=setup();
 input.expected=new Proxy(input.expected,{getPrototypeOf(){called++;return Object.prototype;}});
 await rejects(input,'OWNER_QA_TRUST_ANCHOR_MISSING');
 assert.equal(called,0);
});
test('trusted enrollment Proxy is denied with zero getPrototypeOf traps',async()=>{
 let called=0;const input=setup();
 input.enrollment=new Proxy(input.enrollment,{getPrototypeOf(){called++;return Object.prototype;}});
 await rejects(input,'OWNER_QA_TRUST_ANCHOR_MISSING');
 assert.equal(called,0);
});
test('fresh trust Proxy after nonce commit fails closed without traps',async()=>{
 let called=0;const input=setup();const fresh=input.readCurrentTrust;
 input.readCurrentTrust=async()=>new Proxy(await fresh(),{
   getPrototypeOf(){called++;return Object.prototype;}
 });
 await rejects(input,'OWNER_QA_POSTCONSUME_CHANGED');
 assert.equal(called,0);
});
test('revoked root Proxy is rejected without applying revoked traps',()=>{
 const p=Proxy.revocable(challenge(),{});
 p.revoke();
 assert.throws(()=>canonicalChallenge(p.proxy),{code:'OWNER_QA_SCHEMA_INVALID'});
});
