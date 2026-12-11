import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,generateKeyPairSync,randomBytes,sign as cryptoSign
} from 'node:crypto';

import {checkPhoneRegistrationScope,verifyPhoneRegistrationCryptoOnly}
  from './phone-registration-verifier.mjs';
import {createJ01WebAuthnVerifier,j01WebAuthnChallenge}
  from '../../src/gui-j01-webauthn-verifier.mjs';

// Small, deterministic CBOR test-only encoder for synthetic attestation objects.
// Real registration verification uses @simplewebauthn/server (not this encoder).
function encodeCBOR(value){
 const header=(major,size)=>{
  if(size<24)return Buffer.from([(major<<5)|size]);
  if(size<256)return Buffer.from([(major<<5)|24,size]);
  if(size<65536)return Buffer.from([(major<<5)|25,size>>8,size&255]);
  throw Error('CBOR_TEST_SIZE_TOO_LARGE');
 };
 if(Number.isSafeInteger(value)){
  return value>=0?header(0,value):header(1,-1-value);
 }
 if(value instanceof Uint8Array){
  const b=Buffer.from(value);return Buffer.concat([header(2,b.length),b]);
 }
 if(typeof value==='string'){
  const b=Buffer.from(value);return Buffer.concat([header(3,b.length),b]);
 }
 const pairs=value instanceof Map?[...value.entries()]:Object.entries(value);
 if(pairs&&typeof value==='object'){
  const bytes=[header(5,pairs.length)];
  for(const [k,v] of pairs)bytes.push(encodeCBOR(k),encodeCBOR(v));
  return Buffer.concat(bytes);
 }
 throw Error('CBOR_TEST_UNSUPPORTED');
}
const rpId='commander.qa.example.test';
const origin='https://'+rpId;
const nowMs=1800000000000;
const challenge=randomBytes(32).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest();
function makeRegistration({
  fakeOrigin=origin, fakeChallenge=challenge,flags=0x45,alg=-7,
  rp=rpId,responseType='public-key',clientType='webauthn.create',
  attachment='cross-platform',transports=['hybrid']
}={}){
 const keys=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const jwk=keys.publicKey.export({format:'jwk'});
 const credId=randomBytes(32);
 const pub=encodeCBOR(new Map([
  [1,2],[3,alg],[-1,1],
  [-2,new Uint8Array(Buffer.from(jwk.x,'base64url'))],
  [-3,new Uint8Array(Buffer.from(jwk.y,'base64url'))]
 ]));
 const ctr=Buffer.alloc(4);
 const l=Buffer.alloc(2);l.writeUInt16BE(credId.length,0);
 const auth=Buffer.concat([
  sha(Buffer.from(rp)),Buffer.from([flags]),ctr,
  Buffer.alloc(16),l,credId,Buffer.from(pub)
 ]);
 const att=encodeCBOR({fmt:'none',attStmt:{},authData:new Uint8Array(auth)});
 const client=Buffer.from(JSON.stringify({
  type:clientType,challenge:fakeChallenge,origin:fakeOrigin,crossOrigin:false
 }));
 const id=credId.toString('base64url');
 const response={
  id,rawId:id,type:responseType,authenticatorAttachment:attachment,
  clientExtensionResults:{},
  response:{
   attestationObject:Buffer.from(att).toString('base64url'),
   clientDataJSON:client.toString('base64url'),
   ...(transports===null?{}:{transports})
  }
 };
 return {response,keys,credId};
}
const opts=()=>({
 origin,rpId,expectedChallenge:challenge,
 issuedAtMs:nowMs-1000,nowMs
});
const fail=async (input,code)=>
 assert.rejects(verifyPhoneRegistrationCryptoOnly(input),{code});

test('cryptographic phone-style none-attestation derives P256 public key, does NOT enroll or grant',async()=>{
 const {response,keys}=makeRegistration();
 const output=await verifyPhoneRegistrationCryptoOnly({...opts(),response});
 assert.equal(output.status,'CRYPTO_VERIFIED_NO_OWNER_ENROLLMENT');
 assert.equal(output.credentialId,response.id);
 assert.equal(output.publicKeyFingerprint.length,64);
 assert.equal(output.transports[0],'hybrid');
 assert.equal(output.ownerEnrolled,false);
 assert.equal(output.ownerApproved,false);
 assert.equal(output.grantIssued,false);
 assert.equal(output.attestedPhoneHardware,false);
 assert.equal(output.allowPrivilegedGUI,false);
 assert.match(output.publicKeyPem,/-----BEGIN PUBLIC KEY-----/);
 const jwk1=keys.publicKey.export({format:'jwk'});
 const pub2=(await import('node:crypto')).createPublicKey(output.publicKeyPem).export({format:'jwk'});
 assert.equal(pub2.x,jwk1.x);
 assert.equal(pub2.y,jwk1.y);
});


test('platform authenticator registration without Bluetooth or Tailscale stays crypto-only',async()=>{
 // A same-device platform credential can use an internal transport; no
 // hybrid/BLE proximity or Tailnet field is required by cryptographic proof.
 // Transport metadata must never be treated as owner/OS enrollment proof.
 for(const transports of [[],['internal'],null]){
  const {response}=makeRegistration({attachment:'platform',transports});
  const result=await verifyPhoneRegistrationCryptoOnly({...opts(),response});
  assert.equal(result.status,'CRYPTO_VERIFIED_NO_OWNER_ENROLLMENT');
  assert.deepEqual(result.transports,transports??[]);
  assert.equal(result.ownerEnrolled,false);
  assert.equal(result.ownerApproved,false);
  assert.equal(result.grantIssued,false);
  assert.equal(result.allowPrivilegedGUI,false);
  assert.equal(result.attestedPhoneHardware,false);
 }
});

test('live J01 verifier accepts signed exact synthetic request using extracted P256 key, then rejects replay',async()=>{
 const {response,keys}=makeRegistration();
 const c=await verifyPhoneRegistrationCryptoOnly({...opts(),response});
 const session={
  ownerPrincipal:'QA_OWNER',sessionId:'2',seatId:'seat0',displayId:':0',
  interactive:true,ownerAuthenticated:true
 };
 const input={pointer:true,keyboard:false};
 const nonce='d7797d7a-158b-4e31-b50f-ed67713054cf';
 const payload={
  protocol:'Commander-J01-OS-OWNER-GRANT-V1',origin:'OS_PROTECTED_OWNER_SIGNER',
  signerPrincipal:'qa-signer',keyId:'qa-phone',
  incidentId:'qa-incident',operationId:'qa-op',callerPrincipal:'qa-caller',
  ownerPrincipal:session.ownerPrincipal,sessionId:session.sessionId,
  seatId:session.seatId,displayId:session.displayId,consentNonce:nonce,
  requestedInput:input,ttlSeconds:15,
  issuedAtMs:nowMs-1000,expiresAtMs:nowMs+12000,ownerInteracted:true
 };
 const context={
  incidentId:payload.incidentId,operationId:payload.operationId,
  callerPrincipal:payload.callerPrincipal,session,
  consentNonce:nonce,requestedInput:input,ttlSeconds:15
 };
 const authData=Buffer.concat([
  sha(Buffer.from(rpId)),Buffer.from([0x05]),Buffer.from([0,0,0,1])
 ]);
 const clientData=Buffer.from(JSON.stringify({
  type:'webauthn.get',challenge:j01WebAuthnChallenge(payload),
  origin,crossOrigin:false
 }));
 const sig=cryptoSign('sha256',
  Buffer.concat([authData,sha(clientData)]),keys.privateKey);
 let used=false,archives=0;
 const verifier=createJ01WebAuthnVerifier({
  enrolledPublicKey:c.publicKeyPem,enrolledCredentialId:c.credentialId,
  rpId,origin,signerPrincipal:'qa-signer',keyId:'qa-phone',
  consumeNonce:async()=>{
   if(used)return {consumed:false,counterAccepted:false};
   used=true;return {consumed:true,counterAccepted:true};
  },
  archiveExactGrant:async()=>{archives++;return {archived:true}},
  clock:()=>nowMs
 });
 const signedOwnerGrant={payload,webAuthnAssertion:{
  credentialId:c.credentialId,
  clientDataJSON:clientData.toString('base64url'),
  authenticatorData:authData.toString('base64url'),
  signature:sig.toString('base64url')
 }};
 const v=await verifier({signedOwnerGrant,expected:context});
 assert.equal(v.code,'J01_WEBAUTHN_OWNER_GRANT_VERIFIED');
 assert.equal(archives,1);
 const replay=await verifier({signedOwnerGrant,expected:context});
 assert.equal(replay.verified,false);
 assert.equal(replay.code,'J01_REPLAY_OR_COUNTER_NOT_RESERVED');
});

test('HTTPS origin exact RP ID and TTL are mandatory',()=>{
 const v=opts();
 assert.throws(()=>checkPhoneRegistrationScope({...v,origin:'http://'+rpId}),{code:'RC012_REGISTRATION_ORIGIN_UNTRUSTED'});
 assert.throws(()=>checkPhoneRegistrationScope({...v,origin:'https://evil.'+rpId}),{code:'RC012_REGISTRATION_ORIGIN_UNTRUSTED'});
 assert.throws(()=>checkPhoneRegistrationScope({...v,rpId:'localhost'}),{code:'RC012_REGISTRATION_RPID_UNTRUSTED'});
 assert.throws(()=>checkPhoneRegistrationScope({...v,rpId:'127.0.0.1'}),{code:'RC012_REGISTRATION_ORIGIN_UNTRUSTED'});
 assert.throws(()=>checkPhoneRegistrationScope({...v,expectedChallenge:'xyz'}),{code:'RC012_REGISTRATION_ENCODING_INVALID'});
 assert.throws(()=>checkPhoneRegistrationScope({...v,nowMs:nowMs+100000}),{code:'RC012_REGISTRATION_CHALLENGE_EXPIRED'});
});
test('wrong challenge rejected',async()=>{
 const {response}=makeRegistration({fakeChallenge:randomBytes(32).toString('base64url')});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('untrusted WebAuthn origin rejected',async()=>{
 const {response}=makeRegistration({fakeOrigin:'https://evil.example.com'});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('RP ID hash changed rejected',async()=>{
 const {response}=makeRegistration({rp:'other.qa.example.test'});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('no UV flag rejected',async()=>{
 const {response}=makeRegistration({flags:0x41});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('no UP flag rejected',async()=>{
 const {response}=makeRegistration({flags:0x44});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('unsupported algorithm rejected',async()=>{
 const {response}=makeRegistration({alg:-257});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('non WebAuthn creation type rejected',async()=>{
 const {response}=makeRegistration({clientType:'webauthn.get'});
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('top level response type mutation rejected',async()=>{
 const {response}=makeRegistration({responseType:'wrong'});
 await fail({...opts(),response},'RC012_REGISTRATION_RESPONSE_INVALID');
});
test('raw id mismatch rejected',async()=>{
 const {response}=makeRegistration();response.rawId=randomBytes(32).toString('base64url');
 await fail({...opts(),response},'RC012_REGISTRATION_RESPONSE_INVALID');
});
test('malformed attestation rejected',async()=>{
 const {response}=makeRegistration();response.response.attestationObject=Buffer.alloc(64,0xff).toString('base64url');
 await fail({...opts(),response},'RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
});
test('Proxy or live accessor response is never accepted as a WebAuthn proof',async()=>{
 const {response}=makeRegistration();
 const hostile=new Proxy(response,{get(target,key){return target[key]}});
 await fail({...opts(),response:hostile},'RC012_REGISTRATION_RESPONSE_INVALID');
});
test('rejects ordinary top-level getter without executing it',async()=>{
 const {response}=makeRegistration();
 const id=response.id;
 let invoked=0;
 Object.defineProperty(response,'id',{enumerable:true,configurable:true,get(){invoked++;return id;}});
 await fail({...opts(),response},'RC012_REGISTRATION_RESPONSE_INVALID');
 assert.equal(invoked,0);
});
test('rejects nested ordinary getter without executing it',async()=>{
 const {response}=makeRegistration();
 const client=response.response.clientDataJSON;
 let invoked=0;
 Object.defineProperty(response.response,'clientDataJSON',{enumerable:true,configurable:true,get(){invoked++;return client;}});
 await fail({...opts(),response},'RC012_REGISTRATION_RESPONSE_INVALID');
 assert.equal(invoked,0);
});
test('rejects nested Proxy and cyclic or shared subobjects before clone',async()=>{
 const first=makeRegistration().response;
 first.response=new Proxy(first.response,{});
 await fail({...opts(),response:first},'RC012_REGISTRATION_RESPONSE_INVALID');
 const second=makeRegistration().response;
 second.clientExtensionResults=second.response;
 await fail({...opts(),response:second},'RC012_REGISTRATION_RESPONSE_INVALID');
 const third=makeRegistration().response;
 third.response.loop=third;
 await fail({...opts(),response:third},'RC012_REGISTRATION_RESPONSE_INVALID');
});
