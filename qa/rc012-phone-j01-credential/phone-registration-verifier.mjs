// Device-neutral WebAuthn registration verification, isolated from the Commander auth path.
// This accepts cryptographic registration proof, NOT owner enrollment/consent.
// The caller must separately obtain genuine owner-confirmed, OS-protected
// initial enrollment before storing any returned public credential.
import {createHash, createPublicKey} from 'node:crypto';
import {isProxy} from 'node:util/types';
import {verifyRegistrationResponse} from '@simplewebauthn/server';
import {
  COSEALG,decodeCredentialPublicKey
} from '@simplewebauthn/server/helpers';

const EXACT_B64=/^[A-Za-z0-9_-]+$/;
const SHA=x=>createHash('sha256').update(x).digest('hex');
const refuse=code=>Object.assign(new Error(code),{code});
const fail=code=>{throw refuse(code)};
/**
 * Inspect a JSON-style WebAuthn record before structuredClone.
 * structuredClone invokes ordinary own getters; those objects must never
 * enter a registration verifier even if cloning would otherwise succeed.
 * This is a QA-only boundary check; it does not authenticate the caller.
 */
function assertDataOnlyJson(root){
  const seen=new WeakSet();
  let visited=0;
  function walk(value,depth){
    if(depth>16||++visited>4096)fail('RC012_REGISTRATION_RESPONSE_INVALID');
    if(value===null||typeof value==='boolean')return;
    if(typeof value==='number'&&Number.isFinite(value))return;
    if(typeof value==='string'&&value.length<=65536)return;
    if(!value||typeof value!=='object'||isProxy(value)||seen.has(value))
      fail('RC012_REGISTRATION_RESPONSE_INVALID');
    seen.add(value);
    const array=Array.isArray(value);
    const proto=Object.getPrototypeOf(value);
    if(array?proto!==Array.prototype
      :proto!==Object.prototype&&proto!==null)
      fail('RC012_REGISTRATION_RESPONSE_INVALID');
    const keys=Reflect.ownKeys(value);
    if(keys.length>4097)fail('RC012_REGISTRATION_RESPONSE_INVALID');
    let indexCount=0;
    for(const key of keys){
      if(typeof key!=='string')fail('RC012_REGISTRATION_RESPONSE_INVALID');
      const d=Object.getOwnPropertyDescriptor(value,key);
      if(!d||!Object.hasOwn(d,'value'))
        fail('RC012_REGISTRATION_RESPONSE_INVALID');
      if(array&&key==='length'){
        if(d.enumerable||!Number.isSafeInteger(d.value)||d.value>4096)
          fail('RC012_REGISTRATION_RESPONSE_INVALID');
        continue;
      }
      if(!d.enumerable)fail('RC012_REGISTRATION_RESPONSE_INVALID');
      if(array){
        if(!/^(0|[1-9][0-9]*)$/.test(key)||Number(key)>=value.length)
          fail('RC012_REGISTRATION_RESPONSE_INVALID');
        indexCount++;
      }
      walk(d.value,depth+1);
    }
    if(array&&indexCount!==value.length)
      fail('RC012_REGISTRATION_RESPONSE_INVALID');
  }
  walk(root,0);
}
const word=(x,n)=>typeof x==='string'&&x.length>0&&x.length<=n
  &&!/[^\x20-\x7e]/.test(x);
function b64(value,min,max){
  if(typeof value!=='string'||value.length>max*2||!EXACT_B64.test(value))
    fail('RC012_REGISTRATION_ENCODING_INVALID');
  const bytes=Buffer.from(value,'base64url');
  if(bytes.length<min||bytes.length>max||bytes.toString('base64url')!==value)
    fail('RC012_REGISTRATION_ENCODING_INVALID');
  return bytes;
}
export function checkPhoneRegistrationScope({rpId,origin,expectedChallenge,issuedAtMs,nowMs=Date.now()}={}){
  if(!word(rpId,253)||rpId==='localhost'||rpId.includes(':')||rpId.includes('/')
    ||rpId.startsWith('.')||rpId.endsWith('.')||!rpId.includes('.')
    ||!rpId.split('.').every(x=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(x)))
    fail('RC012_REGISTRATION_RPID_UNTRUSTED');
  let u;
  try{u=new URL(origin)}catch{fail('RC012_REGISTRATION_ORIGIN_UNTRUSTED')}
  if(u.protocol!=='https:'||u.username||u.password||u.pathname!=='/'
    ||u.search||u.hash||u.port||u.hostname!==rpId
    ||u.origin!==origin)
    fail('RC012_REGISTRATION_ORIGIN_UNTRUSTED');
  const challenge=b64(expectedChallenge,32,128);
  if(!Number.isSafeInteger(issuedAtMs)||!Number.isSafeInteger(nowMs)
    ||issuedAtMs>nowMs+3000||nowMs-issuedAtMs>90000)
    fail('RC012_REGISTRATION_CHALLENGE_EXPIRED');
  return Object.freeze({rpId,origin,expectedChallenge,challengeDigest:SHA(challenge)});
}
export async function verifyPhoneRegistrationCryptoOnly({
  response,rpId,origin,expectedChallenge,issuedAtMs,nowMs=Date.now()
}={}){
  const scope=checkPhoneRegistrationScope({
    response,rpId,origin,expectedChallenge,issuedAtMs,nowMs
  });
  // Snapshot before any asynchronous crypto. JSON-like WebAuthn response
  // objects from remote callers must not be mutable during verification.
  let safe;
  try{
    assertDataOnlyJson(response);
    safe=structuredClone(response);
    if(Buffer.byteLength(JSON.stringify(safe))>65536)
      fail('RC012_REGISTRATION_RESPONSE_INVALID');
  }catch{fail('RC012_REGISTRATION_RESPONSE_INVALID')}
  if(!safe||typeof safe!=='object'||Array.isArray(safe)
    ||safe.type!=='public-key'
    ||!word(safe.id,2048)||!word(safe.rawId,2048)
    ||safe.id!==safe.rawId
    ||!safe.response||typeof safe.response!=='object')
    fail('RC012_REGISTRATION_RESPONSE_INVALID');
  b64(safe.id,16,1024);
  b64(safe.response.clientDataJSON,10,16384);
  b64(safe.response.attestationObject,32,32768);
  let result;
  try{
    result=await verifyRegistrationResponse({
      response:safe,expectedChallenge,expectedRPID:rpId,
      expectedOrigin:origin,requireUserVerification:true,
      supportedAlgorithmIDs:[COSEALG.ES256]
    });
  }catch{fail('RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED')}
  if(result?.verified!==true||!result.registrationInfo
    ||result.registrationInfo.credentialType!=='public-key'||result.registrationInfo.fmt!=='none')
    fail('RC012_REGISTRATION_CRYPTOGRAPHIC_DENIED');
  const credential=result.registrationInfo.credential;
  if(credential?.id!==safe.id||!(credential.publicKey instanceof Uint8Array))
    fail('RC012_REGISTRATION_CREDENTIAL_ID_MISMATCH');
  let key,pem;
  try{
    const cose=decodeCredentialPublicKey(credential.publicKey);
    if(cose.get(1)!==2
      ||cose.get(-1)!==1
      ||cose.get(3)!==COSEALG.ES256)
      fail('RC012_REGISTRATION_ALGORITHM_DENIED');
    // The SimpleWebAuthn convertCOSEtoPKCS helper returns an uncompressed
    // EC POINT, not a DER SPKI. Construct the exact P-256 JWK instead.
    const x=cose.get(-2),y=cose.get(-3);
    if(!(x instanceof Uint8Array)||!(y instanceof Uint8Array)
      ||x.length!==32||y.length!==32)
      fail('RC012_REGISTRATION_ALGORITHM_DENIED');
    key=createPublicKey({format:'jwk',key:{
      kty:'EC',crv:'P-256',
      x:Buffer.from(x).toString('base64url'),
      y:Buffer.from(y).toString('base64url')
    }});
    if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1')
      fail('RC012_REGISTRATION_ALGORITHM_DENIED');
    pem=key.export({type:'spki',format:'pem'});
  }catch(error){
    if(error?.code==='RC012_REGISTRATION_ALGORITHM_DENIED')throw error;
    fail('RC012_REGISTRATION_PUBLIC_KEY_INVALID');
  }
  // Verified registration with attestation:none does NOT prove that the
  // credential lives on a specific physical phone, or that a user approved
  // protected enrollment or any privileged operation.
  return Object.freeze({
    status:'CRYPTO_VERIFIED_NO_OWNER_ENROLLMENT',
    credentialId:credential.id,
    publicKeyPem:pem,
    publicKeyFingerprint:SHA(key.export({type:'spki',format:'der'})),
    rpId:scope.rpId,origin:scope.origin,
    challengeDigest:scope.challengeDigest,
    counter:credential.counter,
    transports:Object.freeze([...(credential.transports||[])]),
    ownerEnrolled:false,
    ownerApproved:false,
    grantIssued:false,
    allowPrivilegedGUI:false,
    attestedPhoneHardware:false
  });
}