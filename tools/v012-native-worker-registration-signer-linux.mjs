#!/usr/bin/env node
// One-shot owner-provisioned systemd LoadCredentialEncrypted signer.
// This yields only a PUBLIC Ed25519 registration envelope. It cannot grant
// a Worker, register in the Core, authorize a tool or change Tunnel routing.
// The Core must call registerSignedWorker under current genuine native J01
// and exact per-worker owner approvals before storing this envelope.
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createLinuxNativeOwnerSessionProvider}
  from '../src/native-owner-session-provider-linux.mjs';
import {readLinuxOwnerTunnelPin,resolvePinnedOwnerTunnelDirectory,
  selectOwnerEnrollmentProfile}
  from '../src/linux-private-tunnel-owner-pin.mjs';
import {createLinuxSignedBrokerTransport}
  from '../src/linux-native-tunnel-broker-client.mjs';
import {createLinuxOwnerWorkerKeyEvidence}
  from '../src/v012-owner-worker-key-evidence-linux.mjs';
import {createSystemdWorkerKeyProvider,createSystemdCredentialDirectoryLoader}
  from '../src/native-worker-key-provider-linux.mjs';
import {inspectOwnerWorkerKeyCapsule}
  from './provision-owner-worker-key-linux.mjs';
import {signV012NativeWorkerEnrollment}
  from '../src/v012-native-worker-registration-signer.mjs';
import {resolveLinuxNativeOwnerWitnessPaths}
  from '../src/linux-native-owner-witness-paths.mjs';
import {ownerApprovedProductionPolicyDigest}
  from '../src/v012-owner-signer-approved-policy-linux.mjs';

const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
// A denial MUST remain a denial. Classify only the failing stage, never
// reveal native credential material, device IDs, input contents or exceptions.
const STAGES=new Set(['PRECHECK','OWNER_IDENTITY','TRANSPORT_BOOTSTRAP','DEVICE_EVIDENCE','OWNER_POLICY',
  'TRANSPORT_RECHECK','CREDENTIAL_LOAD','ENVELOPE']);
const SAFE_CODE=/^(?:RC012_NATIVE_SIGNER|RC012_WORKER_SIGNING|NATIVE_WORKER_KEY|WORKER_IDENTITY)[A-Z0-9_]{0,80}$/;
const SAFE_DEVICE_CODE=/^RC012_WORKER_KEY_[A-Z0-9_]{1,56}$/;
const SAFE_PRECHECK_CODE=/^(?:RC012_OWNER_WITNESS|RC012_LINUX_OWNER_TRUST|RC012_WORKER_KEY|RC012_NATIVE_WITNESS|RC012_SELECTED_OWNER_TUNNEL|RC012_OWNER_PAIR)[A-Z0-9_]{0,80}$/;
export function classifyNativeSignerStageFailure(stage,error){
 if(!STAGES.has(stage))return 'RC012_NATIVE_SIGNER_DENIED';
 try{
  const code=error?.code;
  if(typeof code==='string'&&(SAFE_CODE.test(code)
    ||(stage==='PRECHECK'&&SAFE_PRECHECK_CODE.test(code))
    ||(stage==='TRANSPORT_BOOTSTRAP'&&code==='RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE')
    ||(stage==='DEVICE_EVIDENCE'&&SAFE_DEVICE_CODE.test(code))))return code;
 }catch{}
 return 'RC012_NATIVE_SIGNER_'+stage+'_UNCLASSIFIED';
}
// The user manager already decrypts/authenticates the exact LoadCredentialEncrypted
// capsule at service start. Reuse that read-only mount for evidence, rather than
// invoking a SECOND TPM/systemd-creds decrypt inside a restricted transient unit.
export async function inspectSignedWorkerCapsuleWithSystemdCredential({
  inspection,home,profile,loadCredential,inspector=inspectOwnerWorkerKeyCapsule
}={}){
  if(!inspection||typeof inspection!=='object'
    ||typeof home!=='string'||!path.isAbsolute(home)
    ||typeof profile!=='string'||!PROFILE.test(profile)
    ||typeof loadCredential!=='function'||typeof inspector!=='function')
    fail('RC012_NATIVE_SIGNER_CREDENTIAL_SCOPE_REQUIRED');
  const seed=await loadCredential(profile);
  if(!Buffer.isBuffer(seed)||seed.length!==32){
    seed?.fill?.(0);
    fail('RC012_NATIVE_SIGNER_CREDENTIAL_SCOPE_REQUIRED');
  }
  try{
    // The EXISTING capsule verifier still checks exact encrypted file hash,
    // owner ACL, pinned peer, receipt and Ed25519 keyId. The seed supplied by
    // systemd is wiped irrespective of success or failure.
    return inspector({...inspection,home,unseal:()=>Buffer.from(seed)});
  }finally{seed.fill(0);}
}

async function requireSignerStage(stage,step){
 try{return await step();}
 catch(error){fail(classifyNativeSignerStageFailure(stage,error));}
}
export async function oneShotNativeWorkerSigner({profile,readInput}={}){
  if(process.platform!=='linux'||process.getuid?.()<1
    ||typeof profile!=='string'||!PROFILE.test(profile)
    ||profile==='.'||profile==='..'
    ||typeof process.env.CREDENTIALS_DIRECTORY!=='string'
    ||typeof readInput!=='function')
    fail('RC012_NATIVE_SIGNER_CREDENTIAL_SCOPE_REQUIRED');
  // Preserve known bounded owner/pin errors, but never leak raw precheck exceptions.
  const {home,uid,witness,owner,dir,pin,enrolledProfile}=await requireSignerStage('PRECHECK',()=>{
    const home=os.homedir(),uid=process.getuid();
    const mode=process.env.RC012_OWNER_WITNESS_MODE??'PRODUCTION';
    if(!['PRODUCTION','QA'].includes(mode))
      fail('RC012_NATIVE_SIGNER_WITNESS_MODE_INVALID');
    const selected=selectOwnerEnrollmentProfile({home,requested:profile,ownerUid:uid});
    const dir=resolvePinnedOwnerTunnelDirectory({home,profile:selected,ownerUid:uid});
    const pin=readLinuxOwnerTunnelPin({directory:dir,ownerUid:uid});
    if(pin.profileId!==selected)fail('RC012_NATIVE_SIGNER_PIN_PROFILE_MISMATCH');
    const witness=resolveLinuxNativeOwnerWitnessPaths({
      home,profile:pin.profileId,uid,qa:mode==='QA'
    });
    const owner=createLinuxNativeOwnerSessionProvider({ownerIdentityMode:'host-uid-v2'});
    return {home,uid,witness,owner,dir,pin,enrolledProfile:pin.profileId};
  });
  // A minimal container may lack a trusted host identity. Keep that denial
  // separate from witness transport failure; never synthesize an identity.
  const expectedOwnerSidHash=await requireSignerStage('OWNER_IDENTITY',()=>owner.resolveOwnerSidHash());
  const transport=await requireSignerStage('TRANSPORT_BOOTSTRAP',async()=>createLinuxSignedBrokerTransport({
    hostId:pin.hostId,profileId:enrolledProfile,
    expectedOwnerSidHash,
    expectedClientLeafDerSha256:pin.expectedClientLeafDerSha256,
    expectedExecutableSha256:pin.expectedExecutableSha256,
    pinFile:path.join(dir,'owner-tunnel-trust.json'),
    socketPath:witness.socketPath,
    publicKeyPath:witness.publicKeyPath,
    resolveOwnerSidHash:owner.resolveOwnerSidHash
  }));
  const credentialReader=createSystemdCredentialDirectoryLoader();
  const keyEvidence=createLinuxOwnerWorkerKeyEvidence({
    home,profile:enrolledProfile,hostId:pin.hostId,
    resolveOwnerSidHash:owner.resolveOwnerSidHash,
    resolveTransportIdentity:transport.resolveTransportIdentity,
    inspect:inspection=>inspectSignedWorkerCapsuleWithSystemdCredential({
      inspection,home,profile:enrolledProfile,loadCredential:credentialReader
    })
  });
  const evidence=await requireSignerStage('DEVICE_EVIDENCE',()=>keyEvidence.resolveVerifiedWorkerKey());
  const raw=await readInput();
  if(typeof raw!=='string'||Buffer.byteLength(raw)<2||Buffer.byteLength(raw)>4096)
    fail('RC012_NATIVE_SIGNER_INPUT_INVALID');
  let intent;
  try{intent=JSON.parse(raw);}
  catch{fail('RC012_NATIVE_SIGNER_INPUT_INVALID');}
  const current=await requireSignerStage('TRANSPORT_RECHECK',()=>transport.resolveTransportIdentity());
  if(intent.hostId!==evidence.hostId||intent.profileId!==enrolledProfile
    ||intent.ownerSidHash!==evidence.ownerSidHash
    ||intent.deviceIdHash!==evidence.deviceIdHash
    ||intent.tunnelIdHash!==current.tunnelIdHash)
    fail('RC012_NATIVE_SIGNER_INTENT_IDENTITY_MISMATCH');
  // Independent signer may accept a broader digest ONLY when its exact
  // worker, owner epoch, grant revision and ALL policy scopes match fresh
  // native-owner-approved durable grants. Never infer consent from the intent.
  if(intent.capabilityPolicyDigest!==evidence.capabilityPolicyDigest)
    await requireSignerStage('OWNER_POLICY',()=>ownerApprovedProductionPolicyDigest({
      home,profile:enrolledProfile,uid,evidence,intent
    }));
  const privateKey=await requireSignerStage('CREDENTIAL_LOAD',()=>createSystemdWorkerKeyProvider({
    profileId:enrolledProfile,expectedKeyId:evidence.keyId
  }).loadPrivateKey());
  const envelope=await requireSignerStage('ENVELOPE',()=>signV012NativeWorkerEnrollment({
    intent,privateKey,now:Date.now()
  }));
  // The issuer writes no key or envelope to disk and cannot mutate grants.
  return envelope;
}
async function main(){
  if(process.argv.length!==3
    ||process.env.RC012_NATIVE_SIGNER_SCOPE!=='SIGNED_ENVELOPE_NO_GRANT')
    fail('RC012_NATIVE_SIGNER_COMMAND_SCOPE_REQUIRED');
  const readInput=async()=>{
    let text='';
    for await(const part of process.stdin){
      text+=part.toString('utf8');
      if(Buffer.byteLength(text)>4096)
        fail('RC012_NATIVE_SIGNER_INPUT_INVALID');
    }
    return text.trim();
  };
  const envelope=await oneShotNativeWorkerSigner({
    profile:process.argv[2],readInput
  });
  process.stdout.write(JSON.stringify(envelope)+'\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  main().catch(error=>{
    console.error(String(error?.code??'RC012_NATIVE_SIGNER_DENIED'));
    process.exitCode=2;
  });
