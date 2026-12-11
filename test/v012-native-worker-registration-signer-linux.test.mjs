import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs,{mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {oneShotNativeWorkerSigner,classifyNativeSignerStageFailure,inspectSignedWorkerCapsuleWithSystemdCredential}
  from '../tools/v012-native-worker-registration-signer-linux.mjs';
import {randomBytes,createHash} from 'node:crypto';
import {readLinuxHostOwnerSidHash} from '../src/native-linux-host-owner-identity.mjs';
import {readLinuxNativeOwnerPrivateFile} from '../src/linux-native-tunnel-broker-client.mjs';
import {keyIdForSeed,inspectOwnerWorkerKeyCapsule}
  from '../tools/provision-owner-worker-key-linux.mjs';
function provisionOwnerProfile(home,profile){
  const config=path.join(home,'.config','tunnel-client');
  fs.mkdirSync(config,{recursive:true,mode:0o700});fs.chmodSync(config,0o700);
  const yaml=path.join(config,profile+'.yaml');
  fs.writeFileSync(yaml,'profile: '+profile+'\n',{mode:0o600});fs.chmodSync(yaml,0o600);
  const pair=path.join(home,'.config','chatgpt-remote-commander','private-pair',profile);
  fs.mkdirSync(pair,{recursive:true,mode:0o700});fs.chmodSync(pair,0o700);
  const pin={schema:1,kind:'linux-owner-private-one-tunnel',hostId:'qa-host',profileId:profile,
    ownerSidHash:'a'.repeat(64),expectedExecutablePath:'/usr/bin/tunnel-client',
    expectedExecutableSha256:'b'.repeat(64),expectedClientLeafDerSha256:'c'.repeat(64),
    healthPort:52933,enrolledAtMs:Date.now()};
  const file=path.join(pair,'owner-tunnel-trust.json');
  fs.writeFileSync(file,JSON.stringify(pin)+'\n',{mode:0o600});fs.chmodSync(file,0o600);
}
test('signer rejects absence of systemd encrypted credential without inspecting real identity',async()=>{
  await assert.rejects(oneShotNativeWorkerSigner({
    profile:'qa-profile',readInput:async()=>JSON.stringify({})
  }),{code:'RC012_NATIVE_SIGNER_CREDENTIAL_SCOPE_REQUIRED'});
});
test('native signer CLI refuses unprovisioned invocation and cannot grant from stdin',()=>{
  const script=path.resolve(import.meta.dirname,'../tools/v012-native-worker-registration-signer-linux.mjs');
  const env={...process.env};
  delete env.CREDENTIALS_DIRECTORY;
  delete env.RC012_NATIVE_SIGNER_SCOPE;
  const r=spawnSync(process.execPath,[script,'qa-profile'],{
    input:'{"grant":"FULL_POWER"}',encoding:'utf8',env,timeout:5000
  });
  assert.equal(r.status,2);
  assert.match(r.stderr,/RC012_NATIVE_SIGNER_COMMAND_SCOPE_REQUIRED/);
  assert.equal(r.stdout,'');
});

test('systemd credential supplied by verified user manager matches exact ciphertext capsule receipt',async()=>{
 if(process.platform!=='linux'||process.getuid?.()===0)return;
 const home=mkdtempSync(path.join(tmpdir(),'rc012-signer-credential-capsule-'));
 const profile='qa-profile',owner='a'.repeat(64),client='b'.repeat(64);
 const directory=path.join(home,'.local','state','chatgpt-remote-commander',
  'private-pair-security-'+profile,'worker-identity');
 const identity={hostId:'qa-host',profileId:profile,
  expectedOwnerSidHash:owner,expectedClientLeafDerSha256:client};
 const originalSeed=randomBytes(32);
 const ciphertext=Buffer.from('QA_CIPHERTEXT_NOT_A_REAL_SYSTEMD_SECRET_FILE');
 const keyId=keyIdForSeed(originalSeed);
 try{
  fs.mkdirSync(path.dirname(directory),{recursive:true,mode:0o700});
  fs.chmodSync(path.dirname(directory),0o700);
  fs.mkdirSync(directory,{mode:0o700});
  fs.writeFileSync(path.join(directory,'worker-ed25519-seed.cred'),
   ciphertext,{mode:0o600});
  const receipt={schema:2,hostId:identity.hostId,profileId:profile,
    ownerSidHash:owner,clientLeafDerSha256:client,keyId,
    cipherSha256:createHash('sha256').update(ciphertext).digest('hex')};
  fs.writeFileSync(path.join(directory,'worker-key-id.json'),
    JSON.stringify(receipt)+'\n',{mode:0o600});
  const inspection={home,directory,profile,identity,ownerUid:process.getuid()};
  let loadedSeed=Buffer.from(originalSeed);
  const valid=await inspectSignedWorkerCapsuleWithSystemdCredential({
   inspection,home,profile,loadCredential:async()=>loadedSeed,
   inspector:inspectOwnerWorkerKeyCapsule
  });
  assert.equal(valid.verified,true);
  assert.equal(valid.keyId,keyId);
  assert.ok(loadedSeed.every(x=>x===0),'transient systemd seed must be wiped');
  loadedSeed=Buffer.alloc(32,8);
  await assert.rejects(inspectSignedWorkerCapsuleWithSystemdCredential({
   inspection,home,profile,loadCredential:async()=>loadedSeed,
   inspector:inspectOwnerWorkerKeyCapsule
  }),{code:'RC012_WORKER_KEY_IDENTITY_MISMATCH'});
  assert.ok(loadedSeed.every(x=>x===0));
  loadedSeed=Buffer.from(originalSeed);
  fs.appendFileSync(path.join(directory,'worker-ed25519-seed.cred'),'.tamper');
  await assert.rejects(inspectSignedWorkerCapsuleWithSystemdCredential({
   inspection,home,profile,loadCredential:async()=>loadedSeed,
   inspector:inspectOwnerWorkerKeyCapsule
  }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
  assert.ok(loadedSeed.every(x=>x===0));
 }finally{
  originalSeed.fill(0);ciphertext.fill(0);
  rmSync(home,{recursive:true,force:true});
 }
});

test('signer fail-closed diagnostic labels preserve trusted codes and hide untrusted exception details',()=>{
 const classify=classifyNativeSignerStageFailure;
 for(const stage of ['PRECHECK','OWNER_IDENTITY','TRANSPORT_BOOTSTRAP','DEVICE_EVIDENCE','TRANSPORT_RECHECK',
   'CREDENTIAL_LOAD','ENVELOPE']){
  assert.equal(classify(stage,new TypeError('must not leak key path or content')),
    'RC012_NATIVE_SIGNER_'+stage+'_UNCLASSIFIED');
  assert.equal(classify(stage,{code:'ENOENT',message:'must not leak local path'}),
    'RC012_NATIVE_SIGNER_'+stage+'_UNCLASSIFIED');
  assert.equal(classify(stage,{code:'NATIVE_WORKER_KEY_CREDENTIAL_INVALID'}),
    'NATIVE_WORKER_KEY_CREDENTIAL_INVALID');
  assert.equal(classify(stage,{code:'RC012_WORKER_SIGNING_INTENT_INVALID'}),
    'RC012_WORKER_SIGNING_INTENT_INVALID');
 }
 assert.equal(classify('UNKNOWN_STAGE',new TypeError('secret')), 'RC012_NATIVE_SIGNER_DENIED');
 assert.equal(classify('CREDENTIAL_LOAD',{get code(){throw Error('secret')}}),
   'RC012_NATIVE_SIGNER_CREDENTIAL_LOAD_UNCLASSIFIED');
 assert.equal(classify('DEVICE_EVIDENCE',{code:'RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED'}),
   'RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED');
 assert.equal(classify('ENVELOPE',{code:'RC012_WORKER_KEY_SYSTEMD_CREDS_FAILED'}),
   'RC012_NATIVE_SIGNER_ENVELOPE_UNCLASSIFIED');
 assert.equal(classify('PRECHECK',{code:'RC012_OWNER_WITNESS_SOCKET_NOT_PINNED'}),
   'RC012_OWNER_WITNESS_SOCKET_NOT_PINNED');
 assert.equal(classify('PRECHECK',{code:'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE'}),
   'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
 assert.equal(classify('PRECHECK',{code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'}),
   'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED');
 assert.equal(classify('PRECHECK',{code:'RC012_LINUX_OWNER_TRUST_FILE_UNSAFE'}),
   'RC012_LINUX_OWNER_TRUST_FILE_UNSAFE');
 assert.equal(classify('PRECHECK',{code:'ENOENT',message:'secret path'}),
   'RC012_NATIVE_SIGNER_PRECHECK_UNCLASSIFIED');
 assert.equal(classify('TRANSPORT_BOOTSTRAP',{code:'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE'}),
   'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
 assert.equal(classify('TRANSPORT_BOOTSTRAP',{code:'RC012_NATIVE_WITNESS_UNRECOGNIZED'}),
   'RC012_NATIVE_SIGNER_TRANSPORT_BOOTSTRAP_UNCLASSIFIED');
 assert.equal(classify('ENVELOPE',{code:'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE'}),
   'RC012_NATIVE_SIGNER_ENVELOPE_UNCLASSIFIED');
 assert.equal(classify('ENVELOPE',{code:'RC012_OWNER_WITNESS_SOCKET_NOT_PINNED'}),
   'RC012_NATIVE_SIGNER_ENVELOPE_UNCLASSIFIED');
});

test('missing witness directory is independently rejected without reading a key',{
 skip:process.platform!=='linux'
},()=>{
 const root=mkdtempSync(path.join(tmpdir(),'rc012-witness-absent-'));
 try{
  assert.throws(()=>readLinuxNativeOwnerPrivateFile(path.join(root,'absent','public.pem'),process.getuid()),
   {code:'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE'});
 }finally{rmSync(root,{recursive:true,force:true});}
});

test('native signer denies missing broker runtime or absent native host identity without an envelope',t=>{
 if(process.platform!=='linux'||process.getuid?.()===0)return;
 const home=mkdtempSync(path.join(tmpdir(),'rc012-signer-precheck-'));
 try{
  provisionOwnerProfile(home,'qa-precheck');
  const qaRuntime=path.join('/run/user',String(process.getuid()),'rc012-core-qa');
  if(fs.existsSync(qaRuntime)){t.skip('fixed owner QA witness runtime already exists');return;}
  const script=path.resolve(import.meta.dirname,'../tools/v012-native-worker-registration-signer-linux.mjs');
  const env={...process.env,HOME:home,CREDENTIALS_DIRECTORY:home,
    RC012_NATIVE_SIGNER_SCOPE:'SIGNED_ENVELOPE_NO_GRANT',
    RC012_OWNER_WITNESS_MODE:'QA'};
  delete env.RC012_OWNER_WITNESS_SOCKET_PATH;
  delete env.RC012_OWNER_WITNESS_PUBLIC_KEY_PATH;
  // A clean container can fail the OS identity check before reaching transport.
  // Verify that prerequisite independently and require its precise denial stage.
  let expected='RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE';
  try{readLinuxHostOwnerSidHash();}
  catch{expected='RC012_NATIVE_SIGNER_OWNER_IDENTITY_UNCLASSIFIED';}
  const r=spawnSync(process.execPath,[script,'qa-precheck'],{
    env,input:'{}\n',encoding:'utf8',timeout:5000
  });
  assert.equal(r.status,2);
  assert.equal(r.stdout,'');
  assert.equal(r.stderr.trim(),expected);
 }finally{rmSync(home,{recursive:true,force:true});}
});
