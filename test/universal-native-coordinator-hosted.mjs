#!/usr/bin/env node
// Hosted, disposable *real native package effect* proof for the exact shared
// coordinator. Not an owner-host installer, grant, publisher trust or cutover.
// Only GitHub-hosted runner, exact checked-out commit and one signed source
// package. Native package operations remain OS-native, never custom shell code.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {hashBoundNativeCandidate} from '../tools/universal-install/signed-native-provenance.mjs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {admittedDisposableHost,inspectUnifiedNativeSource}
  from '../tools/universal-install/native-smoke.mjs';
import {createNativeOsAdapter,cleanFreshLinuxOwnerState,LINUX_PRIVILEGED_DPKG_STAGE}
  from '../tools/universal-install/native-os-adapters.mjs';
import {executeNativeTransaction}
  from '../tools/universal-install/native-transaction.mjs';
import {createNativeFileJournal}
  from '../tools/universal-install/native-journal.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const PKG='chatgpt-remote-commander';
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
const check=(condition,code)=>{if(!condition)fail(code);};
let permittedArtifactPath=null;
let permittedArtifactSha256=null;
// CI-only narrow bridge from polkit consent to a root-runner. The Python
// source is the exact hash-checked staging implementation from the adapter,
// never arbitrary caller-supplied code or a general root shell.
export function assertHostedNativePkexecArgs(args,expectedPath,expectedSha256){
  const validRemove=Array.isArray(args)&&args.length===3
    &&args[0]==='/usr/bin/dpkg'&&args[1]==='--remove'&&args[2]===PKG;
  const validInstall=Array.isArray(args)&&args.length===6
    &&typeof expectedPath==='string'&&path.isAbsolute(expectedPath)
    &&typeof expectedSha256==='string'&&/^[a-f0-9]{64}$/.test(expectedSha256)
    &&args[0]==='/usr/bin/python3'&&args[1]==='-I'&&args[2]==='-c'
    &&args[3]===LINUX_PRIVILEGED_DPKG_STAGE
    &&args[4]===expectedPath&&args[5]===expectedSha256;
  check(validRemove||validInstall,'RC012_HOSTED_NATIVE_EFFECT_ARGUMENT_DENIED');
  return true;
}
function nativeCommand(binary,args,opts={}){
  const {timeoutMs=15000,checkExit=true}=opts;
  // The only substitute for polkit on an ephemeral, ownerless CI runner is
  // its preauthorized root package manager (sudo -n). Never expose this
  // runner to normal live owner accounts or users' installed packages.
  if(binary==='pkexec'){
    check(process.platform==='linux',
      'RC012_HOSTED_NATIVE_EFFECT_ARGUMENT_DENIED');
    assertHostedNativePkexecArgs(args,permittedArtifactPath,permittedArtifactSha256);
    binary='sudo';args=['-n','--',...args];
  }
  const r=spawnSync(binary,args,{
    encoding:'utf8',windowsHide:true,timeout:timeoutMs,maxBuffer:256*1024
  });
  check(!r.error&&!r.signal&&Number.isInteger(r.status),
    'RC012_HOSTED_OS_NATIVE_TOOL_UNAVAILABLE');
  if(checkExit)check(r.status===0,'RC012_HOSTED_OS_NATIVE_EFFECT_FAILED');
  return {code:r.status,stdout:(r.stdout??'').trim(),
    stderr:(r.stderr??'').trim()};
}
function hashFile(file){
  const stat=fs.lstatSync(file,{bigint:true});
  check(stat.isFile()&&!stat.isSymbolicLink()&&stat.nlink===1n&&stat.size>1024n
    &&stat.size<1024n*1024n*1024n,'RC012_HOSTED_ARTIFACT_UNTRUSTED');
  return hashBoundNativeCandidate(file,stat).sha256;
}
function gitHead(){
  return nativeCommand('git',['-C',root,'rev-parse','HEAD']).stdout;
}
// A fresh runner must use its actual native account, never an ambient
// HOME override. This helper performs no native effects.
export function assertHostedNativeOwnerHome(){
  const home=os.userInfo().homedir;
  check(typeof home==='string'&&path.isAbsolute(home)
    &&path.relative(home,os.homedir())==='',
    'RC012_HOSTED_NATIVE_OWNER_HOME_MISMATCH');
  return home;
}
export async function hostedNativeCoordinatorProof(args=process.argv.slice(2)){
  check(args.length===3&&args[0]==='--run'
    &&args[1]==='--expected-commit'
    &&/^[a-f0-9]{40}$/.test(args[2]),
    'RC012_HOSTED_NATIVE_COORDINATOR_ARGUMENTS_INVALID');
  const head=args[2],actual=gitHead();
  check(head===actual,'RC012_HOSTED_NATIVE_COORDINATOR_HEAD_DRIFT');
  const source=inspectUnifiedNativeSource();
  check(admittedDisposableHost({
    spec:source.spec,home:root
  }), 'RC012_HOSTED_NATIVE_COORDINATOR_CI_ONLY');
  const platform=process.platform==='win32'?'windows':process.platform;
  check(['windows','linux'].includes(platform)
    &&os.arch()==='x64','RC012_HOSTED_NATIVE_COORDINATOR_PLATFORM_UNSUPPORTED');
  const candidatePath=path.resolve(root,source.spec.artifact);
  check(candidatePath.startsWith(root+path.sep),
    'RC012_HOSTED_NATIVE_COORDINATOR_ARTIFACT_OUTSIDE_SOURCE');
  const input={
    product:'ChatGPTRemoteCommander',
    platform,architecture:'x64',installationKind:'fresh',
    expectedCommit:head,previous:null,
    candidate:{path:candidatePath,sha256:hashFile(candidatePath),
      version:source.version}
  };
  // Constrain any injected native sudo effect to this exact, hashed
  // artifact and package ID; never use runtime-supplied arbitrary commands.
  permittedArtifactPath=candidatePath;
  permittedArtifactSha256=input.candidate.sha256;
  // The actual hosted user owns this journal and native session.
  // Run before fixture tests that may create owner state; refuse a dirty
  // account instead of changing HOME or deleting pre-existing records.
  const ownerHome=assertHostedNativeOwnerHome();
  if(platform==='linux')
    check(cleanFreshLinuxOwnerState(ownerHome),
      'RC012_HOSTED_FRESH_OWNER_STATE_PRESENT');
  const adapter=createNativeOsAdapter({platform,
    architecture:'x64',run:nativeCommand});
  const journal=createNativeFileJournal();
  const ownerOfEphemeralRunner=async plan=>({
    kind:'native-owner-install-approval',
    transactionId:plan.transactionId,approved:true
  });
  const current=await executeNativeTransaction({
    action:'plan',input,adapter
  });
  check(current.status==='READY_TO_FIRST_INSTALL'
    &&current.beforeVersion===null,
    'RC012_HOSTED_NATIVE_COORDINATOR_NOT_EMPTY');
  const installed=await executeNativeTransaction({
    action:'apply',input,adapter,journal,approve:ownerOfEphemeralRunner
  });
  check(installed.status==='NATIVE_PACKAGE_FIRST_INSTALLED'
    &&installed.observedVersion===source.version,
    'RC012_HOSTED_NATIVE_FIRST_INSTALL_NOT_VERIFIED');
  const removed=await executeNativeTransaction({
    action:'rollback',input,adapter,
    journal:createNativeFileJournal(),
    approve:ownerOfEphemeralRunner
  });
  check(removed.status==='NATIVE_PACKAGE_ROLLED_BACK'
    &&removed.observedVersion===null,
    'RC012_HOSTED_NATIVE_CLEAN_ROLLBACK_NOT_VERIFIED');
  const final=await executeNativeTransaction({
    action:'plan',input,adapter
  });
  check(final.status==='READY_TO_FIRST_INSTALL'
    &&final.beforeVersion===null,
    'RC012_HOSTED_NATIVE_FINAL_ABSENCE_NOT_VERIFIED');
  // The successful journal remains evidence on the disposable VM.
  // Never recursively delete an owner home or existing Commander state.
  return Object.freeze({
    schema:'rc012-hosted-native-coordinator-v1',
    status:'DISPOSABLE_FIRST_INSTALL_AND_NATIVE_UNINSTALL_PASS',
    head,platform,candidateVersion:source.version,
    exactSourceAndArtifactVerified:true,
    nativeEffectsVerified:true,
    finalPackageAbsent:true,ownerHostConsentVerified:false,
    ownerTunnelChanged:false,workerGrantIssued:false,
    stablePromotionAllowed:false
  });
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  hostedNativeCoordinatorProof().then(x=>console.log(JSON.stringify(x)))
    .catch(e=>{
      console.error(JSON.stringify({status:'RC012_HOSTED_NATIVE_COORDINATOR_DENIED',
        reason:e?.code??'RC012_HOSTED_NATIVE_UNEXPECTED_ERROR',
        productionPromotion:false}));
      process.exitCode=2;
    });
