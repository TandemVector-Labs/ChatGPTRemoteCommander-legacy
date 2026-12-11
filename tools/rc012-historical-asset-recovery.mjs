#!/usr/bin/env node
// Hosted QA only. Recover the exact old dev.88 installer after its original
// GitHub artifact expires, without relaxing source, job, archive, byte or
// Sigstore admission. No local-owner install, permission or Tunnel mutation.
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const REPO='GOD13emad/ChatGPTRemoteCommander';
const SOURCE_RUN=46696156234;
const COPY_RUN=47609371127;
const COPY_SHA='0a458879fc7f3bce76b69a42016846b6a4a54841';
const COPY_BRANCH='feat/rc012-phone-j01-credential-bridge-20261205';
const COPY_JOBS=Object.freeze([
  [145955275987,'windows-latest — source-pinned installer'],
  [145955276307,'ubuntu-24.04 — source-pinned installer'],
  [145955276314,'Linux owner-scoped encrypted credentials v256+ (NoPromote)'],
  [145956596309,'Windows + Linux - same Core source, zero live deployment'],
  [145956654382,'Source-pinned native QA provenance (NoPromote)'],
  [145956875937,'Windows NSIS old-to-candidate-to-old rollback (NoPromote)']
]);
export const TARGETS=Object.freeze({
  linux:Object.freeze({
    originalId:15514617304,originalName:'rc-unified-linux-deb-qa',
    originalDigest:'sha256:253d9b969c1b762cb1f1703eb22307a595534ed5596847c4dfee3bc1802532b6',
    copyId:15971040039,copyName:'rc012-historical-dev88-linux-verified-nopromote',
    copyDigest:'sha256:9bbf3df06c22b8ac0ce30280a76f0c047bf1a8bbadde095f4eedbeac5185b8ce'
  }),
  windows:Object.freeze({
    originalId:15511919459,originalName:'rc-unified-windows-nsis-qa',
    originalDigest:'sha256:43c6a1a85560b871038d5e0c375dd991463ba38733a504f157ac004694d27137',
    copyId:15970980644,copyName:'rc012-historical-dev88-windows-verified-nopromote',
    copyDigest:'sha256:bb2918ef5760d2b9871f9b007a954ef5bead2c24beacd4d86cc33e7324dbfa75'
  })
});

const fail=code=>{throw Object.assign(new Error(code),{code});};
const array=(obj,key,code)=>{
  if(!obj||!Array.isArray(obj[key]))fail(code);
  return obj[key];
};
const exactArtifact=(artifact,id,name,digest)=>{
  return artifact.id===id && artifact.name===name &&
    artifact.digest===digest && typeof artifact.expired==='boolean';
};
// The original run source/attempt/six successful jobs are separately verified
// by the caller before invoking this helper. An invalid original record is NOT
// permission to switch to a different source.
export function chooseOriginalArtifact(record,platform){
  const t=TARGETS[platform];
  if(!t)fail('RC012_HISTORY_OS_UNSUPPORTED');
  const artifacts=array(record,'artifacts','RC012_HISTORY_ORIGINAL_LIST_INVALID');
  const matches=artifacts.filter(x=>x.id===t.originalId||x.name===t.originalName);
  if(matches.length===0)return 'copy';
  if(matches.length!==1 || !exactArtifact(matches[0],t.originalId,t.originalName,t.originalDigest))
    fail('RC012_HISTORY_ORIGINAL_RECORD_MISMATCH');
  return matches[0].expired?'copy':'original';
}

export function verifyCustodian(copyRun,jobData,artifactData,platform){
  const t=TARGETS[platform];
  if(!t)fail('RC012_HISTORY_OS_UNSUPPORTED');
  if(!copyRun || copyRun.id!==COPY_RUN || copyRun.head_sha!==COPY_SHA ||
    copyRun.head_branch!==COPY_BRANCH || copyRun.run_attempt!==1 ||
    copyRun.event!=='workflow_dispatch' || copyRun.status!=='completed' ||
    copyRun.conclusion!=='success')
    fail('RC012_HISTORY_CUSTODIAN_RUN_UNVERIFIED');
  const jobs=array(jobData,'jobs','RC012_HISTORY_CUSTODIAN_JOBS_UNVERIFIED');
  if(COPY_JOBS.some(([id,name])=>
    jobs.filter(j=>j.id===id && j.name===name &&
      j.conclusion==='success' && j.status==='completed').length!==1))
    fail('RC012_HISTORY_CUSTODIAN_JOBS_UNVERIFIED');
  const archives=array(artifactData,'artifacts','RC012_HISTORY_CUSTODIAN_ARCHIVE_UNVERIFIED');
  const matching=archives.filter(a=>a.id===t.copyId||a.name===t.copyName);
  if(matching.length!==1 || !exactArtifact(matching[0],t.copyId,t.copyName,t.copyDigest) ||
     matching[0].expired!==false)
    fail('RC012_HISTORY_CUSTODIAN_ARCHIVE_UNVERIFIED');
  return Object.freeze({run:COPY_RUN,name:t.copyName,source:'verified-copy'});
}

const ghApi=endpoint=>{
  let output;
  try {
    output=execFileSync('gh',['api',endpoint],{
      encoding:'utf8',timeout:30000,maxBuffer:1024*1024,
      windowsHide:true,stdio:['ignore','pipe','pipe']
    });
    return JSON.parse(output);
  }catch{fail('RC012_HISTORY_GITHUB_API_UNAVAILABLE');}
};
// Only select verified immutable archive identity. The hosted shell owns its
// fixed scratch destination and performs the exact download and post-download
// SHA256/Sigstore verification. This process performs no filesystem IO.
export function recover(argv,{api=ghApi,platform:hostPlatform=process.platform,
  token=process.env.GH_TOKEN}={}){
  if(argv.length!==1)fail('RC012_HISTORY_ARGUMENTS_INVALID');
  const [platform]=argv;
  if(!Object.hasOwn(TARGETS,platform))fail('RC012_HISTORY_OS_UNSUPPORTED');
  if((hostPlatform==='win32'?'windows':'linux')!==platform)
    fail('RC012_HISTORY_HOST_MISMATCH');
  if(!token)fail('RC012_HISTORY_GITHUB_TOKEN_REQUIRED');
  const original=api('repos/'+REPO+'/actions/runs/'+SOURCE_RUN+'/artifacts?per_page=100');
  const choice=chooseOriginalArtifact(original,platform);
  const t=TARGETS[platform];
  if(choice==='original')return Object.freeze({run:SOURCE_RUN,name:t.originalName,source:'pinned-original'});
  const run=api('repos/'+REPO+'/actions/runs/'+COPY_RUN+'/attempts/1');
  const jobs=api('repos/'+REPO+'/actions/runs/'+COPY_RUN+'/attempts/1/jobs?per_page=100');
  const artifacts=api('repos/'+REPO+'/actions/runs/'+COPY_RUN+'/artifacts?per_page=100');
  return verifyCustodian(run,jobs,artifacts,platform);
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{process.stdout.write(JSON.stringify(recover(process.argv.slice(2)))+'\n');}
  catch(error){console.error(error?.code||'RC012_HISTORY_RECOVERY_DENIED');process.exitCode=2;}
}
