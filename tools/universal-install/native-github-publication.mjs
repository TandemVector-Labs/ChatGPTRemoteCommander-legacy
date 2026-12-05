// Shared read-only public GitHub Release observation (Linux and Windows).
// This is evidence from the trusted, authenticated OS owner's GitHub CLI,
// NOT a release-promotion, artifact-signing, owner-grant or service adapter.
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {officialNativeVerifierBinary,assertTrustedGhVerifierExecutable,
  assertSafeGhAttestationVersion} from './signed-native-provenance.mjs';

export const PUBLICATION_REPO='GOD13emad/ChatGPTRemoteCommander';
const ID=1374266155,OWNER=94546844;
const COMMIT=/^[a-f0-9]{40}$/;
// Same release-family floor as the universal Production activation contract;
// no per-version host-specific allowlist or external semver dependency.
const VERSION=/^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-dev\.([1-9]\d*))?$/;
function qualifiedReleaseTag(tag){
 if(typeof tag!=='string'||tag.length>64)return false;
 const match=VERSION.exec(tag);
 if(!match)return false;
 const numeric=match.slice(1).filter(x=>x!==undefined).map(Number);
 if(!numeric.every(Number.isSafeInteger))return false;
 return numeric[0]>0||numeric[1]>=12;
}
const fail=x=>{throw Object.assign(new Error(x),{code:x});};
const unknown=reason=>Object.freeze({publicationState:'UNKNOWN',
  publicationObservationVerified:false,releasePublishedAndAccepted:false,
  reason});
const MAX=1_000_000;

// Reject any untrusted GH_HOST, GH_TOKEN, GH_CONFIG_DIR, TLS CA, proxy,
// editor, alias or repo settings from the server/MCP environment. Auth uses
// the real native OS user's already-authorized GitHub CLI credential store.
export function nativeGhEnvironment({platform=process.platform,
  home=os.userInfo().homedir}={}){
  if(typeof home!=='string'||home.includes('\0')||home.length<3)
    fail('RC012_PUBLICATION_OWNER_HOME_INVALID');
  if(platform==='linux'){
    if(!path.posix.isAbsolute(home))fail('RC012_PUBLICATION_OWNER_HOME_INVALID');
    return {HOME:home,GH_HOST:'github.com',GH_PROMPT_DISABLED:'1',
      GH_CONFIG_DIR:path.posix.join(home,'.config','gh'),
      PATH:'/usr/bin:/bin',NO_COLOR:'1'};
  }
  if(platform==='win32'){
    if(!/^[A-Za-z]:\\/.test(home)||!path.win32.isAbsolute(home))
      fail('RC012_PUBLICATION_OWNER_HOME_INVALID');
    return {USERPROFILE:home,APPDATA:path.win32.join(home,'AppData','Roaming'),
      LOCALAPPDATA:path.win32.join(home,'AppData','Local'),
      SystemRoot:'C:\\Windows',WINDIR:'C:\\Windows',GH_HOST:'github.com',
      GH_PROMPT_DISABLED:'1',PATH:'C:\\Windows\\System32;C:\\Windows',NO_COLOR:'1'};
  }
  fail('RC012_PUBLICATION_PLATFORM_UNSUPPORTED');
}

export function readNativeGhApiStatus(result){
  if(!result||result.error||result.signal||![0,1].includes(result.status)
    ||typeof result.stdout!=='string'||result.stdout.length>MAX)
    fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');
  // GitHub CLI `gh api --include`: only one response/status accepted.
  const response=/^HTTP\/(?:1\.1|2(?:\.0)?|3(?:\.0)?) (200|404)(?: [^\r\n]*)?\r?\n/.exec(result.stdout);
  if(!response||Number(response[1])===200&&result.status!==0
     ||Number(response[1])===404&&result.status!==1)
    fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');
  const gap=result.stdout.search(/\r?\n\r?\n/);
  if(gap<0||gap>16384)fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');
  const body=result.stdout.slice(gap+(result.stdout.slice(gap,gap+4).startsWith('\r\n')?4:2));
  if(body.length<2||body.length>MAX-16384)fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');
  let json;
  try{json=JSON.parse(body);}catch{fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');}
  if(!json||typeof json!=='object'||Array.isArray(json))
    fail('RC012_PUBLICATION_GITHUB_RESPONSE_UNTRUSTED');
  return {status:Number(response[1]),json};
}

export async function observeNativeGitHubPublication({tag,sourceCommit,platform=process.platform,
  home=os.userInfo().homedir,runner=spawnSync,
  getBinary=officialNativeVerifierBinary,trustBinary=assertTrustedGhVerifierExecutable,
  verifyVersion=assertSafeGhAttestationVersion}={}){
  if(!qualifiedReleaseTag(tag)
    ||typeof sourceCommit!=='string'||!COMMIT.test(sourceCommit))
    fail('RC012_PUBLICATION_PIN_INVALID');
  if(typeof runner!=='function')fail('RC012_PUBLICATION_RUNNER_INVALID');
  const binary=getBinary({platform,home});
  trustBinary(binary,{platform,home});
  verifyVersion(binary);
  const env=nativeGhEnvironment({platform,home});
  const api=(suffix)=>{
    const approved=new Set(['','releases/tags/'+tag,'git/ref/tags/'+tag]);
    if(!approved.has(suffix)&&!/^git\/tags\/[a-f0-9]{40}$/.test(suffix))
      fail('RC012_PUBLICATION_API_ROUTE_DENIED');
    const endpoint='repos/'+PUBLICATION_REPO+(suffix?'/'+suffix:'');
    const result=runner(binary,['api','--method','GET','--hostname','github.com',
      '--include','-H','Accept: application/vnd.github+json',endpoint],{
      env,encoding:'utf8',windowsHide:true,timeout:12000,maxBuffer:MAX});
    return readNativeGhApiStatus(result);
  };
  const repo=api('');
  if(repo.status!==200||repo.json.id!==ID||repo.json.owner?.id!==OWNER
    ||repo.json.full_name!==PUBLICATION_REPO
    ||repo.json.permissions?.push!==true)
    return unknown('RC012_PUBLICATION_REPOSITORY_OWNER_ACCESS_UNVERIFIED');
  const release=api('releases/tags/'+tag);
  if(release.status===404){
    if(release.json.message!=='Not Found')
      return unknown('RC012_PUBLICATION_RELEASE_ABSENCE_UNVERIFIED');
    return Object.freeze({publicationState:'UNPUBLISHED',
      publicationObservationVerified:true,releasePublishedAndAccepted:false,
      repositoryId:ID,ownerId:OWNER,tag,sourceCommit});
  }
  const v=release.json;
  if(v.tag_name!==tag||!Number.isSafeInteger(v.id)||v.id<1
    ||typeof v.draft!=='boolean'||typeof v.prerelease!=='boolean')
    return unknown('RC012_PUBLICATION_RELEASE_IDENTITY_INVALID');
  if(v.draft)return unknown('RC012_PUBLICATION_DRAFT_STATUS_UNRESOLVED');
  if(typeof v.published_at!=='string'||!/^\d{4}-\d\d-\d\dT/.test(v.published_at))
    return unknown('RC012_PUBLICATION_TIMESTAMP_UNVERIFIED');
  const ref=api('git/ref/tags/'+tag);
  if(ref.status!==200||ref.json.ref!=='refs/tags/'+tag
    ||!COMMIT.test(ref.json.object?.sha??''))
    return unknown('RC012_PUBLICATION_TAG_IDENTITY_UNVERIFIED');
  let object=ref.json.object;
  if(object.type==='tag'){
    const tagObject=api('git/tags/'+object.sha);
    if(tagObject.status!==200||tagObject.json.tag!==tag
      ||tagObject.json.object?.type!=='commit'
      ||!COMMIT.test(tagObject.json.object?.sha??''))
      return unknown('RC012_PUBLICATION_ANNOTATED_TAG_UNVERIFIED');
    object=tagObject.json.object;
  }
  if(object.type!=='commit'||object.sha!==sourceCommit)
    return unknown('RC012_PUBLICATION_SOURCE_TAG_MISMATCH');
  // Published is not necessarily accepted. Only an independently attested
  // signed artifact and the existing full release-train verification may
  // elevate PUBLISHED_UNACCEPTED to PUBLISHED_ACCEPTED in the OS adapter.
  return Object.freeze({publicationState:'PUBLISHED_UNACCEPTED',
    publicationObservationVerified:true,releasePublishedAndAccepted:false,
    repositoryId:ID,ownerId:OWNER,tag,sourceCommit,
    releaseId:v.id,prerelease:v.prerelease});
}
