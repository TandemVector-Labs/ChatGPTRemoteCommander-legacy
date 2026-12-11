#!/usr/bin/env node
// Stable-channel automatic discovery/staging. This is intentionally not a
// background privilege broker and never silently installs a NoPromote build.
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash,randomUUID} from 'node:crypto';
import {hashBoundNativeCandidate,verifyPublicSignedNativeRelease,windowsNativePowerShell,ensureWindowsPrivateNativeUpdaterStage,officialNativeVerifierBinary,assertTrustedGhVerifierExecutable,assertSafeGhAttestationVersion} from './signed-native-provenance.mjs';
import {verifyV012Publication,nativeV012ReleaseAssetSet,isV012InstalledVersion} from './release-admission-0.12.mjs';

const REPO='GOD13emad/ChatGPTRemoteCommander';
const TAG=/^v0\.12\.(?:0|[1-9][0-9]*)$/;
const COMMIT=/^[a-f0-9]{40}$/;
const SHA256=/^[a-f0-9]{64}$/;
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
function execNativePowerShell(args,{timeout=25000,maxBuffer=3*1024*1024}={}){
  const r=spawnSync(windowsNativePowerShell(),args,{encoding:'utf8',timeout,
    maxBuffer,windowsHide:true});
  if(r.error||r.signal||r.status!==0||typeof r.stdout!=='string')
    fail('RC012_AUTO_UPDATE_TRUSTED_SOURCE_UNAVAILABLE');
  return r.stdout;
}
function json(v){
  try{return JSON.parse(v);}catch{fail('RC012_AUTO_UPDATE_INVALID_JSON');}
}
export function compareReleaseVersions(a,b){
  const parse=v=>{
    const x=/^(\d+)\.(\d+)\.(\d+)(?:(?:~|-)(?:dev|rc)[.-]?(\d+))?$/.exec(v);
    if(!x)return null;
    return [Number(x[1]),Number(x[2]),Number(x[3]),x[4]?0:1,x[4]?Number(x[4]):0];
  };
  const aa=parse(a),bb=parse(b);
  if(!aa||!bb)fail('RC012_AUTO_UPDATE_VERSION_INVALID');
  for(let i=0;i<aa.length;i++)if(aa[i]!==bb[i])return aa[i]>bb[i]?1:-1;
  return 0;
}
export function approvedRelease({current,releases,trainFor}={}){
  if(typeof current!=='string'||!Array.isArray(releases)
    ||typeof trainFor!=='function')
    fail('RC012_AUTO_UPDATE_ARGUMENT_INVALID');
  if(!isV012InstalledVersion(current))return null;
  const sorted=releases.filter(r=>r&&!r.draft&&!r.prerelease&&TAG.test(r.tag_name||'')&&nativeV012ReleaseAssetSet(r))
    .sort((a,b)=>compareReleaseVersions(b.tag_name.slice(1),a.tag_name.slice(1)));
  for(const release of sorted){
    const tag=release.tag_name,version=tag.slice(1);
    if(compareReleaseVersions(version,current)<=0)continue;
    const majorMinor=version.split('.').slice(0,2).join('.');
    const train=trainFor(tag,majorMinor);
    if(!train||train.schema!=='rc-suite-release-train-v1'
      ||train.train!==majorMinor||train.releaseTag!==tag
      ||train.sourceVersion!==version||train.isStable!==true
      ||train.publishApproved!==true||train.autoupdateApproved!==true
      ||train.installedPromotionApproved!==true||train.channel!=='stable')
      continue;
    try{verifyV012Publication(version,tag,train);}catch{continue;}
    return {tag,version,release,train};
  }
  return null;
}
function installedNativeVersion(){
  if(process.platform==='linux'){
    const result=spawnSync('dpkg-query',
      ['-W','-f=${Version}','chatgpt-remote-commander'],{
        encoding:'utf8',timeout:15000,windowsHide:true});
    if(result.status===1&&typeof result.stderr==='string'
      &&/no packages found/i.test(result.stderr))return null;
    if(result.error||result.signal||result.status!==0
      ||typeof result.stdout!=='string')
      fail('RC012_AUTO_UPDATE_NATIVE_INVENTORY_UNAVAILABLE');
    return result.stdout.trim().replace('~dev.','-dev.');
  }
  if(process.platform==='win32'){
    const reg=String.raw`HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\e8b3b1a5-66f7-5b0b-b5ed-ddf867067934`;
    // A missing key is an expected *first-install* state. An absent-key
    // Get-ItemProperty call can set a nonzero exit code even with SilentlyContinue.
    const script="$ErrorActionPreference='Stop';"+
      "$p='"+reg+"';"+
      "if(Test-Path -LiteralPath $p){"+
      "$v=Get-ItemProperty -LiteralPath $p -ErrorAction Stop;"+
      "[Console]::Write($v.DisplayVersion)}";
    // The Windows Store may expose a non-launchable pwsh.exe app alias.
    // Use the built-in Windows PowerShell executable on every Windows host.
    const result=execNativePowerShell(
      ['-NoLogo','-NoProfile','-NonInteractive','-Command',script]);
    return result.trim()||null;
  }
  fail('RC012_AUTO_UPDATE_PLATFORM_UNSUPPORTED');
}
// Public, read-only release discovery must respect GitHub's shared anonymous
// API quota: a cooldown cannot be mistaken for an approved release. The small
// owner-local state contains only an expiry, never credentials or cached
// release approval material. Sigstore remains mandatory for staged candidates.
const MAX_API_BACKOFF_MS=24*60*60*1000;
const MIN_API_BACKOFF_MS=60*1000;
const quotaFail=()=>fail('RC012_AUTO_UPDATE_PUBLIC_API_BACKOFF_STATE_UNTRUSTED');
function defaultQuotaFile(){
  const home=os.userInfo().homedir;
  return process.platform==='win32'
    ?path.join(home,'AppData','Local','ChatGPTRemoteCommander','native-auto-update',
      'public-github-api-backoff.json')
    :path.join(home,'.local','state','chatgpt-remote-commander','native-auto-update',
      'public-github-api-backoff.json');
}
function quotaDirectory(dir,{create=false}={}){
  if(create)fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const st=fs.lstatSync(dir,{throwIfNoEntry:false});
  if(st&&(!st.isDirectory()||st.isSymbolicLink()
    ||(typeof process.getuid==='function'&&st.uid!==process.getuid())
    ||(process.platform!=='win32'&&(st.mode&0o022)!==0)))quotaFail();
  return Boolean(st);
}
function quotaFileStat(file){
  const st=fs.lstatSync(file,{throwIfNoEntry:false});
  if(st&&(!st.isFile()||st.isSymbolicLink()||st.nlink!==1
    ||st.size<20||st.size>256
    ||(typeof process.getuid==='function'
      &&(st.uid!==process.getuid()||(st.mode&0o077)!==0))))quotaFail();
  return st;
}
export function publicGitHubBackoffStore({file=defaultQuotaFile()}={}){
  if(typeof file!=='string'||!path.isAbsolute(file))quotaFail();
  const dir=path.dirname(file);
  return {
    read(now=Date.now()){
      if(!Number.isSafeInteger(now)||now<0)quotaFail();
      if(!quotaDirectory(dir))return null;
      const st=quotaFileStat(file);
      if(!st)return null;
      let data;
      try{
        const raw=fs.readFileSync(file);
        if(raw.length!==st.size)quotaFail();
        data=JSON.parse(raw.toString('utf8'));
      }catch{quotaFail();}
      if(data?.schema!==1||!Number.isSafeInteger(data.until)
        ||data.until<0||data.until>now+MAX_API_BACKOFF_MS)quotaFail();
      return data.until>now?data.until:null;
    },
    write(until,now=Date.now()){
      if(!Number.isSafeInteger(now)||!Number.isSafeInteger(until)
        ||until<now+MIN_API_BACKOFF_MS||until>now+MAX_API_BACKOFF_MS)quotaFail();
      quotaDirectory(dir,{create:true});
      quotaFileStat(file);
      const staged=file+'.next-'+process.pid+'-'+randomUUID();
      let complete=false;
      try{
        const fd=fs.openSync(staged,'wx',0o600);
        try{
          fs.writeFileSync(fd,JSON.stringify({schema:1,until}));
          fs.fsyncSync(fd);
        }finally{fs.closeSync(fd);}
        quotaFileStat(staged);
        fs.renameSync(staged,file);
        complete=true;
      }finally{if(!complete&&fs.existsSync(staged))fs.rmSync(staged);}
      return until;
    }
  };
}
// On 403/429 + remaining=0, respect x-ratelimit-reset (UTC seconds).
// On 429 or Retry-After, also enforce a minimum 60-second delay.
// Never retry immediately, or switch to a personal account token.
export function githubApiRateLimitMs(response,{now=Date.now()}={}){
  if(![403,429].includes(response?.status)||!Number.isSafeInteger(now))return null;
  const get=key=>{
    const v=response?.headers?.get?.(key);
    return typeof v==='string'?v.trim():null;
  };
  const remaining=get('x-ratelimit-remaining'),after=get('retry-after');
  const reset=get('x-ratelimit-reset');
  const seconds=after!==null&&/^\d{1,10}$/.test(after)?Number(after):null;
  const epoch=reset!==null&&/^\d{1,11}$/.test(reset)?Number(reset):null;
  if(remaining!=='0'&&seconds===null&&response.status!==429)return null;
  const toReset=remaining==='0'&&Number.isSafeInteger(epoch)?epoch*1000-now:0;
  const ms=Math.max(MIN_API_BACKOFF_MS,Number.isSafeInteger(seconds)?seconds*1000:0,
    Number.isSafeInteger(toReset)?toReset:0);
  return Math.min(MAX_API_BACKOFF_MS,ms);
}
function rateLimited(until){
  throw Object.assign(new Error('RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED'),{
    code:'RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED',
    retryAt:new Date(until).toISOString()
  });
}
export async function publicGitHubJson(endpoint,{
  fetcher=fetch,quota=publicGitHubBackoffStore(),now=Date.now
}={}){
  if(!/^(?:releases\?per_page=30|commits\/v[0-9]+\.[0-9]+\.[0-9]+|contents\/docs\/release-train-[0-9]+\.[0-9]+\.json\?ref=[a-f0-9]{40})$/.test(endpoint))
    fail('RC012_AUTO_UPDATE_PUBLIC_API_ROUTE_DENIED');
  const pending=quota.read(now());
  if(pending!==null)rateLimited(pending);
  let response;
  try{
    response=await fetcher('https://api.github.com/repos/'+REPO+'/'+endpoint,{
      headers:{Accept:'application/vnd.github+json',
        'User-Agent':'ChatGPTCommander-SignedStableUpdate/0.12'},
      signal:AbortSignal.timeout(15000),redirect:'error'
    });
  }catch{fail('RC012_AUTO_UPDATE_PUBLIC_API_UNAVAILABLE');}
  const expectedUrl='https://api.github.com/repos/'+REPO+'/'+endpoint;
  if(response?.redirected===true||(typeof response?.url==='string'&&response.url&&response.url!==expectedUrl))
    fail('RC012_AUTO_UPDATE_PUBLIC_API_REJECTED');
  if(response?.status===404)return null;
  if(response?.status!==200){
    const checkedAt=now(),ms=githubApiRateLimitMs(response,{now:checkedAt});
    if(ms!==null)rateLimited(quota.write(checkedAt+ms,checkedAt));
    fail('RC012_AUTO_UPDATE_PUBLIC_API_REJECTED');
  }
  const limit=3*1024*1024;
  let content;
  try{
    if(response.body){
      const parts=[];
      let bytes=0;
      for await(const data of response.body){
        const chunk=Buffer.from(data);
        bytes+=chunk.length;
        if(bytes>limit)fail('RC012_AUTO_UPDATE_PUBLIC_API_RESPONSE_INVALID');
        parts.push(chunk);
      }
      content=Buffer.concat(parts,bytes).toString('utf8');
    }else if(fetcher!==fetch&&typeof response.text==='function'){
      // Synthetic/injected response adapters may expose only text.
      content=await response.text();
    }else fail('RC012_AUTO_UPDATE_PUBLIC_API_RESPONSE_INVALID');
  }catch(error){
    if(error?.code==='RC012_AUTO_UPDATE_PUBLIC_API_RESPONSE_INVALID')throw error;
    fail('RC012_AUTO_UPDATE_PUBLIC_API_UNAVAILABLE');
  }
  if(typeof content!=='string'||content.length<2||Buffer.byteLength(content,'utf8')>limit)
    fail('RC012_AUTO_UPDATE_PUBLIC_API_RESPONSE_INVALID');
  return json(content);
}
async function signedSourceTrain(sourceHead,majorMinor,api){
  const res=await api('contents/docs/release-train-'+majorMinor+
    '.json?ref='+sourceHead);
  if(!res)return null;
  if(res.type!=='file'||res.encoding!=='base64'
    ||typeof res.content!=='string'||res.content.length>1024*1024)
    fail('RC012_AUTO_UPDATE_TRAIN_SOURCE_INVALID');
  const text=Buffer.from(res.content.replace(/\s/g,''),'base64').toString('utf8');
  if(text.length>100*1024)fail('RC012_AUTO_UPDATE_TRAIN_SOURCE_INVALID');
  return json(text);
}
export function expectedArtifact(release,platform,architecture='x64'){
  if(!['linux','win32'].includes(platform)||architecture!=='x64')return null;
  return nativeV012ReleaseAssetSet(release)?.[platform]??null;
}
// Reject aliases in existing ancestors, not only at the final install slot.
// An aliased parent can otherwise redirect writes outside the reviewed root.
export function assertUnaliasedDirectoryChain(directory,code='RC012_AUTO_UPDATE_STAGE_UNTRUSTED'){
 if(typeof directory!=='string'||!path.isAbsolute(directory)||directory.includes('\0'))
   fail(code);
 let cursor=path.parse(directory).root;
 const parts=directory.slice(cursor.length).split(process.platform==='win32'?/[\\/]/:/\//).filter(Boolean);
 if(parts.some(part=>part==='.'||part==='..'))
   fail(code);
 const uid=process.platform==='win32'?null:process.getuid();
 const check=item=>{
   if(!item.isDirectory()||item.isSymbolicLink())fail(code);
   // A private final directory is not sufficient if another OS account
   // can replace its parents. Root/current-owner sticky shared directories
   // are allowed, with each existing child independently checked.
   if(uid!==null&&((item.uid!==0&&item.uid!==uid)||
     ((item.mode&0o022)!==0&&(item.mode&0o1000)===0)))fail(code);
 };
 if(uid!==null)check(fs.lstatSync(cursor));
 for(const part of parts){
   cursor=path.join(cursor,part);
   const item=fs.lstatSync(cursor,{throwIfNoEntry:false});
   if(item)check(item);
 }
}
// Shared native-owner authority for the updater and scheduler. Do not
// silently create a second staging/source tree after an environment override.
export function nativeUpdaterOwnerHome(){
  const home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.isAbsolute(home)
    ||path.relative(home,os.homedir())!=='')
    fail('RC012_AUTO_UPDATE_OWNER_HOME_MISMATCH');
  return path.resolve(home);
}
export function nativeUpdaterWindowsLocal(){
  if(process.platform!=='win32')fail('RC012_AUTO_UPDATE_PLATFORM_UNSUPPORTED');
  const local=path.join(nativeUpdaterOwnerHome(),'AppData','Local');
  if(!process.env.LOCALAPPDATA||path.relative(local,process.env.LOCALAPPDATA)!=='')
    fail('RC012_AUTO_UPDATE_LOCALAPPDATA_MISMATCH');
  return local;
}
export function stageDirectory(){
  if(process.platform==='win32'){
    // Preserve native owner / forged LOCALAPPDATA rejection, but do not inherit
    // the broader AppData\Local DACL for unsigned download quarantine.
    nativeUpdaterWindowsLocal();
    return path.join(nativeUpdaterOwnerHome(),'.rc012-native-auto-update-staging');
  }
  return path.join(nativeUpdaterOwnerHome(),'.cache','chatgpt-remote-commander',
    'native-auto-update-staging');
}
export async function discoverApprovedUpdate({
  api=publicGitHubJson,readInstalled=installedNativeVersion
}={}){
  const current=readInstalled();
  if(current===null)return {current:null,selected:null,
    needsFirstInstall:true};
  if(!isV012InstalledVersion(current))return {current,selected:null,migrationRequired:true};
  const releases=await api('releases?per_page=30');
  if(!Array.isArray(releases)||releases.length>30)
    fail('RC012_AUTO_UPDATE_RELEASE_INDEX_INVALID');
  const sorted=releases.filter(r=>r&&!r.draft&&!r.prerelease&&TAG.test(r.tag_name||'')&&nativeV012ReleaseAssetSet(r))
    .sort((a,b)=>compareReleaseVersions(b.tag_name.slice(1),a.tag_name.slice(1)));
  for(const release of sorted){
    const tag=release.tag_name,version=tag.slice(1);
    if(compareReleaseVersions(version,current)<=0)continue;
    const target=await api('commits/'+tag);
    const sourceHead=target?.sha;
    if(typeof sourceHead!=='string'||!COMMIT.test(sourceHead))
      fail('RC012_AUTO_UPDATE_SOURCE_HEAD_UNAVAILABLE');
    // Read train from the resolved *immutable commit*, never a moving tag.
    const train=await signedSourceTrain(sourceHead,
      version.split('.').slice(0,2).join('.'),api);
    const selected=approvedRelease({current,releases:[release],
      trainFor:()=>train});
    if(selected)return {current,selected:{...selected,sourceHead}};
  }
  return {current,selected:null};
}
// Stream from the OS-validated GitHub CLI with fixed release identity.
// We still reject an unauthenticated download and independently verify
// byte count, SHA-256, filesystem custody and signed release provenance.
function officialReleaseByteStream(tag,name){
  const gh=officialNativeVerifierBinary();
  assertTrustedGhVerifierExecutable(gh);
  assertSafeGhAttestationVersion(gh);
  const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),180000);
  let child;
  try{
    child=spawn(gh,['release','download',tag,'--repo',REPO,
      '--pattern',name,'--output','-'],{stdio:['ignore','pipe','pipe'],
      windowsHide:true,signal:controller.signal});
  }catch{
    clearTimeout(timeout);
    fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_UNAVAILABLE');
  }
  child.stderr.resume(); // Diagnostics must never be treated as package bytes.
  const completed=new Promise(resolve=>{
    child.once('error',()=>resolve(false));
    child.once('close',(code,signal)=>resolve(code===0&&!signal));
  });
  return {body:child.stdout,
    finish:async()=>{
      const ok=await completed;
      clearTimeout(timeout);
      if(!ok)fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_UNAVAILABLE');
    },
    abort:()=>{
      clearTimeout(timeout);
      if(child.exitCode===null)controller.abort();
    }};
}
export async function downloadPublicReleaseAsset({
  tag,name,destination,expectedSha256,expectedBytes,fetcher
}={}){
  if(!TAG.test(tag??'')||typeof name!=='string'
    ||!/^Remote-Commander-Unified-[0-9.]+-(?:Linux-amd64\.deb|Windows-x64\.exe)$/.test(name)
    ||!SHA256.test(expectedSha256??'')
    ||!Number.isSafeInteger(expectedBytes)||expectedBytes<1024
    ||expectedBytes>1536*1024*1024
    ||typeof destination!=='string'||!path.isAbsolute(destination)
    ||path.basename(destination)!==name)
    fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_ARGS_INVALID');
  const url='https://github.com/'+REPO+'/releases/download/'+
    encodeURIComponent(tag)+'/'+encodeURIComponent(name);
  // Validate every hop BEFORE making a request, not just the final response.
  const approvedUrl=(value,base)=>{
    let target;
    try{target=new URL(value,base);}catch{fail('RC012_AUTO_UPDATE_ASSET_REDIRECT_DENIED');}
    if(target.protocol!=='https:'||target.username||target.password||target.port
      ||!['github.com','release-assets.githubusercontent.com',
        'objects.githubusercontent.com'].includes(target.hostname))
      fail('RC012_AUTO_UPDATE_ASSET_REDIRECT_DENIED');
    return target.href;
  };
  let response,native;
  if(fetcher===undefined){
    // Production: the official CLI performs TLS/release retrieval.
    response={status:200,body:null};
  }else{
    let current=approvedUrl(url);
    const signal=AbortSignal.timeout(180000);
    for(let hop=0;;hop++){
      try{response=await fetcher(current,{signal,redirect:'manual'});}
      catch{fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_UNAVAILABLE');}
      if(typeof response?.url==='string'&&response.url)approvedUrl(response.url);
      if(![301,302,303,307,308].includes(response?.status))break;
      const location=response.headers?.get?.('location');
      if(typeof response.body?.cancel==='function')await response.body.cancel();
      if(hop>=5||typeof location!=='string'||!location)
        fail('RC012_AUTO_UPDATE_ASSET_REDIRECT_DENIED');
      current=approvedUrl(location,current);
    }
    if(response?.status!==200||!response.body)
      fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_UNAVAILABLE');
  }
  // Exclusive candidate staging: never perform a pathname-based cleanup after
  // a separate lstat. On failure retain a zero-byte unapproved candidate for
  // owner reconciliation; subsequent staging fails closed rather than removing
  // an unrelated same-UID writer's file.
  const parent=path.dirname(destination);
  assertUnaliasedDirectoryChain(parent);
  const parentStat=fs.lstatSync(parent,{bigint:true});
  if(!parentStat.isDirectory()||parentStat.isSymbolicLink()
    ||(process.platform!=='win32'&&(parentStat.uid!==BigInt(process.getuid())
      ||(parentStat.mode&0o077n)!==0n)))
    fail('RC012_AUTO_UPDATE_STAGE_UNTRUSTED');
  let fd;
  try{fd=fs.openSync(destination,'wx',0o600);}
  catch(error){
    if(error?.code==='EEXIST')fail('RC012_AUTO_UPDATE_ASSET_DESTINATION_EXISTS');
    throw error;
  }
  const hash=createHash('sha256');
  let bytes=0,complete=false,created,opened;
  const currentStage=()=>{
    const node=fs.lstatSync(destination,{bigint:true,throwIfNoEntry:false});
    return created&&node?.isFile()&&!node.isSymbolicLink()
      &&node.dev===created.dev&&node.ino===created.ino?node:null;
  };
  try{
    created=fs.fstatSync(fd,{bigint:true});
    if(created.nlink!==1n)fail('RC012_AUTO_UPDATE_STAGE_CHANGED');
    if(fetcher===undefined){
      native=officialReleaseByteStream(tag,name);
      response.body=native.body;
    }
    for await(const data of response.body){
      const chunk=Buffer.from(data);
      bytes+=chunk.length;
      if(bytes>expectedBytes)
        fail('RC012_AUTO_UPDATE_ASSET_SIZE_MISMATCH');
      let written=0;
      while(written<chunk.length){
        const n=fs.writeSync(fd,chunk,written,chunk.length-written,null);
        if(!Number.isSafeInteger(n)||n<=0||n>chunk.length-written)
          fail('RC012_AUTO_UPDATE_ASSET_WRITE_INCOMPLETE');
        written+=n;
      }
      hash.update(chunk);
    }
    if(native)await native.finish();
    if(bytes!==expectedBytes||hash.digest('hex')!==expectedSha256)
      fail('RC012_AUTO_UPDATE_ASSET_HASH_MISMATCH');
    if(fs.fstatSync(fd).size!==expectedBytes)
      fail('RC012_AUTO_UPDATE_ASSET_SIZE_MISMATCH');
    fs.fsyncSync(fd);
    opened=fs.fstatSync(fd,{bigint:true});
    assertUnaliasedDirectoryChain(parent);
    const currentParent=fs.lstatSync(parent,{bigint:true});
    if(currentParent.dev!==parentStat.dev||currentParent.ino!==parentStat.ino
      ||currentParent.uid!==parentStat.uid||currentParent.mode!==parentStat.mode)
      fail('RC012_AUTO_UPDATE_STAGE_CHANGED');
    const stage=currentStage();
    if(!stage||stage.nlink!==1n||stage.size!==opened.size
      ||stage.mtimeNs!==opened.mtimeNs||stage.ctimeNs!==opened.ctimeNs)
      fail('RC012_AUTO_UPDATE_STAGE_CHANGED');
    complete=true;
  }finally{
    if(native)native.abort();
    if(fd!==undefined){
      if(!complete){
        // Truncate only the inode opened with O_EXCL, via its existing handle.
        // Never unlink/rename a mutable pathname, even in exception cleanup.
        try{
          const node=fs.fstatSync(fd,{bigint:true});
          if(created&&node.dev===created.dev&&node.ino===created.ino
            &&node.nlink===1n)fs.ftruncateSync(fd,0);
        }catch{}
      }
      try{fs.closeSync(fd);}catch{}
    }
  }
  return destination;
}

const MAX_UNAPPROVED_STAGE_RETRIES=8;
// A failed download leaves a zero-byte unapproved marker because unlinking a
// previously checked pathname is unsafe against concurrent same-owner writers.
// Retry in a fresh private directory; do not delete, overwrite or trust markers.
export function selectRetryCandidateDirectory({root,tag,commit,name,expectedBytes,expectedSha256,platform}={}){
  if(typeof root!=='string'||!path.isAbsolute(root)||!TAG.test(tag??'')
    ||!COMMIT.test(commit??'')||typeof name!=='string'
    ||path.basename(name)!==name||!Number.isSafeInteger(expectedBytes)
    ||expectedBytes<1024||!SHA256.test(expectedSha256??'')
    ||(platform!==undefined&&!['linux','win32'].includes(platform)))
    fail('RC012_AUTO_UPDATE_ASSET_DOWNLOAD_ARGS_INVALID');
  const label=tag+'-'+commit.slice(0,12);
  const primary=path.join(root,label);
  assertUnaliasedDirectoryChain(primary);
  fs.mkdirSync(primary,{recursive:true,mode:0o700});
  assertUnaliasedDirectoryChain(primary);
  // Interrupted writes can leave a nonzero partial file. Correct-sized bytes
  // are not sufficient either: an abandoned corrupt digest must be retriable.
  // Never unlink/overwrite these uncertain inodes. Size and SHA-256 are only
  // selection hints; stageApprovedUpdate separately repeats SHA + Sigstore.
  const status=file=>{
    const node=fs.lstatSync(file,{bigint:true,throwIfNoEntry:false});
    if(!node)return {exists:false,complete:false};
    if(!node.isFile()||node.isSymbolicLink()||node.nlink!==1n)
      fail('RC012_AUTO_UPDATE_ASSET_UNTRUSTED');
    if(node.size!==BigInt(expectedBytes))return {exists:true,complete:false};
    try{return {exists:true,
      complete:hashBoundNativeCandidate(file,node).sha256===expectedSha256};}
    catch{return {exists:true,complete:false};}
  };
  const proofReusable=dir=>{
    if(platform===undefined)return true;
    try{
      // A killed proof writer may leave an unapproved fixed-name partial file.
      // Recover in a new private attempt; never unlink or overwrite that inode.
      prepareCandidateAttestationProof({dir,commit,platform,
        digest:expectedSha256,bytes:expectedBytes});
      return true;
    }catch(error){
      if(error?.code==='RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED')return false;
      throw error;
    }
  };
  const current=status(path.join(primary,name));
  if(!current.exists||(current.complete&&proofReusable(primary)))return primary;
  const prefix=label+'-attempt-';
  const attempts=fs.readdirSync(root,{withFileTypes:true})
    .filter(entry=>entry.name.startsWith(prefix))
    .sort((a,b)=>a.name.localeCompare(b.name));
  if(attempts.length>MAX_UNAPPROVED_STAGE_RETRIES)
    fail('RC012_AUTO_UPDATE_STAGE_RECONCILIATION_REQUIRED');
  // A prior successful retry must be cryptographically reverified by the
  // caller, never trusted based on name/size alone.
  for(const entry of attempts){
    if(!entry.isDirectory()||entry.isSymbolicLink())
      fail('RC012_AUTO_UPDATE_STAGE_UNTRUSTED');
    const dir=path.join(root,entry.name);
    assertUnaliasedDirectoryChain(dir);
    const attempt=status(path.join(dir,name));
    if(!attempt.exists){
      // A killed process may leave mkdir without ever creating the asset.
      // Reuse only a genuinely empty private directory; O_EXCL serializes
      // concurrent download writers without exposing another actor's bytes.
      if(fs.readdirSync(dir).length===0)return dir;
      fail('RC012_AUTO_UPDATE_STAGE_UNTRUSTED');
    }
    if(attempt.complete&&proofReusable(dir))return dir;
  }
  if(attempts.length>=MAX_UNAPPROVED_STAGE_RETRIES)
    fail('RC012_AUTO_UPDATE_STAGE_RECONCILIATION_REQUIRED');
  const next=path.join(root,prefix+randomUUID());
  fs.mkdirSync(next,{mode:0o700});
  assertUnaliasedDirectoryChain(next);
  return next;
}


/**
 * A stable proof for identical bytes keeps periodic candidate staging bounded.
 * The file is created only with O_EXCL and never path-unlinked. Reuse requires
 * exact bounded content and file-handle identity checks; the verifier still
 * independently checks the candidate SHA-256 and pinned Sigstore signature.
 */
export function prepareCandidateAttestationProof({dir,commit,platform,digest,bytes}={}){
  if(typeof dir!=='string'||!path.isAbsolute(dir)
    ||!COMMIT.test(commit??'')||!SHA256.test(digest??'')
    ||!['win32','linux'].includes(platform)
    ||!Number.isSafeInteger(bytes)||bytes<1024)
    fail('RC012_AUTO_UPDATE_ATTESTATION_ARGS_INVALID');
  assertUnaliasedDirectoryChain(dir);
  const payload=Buffer.from(JSON.stringify({sourceHead:commit,platform,
    candidate:{sha256:digest,bytes}}),'utf8');
  const name='.candidate-attestation-'+
    createHash('sha256').update(payload).digest('hex')+'.json';
  const proof=path.join(dir,name);
  let newFd;
  try{
    newFd=fs.openSync(proof,'wx',0o600);
  }catch(error){
    if(error?.code!=='EEXIST')throw error;
  }
  if(newFd!==undefined){
    try{fs.writeFileSync(newFd,payload);fs.fsyncSync(newFd);}
    finally{fs.closeSync(newFd);}
  }
  let fd;
  const valid=st=>st?.isFile()&&!st.isSymbolicLink()
    &&st.nlink===1n&&st.size===BigInt(payload.length)
    &&(process.platform==='win32'||(
      st.uid===BigInt(process.getuid())&&(st.mode&0o077n)===0n));
  const same=(a,b)=>a&&b&&a.dev===b.dev&&a.ino===b.ino
    &&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs
    &&a.nlink===b.nlink;
  try{
    // Open once, then inspect the opened inode before any proof bytes are read.
    // A prior path lstat followed by open would introduce a TOCTOU window.
    const flags=fs.constants.O_RDONLY|(process.platform==='win32'
      ?0:((fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0)));
    fd=fs.openSync(proof,flags);
    const before=fs.fstatSync(fd,{bigint:true});
    if(!valid(before)||!same(before,fs.lstatSync(proof,{bigint:true})))
      fail('RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED');
    const read=Buffer.alloc(payload.length);
    let offset=0;
    while(offset<read.length){
      const size=fs.readSync(fd,read,offset,read.length-offset,null);
      if(size<=0)fail('RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED');
      offset+=size;
    }
    if(!read.equals(payload)
      ||!same(before,fs.fstatSync(fd,{bigint:true}))
      ||!same(before,fs.lstatSync(proof,{bigint:true})))
      fail('RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED');
    assertUnaliasedDirectoryChain(dir);
    return proof;
  }catch(error){
    if(error?.code==='RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED')throw error;
    fail('RC012_AUTO_UPDATE_ATTESTATION_UNTRUSTED');
  }finally{if(fd!==undefined)fs.closeSync(fd);}
}

export async function stageApprovedUpdate({run=spawnSync,api=publicGitHubJson}={}){
  const {current,selected,migrationRequired}=await discoverApprovedUpdate({api});
  if(!selected)return {status:current===null
    ?'NATIVE_FIRST_INSTALL_REQUIRED':migrationRequired?'NATIVE_012_MIGRATION_REQUIRED':'NO_APPROVED_NEW_RELEASE',
    current,installed:false};
  const platform=process.platform;
  const asset=expectedArtifact(selected.release,platform,os.arch());
  if(!asset||!/^sha256:[a-f0-9]{64}$/.test(asset.digest||''))
    fail('RC012_AUTO_UPDATE_SIGNED_ASSET_MISSING');
  const commit=selected.sourceHead;
  if(typeof commit!=='string'||!COMMIT.test(commit))
    fail('RC012_AUTO_UPDATE_SOURCE_HEAD_UNAVAILABLE');
  const root=stageDirectory();
  assertUnaliasedDirectoryChain(root);
  if(process.platform==='win32'){
    const created=ensureWindowsPrivateNativeUpdaterStage();
    if(path.win32.normalize(created).toLowerCase()!==
       path.win32.normalize(root).toLowerCase())
      fail('RC012_AUTO_UPDATE_STAGE_UNTRUSTED');
  }else fs.mkdirSync(root,{recursive:true,mode:0o700});
  assertUnaliasedDirectoryChain(root);
  const dir=selectRetryCandidateDirectory({root,tag:selected.tag,
    commit,name:asset.name,expectedBytes:asset.size,
    expectedSha256:asset.digest.slice(7),platform});
  const dst=path.join(dir,asset.name);
  if(!fs.existsSync(dst))
    await downloadPublicReleaseAsset({tag:selected.tag,name:asset.name,
      destination:dst,expectedSha256:asset.digest.slice(7),
      expectedBytes:asset.size});
  const st=fs.lstatSync(dst,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n||st.size!==BigInt(asset.size))
    fail('RC012_AUTO_UPDATE_ASSET_UNTRUSTED');
  // Verify the entire candidate contents. A digest supplied with the same
  // release is NOT sufficient: verify Sigstore against the fixed signer too.
  let digest;
  try{({sha256:digest}=hashBoundNativeCandidate(dst,st));}
  catch{fail('RC012_AUTO_UPDATE_ASSET_UNTRUSTED');}
  if(digest!==asset.digest.slice(7))fail('RC012_AUTO_UPDATE_ASSET_HASH_MISMATCH');
  // This is a candidate-only provenance receipt, not an authorized
  // upgrade manifest or rollback approval.
  // Stable content-addressed proof is revalidated and bounded to one per
  // candidate identity; never unlink or overwrite any mutable pathname.
  const proof=prepareCandidateAttestationProof({dir,commit,platform,
    digest,bytes:Number(st.size)});
  const checked=await verifyPublicSignedNativeRelease({
    manifestPath:proof,candidatePath:dst,
    expectedCommit:commit,
    platform:platform==='win32'?'windows':platform
  },{run});
  if(checked.signedCandidateVerified!==true
    ||checked.candidateSha256!==digest)
    fail('RC012_AUTO_UPDATE_SIGNED_ASSET_REJECTED');
  return {status:'SIGNED_UPDATE_STAGED_AWAITING_OWNER',
    from:current,to:selected.version,sourceHead:commit,
    tag:selected.tag,candidatePath:dst,sha256:digest,installed:false,
    ownerConsentNeeded:true,rollbackAcceptanceNeeded:true};
}
async function main(args){
  if(args.length!==1||!['--check','--stage'].includes(args[0]))
    fail('RC012_AUTO_UPDATE_USAGE');
  const result=args[0]==='--stage'?await stageApprovedUpdate():
    await (async()=>{const v=await discoverApprovedUpdate();return {
      status:v.needsFirstInstall?'NATIVE_FIRST_INSTALL_REQUIRED'
        :v.migrationRequired?'NATIVE_012_MIGRATION_REQUIRED':v.selected?'APPROVED_UPDATE_DISCOVERED':'NO_APPROVED_NEW_RELEASE',
      current:v.current,next:v.selected?.version??null,installed:false
    };})();
  console.log(JSON.stringify(result));
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main(process.argv.slice(2)).catch(e=>{
    console.error(JSON.stringify({status:'RC012_AUTO_UPDATE_BLOCKED',code:e.code||'RC012_AUTO_UPDATE_FAILED',...(e.retryAt?{retryAt:e.retryAt}:{})}));
    process.exitCode=2;
  });
}
