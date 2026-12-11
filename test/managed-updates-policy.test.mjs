import test from 'node:test';
import assert from 'node:assert/strict';
import {compareReleaseVersions,approvedRelease,expectedArtifact,discoverApprovedUpdate,publicGitHubJson,publicGitHubBackoffStore,
 githubApiRateLimitMs,downloadPublicReleaseAsset,assertUnaliasedDirectoryChain,stageDirectory,selectRetryCandidateDirectory}
 from '../tools/universal-install/managed-updates.mjs';
import fs from 'node:fs';
const base=JSON.parse(fs.readFileSync(new URL('../docs/release-train-0.12.json',import.meta.url)));
const valid=(tag,extra={})=>({
 ...base,status:'RELEASE_APPROVED',
 components:base.components.map(x=>({...x,verified:true})),
 acceptance:Object.fromEntries(Object.keys(base.acceptance).map(k=>[k,true])),
 fleetCoverage:{...base.fleetCoverage,acceptedHostIds:[...base.fleetCoverage.expectedHostIds],mappingVerified:true,bootLoginAndRollbackVerified:true},
 distribution:{...base.distribution,noPublicStableAccepted:false},
 schema:'rc-suite-release-train-v1',train:'0.12',sourceVersion:tag.slice(1),
 releaseTag:tag,isStable:true,publishApproved:true,
 autoupdateApproved:true,installedPromotionApproved:true,
 channel:'stable',...extra
});
const r=tag=>({tag_name:tag,draft:false,prerelease:false,assets:['Windows-x64.exe','Linux-amd64.deb'].map((suffix,i)=>({name:'Remote-Commander-Unified-'+tag.slice(1)+'-'+suffix,state:'uploaded',size:1500,digest:'sha256:'+String(i+1).repeat(64)}))});
test('Windows native updater staging is protected before release bytes and survives only by owner policy',
 {skip:process.platform!=='win32'},async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {randomUUID}=await import('node:crypto');
 const {spawnSync}=await import('node:child_process');
 const {ensureWindowsPrivateNativeUpdaterStage,windowsNativePowerShell}=
  await import('../tools/universal-install/signed-native-provenance.mjs');
 // R157 deliberately runs an actual STANDARD Windows identity while
 // redirecting USERPROFILE/HOME to a disposable sandbox. This is a forged
 // home from the native updater's perspective and MUST fail closed, not
 // attempt private staging outside the qualified owner home. Normal real
 // profiles continue through the full native DACL root + child proof below.
 const nativeHome=os.userInfo().homedir,environmentHome=os.homedir();
 if(path.win32.normalize(nativeHome).toLowerCase()!==
    path.win32.normalize(environmentHome).toLowerCase()){
  assert.throws(()=>stageDirectory(),
   {code:'RC012_AUTO_UPDATE_OWNER_HOME_MISMATCH'});
  return;
 }
 const root=stageDirectory(),existed=fs.existsSync(root);
 const expected=path.join(nativeHome,'.rc012-native-auto-update-staging');
 assert.equal(root.toLowerCase(),expected.toLowerCase());
 const checked=ensureWindowsPrivateNativeUpdaterStage();
 assert.equal(checked.toLowerCase(),root.toLowerCase());
 const child=path.join(root,'qa-root-probe-'+randomUUID());
 try{
  fs.mkdirSync(child,{mode:0o700});
  const script=String.raw`
$ErrorActionPreference='Stop'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$allow=@($user,'S-1-5-18','S-1-5-32-544')
foreach($target in @($env:RC012_QA_STAGE_ROOT,$env:RC012_QA_STAGE_CHILD)){
 $item=Get-Item -LiteralPath $target -Force
 $isRoot=$target -eq $env:RC012_QA_STAGE_ROOT
 if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw $(if($isRoot){'STAGING_ROOT_UNSAFE'}else{'STAGING_CHILD_UNSAFE'})
 }
 $acl=([IO.DirectoryInfo]::new($target)).GetAccessControl(
  [Security.AccessControl.AccessControlSections]'Owner,Access')
 # The protected root must be owned by the user with protected DACL.
 # On elevated hosted Windows, a fresh child may have the local
 # Administrators SID as default owner, but must inherit only safe ACEs.
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($isRoot -and -not $acl.AreAccessRulesProtected){throw 'STAGING_ROOT_DACL_UNPROVEN'}
 if($isRoot -and $owner -ne $user){throw 'STAGING_ROOT_OWNER_UNPROVEN'}
 if(-not $isRoot -and $owner -notin $allow){throw 'STAGING_CHILD_OWNER_UNPROVEN'}
 foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($rule.AccessControlType -ne 'Allow' -or
   $rule.IdentityReference.Value -notin $allow){
   throw $(if($isRoot){'STAGING_ROOT_ACE_UNTRUSTED'}else{'STAGING_CHILD_ACE_UNTRUSTED'})
  }
 }
}
[Console]::Write('PRIVATE_STAGE_NATIVE_PASS')
`;
  const r=spawnSync(windowsNativePowerShell(),
   ['-NoLogo','-NoProfile','-NonInteractive','-Command',script],
   {encoding:'utf8',timeout:45000,maxBuffer:2048,windowsHide:true,
    env:{...process.env,RC012_QA_STAGE_ROOT:root,RC012_QA_STAGE_CHILD:child}});
  assert.equal(r.status,0,/STAGING_(?:ROOT|CHILD)_[A-Z_]+/.exec(r.stderr||'')?.[0]||'STAGING_NATIVE_PROOF_FAILED');
  assert.equal(r.stdout,'PRIVATE_STAGE_NATIVE_PASS');
 }finally{
  fs.rmSync(child,{recursive:true,force:true});
  if(!existed&&fs.existsSync(root)&&fs.readdirSync(root).length===0)
   fs.rmdirSync(root);
 }
});
test('updater stage enrollment invokes owner-native DACL validation before downloaded bytes',()=>{
 const source=fs.readFileSync(new URL('../tools/universal-install/managed-updates.mjs',import.meta.url),'utf8');
 assert.match(source,/const root=stageDirectory\(\);[\s\S]*ensureWindowsPrivateNativeUpdaterStage\(\)/);
 assert.match(source,/return path\.join\(nativeUpdaterOwnerHome\(\),'\.rc012-native-auto-update-staging'\)/);
 assert.match(source,/nativeUpdaterWindowsLocal\(\)/);
 assert.match(source,/if\(process\.platform==='win32'\)/);
});
test('signed update staging validates ancestor aliases and dot components before mutation',async()=>{
 const os=await import('node:os');
 const path=await import('node:path');
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-stage-alias-'));
 try{
  const actual=path.join(base,'real');
  fs.mkdirSync(actual,{mode:0o700});
  const alias=path.join(base,'alias');
  fs.symlinkSync(actual,alias,process.platform==='win32'?'junction':'dir');
  assert.doesNotThrow(()=>assertUnaliasedDirectoryChain(actual));
  for(const invalid of [alias,path.join(alias,'candidate'),alias+'/../candidate']){
   assert.throws(()=>assertUnaliasedDirectoryChain(invalid),/STAGE_UNTRUSTED/);
  }
  assert.equal(fs.existsSync(path.join(base,'candidate')),false);
 }finally{fs.rmSync(base,{recursive:true,force:true});}
});
test('managed updater refuses replaceable POSIX staging ancestry before writes',async t=>{
 if(process.platform==='win32')return t.skip('POSIX owner and mode check');
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-stage-owner-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const parent=path.join(root,'ancestor'),dir=path.join(parent,'private');
 fs.mkdirSync(parent,{mode:0o700});
 fs.mkdirSync(dir,{mode:0o700});
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(dir,name),bytes=Buffer.alloc(1500,42);
 const digest=createHash('sha256').update(bytes).digest('hex');
 let consumed=0;
 const download=()=>downloadPublicReleaseAsset({tag:'v0.12.1',name,
   destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
   fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
     body:(async function*(){consumed++;yield bytes;})()})
 });
 for(const mode of [0o770,0o777]){
   fs.chmodSync(parent,mode);
   try{
     await assert.rejects(download(),/STAGE_UNTRUSTED/);
     assert.equal(consumed,0);
     assert.deepEqual(fs.readdirSync(dir),[]);
     assert.throws(()=>assertUnaliasedDirectoryChain(path.join(dir,'missing')),
       /STAGE_UNTRUSTED/);
   }finally{fs.chmodSync(parent,0o700);}
 }
 // Root-owned /tmp and owner-controlled sticky ancestors remain supported.
 fs.chmodSync(parent,0o1777);
 await download();
 assert.deepEqual(fs.readFileSync(dest),bytes);
 assert.equal(consumed,1);
});

test('stable semver strictly advances and never downgrades native dev.9',()=>{
 assert.equal(compareReleaseVersions('0.12.0','0.12.0-dev.9'),1);
 assert.equal(compareReleaseVersions('0.12.0-dev.10','0.12.0-dev.9'),1);
 assert.equal(compareReleaseVersions('0.12.0-dev.8','0.12.0-dev.9'),-1);
 assert.equal(compareReleaseVersions('0.13.0','0.12.0'),1);
 assert.equal(compareReleaseVersions('0.12.0','0.12.0'),0);
 assert.throws(()=>compareReleaseVersions('latest','0.12.0'),/VERSION_INVALID/);
});
test('unsigned/prerelease/draft and unapproved train never trigger an auto update',()=>{
 const releases=[r('v0.12.1'),{...r('v0.13.0'),draft:true},
   {...r('v0.14.0'),prerelease:true}];
 for(const unset of ['autoupdateApproved','publishApproved',
   'installedPromotionApproved','isStable']){
   const train=valid('v0.12.1',{[unset]:false});
   assert.equal(approvedRelease({current:'0.12.0-dev.9',releases,
     trainFor:()=>train}),null);
 }
 assert.equal(approvedRelease({current:'0.12.0-dev.9',releases,
   trainFor:()=>valid('v0.12.1',{releaseTag:'v0.12.2'})}),null);
 assert.equal(approvedRelease({current:'0.12.1',releases,
   trainFor:()=>valid('v0.12.1')}),null);
});
test('historical 0.12.0 release cannot be approved under the owner first-Stable policy',()=>{
 const old=r('v0.12.0');
 assert.equal(approvedRelease({current:'0.12.0-dev.98',releases:[old],
   trainFor:()=>valid('v0.12.0')}),null);
});
test('only a consistent independently approved stable release may advance',()=>{
 let queried=0;
 const selected=approvedRelease({current:'0.12.0-dev.9',
   releases:[r('v0.10.20'),r('v0.12.1')],
   trainFor:(tag,minor)=>{
     queried++;
     assert.equal(tag,'v0.12.1');
     assert.equal(minor,'0.12');
     return valid(tag);
   }});
 assert.equal(selected.tag,'v0.12.1');
 assert.equal(queried,1);
});

test('auto-stage enforces exact signed asset version and OS architecture',()=>{
  const released={tag_name:'v0.12.1',assets:[
    {name:'Remote-Commander-Unified-0.12.1-dev.10-Linux-amd64.deb',
      state:'uploaded',size:1000000,digest:'sha256:'+'a'.repeat(64)},
    {name:'Remote-Commander-Unified-0.12.1-Linux-amd64.deb',
      state:'uploaded',size:1000000,digest:'sha256:'+'b'.repeat(64)},
    {name:'Remote-Commander-Unified-0.11.0-Windows-x64.exe',
      state:'uploaded',size:1000000,digest:'sha256:'+'c'.repeat(64)}
  ]};
  assert.equal(expectedArtifact(released,'linux'),null,
    'incomplete or mixed release inventory must not stage on either platform');
  assert.equal(expectedArtifact(released,'win32'),null);
  const complete=r('v0.12.1');
  assert.equal(expectedArtifact(complete,'linux')?.name,
    'Remote-Commander-Unified-0.12.1-Linux-amd64.deb');
  assert.equal(expectedArtifact(complete,'win32')?.name,
    'Remote-Commander-Unified-0.12.1-Windows-x64.exe');
  assert.equal(expectedArtifact(released,'linux','arm64'),null,
    'Unsupported CPU must fail closed');
  assert.equal(expectedArtifact({...released,assets:released.assets.slice(0,1)},'linux'),null,
    'A dev build must not count as a stable asset');
  assert.equal(expectedArtifact({...released,assets:[
    {...released.assets[1],state:'new'}
  ]},'linux'),null);
  assert.equal(expectedArtifact({...released,assets:[
    released.assets[1],released.assets[1]
  ]},'linux'),null,'duplicate assets must fail closed');
});

test('public GitHub discovery uses immutable source digest with no gh account',async()=>{
 const head='f'.repeat(40),calls=[];
 const result=await discoverApprovedUpdate({
   readInstalled:()=> '0.12.0-dev.9',
   api:async endpoint=>{
     calls.push(endpoint);
     if(endpoint==='releases?per_page=30')return [r('v0.12.1')];
     if(endpoint==='commits/v0.12.1')return {sha:head};
     if(endpoint==='contents/docs/release-train-0.12.json?ref='+head)
       return {type:'file',encoding:'base64',
         content:Buffer.from(JSON.stringify(valid('v0.12.1'))).toString('base64')};
     throw Error('Unexpected lookup '+endpoint);
   }
 });
 assert.equal(result.selected.sourceHead,head);
 assert.deepEqual(calls,['releases?per_page=30','commits/v0.12.1',
   'contents/docs/release-train-0.12.json?ref='+head]);
 assert.equal(result.selected.tag,'v0.12.1');
});
test('public updater never queries train from mutable tag or unsupported API',async()=>{
 const head='e'.repeat(40),seen=[];
 const discovered=await discoverApprovedUpdate({
   readInstalled:()=> '0.12.0-dev.9',
   api:async endpoint=>{
     seen.push(endpoint);
     if(endpoint==='releases?per_page=30')return [r('v0.12.1')];
     if(endpoint==='commits/v0.12.1')return {sha:head};
     if(endpoint==='contents/docs/release-train-0.12.json?ref='+head)return null;
     throw Error('Unexpected');
   }
 });
 assert.equal(discovered.selected,null);
 assert.equal(seen.length,3);
 await assert.rejects(()=>publicGitHubJson('https://attacker.invalid/path'),
   /PUBLIC_API_ROUTE_DENIED/);
 await assert.rejects(()=>publicGitHubJson('releases?per_page=30',{
   fetcher:async()=>({status:401})}),/PUBLIC_API_REJECTED/);
});

test('a host without native installation needs an explicit first-install manifest',async()=>{
 const selected=await discoverApprovedUpdate({
   readInstalled:()=>null,
   api:async()=>{throw Error('Should not make promotion request for absent native');}
 });
 assert.deepEqual(selected,{current:null,selected:null,needsFirstInstall:true});
});

test('stable downloader pins host and keeps failed exclusive destination unapproved',async()=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-new-stage-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1536,42);
 const digest=createHash('sha256').update(bytes).digest('hex');
 const fetcher=async url=>{
   assert.equal(url,'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/download/v0.12.1/'+name);
   return {status:200,url:'https://release-assets.githubusercontent.com/fixture',
     body:(async function*(){yield bytes;})()};
 };
 try{
   await downloadPublicReleaseAsset({tag:'v0.12.1',name,destination:dest,
     expectedSha256:digest,expectedBytes:bytes.length,fetcher});
   assert.deepEqual(fs.readFileSync(dest),bytes);
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,fetcher}),
     /ASSET_DESTINATION_EXISTS/);
   assert.deepEqual(fs.readFileSync(dest),bytes);
   const bad=path.join(root,'bad');fs.mkdirSync(bad,{mode:0o700});
   const badDest=path.join(bad,name);
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,destination:badDest,
     expectedSha256:'0'.repeat(64),expectedBytes:bytes.length,fetcher}),/HASH_MISMATCH/);
   assert.equal(fs.statSync(badDest).size,0,'failed digest retains a zero-length unapproved marker');
   assert.deepEqual(fs.readdirSync(bad),[name]);
   const large=path.join(root,'large');fs.mkdirSync(large,{mode:0o700});
   const largeDest=path.join(large,name);
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,destination:largeDest,
     expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield Buffer.alloc(bytes.length+1);})()})}),/SIZE_MISMATCH/);
   assert.equal(fs.statSync(largeDest).size,0);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('0.12 updater does not discover or select a future train or a noncanonical tag',async()=>{
 const releases=[r('v0.13.0'),r('v1.0.0'),r('v0.12.01'),r('v0.12.1')];
 const selected=approvedRelease({current:'0.12.0',releases,trainFor:(tag)=>{
   assert.equal(tag,'v0.12.1');
   return valid(tag);
 }});
 assert.equal(selected.tag,'v0.12.1');
 const result=await discoverApprovedUpdate({readInstalled:()=> '0.12.0',api:async route=>{
   assert.equal(route,'releases?per_page=30');
   return releases.slice(0,3);
 }});
 assert.equal(result.selected,null);
});


test('exclusive staging tolerates short writes and retains zero-length failed marker',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-short-stage-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1537,42);
 const digest=createHash('sha256').update(bytes).digest('hex');
 const original=fs.writeSync;
 let calls=0,zero=false,targetFd;
 const open=fs.openSync;
 const mockOpen=t.mock.method(fs,'openSync',function(file,...args){
   const fd=open.call(fs,file,...args);
   if(file===dest)targetFd=fd;
   return fd;
 });
 const mockWrite=t.mock.method(fs,'writeSync',function(fd,buffer,...args){
   if(fd!==targetFd||!Buffer.isBuffer(buffer))return original.call(fs,fd,buffer,...args);
   calls++;
   if(zero)return 0;
   const offset=typeof args[0]==='number'?args[0]:0;
   const length=typeof args[1]==='number'?args[1]:buffer.length-offset;
   return original.call(fs,fd,buffer,offset,Math.min(length,37),null);
 });
 const download=()=>downloadPublicReleaseAsset({tag:'v0.12.1',name,
   destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
   fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
     body:(async function*(){yield bytes.subarray(0,800);yield bytes.subarray(800)})()})});
 try{
   await download();
   assert.deepEqual(fs.readFileSync(dest),bytes);
   assert.ok(calls>2);
   fs.unlinkSync(dest); // fixture owner cleanup, not downloader behavior
   zero=true;
   await assert.rejects(download(),/ASSET_WRITE_INCOMPLETE/);
   assert.equal(fs.statSync(dest).size,0);
 }finally{
   mockWrite.mock.restore();mockOpen.mock.restore();
   fs.rmSync(root,{recursive:true,force:true});
 }
});


test('anonymous primary 403 uses reset header and persists fail-closed backoff across process attempts',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-quota-'));
 const api='releases?per_page=30';
 const now=2000000000000,until=now+120000;
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 let fetches=0;
 try{
   const denied=async()=>{fetches++;return {status:403,headers:new Headers({
     'x-ratelimit-remaining':'0','x-ratelimit-reset':String(until/1000)
   })};};
   await assert.rejects(publicGitHubJson(api,{fetcher:denied,quota,now:()=>now}),
     error=>error.code==='RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED'
       &&error.retryAt===new Date(until).toISOString());
   assert.equal(fetches,1);
   assert.equal(quota.read(now+1000),until);
   await assert.rejects(publicGitHubJson(api,{fetcher:denied,
     quota:publicGitHubBackoffStore({file:path.join(root,'quota.json')}),
     now:()=>now+1000}),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(fetches,1,'backoff cannot trigger a second network request');
   assert.deepEqual(await publicGitHubJson(api,{quota,now:()=>until+1,
     fetcher:async()=>{fetches++;return {status:200,text:async()=>JSON.stringify([])};}}),[]);
   assert.equal(fetches,2,'resume after explicit reset');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('anonymous secondary limit enforces bounded Retry-After and 403 without quota headers stays denied',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-quota-'));
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 const now=2000000000000;
 try{
   assert.equal(githubApiRateLimitMs({status:429,headers:new Headers({'retry-after':'120'})},{now}),120000);
   assert.equal(githubApiRateLimitMs({status:429,headers:new Headers()},{now}),60000);
   assert.equal(githubApiRateLimitMs({status:403,headers:new Headers()},{now}),null);
   assert.equal(githubApiRateLimitMs({status:401,headers:new Headers({'retry-after':'30'})},{now}),null);
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now,fetcher:async()=>({status:429,headers:new Headers({'retry-after':'180'})})
   }),/PUBLIC_API_RATE_LIMITED/);
   assert.equal(quota.read(now+500),now+180000);
   let called=false;
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now+1000,fetcher:async()=>{called=true;throw Error('unexpected');}
   }),/PUBLIC_API_RATE_LIMITED/);
   assert.equal(called,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('quota store rejects symlink aliases before any release discovery',async t=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-unsafe-'));
 const original=path.join(root,'real.json'),link=path.join(root,'quota.json');
 try{
   fs.writeFileSync(original,'{"schema":1,"until":2000000400000}');
   try{fs.symlinkSync(original,link);}
   catch(error){
     // The Windows Server symlink privilege can be disabled. Never silently
     // interpret a fixture-creation failure as a product security failure or
     // claim that the symlink check passed on an untested OS policy.
     if(process.platform==='win32'&&error?.code==='EPERM'){
       t.skip('Windows policy denies creating a file symlink fixture');
       return;
     }
     throw error;
   }
   const quota=publicGitHubBackoffStore({file:link}),now=2000000000000;
   let queried=false;
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now,fetcher:async()=>{queried=true;return {status:200,text:async()=>JSON.stringify([])};}
   }),/PUBLIC_API_BACKOFF_STATE_UNTRUSTED/);
   assert.equal(queried,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('quota store rejects hardlinked aliases independently of symlink privilege',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-hardlink-'));
 const original=path.join(root,'real.json'),link=path.join(root,'quota.json');
 try{
   fs.writeFileSync(original,'{"schema":1,"until":2000000400000}');
   fs.linkSync(original,link);
   const quota=publicGitHubBackoffStore({file:link}),now=2000000000000;
   let queried=false;
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now,fetcher:async()=>{queried=true;return {status:200,text:async()=>JSON.stringify([])};}
   }),/PUBLIC_API_BACKOFF_STATE_UNTRUSTED/);
   assert.equal(queried,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('quota exhaustion never becomes NO_APPROVED_NEW_RELEASE or a signed promotion',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-rate-train-'));
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 const now=2000000000000;
 let calls=0;
 try{
   await assert.rejects(discoverApprovedUpdate({
     readInstalled:()=> '0.12.0-dev.50',
     api:async endpoint=>publicGitHubJson(endpoint,{
       quota,now:()=>now,
       fetcher:async()=>{calls++;return {status:403,headers:new Headers({
         'x-ratelimit-remaining':'0','x-ratelimit-reset':String((now+3600000)/1000)
       })};}
     })
   }),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(calls,1,'the updater cannot stage a candidate under API quota exhaustion');
   await assert.rejects(discoverApprovedUpdate({
     readInstalled:()=> '0.12.0-dev.50',
     api:async endpoint=>publicGitHubJson(endpoint,{
       quota,now:()=>now+1000,fetcher:async()=>{calls++;throw Error('blocked');}
     })
   }),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(calls,1,'persistent quota stops all further discovery calls');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('exclusive open refuses existing candidate without modifying a foreign inode',async()=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-wx-no-clobber-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1536,23);
 const intruder=Buffer.from('already-published');
 fs.writeFileSync(dest,intruder,{flag:'wx',mode:0o600});
 const digest=createHash('sha256').update(bytes).digest('hex');
 try{
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})}),/ASSET_DESTINATION_EXISTS/);
   assert.deepEqual(fs.readFileSync(dest),intruder);
   assert.deepEqual(fs.readdirSync(root),[name]);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('failed post-write proof retains only an inert candidate and never deletes its path',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-fail-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1536,23);
 const digest=createHash('sha256').update(bytes).digest('hex');
 const stat=fs.lstatSync;let interrupted=false;
 const mock=t.mock.method(fs,'lstatSync',function(file,...args){
   if(file===dest&&!interrupted){
     interrupted=true;throw Error('SYNTHETIC_PROOF_FAILURE');
   }
   return stat.call(fs,file,...args);
 });
 try{
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})}),/SYNTHETIC_PROOF_FAILURE/);
   assert.equal(interrupted,true);
   assert.equal(fs.statSync(dest).size,0);
 }finally{mock.mock.restore();fs.rmSync(root,{recursive:true,force:true});}
});


test('same-owner destination substitution is detected and retained, never deleted',async()=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-swap-dest-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),kept=path.join(root,'prior-file');
 const bytes=Buffer.alloc(1536,31),replacement=Buffer.from('foreign-must-survive');
 const digest=createHash('sha256').update(bytes).digest('hex');
 let swapped=false;
 try{
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){
         yield bytes;
         fs.renameSync(dest,kept);
         fs.writeFileSync(dest,replacement,{flag:'wx',mode:0o600});
         swapped=true;
       })()})}),/STAGE_CHANGED/);
   assert.equal(swapped,true);
   assert.deepEqual(fs.readFileSync(dest),replacement);
   assert.equal(fs.statSync(kept).size,0);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('adversarial cleanup interception observes no pathname unlink',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-unlink-free-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1536,45);
 const digest=createHash('sha256').update(bytes).digest('hex');
 let calls=0;
 const original=fs.unlinkSync;
 const spy=t.mock.method(fs,'unlinkSync',function(file,...args){
   calls++;
   return original.call(fs,file,...args);
 });
 try{
   await downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})});
   assert.equal(calls,0,'downloader must never unlink a mutable path');
   assert.deepEqual(fs.readFileSync(dest),bytes);
 }finally{spy.mock.restore();fs.rmSync(root,{recursive:true,force:true});}
});


test('stable updater refuses a group-readable download staging directory before writes',async t=>{
 if(process.platform==='win32')return t.skip('POSIX mode check');
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-unsafe-asset-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 fs.chmodSync(root,0o750);
 try{
  await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
    destination:path.join(root,name),expectedSha256:'0'.repeat(64),expectedBytes:1500,
    fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
      body:(async function*(){yield Buffer.alloc(1500);})()})
  }),/STAGE_UNTRUSTED/);
  assert.deepEqual(fs.readdirSync(root),[]);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('release download validates redirect destinations before making the next request',async()=>{
 const os=await import('node:os'),path=await import('node:path'),crypto=await import('node:crypto');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-asset-redirect-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(dir,name),bytes=Buffer.alloc(1500,42);
 const digest=crypto.createHash('sha256').update(bytes).digest('hex');
 const request=async fetcher=>downloadPublicReleaseAsset({tag:'v0.12.1',name,
   destination:dest,expectedSha256:digest,expectedBytes:bytes.length,fetcher});
 const redirect=location=>({status:302,headers:{get:()=>location}});
 try{
  for(const location of ['https://example.invalid/file','http://github.com/file',
   'https://github.com:8443/file','https://user@github.com/file']){
   let calls=0;
   await assert.rejects(request(async(_url,opts)=>{
    calls++;assert.equal(opts.redirect,'manual');return redirect(location);
   }),/REDIRECT_DENIED/);
   assert.equal(calls,1);assert.deepEqual(fs.readdirSync(dir),[]);
  }
  let calls=0;
  await assert.rejects(request(async()=>{calls++;return redirect('/loop');}),/REDIRECT_DENIED/);
  assert.equal(calls,6);assert.deepEqual(fs.readdirSync(dir),[]);
  const seen=[];
  await request(async(url,opts)=>{
   assert.equal(opts.redirect,'manual');seen.push(url);
   if(seen.length===1)return redirect('https://release-assets.githubusercontent.com/fixture');
   return {status:200,url,body:(async function*(){yield bytes;})()};
  });
  assert.equal(seen.length,2);assert.deepEqual(fs.readFileSync(dest),bytes);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('public GitHub metadata forbids redirects and caps response bytes before parsing',async()=>{
 const endpoint='releases?per_page=30',quota={read:()=>null};
 const url='https://api.github.com/repos/GOD13emad/ChatGPTRemoteCommander/'+endpoint;
 const request=fetcher=>publicGitHubJson(endpoint,{quota,fetcher});
 let calls=0;
 await assert.rejects(request(async(_url,opts)=>{
  calls++;assert.equal(opts.redirect,'error');
  return {status:200,url:'https://example.invalid/releases',text:async()=>{throw Error('must not read');}};
 }),/PUBLIC_API_REJECTED/);
 assert.equal(calls,1);
 let closed=false,reads=0;
 await assert.rejects(request(async()=>({status:200,url,body:(async function*(){
  try{for(let i=0;i<8;i++){reads++;yield Buffer.alloc(1024*1024,65);}}finally{closed=true;}
 })(),text:async()=>{throw Error('must use stream');}})),/PUBLIC_API_RESPONSE_INVALID/);
 assert.equal(reads,4);assert.equal(closed,true);
 await assert.rejects(request(async()=>({status:200,url,text:async()=>'"'+'é'.repeat(1600000)+'"'})),
  /PUBLIC_API_RESPONSE_INVALID/);
 const result=await request(async(u,opts)=>{
  assert.equal(u,url);assert.equal(opts.redirect,'error');
  return {status:200,url,body:(async function*(){yield Buffer.from('[{"id":');yield Buffer.from('1}]');})()};
 });
 assert.deepEqual(result,[{id:1}]);
});

test('mismatched hash retains inert candidate without pathname cleanup',async()=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-hash-retained-'));
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const dest=path.join(root,name),bytes=Buffer.alloc(1536,81);
 try{
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:'0'.repeat(64),expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})}),/HASH_MISMATCH/);
   assert.deepEqual(fs.readdirSync(root),[name]);
   assert.equal(fs.statSync(dest).size,0);
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.1',name,
     destination:dest,expectedSha256:'0'.repeat(64),expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})}),/ASSET_DESTINATION_EXISTS/);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('native updater recovers a failed zero-byte marker in a new private attempt, then reuses a byte-size candidate for fresh cryptographic verification',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-retry-stage-'));
 const tag='v0.12.1',commit='a'.repeat(40);
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const bytes=Buffer.alloc(1536,23), expectedBytes=bytes.length;
 const digest=createHash('sha256').update(bytes).digest('hex');
 const choose=()=>selectRetryCandidateDirectory({root,tag,commit,name,expectedBytes,expectedSha256:digest});
 const fetcher=async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
   body:(async function*(){yield bytes;})()});
 try{
   const first=choose();
   await assert.rejects(downloadPublicReleaseAsset({tag,name,
     destination:path.join(first,name),expectedSha256:'0'.repeat(64),
     expectedBytes,fetcher}),/HASH_MISMATCH/);
   assert.equal(fs.statSync(path.join(first,name)).size,0);
   const second=choose();
   assert.notEqual(first,second);
   await assert.rejects(downloadPublicReleaseAsset({tag,name,
     destination:path.join(second,name),expectedSha256:'0'.repeat(64),
     expectedBytes,fetcher}),/HASH_MISMATCH/);
   assert.equal(fs.statSync(path.join(second,name)).size,0);
   const third=choose();
   assert.notEqual(third,first);assert.notEqual(third,second);
   await downloadPublicReleaseAsset({tag,name,
     destination:path.join(third,name),expectedSha256:digest,
     expectedBytes,fetcher});
   assert.deepEqual(fs.readFileSync(path.join(third,name)),bytes);
   assert.equal(choose(),third,'usable prior attempt is selected for fresh signed verification');
   assert.equal(fs.statSync(path.join(first,name)).size,0);
   assert.equal(fs.statSync(path.join(second,name)).size,0);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native retry staging bounds failed attempts and rejects shadowing',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-retry-bounded-'));
 const tag='v0.12.1',commit='b'.repeat(40);
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const select=()=>selectRetryCandidateDirectory({root,tag,commit,name,expectedBytes:1536,expectedSha256:'0'.repeat(64)});
 try{
   const first=select();
   fs.writeFileSync(path.join(first,name),'',{flag:'wx',mode:0o600});
   const stale=[];
   for(let i=0;i<8;i++){
     const dir=select();
     stale.push(dir);
     fs.writeFileSync(path.join(dir,name),'',{flag:'wx',mode:0o600});
   }
   assert.equal(new Set(stale).size,8);
   assert.throws(select,/STAGE_RECONCILIATION_REQUIRED/);
   assert.equal(fs.readdirSync(root).length,9);
   for(const dir of [first,...stale])assert.equal(fs.statSync(path.join(dir,name)).size,0);
   const fake=path.join(root,tag+'-'+commit.slice(0,12)+'-attempt-fake');
   fs.writeFileSync(fake,'unrelated',{flag:'wx',mode:0o600});
   assert.throws(select,/STAGE_RECONCILIATION_REQUIRED|STAGE_UNTRUSTED/);
   assert.equal(fs.readFileSync(fake,'utf8'),'unrelated');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('native updater crash recovery skips partial and bad-hash candidates without unlinking or trusting them',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-retry-crash-'));
 const tag='v0.12.1',commit='c'.repeat(40);
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const bytes=Buffer.alloc(1536,77),expectedBytes=bytes.length;
 const digest=createHash('sha256').update(bytes).digest('hex');
 const choose=()=>selectRetryCandidateDirectory({root,tag,commit,name,expectedBytes,expectedSha256:digest});
 try{
   const first=choose(),firstFile=path.join(first,name);
   fs.writeFileSync(firstFile,bytes.subarray(0,217),{flag:'wx',mode:0o600});
   const second=choose(); // crash left an unfinished nonzero file
   assert.notEqual(first,second,'interrupted nonzero file must not strand the updater');
   const secondFile=path.join(second,name);
   fs.writeFileSync(secondFile,Buffer.alloc(expectedBytes,88),{flag:'wx',mode:0o600});
   const third=choose(); // correctly sized but invalid hash must not strand updater
   assert.notEqual(second,third,'invalid same-size digest must not strand updater');
   fs.writeFileSync(path.join(third,name),bytes,{flag:'wx',mode:0o600});
   assert.equal(choose(),third,'only matching SHA-256 may be considered for further signer verification');
   assert.deepEqual(fs.readFileSync(firstFile),bytes.subarray(0,217),'interrupted file kept');
   assert.deepEqual(fs.readFileSync(secondFile),Buffer.alloc(expectedBytes,88),'foreign candidate kept');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('native updater proof is deterministic, owner-private and bounded across repeated staging',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {prepareCandidateAttestationProof}=await import('../tools/universal-install/managed-updates.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-bound-'));
 const commit='a'.repeat(40),digest='b'.repeat(64),bytes=1536,platform='linux';
 try{
   const first=prepareCandidateAttestationProof({dir:root,commit,platform,digest,bytes});
   for(let i=0;i<20;i++)assert.equal(prepareCandidateAttestationProof({dir:root,commit,platform,digest,bytes}),first);
   assert.deepEqual(fs.readdirSync(root),[path.basename(first)]);
   assert.deepEqual(JSON.parse(fs.readFileSync(first,'utf8')),
     {sourceHead:commit,platform,candidate:{sha256:digest,bytes}});
   assert.equal(fs.statSync(first).nlink,1);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native updater proof never overwrites a substituted or corrupted existing inode',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {prepareCandidateAttestationProof}=await import('../tools/universal-install/managed-updates.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-tamper-'));
 const args={dir:root,commit:'c'.repeat(40),platform:'linux',digest:'d'.repeat(64),bytes:1536};
 try{
   const proof=prepareCandidateAttestationProof(args);
   fs.writeFileSync(proof,'foreign-inode-data');
   await assert.rejects(async()=>prepareCandidateAttestationProof(args),/ATTESTATION_UNTRUSTED/);
   assert.equal(fs.readFileSync(proof,'utf8'),'foreign-inode-data');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('interrupted empty retry directory is reused and competing writers cannot overwrite',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-empty-attempt-'));
 const tag='v0.12.1',commit='e'.repeat(40),name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const select=()=>selectRetryCandidateDirectory({root,tag,commit,name,expectedBytes:1536,expectedSha256:'f'.repeat(64)});
 try{
   const primary=select();
   fs.writeFileSync(path.join(primary,name),'',{flag:'wx',mode:0o600});
   const empty=select();
   assert.notEqual(empty,primary);
   assert.equal(select(),empty,'interrupted mkdir before opening asset must reuse empty attempt');
   const file=path.join(empty,name);
   fs.writeFileSync(file,Buffer.from('writer-one'),{flag:'wx',mode:0o600});
   assert.throws(()=>fs.writeFileSync(file,Buffer.from('writer-two'),{flag:'wx',mode:0o600}),{code:'EEXIST'});
   assert.equal(fs.readFileSync(file,'utf8'),'writer-one');
   const next=select();
   assert.notEqual(next,empty,'incomplete attempt must switch to fresh directory');
   assert.equal(fs.statSync(file).size,10);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('native attestation proof opens the inode before path revalidation (no lstat-open race)',async t=>{
 const os=await import('node:os'),path=await import('node:path');
 const {prepareCandidateAttestationProof}=await import('../tools/universal-install/managed-updates.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-open-first-'));
 const args={dir:root,commit:'a'.repeat(40),platform:'linux',digest:'b'.repeat(64),bytes:1536};
 let opener,watcher;
 try{
   const proof=prepareCandidateAttestationProof(args);
   const originalOpen=fs.openSync,originalStat=fs.lstatSync;
   let descriptorOpened=false;
   opener=t.mock.method(fs,'openSync',function(file,flags,...rest){
     const result=originalOpen.call(fs,file,flags,...rest);
     if(file===proof&&typeof flags==='number')descriptorOpened=true;
     return result;
   });
   watcher=t.mock.method(fs,'lstatSync',function(file,...rest){
     if(file===proof&&!descriptorOpened)throw Error('PATH_PREFLIGHT_BEFORE_FILE_OPEN');
     return originalStat.call(fs,file,...rest);
   });
   assert.equal(prepareCandidateAttestationProof(args),proof);
   assert.equal(descriptorOpened,true);
 }finally{
   watcher?.mock.restore();opener?.mock.restore();
   fs.rmSync(root,{recursive:true,force:true});
 }
});


test('interrupted attestation receipt recovers in a new private attempt without deleting an existing inode',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const {prepareCandidateAttestationProof}=await import('../tools/universal-install/managed-updates.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-crash-retry-'));
 const tag='v0.12.1',commit='a'.repeat(40),platform='linux';
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const bytes=Buffer.alloc(1536,74),expectedBytes=bytes.length;
 const digest=createHash('sha256').update(bytes).digest('hex');
 const choose=()=>selectRetryCandidateDirectory({root,tag,commit,platform,name,expectedBytes,expectedSha256:digest});
 try{
   const first=choose(),firstAsset=path.join(first,name);
   fs.writeFileSync(firstAsset,bytes,{flag:'wx',mode:0o600});
   const proof=prepareCandidateAttestationProof({dir:first,commit,platform,digest,bytes:expectedBytes});
   const damaged=Buffer.from('INTERRUPTED_PROOF_BYTES');
   fs.writeFileSync(proof,damaged);
   const second=choose();
   assert.notEqual(second,first,'corrupt deterministic proof must not strand future staging');
   assert.deepEqual(fs.readFileSync(proof),damaged,'must retain interrupted proof, never pathname-unlink it');
   assert.deepEqual(fs.readFileSync(firstAsset),bytes,'must not modify original downloaded asset');
   const nextAsset=path.join(second,name);
   fs.writeFileSync(nextAsset,bytes,{flag:'wx',mode:0o600});
   assert.equal(choose(),second,'fresh matching attempt should remain reusable');
   const validated=prepareCandidateAttestationProof({dir:second,commit,platform,digest,bytes:expectedBytes});
   assert.deepEqual(JSON.parse(fs.readFileSync(validated,'utf8')),
      {sourceHead:commit,platform,candidate:{sha256:digest,bytes:expectedBytes}});
   assert.equal(fs.readdirSync(root).length,2,'one failed receipt creates only one new attempt');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('interrupted proof retries are bounded and preserve all competing file bytes',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const {prepareCandidateAttestationProof}=await import('../tools/universal-install/managed-updates.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-crash-cap-'));
 const tag='v0.12.1',commit='f'.repeat(40),platform='linux';
 const name='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 const bytes=Buffer.alloc(1536,81),expectedBytes=bytes.length;
 const digest=createHash('sha256').update(bytes).digest('hex');
 const choose=()=>selectRetryCandidateDirectory({root,tag,commit,platform,name,expectedBytes,expectedSha256:digest});
 const damaged=Buffer.from('FOREIGN_PROOF_UNAPPROVED');
 const earlier=[];
 try{
   for(let i=0;i<9;i++){
     const dir=choose();
     assert.ok(!earlier.includes(dir),'only unused private candidate directory is selected');
     const asset=path.join(dir,name);
     fs.writeFileSync(asset,bytes,{flag:'wx',mode:0o600});
     const proof=prepareCandidateAttestationProof({dir,commit,platform,digest,bytes:expectedBytes});
     fs.writeFileSync(proof,damaged);
     earlier.push(dir);
   }
   assert.throws(choose,/STAGE_RECONCILIATION_REQUIRED/,
      'bounded retry must stop without deleting any third-party pathname');
   assert.equal(fs.readdirSync(root).length,9);
   for(const dir of earlier){
     assert.deepEqual(fs.readFileSync(path.join(dir,name)),bytes);
     const proof=fs.readdirSync(dir).find(entry=>entry.startsWith('.candidate-attestation-'));
     assert.ok(proof);
     assert.deepEqual(fs.readFileSync(path.join(dir,proof)),damaged);
   }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
