// Shared Linux/Windows package-only release trust. The public GitHub/Sigstore
// builder, not an artifact-provided SHA, authenticates candidate bytes and HEAD.
// This does not sign an old rollback installer or grant a Worker/Tunnel cutover.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import https from 'node:https';
import {createHash} from 'node:crypto';
import tls from 'node:tls';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const REPO='GOD13emad/ChatGPTRemoteCommander';
const WORKFLOW=REPO+'/.github/workflows/unified-installer-pilot.yml';
// Immutable IDs resist repository rename/squatting of the public name.
const REPO_ID='1374266155';
const OWNER_ID='94546844';
const SHA=/^[a-f0-9]{64}$/;
const HEAD=/^[a-f0-9]{40}$/;
const MAX_PUBLIC_ATTESTATION_BYTES=4*1024*1024;
const fail=code=>{throw Object.assign(new Error(code),{code});};

// Native package tools are also copied into the self-contained user-local
// updater. Share this executable policy without adding a Core dependency.
// Ambient SystemRoot is never authority to select an executable. As in Core,
// nonstandard Windows installations must fail closed pending qualification.
export function windowsNativePowerShell({env=process.env}={}){
  const root=env.SystemRoot;
  if(root!==undefined&&(typeof root!=='string'||root.toLowerCase()!=='c:\\windows'))
    fail('UNIVERSAL_NATIVE_WINDOWS_SYSTEMROOT_INVALID');
  return 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
}

const PRIVATE_SCRATCH_PREFIXES=new Set(['rc012-native-trusted-root-','rc012-native-sigstore-','rc012-release-pair-','rc012-native-updater-staging']);
const WINDOWS_PRIVATE_NATIVE_SCRATCH=String.raw`
$ErrorActionPreference='Stop'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
$ownerHome=[Environment]::GetFolderPath('UserProfile')
$base=[IO.DirectoryInfo]::new($ownerHome)
if(-not $base.Exists -or ($base.Attributes -band [IO.FileAttributes]::ReparsePoint)){
 throw 'OWNER_HOME_UNSAFE'
}
$baseAcl=$base.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')
$baseOwner=$baseAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
if($baseOwner -notin @($user.Value,'S-1-5-18','S-1-5-32-544')){throw 'OWNER_HOME_UNSAFE'}
$allowed=@($user.Value,'S-1-5-18','S-1-5-32-544')
$danger=[Security.AccessControl.FileSystemRights]::ReadData -bor
 [Security.AccessControl.FileSystemRights]::WriteData -bor
 [Security.AccessControl.FileSystemRights]::AppendData -bor
 [Security.AccessControl.FileSystemRights]::Delete -bor
 [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
 [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
 [Security.AccessControl.FileSystemRights]::TakeOwnership
$ownerFull=$false
foreach($r in $baseAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
 if($r.AccessControlType -ne 'Allow'){continue}
 if($r.IdentityReference.Value -eq $user.Value -and
   ($r.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq
     [Security.AccessControl.FileSystemRights]::FullControl){$ownerFull=$true}
 if($r.IdentityReference.Value -notin $allowed -and ($r.FileSystemRights -band $danger)){
  throw 'OWNER_HOME_ACL_UNSAFE'
 }
}
if(-not $ownerFull){throw 'OWNER_HOME_ACL_UNSAFE'}
$prefix=$env:RC012_PRIVATE_SCRATCH_PREFIX
if($prefix -notin @('rc012-native-trusted-root-','rc012-native-sigstore-','rc012-release-pair-','rc012-native-updater-staging')){
 throw 'PRIVATE_SCRATCH_PREFIX_INVALID'
}
$fixed=$prefix -eq 'rc012-native-updater-staging'
$dir=[IO.Path]::Combine($ownerHome,
 $(if($fixed){'.rc012-native-auto-update-staging'}else{$prefix+[guid]::NewGuid().ToString('N')}))
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true,$false)
$full=[Security.AccessControl.FileSystemRights]::FullControl
$inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
foreach($sid in $allowed){
 $rule=[Security.AccessControl.FileSystemAccessRule]::new(
  ([Security.Principal.SecurityIdentifier]::new($sid)),$full,$inherit,
  [Security.AccessControl.PropagationFlags]::None,
  [Security.AccessControl.AccessControlType]::Allow)
 $acl.AddAccessRule($rule)
}
$created=$false
try{
 if(-not $fixed -or -not [IO.Directory]::Exists($dir)){
  ([IO.DirectoryInfo]::new($dir)).Create($acl)
  $created=$true
 }
 $leaf=[IO.DirectoryInfo]::new($dir)
 if(-not $leaf.Exists -or ($leaf.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw 'PRIVATE_SCRATCH_UNSAFE'
 }
 $proof=$leaf.GetAccessControl(
  [Security.AccessControl.AccessControlSections]'Owner,Access')
 if(-not $proof.AreAccessRulesProtected -or
  $proof.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user.Value){
  throw 'PRIVATE_SCRATCH_ACL_UNSAFE'
 }
 $ownFull=$false
 foreach($r in $proof.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($r.AccessControlType -ne 'Allow' -or
    $r.IdentityReference.Value -notin $allowed){throw 'PRIVATE_SCRATCH_ACL_UNSAFE'}
  if($r.IdentityReference.Value -eq $user.Value -and
   ($r.FileSystemRights -band $full) -eq $full){$ownFull=$true}
 }
 if(-not $ownFull){throw 'PRIVATE_SCRATCH_ACL_UNSAFE'}
 [Console]::Out.Write($dir)
}catch{
 if($created){try{[IO.Directory]::Delete($dir)}catch{}}
 throw
}
`;
// Never write public Sigstore/TUF input under a Windows %TEMP% parent that
// may give Everyone FullControl. Use a user home with proven ACL and native
// protected-DACL directory creation; fail closed if proof is unavailable.
export function createOwnerPrivateNativeScratch(prefix){
 if(!PRIVATE_SCRATCH_PREFIXES.has(prefix))
  fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_INVALID');
 if(process.platform==='win32'){
  const result=spawnSync(windowsNativePowerShell(),[
   '-NoLogo','-NoProfile','-NonInteractive','-Command',WINDOWS_PRIVATE_NATIVE_SCRATCH
  ],{encoding:'utf8',timeout:45000,maxBuffer:2048,windowsHide:true,
    env:{...process.env,RC012_PRIVATE_SCRATCH_PREFIX:prefix}});
  if(result.error||result.signal||result.status!==0||
   typeof result.stdout!=='string')
   fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_UNAVAILABLE');
  const dir=result.stdout.trim();
  const home=fs.realpathSync.native(os.userInfo().homedir);
  const fixed=prefix==='rc012-native-updater-staging';
  const expectedLeaf=fixed?'.rc012-native-auto-update-staging':null;
  if(!path.win32.isAbsolute(dir)||
   path.win32.normalize(path.win32.dirname(dir)).toLowerCase()!==
    path.win32.normalize(home).toLowerCase()||
   (fixed?path.win32.basename(dir)!==expectedLeaf:
    !new RegExp('^'+prefix+'[a-f0-9]{32}$').test(path.win32.basename(dir))))
   fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_UNTRUSTED');
  const stat=fs.lstatSync(dir);
  if(!stat.isDirectory()||stat.isSymbolicLink())
   fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_UNTRUSTED');
  return dir;
 }
 if(process.platform!=='linux'||prefix==='rc012-native-updater-staging')
  fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_PLATFORM_UNSUPPORTED');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),prefix));
 fs.chmodSync(dir,0o700);
 const stat=fs.lstatSync(dir);
 if(!stat.isDirectory()||stat.isSymbolicLink()||stat.uid!==process.getuid()||
  (stat.mode&0o077)!==0)fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_UNTRUSTED');
 return dir;
}
// Persistent single owner-only staging cache. Separate from transient
// Sigstore/TUF input, never controlled by HOME/LOCALAPPDATA or a CLI path.
export function ensureWindowsPrivateNativeUpdaterStage(){
 if(process.platform!=='win32')
  fail('UNIVERSAL_NATIVE_PRIVATE_SCRATCH_PLATFORM_UNSUPPORTED');
 return createOwnerPrivateNativeScratch('rc012-native-updater-staging');
}
const MAX_NATIVE_CANDIDATE_BYTES=1536n*1024n*1024n;
const sameCandidateSnapshot=(a,b)=>a.dev===b.dev&&a.ino===b.ino
  &&a.mode===b.mode&&a.nlink===b.nlink&&a.size===b.size
  &&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
function readPinnedReleaseManifest(file,expected){
  const code='UNIVERSAL_NATIVE_SIGSTORE_MANIFEST_CHANGED';
  const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)
    |(fs.constants.O_NONBLOCK??0));
  try{
    const opened=fs.fstatSync(fd,{bigint:true});
    if(!opened.isFile()||!sameCandidateSnapshot(opened,expected))fail(code);
    const bytes=Buffer.alloc(Number(opened.size));
    for(let offset=0;offset<bytes.length;){
      const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
      if(count===0)fail(code);
      offset+=count;
    }
    if(!sameCandidateSnapshot(opened,fs.fstatSync(fd,{bigint:true}))
      ||!sameCandidateSnapshot(opened,fs.lstatSync(file,{bigint:true})))fail(code);
    return bytes;
  }finally{fs.closeSync(fd);}
}
function candidateSnapshot(file,expected){
  const st=fs.lstatSync(file,{bigint:true});
  if(expected&&!sameCandidateSnapshot(st,expected))
    fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n
    ||st.size<1024n||st.size>MAX_NATIVE_CANDIDATE_BYTES)
    fail('UNIVERSAL_NATIVE_SIGSTORE_ARTIFACT_UNTRUSTED');
  return st;
}
// Bind a bounded read to the inspected regular file, and recheck its path.
// This is an artifact integrity precondition, not local OS actor isolation.
export function hashBoundNativeCandidate(file,expected){
  const st=candidateSnapshot(file,expected);
  const digest=createHash('sha256');
  const buf=Buffer.alloc(64*1024);
  let fd;
  try{
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)
      |(fs.constants.O_NONBLOCK??0));
    if(!sameCandidateSnapshot(st,fs.fstatSync(fd,{bigint:true})))
      fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
    let remaining=Number(st.size);
    while(remaining>0){
      const n=fs.readSync(fd,buf,0,Math.min(remaining,buf.length),null);
      if(n===0)fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
      digest.update(buf.subarray(0,n));remaining-=n;
    }
    if(!sameCandidateSnapshot(st,fs.fstatSync(fd,{bigint:true})))
      fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
    candidateSnapshot(file,st);
    return {snapshot:st,sha256:digest.digest('hex')};
  }finally{buf.fill(0);if(fd!==undefined)fs.closeSync(fd);}
}


const WINDOWS_GH_SYSTEM='C:\\Program Files\\GitHub CLI\\gh.exe';
const WINDOWS_GH_WINGET_SUFFIX=[
  'AppData','Local','Microsoft','WinGet','Packages',
  'GitHub.cli_Microsoft.Winget.Source_8wekyb3d8bbwe','bin','gh.exe'
];
// Keep selection and immediate pre-execution revalidation on the same
// regular-file/ownership/mode predicate. X_OK is an advisory OS access check;
// the actual subprocess exit status remains mandatory. No symlink is executed.
function trustedLinuxGhCandidate(file,{lstat=fs.lstatSync,access=fs.accessSync}={}){
  try{
    const st=lstat(file);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1
      ||st.size<1024*1024||st.size>256*1024*1024
      ||(st.mode&0o022)!==0||(st.mode&0o111)===0
      ||(st.uid!==0&&st.uid!==(process.getuid?.()??-1)))return false;
    access(file,fs.constants.X_OK);
    return true;
  }catch{return false;}
}
// The owner profile here is supplied by the OS, not by USERPROFILE, HOME or
// LOCALAPPDATA. A WinGet "Links" alias is a reparse point and is never run.
export function officialNativeVerifierBinary({
  platform=process.platform,home=os.userInfo().homedir,exists=fs.existsSync,
  lstat=fs.lstatSync,access=fs.accessSync
}={}){
  if(typeof home!=='string'||home.length<3||home.includes('\0'))
    fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE');
  const candidates=platform==='win32'&&path.win32.isAbsolute(home)
    ?[WINDOWS_GH_SYSTEM,path.win32.join(home,...WINDOWS_GH_WINGET_SUFFIX)]
    :platform==='linux'&&path.posix.isAbsolute(home)
      ?['/usr/bin/gh','/usr/local/bin/gh',
        path.posix.join(home,'.local','bin','gh')]:[];
  for(const file of candidates){
    if(!exists(file))continue;
    // OS-installed wrappers can be symlinks or non-executable regular files.
    // Try only the next fixed candidate, never an arbitrary PATH entry.
    if(platform==='linux'&&!trustedLinuxGhCandidate(file,{lstat,access}))continue;
    return file;
  }
  fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE');
}
// The executable doing cryptographic verification must itself be trusted.
// An attacker-supplied gh in PATH or LOCALAPPDATA could spoof both --version
// and the JSON "verified" output, defeating exact Sigstore source pinning.
// This check is NOT a guarantee against a malicious same-owner process that
// can replace a binary after inspection; native OS actor isolation applies.
export function assertTrustedGhVerifierExecutable(binary,{
  platform=process.platform,home=os.userInfo().homedir,exists=fs.existsSync,
  lstat=fs.lstatSync,access=fs.accessSync,run=spawnSync
}={}){
  if(typeof binary!=='string')fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
  let expected;
  try{expected=officialNativeVerifierBinary({platform,home,exists,lstat,access});}
  catch{fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');}
  if(binary!==expected)fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
  if(platform==='linux'){
    if(!trustedLinuxGhCandidate(binary,{lstat,access}))
      fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
  }else if(platform==='win32'){
    let st;
    try{st=lstat(binary);}catch{fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');}
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1
      ||st.size<1024*1024||st.size>256*1024*1024)
      fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
    // Use the fixed Windows PowerShell 5.1 executable to inspect the REAL
    // WinGet package or Program Files gh.exe. No script argument or shell
    // interpolation can redirect it. Authenticode status and GitHub Inc.
    // publisher identity are both mandatory.
    const encodedFile=Buffer.from(binary,'utf8').toString('base64');
    const script=[
      "$ErrorActionPreference='Stop'",
      "$ProgressPreference='SilentlyContinue'",
      "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encodedFile+"'))",
      "$item=Get-Item -LiteralPath $p -Force -ErrorAction Stop",
      "$module=Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1'",
      "Microsoft.PowerShell.Core\\Import-Module -Name $module -ErrorAction Stop",
      "if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){exit 2}",
      "$sig=Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $p",
      "if($sig.Status.ToString() -cne 'Valid' -or !$sig.SignerCertificate){exit 2}",
      "if($sig.SignerCertificate.Subject -notmatch '(?:^|, )O=\"?GitHub, Inc\\.'){exit 2}",
      "[Console]::Out.Write('RC012_GH_SIGNER_VALID')"
    ].join(';');
    let result;
    try{
      result=run(windowsNativePowerShell(),[
        '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
        Buffer.from(script,'utf16le').toString('base64')
      ],{encoding:'utf8',windowsHide:true,timeout:30000,maxBuffer:2048});
    }catch{fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');}
    if(result?.error||result?.signal||result?.status!==0
      ||result?.stdout!=='RC012_GH_SIGNER_VALID'||result?.stderr!=='')
      fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
  }else fail('UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED');
  return binary;
}
// GitHub CLI v2.51.0–v2.101.0 accepted workflow-name prefixes; the
// pinned --signer-workflow flag is not an adequate policy check on those builds.
export function assertSafeGhAttestationVersion(binary,{run=spawnSync}={}){
  const result=run(binary,['--version'],{
    encoding:'utf8',windowsHide:true,timeout:5000,maxBuffer:4096
  });
  if(result?.error||result?.signal||result?.status!==0
    ||typeof result.stdout!=='string')
    fail('UNIVERSAL_NATIVE_GH_VERSION_UNVERIFIED');
  const m=/^gh version ([0-9]+)\.([0-9]+)\.([0-9]+)(?=\s|$)/.exec(result.stdout);
  if(!m)fail('UNIVERSAL_NATIVE_GH_VERSION_UNVERIFIED');
  const numbers=m.slice(1).map(Number);
  if(numbers.some(n=>!Number.isSafeInteger(n))
    ||numbers[0]<2||(numbers[0]===2&&numbers[1]<102))
    fail('UNIVERSAL_NATIVE_GH_VERSION_UNSAFE');
  return numbers.join('.');
}
// Stable publication may require the exact tag, not merely an attested
// branch at the same commit. Development/installed candidate QA retains
// its existing commit and signer checks when no release tag is requested.
function requiredReleaseRef(expectedReleaseTag,expectedCommit){
  if(expectedReleaseTag===undefined)return null;
  if(typeof expectedReleaseTag!=='string'||expectedReleaseTag.trim()!==expectedReleaseTag
    ||!/^v0\.12\.(?:0|[1-9][0-9]*)$/.test(expectedReleaseTag)
    ||typeof expectedCommit!=='string'||!HEAD.test(expectedCommit)||expectedCommit.length!==40)
    fail('UNIVERSAL_NATIVE_SIGSTORE_ARGUMENT_INVALID');
  return 'refs/tags/'+expectedReleaseTag;
}
export function verifiedAttestationSubject(stdout,{name,sha256,expectedCommit,expectedReleaseTag}={}){
  const requiredRef=requiredReleaseRef(expectedReleaseTag,expectedCommit);
  let results;
  try{results=JSON.parse(stdout);}catch{fail('UNIVERSAL_NATIVE_SIGSTORE_JSON_INVALID');}
  if(!Array.isArray(results)||results.length<1||results.length>30)
    fail('UNIVERSAL_NATIVE_SIGSTORE_RESULT_INVALID');
  const matched=results.some(v=>{
    const statement=v?.verificationResult?.statement;
    const cert=v?.verificationResult?.signature?.certificate;
    const ref=cert?.sourceRepositoryRef;
    const signer=typeof ref==='string'&&/^refs\/(?:heads|tags)\/[a-zA-Z0-9._/-]+$/.test(ref)
      ?'https://github.com/'+WORKFLOW+'@'+ref:null;
    const san=cert?.subjectAlternativeName;
    // sigstore-go exposes X.509 URI SAN as {type:'URI',value:'...'};
    // some verification transports expose the same URI as a string.
    const sanUri=typeof san==='string' ? san
      :san?.type==='URI'&&typeof san?.value==='string' ? san.value : null;
    const source=cert?.sourceRepositoryDigest;
    return statement?.predicateType==='https://slsa.dev/provenance/v1'
      &&Array.isArray(statement.subject)
      &&statement.subject.some(s=>s?.name===name&&s?.digest?.sha256===sha256)
      &&cert?.sourceRepositoryIdentifier===REPO_ID
      &&cert?.sourceRepositoryOwnerIdentifier===OWNER_ID
      &&cert?.sourceRepositoryURI==='https://github.com/'+REPO
      &&cert?.runnerEnvironment==='github-hosted'
      &&cert?.issuer==='https://token.actions.githubusercontent.com'
      &&typeof source==='string'&&HEAD.test(source)
      &&(!expectedCommit||source===expectedCommit)
      &&cert?.githubWorkflowSHA===source&&cert?.buildSignerDigest===source
      &&(!requiredRef||(ref===requiredRef&&[
        'Remote-Commander-Unified-'+expectedReleaseTag.slice(1)+'-Windows-x64.exe',
        'Remote-Commander-Unified-'+expectedReleaseTag.slice(1)+'-Linux-amd64.deb'
      ].includes(name)))
      &&signer!==null&&sanUri===signer
      &&cert?.buildSignerURI===signer&&cert?.buildConfigURI===signer
      &&cert?.githubWorkflowRepository===REPO&&cert?.githubWorkflowRef===ref
      &&v.verificationResult?.verifiedIdentity?.subjectAlternativeName;
  });
  if(!matched)fail('UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH');
  return true;
}

// The public Sigstore CDN can be blocked even while GitHub attestation bundles
// remain reachable. Only after that exact fail-closed root initialization error,
// use Sigstore's own signed TUF preproduction mirror and a *pinned* bootstrap root.
// Do not accept environment/caller-selected mirrors, unsigned roots, or CLI output.
const SIGSTORE_TUF_MIRROR='https://sigstore.github.io/root-signing/';
const SIGSTORE_TUF_BOOTSTRAP_SHA256='27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f';
function verifyWithPinnedSignedTufMirror(ghBinary,args,{run}){
  const rootPath=fileURLToPath(new URL('./sigstore-tuf-bootstrap-root.json',import.meta.url));
  let stat;
  try{stat=fs.lstatSync(rootPath);}
  catch{fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_BOOTSTRAP_INVALID');}
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||stat.size>8192||stat.size<1000)
    fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_BOOTSTRAP_INVALID');
  const bytes=fs.readFileSync(rootPath);
  if(createHash('sha256').update(bytes).digest('hex')!==SIGSTORE_TUF_BOOTSTRAP_SHA256)
    fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_BOOTSTRAP_INVALID');
  const dir=createOwnerPrivateNativeScratch('rc012-native-trusted-root-');
  try{
    fs.chmodSync(dir,0o700);
    const tuf=['attestation','trusted-root','--tuf-url',SIGSTORE_TUF_MIRROR,
      '--tuf-root',rootPath];
    const opts={encoding:'utf8',windowsHide:true,timeout:60000,maxBuffer:512*1024};
    const check=run(ghBinary,[...tuf,'--verify-only'],opts);
    if(check?.error||check?.signal||check?.status!==0)
      fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_SIGNATURE_INVALID');
    const material=run(ghBinary,tuf,opts);
    if(material?.error||material?.signal||material?.status!==0
      ||typeof material.stdout!=='string'||material.stdout.length>128*1024)
      fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_ROOT_INVALID');
    const lines=material.stdout.trim().split('\n').filter(Boolean);
    if(lines.length<1||lines.length>3)
      fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_ROOT_INVALID');
    try{
      for(const line of lines){
        const doc=JSON.parse(line);
        if(doc===null||typeof doc!=='object'||Array.isArray(doc))
          fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_ROOT_INVALID');
      }
    }catch{fail('UNIVERSAL_NATIVE_SIGSTORE_TUF_ROOT_INVALID');}
    const rootFile=path.join(dir,'trusted_root.jsonl');
    fs.writeFileSync(rootFile,lines.join('\n')+'\n',{flag:'wx',mode:0o600});
    return run(ghBinary,[...args,'--custom-trusted-root',rootFile],{
      encoding:'utf8',windowsHide:true,timeout:90000,maxBuffer:512*1024});
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
}

export function verifySignedNativeRelease(args={}, {run=spawnSync}={}){
  return verifyNativeRelease(args,{run});
}
function verifyNativeRelease({
  manifestPath,candidatePath,expectedCommit,platform,expectedReleaseTag
}={}, {run,previousCandidate}={}){
  const requiredRef=requiredReleaseRef(expectedReleaseTag,expectedCommit);
  if(typeof expectedCommit!=='string'||!HEAD.test(expectedCommit)
    ||!['linux','windows'].includes(platform)
    ||[manifestPath,candidatePath].some(s=>typeof s!=='string'||!path.isAbsolute(s)))
    fail('UNIVERSAL_NATIVE_SIGSTORE_ARGUMENT_INVALID');
  if(requiredRef&&path.basename(candidatePath)!==
    'Remote-Commander-Unified-'+expectedReleaseTag.slice(1)+
      (platform==='windows'?'-Windows-x64.exe':'-Linux-amd64.deb'))
    fail('UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH');
  const manifestStat=fs.lstatSync(manifestPath,{bigint:true});
  if(!manifestStat.isFile()||manifestStat.isSymbolicLink()
    ||manifestStat.nlink!==1n||manifestStat.size<90n||manifestStat.size>4096n)
    fail('UNIVERSAL_NATIVE_SIGSTORE_ARTIFACT_UNTRUSTED');
  const candidateStat=candidateSnapshot(candidatePath,previousCandidate?.snapshot);
  const buf=readPinnedReleaseManifest(manifestPath,manifestStat);
  let manifest;
  try{manifest=JSON.parse(buf.toString('utf8'));}
  catch{fail('UNIVERSAL_NATIVE_SIGSTORE_MANIFEST_INVALID');}
  const digest=manifest?.candidate?.sha256;
  if(manifest?.sourceHead!==expectedCommit
    ||manifest?.platform!==(platform==='windows'?'win32':'linux')
    ||!SHA.test(digest??'')
    ||manifest?.candidate?.bytes!==Number(candidateStat.size))
    fail('UNIVERSAL_NATIVE_SIGSTORE_MANIFEST_MISMATCH');
  // Re-read after bundle retrieval; equal timestamps alone do not prove
  // content identity on every filesystem.
  const before=hashBoundNativeCandidate(candidatePath,candidateStat);
  if(previousCandidate&&before.sha256!==previousCandidate.sha256)
    fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
  if(before.sha256!==digest)
    fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_HASH_MISMATCH');
  const args=['attestation','verify',candidatePath,'--repo',REPO,
    '--source-digest',expectedCommit,'--signer-workflow',WORKFLOW,
    ...(requiredRef?['--source-ref',requiredRef]:[]),
    '--deny-self-hosted-runners','--format','json'];
  const ghBinary=officialNativeVerifierBinary();
  assertTrustedGhVerifierExecutable(ghBinary);
  assertSafeGhAttestationVersion(ghBinary,{run});
  let result=run(ghBinary,args,{encoding:'utf8',windowsHide:true,
    timeout:90000,maxBuffer:512*1024});
  // Retry only when *the official verifier* reports the specific blocked
  // public-good trust-root initialization failure. Any other error fails closed.
  if(result?.status!==0&&typeof result?.stderr==='string'
    &&result.stderr.includes('public good verifier is not available')){
    result=verifyWithPinnedSignedTufMirror(ghBinary,args,{run});
  }
  if(result?.error||result?.signal||result?.status!==0
    ||typeof result.stdout!=='string')
    fail('UNIVERSAL_NATIVE_SIGSTORE_VERIFICATION_FAILED');
  verifiedAttestationSubject(result.stdout,{
    name:path.basename(candidatePath),sha256:digest,
    expectedCommit,expectedReleaseTag
  });
  // The verifier's result is about the candidate, not an arbitrary later
  // file at the same path. Bind the receipt to unchanged local bytes.
  const verified=hashBoundNativeCandidate(candidatePath,before.snapshot);
  if(verified.sha256!==before.sha256)
    fail('UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED');
  // Double-check release manifest did not change during online verification.
  const verifiedManifest=readPinnedReleaseManifest(manifestPath,manifestStat);
  if(!verifiedManifest.equals(buf))
    fail('UNIVERSAL_NATIVE_SIGSTORE_MANIFEST_CHANGED');
  return Object.freeze({
    manifestSha256:createHash('sha256').update(buf).digest('hex'),
    sourceHead:expectedCommit,candidateSha256:digest,
    signer:WORKFLOW,signedCandidateVerified:true,
    ...(requiredRef?{sourceRef:requiredRef}:{}),
    rollbackSignatureVerified:false,liveCoreChanged:false
  });
}

/**
 * Public repository attestations are downloadable without a GitHub login.
 * The response is UNTRUSTED until the official gh offline bundle verifier
 * authenticates Sigstore certificate identity, source and exact artifact.
 */
// Scope OS roots to one GitHub request. Concurrent operations and unrelated
// TLS clients must never see a temporarily changed thread-wide CA list.
export function publicAttestationHttpsAgent({
  tlsApi=tls,proxyEnv=https.globalAgent.options.proxyEnv
}={}){
  if(typeof tlsApi.getCACertificates!=='function')return null;
  const system=tlsApi.getCACertificates('system');
  if(system.length===0)return null;
  const roots=new Set([...tlsApi.getCACertificates('default'),...system]);
  return new https.Agent({ca:[...roots],keepAlive:false,proxyEnv,
    rejectUnauthorized:true});
}

async function boundedAttestationStream(stream){
  const chunks=[];
  let bytes=0;
  for await(const chunk of stream){
    bytes+=Buffer.byteLength(chunk);
    if(bytes>MAX_PUBLIC_ATTESTATION_BYTES)
      fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED');
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks,bytes).toString('utf8');
}

async function fetchPublicAttestation(url,{headers,signal}){
  const agent=publicAttestationHttpsAgent();
  if(!agent)return fetch(url,{headers,signal,redirect:'error'});
  try{
    const response=await new Promise((resolve,reject)=>{
      https.get(url,{agent,headers,signal},resolve).once('error',reject);
    });
    const status=response.statusCode;
    if(status!==200){
      response.destroy();
      return {status};
    }
    const text=await boundedAttestationStream(response);
    return {status,text:async()=>text};
  }finally{agent.destroy();}
}

export async function publicNativeAttestationBundles(sha256,{fetcher=fetch}={}){
  if(typeof sha256!=='string'||!SHA.test(sha256))
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_DIGEST_INVALID');
  let response;
  try{
    const retrieve=fetcher===fetch?fetchPublicAttestation:fetcher;
    response=await retrieve('https://api.github.com/repos/'+REPO+
      '/attestations/sha256:'+sha256,{
      headers:{Accept:'application/vnd.github+json',
        'User-Agent':'ChatGPTCommander-SignedNativeVerifier/0.12'},
      signal:AbortSignal.timeout(15000)
    });
  }catch(error){
    if(error?.code==='UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED')throw error;
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNAVAILABLE');
  }
  if(response?.status!==200)
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNAVAILABLE');
  let text;
  try{text=response.body
    ?await boundedAttestationStream(response.body)
    :await response.text();}
  catch(error){
    if(error?.code==='UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED')throw error;
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNAVAILABLE');
  }
  if(typeof text!=='string'||text.length<50
    ||Buffer.byteLength(text,'utf8')>MAX_PUBLIC_ATTESTATION_BYTES)
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED');
  let list;
  try{list=JSON.parse(text).attestations;}
  catch{fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED');}
  if(!Array.isArray(list)||list.length<1||list.length>30)
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED');
  const bundles=list.map(v=>v?.bundle);
  if(bundles.some(b=>!b||typeof b!=='object'||Array.isArray(b)
    ||b.mediaType!=='application/vnd.dev.sigstore.bundle.v0.3+json'
    ||!b.verificationMaterial||typeof b.verificationMaterial!=='object'
    ||Array.isArray(b.verificationMaterial)
    ||!b.dsseEnvelope||typeof b.dsseEnvelope!=='object'
    ||Array.isArray(b.dsseEnvelope)))
    fail('UNIVERSAL_NATIVE_PUBLIC_ATTESTATION_UNTRUSTED');
  return bundles;
}
export async function verifyPublicSignedNativeRelease(args,{
  fetcher,run=spawnSync
}={}){
  // The pinned official gh verifier obtains GitHub's signed attestations.
  // Its online mode validates the currently named repository and avoids
  // persisting untrusted network metadata to a local filesystem.
  const candidate=args?.candidatePath,manifest=args?.manifestPath;
  if(typeof candidate!=='string'||!path.isAbsolute(candidate)
    ||typeof manifest!=='string'||!path.isAbsolute(manifest))
    fail('UNIVERSAL_NATIVE_SIGSTORE_ARGUMENT_INVALID');
  const previousCandidate=hashBoundNativeCandidate(candidate);
  // A test-injected transport is bounded and parsed, but never becomes proof.
  if(fetcher!==undefined)
    await publicNativeAttestationBundles(previousCandidate.sha256,{fetcher});
  return verifyNativeRelease(args,{previousCandidate,run});
}
