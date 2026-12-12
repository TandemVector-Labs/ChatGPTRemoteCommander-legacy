#!/usr/bin/env node
// Durable local staging; Syncthing handles the encrypted peer data plane.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
process.umask(0o077);
const [command,...args]=process.argv.slice(2);
// The installed durable CLI is stored directly inside the Core-approved pilot
// root. Bind all file operations to that installation, not to an arbitrary
// COMMANDER_TRANSFER_HOME inherited by a child or supplied to standalone CLI.
// A source-checkout candidate may still answer capability probes before install.
const root=fs.realpathSync.native(path.dirname(fileURLToPath(import.meta.url)));
if(command!=='capabilities'&&process.env.COMMANDER_TRANSFER_HOME!==undefined){
 const declared=process.env.COMMANDER_TRANSFER_HOME;
 let resolved='';
 if(path.isAbsolute(declared)){
  // Windows may supply an 8.3 short alias (RUNNER~1) for the installed
  // directory. Comparing its raw spelling to the native-canonical script
  // location fails for the same object. Never USE the declaration as a root.
  try{resolved=fs.realpathSync.native(path.resolve(declared));}catch{}
 }
 const same=process.platform==='win32'
  ?resolved.toLowerCase()===root.toLowerCase():resolved===root;
 if(!same)throw Error('TRANSFER_ROOT_DECLARATION_MISMATCH');
}
const peers=['PC','Linux','EmadServer','Amirreza'];
const re=/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,90}$/;
const opt=k=>{const i=args.indexOf('--'+k);return i<0?undefined:args[i+1];};
const assertion=(test,code)=>{if(!test)throw Error(code);};
const within=(file,base)=>{const rel=path.relative(base,file);return rel===''||(rel!=='..'&&!rel.startsWith('..'+path.sep)&&!path.isAbsolute(rel));};
function safePaths(peer,id){
 assertion(peers.includes(peer)&&re.test(String(id||'')),'INVALID_TRANSFER_ID_OR_PEER');
 const jobDir=path.join(root,'jobs',peer);
 const stageDir=path.join(root,'staging',peer);
 return {jobDir,stageDir,record:path.join(jobDir,id+'.json'),lock:path.join(jobDir,id+'.lock'),part:path.join(stageDir,id+'.part'),destination:path.join(root,'pairs',peer,'transfers',id)};
}
const recordRead=p=>JSON.parse(fs.readFileSync(p.record,'utf8'));
function atomicRename(from,to){
 let last;
 const sleeper=new Int32Array(new SharedArrayBuffer(4));
 for(let n=0;n<15;n++){
  try{fs.renameSync(from,to);return;}
  catch(e){
   last=e;
   if(!['EPERM','EBUSY','EACCES'].includes(e.code))throw e;
   Atomics.wait(sleeper,0,0,30+20*n);
  }
 }
 throw last;
}
function save(p,record){
 if(fs.existsSync(p.record) && !['PUBLISHED','CANCELLED','CANCEL_REQUESTED'].includes(record.status)){
  const last=recordRead(p);
  if(['CANCEL_REQUESTED','CANCELLED'].includes(last.status) && !(record.status==='INTERRUPTED' && record.errorCode==='PUBLISH_RECOVERY_REQUIRED'))record.status='CANCEL_REQUESTED';
 }
 const tmp=p.record+'.'+process.pid+'.'+crypto.randomUUID()+'.tmp';
 fs.writeFileSync(tmp,JSON.stringify(record)+'\n',{flag:'wx',mode:0o600});
 atomicRename(tmp,p.record);
}
const summary=j=>({schema:'ctmesh-durable-v1',id:j.id,peer:j.peer,status:j.status,bytes:j.bytes,copiedBytes:j.copiedBytes||0,percent:j.bytes?Math.min(100,Math.floor((j.copiedBytes||0)*100/j.bytes)):100,sha256:j.sha256||null,errorCode:j.errorCode||null});
const reply=j=>console.log(JSON.stringify(j));

const quotas={
 maxSourceBytes:Number(opt('max-source-bytes')??16*1024**3),
 maxPendingBytes:Number(opt('max-pending-bytes')??64*1024**3),
 maxActiveJobs:Number(opt('max-active-jobs')??3)
};
function enforceAdmission(bytes){
 for(const [key,n] of Object.entries(quotas))assertion(Number.isSafeInteger(n)&&n>=1,'QUOTA_INVALID_'+key);
 assertion(quotas.maxSourceBytes<=quotas.maxPendingBytes,'QUOTA_INCONSISTENT');
 assertion(bytes<=quotas.maxSourceBytes,'TRANSFER_SOURCE_SIZE_QUOTA');
 let pending=0,active=0;
 const dir=path.join(root,'jobs');
 for(const peerDir of fs.readdirSync(dir,{withFileTypes:true})){
  if(!peerDir.isDirectory()||!peers.includes(peerDir.name))continue;
  for(const item of fs.readdirSync(path.join(dir,peerDir.name),{withFileTypes:true})){
   if(!item.name.endsWith('.json'))continue;
   assertion(item.isFile()&&!item.isSymbolicLink(),'QUEUE_RECORD_UNSAFE');
   const j=JSON.parse(fs.readFileSync(path.join(dir,peerDir.name,item.name),'utf8'));
   assertion(Number.isSafeInteger(j.bytes)&&j.bytes>=0,'QUEUE_RECORD_INVALID');
   if(['PUBLISHED','CANCELLED'].includes(j.status))continue;
   pending+=j.bytes;
   assertion(Number.isSafeInteger(pending),'QUEUE_BYTES_OVERFLOW');
   if(['QUEUED','COPYING','VERIFYING','CANCEL_REQUESTED'].includes(j.status))active++;
  }
 }
 assertion(pending+bytes<=quotas.maxPendingBytes,'TRANSFER_PENDING_BYTES_QUOTA');
 assertion(active<quotas.maxActiveJobs,'TRANSFER_CONCURRENT_JOBS_QUOTA');
 const disk=fs.statfsSync(root,{bigint:true});
 const available=disk.bavail*disk.bsize;
 // Reserve capacity for existing uncompleted jobs as well as this new one.
 assertion(available>=BigInt(pending)+BigInt(bytes)+64n*1024n*1024n,'TRANSFER_DISK_SPACE_QUOTA');
}

function checkInput(j){
 const input=fs.realpathSync.native(j.path),allow=fs.realpathSync.native(j.sourceRoot);
 assertion(within(input,allow),'SOURCE_SCOPE_CHANGED');
 const st=fs.lstatSync(input);
 assertion(st.isFile()&&!st.isSymbolicLink(),'SOURCE_NOT_REGULAR');
 assertion(st.size===j.bytes&&st.mtimeMs===j.mtimeMs&&st.ino===j.ino&&st.dev===j.dev,'SOURCE_CHANGED');
 return input;
}
// Verify the exact OS-opened handles, not just paths checked before open.
// O_NOFOLLOW rejects Linux symlink swaps; inode/dev comparisons guard other hosts.
function openValidatedCopyHandles(source,p,j){
 let input,out;
 const pinnedDirectories=[];
 try{
  let partPath=p.part;
  if(process.platform==='linux'){
    // Resolve each staging child relative to its pinned parent descriptor.
    // O_NOFOLLOW on the last component alone does not protect ancestors.
    const dflags=fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW;
    const rootFd=fs.openSync(root,dflags);pinnedDirectories.push(rootFd);
    const stageFd=fs.openSync('/proc/self/fd/'+rootFd+'/staging',dflags);pinnedDirectories.push(stageFd);
    const peer=path.basename(p.stageDir);
    assertion(peers.includes(peer),'STAGING_PEER_INVALID');
    const peerFd=fs.openSync('/proc/self/fd/'+stageFd+'/'+peer,dflags);pinnedDirectories.push(peerFd);
    partPath='/proc/self/fd/'+peerFd+'/'+path.basename(p.part);
  }
  const before=fs.existsSync(partPath)?fs.lstatSync(partPath):null;
  assertion(!before||(before.isFile()&&!before.isSymbolicLink()),'BAD_PARTIAL_FILE');
  const nofollow=fs.constants.O_NOFOLLOW||0;
  input=fs.openSync(source,fs.constants.O_RDONLY|nofollow);
  const actual=fs.fstatSync(input);
  assertion(actual.isFile()&&actual.size===j.bytes&&actual.dev===j.dev
    &&actual.ino===j.ino&&actual.mtimeMs===j.mtimeMs,'SOURCE_CHANGED_AFTER_OPEN');
  const flags=fs.constants.O_RDWR|nofollow|
    (before?0:(fs.constants.O_CREAT|fs.constants.O_EXCL));
  out=fs.openSync(partPath,flags,0o600);
  const opened=fs.fstatSync(out);
  assertion(opened.isFile()&&opened.nlink===1
    &&(!before||(opened.dev===before.dev&&opened.ino===before.ino)),
    'BAD_PARTIAL_FILE');
  return {input,out,partPath,pinnedDirectories};
 }catch(error){
  if(out!==undefined)fs.closeSync(out);
  if(input!==undefined)fs.closeSync(input);
  for(const fd of pinnedDirectories.reverse())fs.closeSync(fd);
  throw error;
 }
}
const running=pid=>{if(!Number.isInteger(pid)||pid<=0)return false;try{process.kill(pid,0);return true;}catch(e){return e.code==='EPERM';}};
function launch(p){
 const child=spawn(process.execPath,[fileURLToPath(import.meta.url),'work','--peer',path.basename(p.jobDir),'--id',path.basename(p.record,'.json')],{
   cwd:process.platform==='win32'?os.tmpdir():root,env:{...process.env,COMMANDER_TRANSFER_HOME:root},detached:true,stdio:'ignore',windowsHide:true});
 child.on('error',()=>{});
 child.unref();
 return child.pid;
}
function hash(file){
 const sha=crypto.createHash('sha256'),fd=fs.openSync(file,'r'),buf=Buffer.allocUnsafe(4*1024*1024);
 try{for(let n;(n=fs.readSync(fd,buf,0,buf.length,null))>0;)sha.update(buf.subarray(0,n));}finally{fs.closeSync(fd);}
 return sha.digest('hex');
}
function noExistingArtifact(p){assertion(!fs.existsSync(p.destination),'TRANSFER_ALREADY_PUBLISHED');}
// Keep both ends of a Linux publication inside directories opened relative to the
// same root descriptor. A final-component O_NOFOLLOW is insufficient for parents.
function openPublicationPaths(p,pinnedDirectories,{recovery=false}={}){
 const normalPayload=path.join(p.destination,'payload.bin');
 const normalManifest=path.join(p.destination,'manifest.json');
 if(process.platform!=='linux'){
  fs.mkdirSync(path.dirname(p.destination),{recursive:true});
  if(fs.existsSync(p.destination)){
   const entry=fs.lstatSync(p.destination);
   assertion(entry.isDirectory()&&!entry.isSymbolicLink(),'TRANSFER_PUBLICATION_PATH_UNSAFE');
   if(!recovery)assertion(fs.readdirSync(p.destination).length===0,'TRANSFER_ALREADY_PUBLISHED');
  }else{
   assertion(!recovery,'PUBLISHED_PAYLOAD_MISSING');
   fs.mkdirSync(p.destination,{recursive:false});
  }
  return {payload:normalPayload,manifest:normalManifest,close:()=>{}};
 }
 assertion(pinnedDirectories.length>=(recovery?1:3),'STAGING_DESCRIPTOR_MISSING');
 const peer=path.basename(p.stageDir),id=path.basename(p.record,'.json');
 assertion(peers.includes(peer)&&re.test(id),'INVALID_TRANSFER_ID_OR_PEER');
 const owned=[];
 try{
  const flags=fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW;
  let parent=pinnedDirectories[0];
  for(const component of ['pairs',peer,'transfers',id]){
   const child='/proc/self/fd/'+parent+'/'+component;
   if(!recovery){try{fs.mkdirSync(child,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}}
   const fd=fs.openSync(child,flags);
   owned.push(fd);
   parent=fd;
  }
  const directory='/proc/self/fd/'+parent;
  const entries=fs.readdirSync(directory);
  if(recovery){
   assertion(entries.includes('payload.bin')&&entries.every(x=>x==='payload.bin'||x==='manifest.json'),'PUBLISHED_RECOVERY_DIR_UNSAFE');
  }else assertion(entries.length===0,'TRANSFER_ALREADY_PUBLISHED');
  return {payload:directory+'/payload.bin',manifest:directory+'/manifest.json',
   close:()=>{for(const fd of owned.reverse())fs.closeSync(fd);}};
 }catch(error){
  for(const fd of owned.reverse())fs.closeSync(fd);
  throw error;
 }
}
function assertPublicationScope(p,publication){
 if(process.platform!=='linux')return;
 const pinned=fs.realpathSync.native(path.dirname(publication.payload));
 const current=fs.realpathSync.native(p.destination);
 assertion(pinned===current,'PUBLISH_SCOPE_CHANGED');
}
function copyJob(p,j){
 fs.mkdirSync(p.stageDir,{recursive:true});
 const source=checkInput(j);
 const existingPayload=path.join(p.destination,'payload.bin');
 if(fs.existsSync(existingPayload)){
  const pinnedDirectories=[];
  let publication;
  try{
   if(process.platform==='linux'){
    const flags=fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW;
    pinnedDirectories.push(fs.openSync(root,flags));
   }
   publication=openPublicationPaths(p,pinnedDirectories,{recovery:true});
   const entry=fs.lstatSync(publication.payload);
   assertion(entry.isFile()&&!entry.isSymbolicLink(),'PUBLISHED_PAYLOAD_INVALID');
   const verified=hash(source);
   assertion(hash(publication.payload)===verified,'PUBLISHED_PAYLOAD_HASH_MISMATCH');
   assertPublicationScope(p,publication);
   const expected={schema:'ctmesh-v1',id:j.id,from:j.from,to:j.peer,name:j.name,bytes:j.bytes,sha256:verified,createdAt:j.createdAt};
   if(fs.existsSync(publication.manifest)){
    const m=JSON.parse(fs.readFileSync(publication.manifest,'utf8'));
    assertion(JSON.stringify(m)===JSON.stringify(expected),'PUBLISHED_MANIFEST_DIFFERENT');
   }else{fs.writeFileSync(publication.manifest,JSON.stringify(expected)+'\n',{flag:'wx',mode:0o600});}
   assertion(hash(publication.payload)===verified,'PUBLISHED_PAYLOAD_HASH_MISMATCH');
   assertPublicationScope(p,publication);
   j.sha256=verified;j.copiedBytes=j.bytes;j.status='PUBLISHED';save(p,j);return;
  }finally{
   if(publication)publication.close();
   for(const fd of pinnedDirectories.reverse())fs.closeSync(fd);
  }
 }
 const {input,out,partPath,pinnedDirectories}=openValidatedCopyHandles(source,p,j);
 try{
  let offset;
  try{
   offset=fs.fstatSync(out).size;
   assertion(offset<=j.bytes,'PARTIAL_TOO_LARGE');
   const buf=Buffer.allocUnsafe(4*1024*1024);
  j.status='COPYING';j.pid=process.pid;j.copiedBytes=offset;save(p,j);
  while(offset<j.bytes){
   // A cancellation is durable, not an OS-level termination of a shared process.
   const current=recordRead(p);if(['CANCEL_REQUESTED','CANCELLED'].includes(current.status)){j.status='CANCELLED';j.copiedBytes=offset;save(p,j);return;}
   const size=Math.min(buf.length,j.bytes-offset);
   const bytes=fs.readSync(input,buf,0,size,offset);
   assertion(bytes===size,'SHORT_SOURCE_READ');
   let written=0;while(written<bytes){written+=fs.writeSync(out,buf,written,bytes-written,offset+written);}
   offset+=bytes;
   if(offset-j.copiedBytes>=16*1024*1024 || offset===j.bytes){fs.fsyncSync(out);j.copiedBytes=offset;save(p,j);}
  }
  fs.fsyncSync(out);
 }finally{fs.closeSync(input);fs.closeSync(out);}
 checkInput(j);
 j.status='VERIFYING';j.copiedBytes=j.bytes;save(p,j);
 const sourceSha=hash(source),partSha=hash(partPath);
 assertion(sourceSha===partSha,'STAGING_HASH_MISMATCH');
 checkInput(j);
 const recent=recordRead(p);
 if(['CANCEL_REQUESTED','CANCELLED'].includes(recent.status)){j.status='CANCELLED';save(p,j);return;}
 const publication=openPublicationPaths(p,pinnedDirectories);
 try{
  atomicRename(partPath,publication.payload);
  assertion(hash(publication.payload)===sourceSha,'PUBLISHED_PAYLOAD_HASH_MISMATCH');
  assertPublicationScope(p,publication);
  const manifest={schema:'ctmesh-v1',id:j.id,from:j.from,to:j.peer,name:j.name,bytes:j.bytes,sha256:sourceSha,createdAt:j.createdAt};
  fs.writeFileSync(publication.manifest,JSON.stringify(manifest)+'\n',{flag:'wx',mode:0o600});
  assertPublicationScope(p,publication);
  j.sha256=sourceSha;j.status='PUBLISHED';save(p,j);
 }finally{publication.close();}
 }finally{
  // Pin staging ancestry until its verified payload has been published.
  for(const fd of pinnedDirectories.reverse())fs.closeSync(fd);
 }
}
// Windows directory guardian: access-based non-delete-sharing leases are held
// by the PowerShell supervisor for the whole worker lifetime. Fail closed if
// PowerShell 7 or a safe, non-reparse directory component is unavailable.
// The internal acknowledgement is for the guardian's child only; it is not
// a security boundary against a hostile process already running as this UID.
const windowsDirectoryGuard=String.raw`$ErrorActionPreference='Stop'
$Root=[IO.Path]::GetFullPath([string]$env:CTMESH_GUARD_ROOT)
$Peer=[string]$env:CTMESH_GUARD_PEER
$Id=[string]$env:CTMESH_GUARD_ID
$Node=[string]$env:CTMESH_GUARD_NODE
$Worker=[string]$env:CTMESH_GUARD_ENTRY
if($Root.StartsWith('\\') -or -not [IO.Path]::IsPathFullyQualified($Root)){throw 'WINDOWS_UNC_ROOT_UNSUPPORTED'}
if($Peer -notin @('PC','Linux','EmadServer','Amirreza') -or $Id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,90}$'){throw 'WINDOWS_GUARD_INVALID_ID'}
$code=@'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class TvlMeshDirGuard {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="CreateFileW")]
 public static extern SafeFileHandle Open(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [StructLayout(LayoutKind.Sequential)] public struct TAG {public uint FileAttributes;public uint ReparseTag;}
 [DllImport("kernel32.dll",SetLastError=true)]
 public static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,out TAG info,uint size);
}
'@
Add-Type -TypeDefinition $code -ErrorAction Stop
$handles=[Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]]::new()
$leaseMarker=$null
$leaseMarkerHandle=$null
function Pin([string]$p,[bool]$create){
 if($create -and -not [IO.Directory]::Exists($p)){[void][IO.Directory]::CreateDirectory($p)}
 # FILE_LIST_DIRECTORY|READ_ATTRIBUTES|SYNCHRONIZE, sharing READ|WRITE,
 # FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT (no DELETE sharing).
 $h=[TvlMeshDirGuard]::Open($p,0x00100081,3,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero)
 if($h.IsInvalid){throw ('WINDOWS_GUARD_DIRECTORY_OPEN_DENIED_'+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
 $info=New-Object 'TvlMeshDirGuard+TAG'
 if(-not [TvlMeshDirGuard]::GetFileInformationByHandleEx($h,9,[ref]$info,8)){$h.Dispose();throw 'WINDOWS_GUARD_HANDLE_INFO_DENIED'}
 if(($info.FileAttributes -band 0x400) -ne 0){$h.Dispose();throw 'WINDOWS_GUARD_REPARSE_COMPONENT_DENIED'}
 [void]$handles.Add($h)
}
try{
 $drive=[IO.Path]::GetPathRoot($Root)
 Pin $drive $false
 $cursor=$drive
 foreach($name in $Root.Substring($drive.Length).Split([IO.Path]::DirectorySeparatorChar,[StringSplitOptions]::RemoveEmptyEntries)){
  $cursor=[IO.Path]::Combine($cursor,$name)
  Pin $cursor $false
 }
 foreach($sub in @(@('jobs',$Peer),@('staging',$Peer),@('pairs',$Peer,'transfers',$Id))){
  $cursor=$Root
  foreach($name in $sub){$cursor=[IO.Path]::Combine($cursor,$name);Pin $cursor $true}
 }
 # The marker is removed only after every directory handle has been released.
 # A published job is readable earlier, but fixture teardown must await release.
 $leaseMarker=[IO.Path]::Combine($Root,'jobs',$Peer,$Id+'.guard')
 $leaseMarkerHandle=[IO.File]::Open($leaseMarker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 $psi=[Diagnostics.ProcessStartInfo]::new()
 $psi.FileName=$Node;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
 foreach($arg in @($Worker,'work','--peer',$Peer,'--id',$Id)){$psi.ArgumentList.Add($arg)}
 $psi.Environment['CTMESH_GUARD_HELD']='1'
 $proc=[Diagnostics.Process]::Start($psi)
 if(-not $proc){throw 'WINDOWS_GUARD_WORKER_NOT_STARTED'}
 Write-Output 'CTMESH_WIN_GUARD_CHILD_STARTED'
 $proc.WaitForExit()
 if($proc.ExitCode -ne 0){throw 'WINDOWS_GUARD_WORKER_NONZERO'}
}finally{
 for($i=$handles.Count-1;$i -ge 0;$i--){$handles[$i].Dispose()}
 if($leaseMarkerHandle){$leaseMarkerHandle.Dispose()}
 if($leaseMarker -and [IO.File]::Exists($leaseMarker)){[IO.File]::Delete($leaseMarker)}
}
`;
function windowsGuardedWork(p){
 const env={...process.env,CTMESH_GUARD_ROOT:root,
  CTMESH_GUARD_PEER:path.basename(p.jobDir),
  CTMESH_GUARD_ID:path.basename(p.record,'.json'),
  CTMESH_GUARD_NODE:process.execPath,CTMESH_GUARD_ENTRY:fileURLToPath(import.meta.url)};
 delete env.CTMESH_GUARD_HELD;
 const encoded=Buffer.from(windowsDirectoryGuard,'utf16le').toString('base64');
 const r=spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',encoded],{
  env,windowsHide:true,encoding:'utf8',maxBuffer:65536,stdio:['ignore','pipe','pipe']});
 if(r.error||r.status!==0){
  const error=Error('WINDOWS_DIRECTORY_GUARD_DENIED');
  error.guardChildStarted=Boolean(r.stdout?.includes('CTMESH_WIN_GUARD_CHILD_STARTED'));
  throw error;
 }
}
// An environment variable alone cannot attest that the native Windows lease
// supervisor is holding the ancestry. The supervisor exclusively locks a
// per-job marker for its full lifetime, so a normal unguarded child must fail
// closed rather than trust CTMESH_GUARD_HELD. This is NOT identity/ACL
// isolation against arbitrary code running as the same account.
function assertWindowsGuardianLease(p){
 assertion(process.platform==='win32','WINDOWS_GUARD_PLATFORM_INVALID');
 const marker=path.join(p.jobDir,path.basename(p.record,'.json')+'.guard');
 let st;
 try{st=fs.lstatSync(marker);}catch{throw Error('WINDOWS_DIRECTORY_GUARD_LEASE_UNVERIFIED');}
 assertion(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1,'WINDOWS_DIRECTORY_GUARD_LEASE_UNVERIFIED');
 let error=null;
 try{
  const fd=fs.openSync(marker,fs.constants.O_RDONLY);
  fs.closeSync(fd);
 }catch(e){error=e;}
 // Only an actual Windows sharing violation observed with an exclusive
 // FileShare.None handle is accepted. An existing/unlocked marker and ACL
 // access denial must never count as a valid native guardian.
 assertion(error?.code==='EBUSY','WINDOWS_DIRECTORY_GUARD_LEASE_UNVERIFIED');
}
function waitPreviousWindowsLease(p){
 if(process.platform!=='win32')return;
 const marker=path.join(p.jobDir,path.basename(p.record,'.json')+'.guard');
 const sleeper=new Int32Array(new SharedArrayBuffer(4));
 for(let i=0;i<200&&fs.existsSync(marker);i++)Atomics.wait(sleeper,0,0,20);
 assertion(!fs.existsSync(marker),'WINDOWS_PRIOR_GUARD_ACTIVE');
}
function worker(p){
 let lockFd;
 try{
  lockFd=fs.openSync(p.lock,'wx',0o600);
  fs.writeFileSync(lockFd,JSON.stringify({pid:process.pid})+'\n');
  const j=recordRead(p);
  assertion(['QUEUED','INTERRUPTED','FAILED'].includes(j.status),'JOB_NOT_RUNNABLE');
  try{copyJob(p,j);}catch(e){j.status='FAILED';j.errorCode=String(e?.message||e).slice(0,100);save(p,j);}
 }catch(e){if(e.code!=='EEXIST')throw e;}
 finally{if(lockFd!==undefined){fs.closeSync(lockFd);fs.rmSync(p.lock,{force:true});}}
}
function inspect(p){
 const j=recordRead(p);
 if(j.status==='CANCEL_REQUESTED' && !running(j.pid)){
  if(fs.existsSync(path.join(p.destination,'payload.bin'))){
   j.status='INTERRUPTED';j.errorCode='PUBLISH_RECOVERY_REQUIRED';save(p,j);return j;
  }
  j.status='CANCELLED';save(p,j);
  return j;
 }
 if(['COPYING','VERIFYING','QUEUED'].includes(j.status) && (
    (j.pid && !running(j.pid)) ||
    (!j.pid && Date.now()-Date.parse(j.createdAt)>30000 && (
      !fs.existsSync(p.lock)||!running(JSON.parse(fs.readFileSync(p.lock,'utf8')).pid)
    ))
  )){
  j.status='INTERRUPTED';j.errorCode='WORKER_EXITED';save(p,j);
 }
 return j;
}
try{
 if(command==='capabilities'){
  reply({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,
    supports:['enqueue','job-status','resume','cancel'],workerPersistence:true,hashVerification:'sha256'});
 }else{
 const peer=opt('peer'),id=opt('id'),p=safePaths(peer,id);
 if(command==='enqueue'){
  const source=opt('path'),sourceRoot=opt('source-root');
  assertion(typeof source==='string'&&path.isAbsolute(source)&&typeof sourceRoot==='string'&&path.isAbsolute(sourceRoot),'ABSOLUTE_PATH_REQUIRED');
  const real=fs.realpathSync.native(source),allow=fs.realpathSync.native(sourceRoot);
  assertion(within(real,allow),'SOURCE_PATH_NOT_ALLOWED');
  const st=fs.lstatSync(real);assertion(st.isFile()&&!st.isSymbolicLink(),'SOURCE_NOT_REGULAR');
  assertion(!/[\\/:*?"<>|\x00-\x1f]/.test(path.basename(real)),'UNSAFE_FILENAME');
  const node=JSON.parse(fs.readFileSync(path.join(root,'node.json'),'utf8'));
  assertion(peers.includes(node.alias)&&node.alias!==peer,'LOCAL_IDENTITY_INVALID');
  const jobsRoot=path.join(root,'jobs');
  fs.mkdirSync(jobsRoot,{recursive:true});
  fs.mkdirSync(p.jobDir,{recursive:true});
  const admissionLock=path.join(jobsRoot,'.admission.lock');
  // Exclusive reservation: concurrent enqueue processes cannot all pass the same quota snapshot.
  const admissionFd=fs.openSync(admissionLock,'wx',0o600);
  let j;
  try{
    fs.writeFileSync(admissionFd,JSON.stringify({pid:process.pid})+'\n');
    assertion(!fs.existsSync(p.destination),'TRANSFER_ALREADY_PUBLISHED');
    enforceAdmission(st.size);
    j={schema:'ctmesh-durable-v1',id,peer,from:node.alias,path:real,sourceRoot:allow,name:path.basename(real),
      bytes:st.size,mtimeMs:st.mtimeMs,ino:st.ino,dev:st.dev,copiedBytes:0,status:'QUEUED',createdAt:new Date().toISOString()};
    fs.writeFileSync(p.record,JSON.stringify(j)+'\n',{flag:'wx',mode:0o600});
  }finally{
    fs.closeSync(admissionFd);
    fs.rmSync(admissionLock,{force:true});
  }
  launch(p);
  reply(summary(j));
 }else if(command==='work'){
  if(process.platform==='win32'&&process.env.CTMESH_GUARD_HELD!=='1'){
   try{windowsGuardedWork(p);}
   catch(error){
    // Once a child actually started, leave its durable journal untouched:
    // a terminated child may have been classified INTERRUPTED and resumed.
    if(!error.guardChildStarted){
     const j=recordRead(p);
     if(j.status==='QUEUED'){
      j.status='FAILED';j.errorCode='WINDOWS_DIRECTORY_GUARD_DENIED';save(p,j);
     }
    }
    throw error;
   }
  }else{
   if(process.platform==='win32')assertWindowsGuardianLease(p);
   worker(p);
  }
 }
 else if(command==='job-status'){
  reply(summary(inspect(p)));
 }else if(command==='resume'){
  const j=inspect(p);
  assertion(['FAILED','INTERRUPTED'].includes(j.status),'NOT_RESUMABLE');
  waitPreviousWindowsLease(p);
  if(fs.existsSync(p.lock)){const old=JSON.parse(fs.readFileSync(p.lock,'utf8'));assertion(!running(old.pid),'JOB_STILL_RUNNING');fs.rmSync(p.lock);}
  checkInput(j);
  j.status='QUEUED';j.errorCode=null;j.pid=null;save(p,j);
  launch(p);reply(summary(j));
 }else if(command==='cancel'){
  const j=inspect(p);
  assertion(!['PUBLISHED','CANCELLED'].includes(j.status),'ALREADY_TERMINAL');
  assertion(!fs.existsSync(path.join(p.destination,'payload.bin')),'TRANSFER_PUBLISHED_RECOVERY_REQUIRED');
  j.status=j.status==='COPYING'||j.status==='VERIFYING'?'CANCEL_REQUESTED':'CANCELLED';
  save(p,j);reply(summary(j));
 }else{throw Error('UNKNOWN_COMMAND');}
 }
}catch(e){console.error('CTMESH_DURABLE_ERROR:'+String(e.message||e));process.exitCode=1;}
