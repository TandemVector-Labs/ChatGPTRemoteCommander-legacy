#!/usr/bin/env node
// Durable local staging; Syncthing handles the encrypted peer data plane.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
process.umask(0o077);
// Core and the portable updater install this module inside the enrolled
// pilot root. The executing module's directory, not inherited environment
// data, is the authority for local queue/staging/publication paths.
const root=path.dirname(fileURLToPath(import.meta.url));
const configuredRoot=process.env.COMMANDER_TRANSFER_HOME;
const peers=['PC','Linux','MMZ','EmadServer','Amirreza'];
const re=/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,90}$/;
const [command,...args]=process.argv.slice(2);
const opt=k=>{const i=args.indexOf('--'+k);return i<0?undefined:args[i+1];};
const assertion=(test,code)=>{if(!test)throw Error(code);};
const within=(file,base)=>{const rel=path.relative(base,file);return rel===''||(rel!=='..'&&!rel.startsWith('..'+path.sep)&&!path.isAbsolute(rel));};
// Never follow a symlink inside the app-managed queue/staging/publication
// tree, even when the peer and transfer ID are valid.
function assertInternalDirectories(p){
 // Legacy launchers may still provide the enrolled canonical root.
 // Treat it only as a consistency assertion; never use it in filesystem
 // operations. A different absolute path or alias cannot select data.
 if(configuredRoot!==undefined){
  assertion(path.isAbsolute(configuredRoot),'TRANSFER_ROOT_ABSOLUTE_REQUIRED');
  assertion(path.relative(root,path.resolve(configuredRoot))==='','TRANSFER_ROOT_MISMATCH');
 }
 // Walk from the filesystem root down before touching a descendant.
 // Owner/ACL custody and concurrent mutation remain separate concerns.
 const ancestry=[];
 for(let dir=root;;dir=path.dirname(dir)){
  ancestry.push(dir);
  if(path.dirname(dir)===dir)break;
 }
 for(const dir of ancestry.reverse()){
  const entry=fs.lstatSync(dir);
  assertion(entry.isDirectory()&&!entry.isSymbolicLink(),'TRANSFER_ROOT_UNSAFE');
  if(dir===root && typeof process.getuid==='function'){
   assertion(entry.uid===process.getuid()&&(entry.mode&0o022)===0,'TRANSFER_ROOT_CUSTODY_UNSAFE');
  }
 }
 const directories=[
  path.join(root,'jobs'),p.jobDir,
  path.join(root,'staging'),p.stageDir,
  path.join(root,'pairs'),path.dirname(path.dirname(p.destination)),
  path.dirname(p.destination),p.destination
 ];
 for(const dir of directories){
  assertion(within(dir,root),'TRANSFER_DIRECTORY_UNSAFE');
  let st;
  try{st=fs.lstatSync(dir);}
  catch(e){if(e?.code==='ENOENT')continue;throw e;}
  assertion(st.isDirectory()&&!st.isSymbolicLink(),'TRANSFER_DIRECTORY_UNSAFE');
 }
 // App-managed leaves must not alias another file, even if all ancestors
 // are real directories. This is a preexisting-layout check, not race-free
 // path resolution or Windows ACL validation.
 for(const file of [path.join(root,'node.json'),path.join(root,'jobs','.admission.lock'),
  p.record,p.lock,p.part,path.join(p.destination,'payload.bin'),path.join(p.destination,'manifest.json')]){
  assertInternalFile(file);
 }
}
function assertInternalFile(file){
 assertion(within(file,root),'TRANSFER_FILE_UNSAFE');
 // A pathname stat racing an atomic rename/unlink can observe the old
 // regular inode with zero links. Re-observe that transient snapshot only.
 // Never accept a zero-link, hard-linked, symlinked or non-regular inode.
 for(let attempt=0;attempt<3;attempt++){
  let st;
  try{st=fs.lstatSync(file);}
  catch(e){if(e?.code==='ENOENT')return;throw e;}
  assertion(st.isFile()&&!st.isSymbolicLink(),'TRANSFER_FILE_UNSAFE');
  if(st.nlink===1)return;
  if(st.nlink!==0)break;
 }
 throw Error('TRANSFER_FILE_UNSAFE');
}
function safePaths(peer,id){
 assertion(peers.includes(peer)&&re.test(String(id||'')),'INVALID_TRANSFER_ID_OR_PEER');
 const jobDir=path.join(root,'jobs',peer);
 const stageDir=path.join(root,'staging',peer);
 const p={jobDir,stageDir,record:path.join(jobDir,id+'.json'),lock:path.join(jobDir,id+'.lock'),part:path.join(stageDir,id+'.part'),destination:path.join(root,'pairs',peer,'transfers',id)};
 assertInternalDirectories(p);
 return p;
}
const recordRead=p=>{assertInternalFile(p.record);return JSON.parse(fs.readFileSync(p.record,'utf8'));};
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
 assertInternalFile(p.record);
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
   const file=path.join(dir,peerDir.name,item.name);
   assertInternalFile(file);
   const j=JSON.parse(fs.readFileSync(file,'utf8'));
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
const running=pid=>{if(!Number.isInteger(pid)||pid<=0)return false;try{process.kill(pid,0);return true;}catch(e){return e.code==='EPERM';}};
function launch(p){
 const child=spawn(process.execPath,[fileURLToPath(import.meta.url),'work','--peer',path.basename(p.jobDir),'--id',path.basename(p.record,'.json')],{
   cwd:root,env:{...process.env,COMMANDER_TRANSFER_HOME:root},detached:true,stdio:'ignore',windowsHide:true});
 child.on('error',()=>{});
 child.unref();
 return child.pid;
}
const transferFileFlags=(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0);
function transferSnapshot(fd,file){
 const opened=fs.fstatSync(fd,{bigint:true}),current=fs.lstatSync(file,{bigint:true});
 assertion(opened.isFile()&&current.isFile()&&sameTransferSnapshot(opened,current),
  'TRANSFER_FILE_CHANGED');
 return opened;
}
function sameTransferSnapshot(a,b){
 return a.dev===b.dev&&a.ino===b.ino&&a.nlink===b.nlink
  &&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
}
function checkedSource(fd,file,job){
 const st=fs.fstatSync(fd);
 assertion(st.isFile()&&st.size===job.bytes&&st.mtimeMs===job.mtimeMs
  &&st.ino===job.ino&&st.dev===job.dev,'SOURCE_CHANGED');
 return transferSnapshot(fd,file);
}
function hash(file,job){
 const sha=crypto.createHash('sha256'),buf=Buffer.alloc(4*1024*1024);
 const fd=fs.openSync(file,fs.constants.O_RDONLY|transferFileFlags);
 try{
  const before=job?checkedSource(fd,file,job):transferSnapshot(fd,file);
  let remaining=before.size;
  while(remaining>0n){
   const wanted=remaining>BigInt(buf.length)?buf.length:Number(remaining);
   const n=fs.readSync(fd,buf,0,wanted,null);
   assertion(n>0,'TRANSFER_FILE_CHANGED');
   sha.update(buf.subarray(0,n));remaining-=BigInt(n);
  }
  assertion(sameTransferSnapshot(before,transferSnapshot(fd,file)),'TRANSFER_FILE_CHANGED');
  return sha.digest('hex');
 }finally{buf.fill(0);fs.closeSync(fd);}
}
function readTransferManifest(file){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|transferFileFlags);
 try{
  const before=transferSnapshot(fd,file);
  assertion(before.nlink===1n&&before.size>0n&&before.size<=65536n,'PUBLISHED_MANIFEST_DIFFERENT');
  const bytes=Buffer.alloc(Number(before.size));
  for(let offset=0;offset<bytes.length;){
   const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
   assertion(count>0,'PUBLISHED_MANIFEST_DIFFERENT');
   offset+=count;
  }
  assertion(sameTransferSnapshot(before,transferSnapshot(fd,file)),'PUBLISHED_MANIFEST_DIFFERENT');
  return JSON.parse(bytes.toString('utf8'));
 }finally{fs.closeSync(fd);}
}
function openPartial(file){
 try{return fs.openSync(file,fs.constants.O_RDWR|transferFileFlags);}
 catch(e){if(e?.code!=='ENOENT')throw e;}
 return fs.openSync(file,fs.constants.O_RDWR|fs.constants.O_CREAT|fs.constants.O_EXCL
  |transferFileFlags,0o600);
}
function noExistingArtifact(p){assertion(!fs.existsSync(p.destination),'TRANSFER_ALREADY_PUBLISHED');}
function copyJob(p,j){
 assertInternalDirectories(p);
 fs.mkdirSync(p.stageDir,{recursive:true});
 const source=checkInput(j);
 const existingPayload=path.join(p.destination,'payload.bin');
 const existingManifest=path.join(p.destination,'manifest.json');
 if(fs.existsSync(existingPayload)){
  assertion(fs.lstatSync(existingPayload).isFile(),'PUBLISHED_PAYLOAD_INVALID');
  const verified=hash(source,j);
  assertion(hash(existingPayload)===verified,'PUBLISHED_PAYLOAD_HASH_MISMATCH');
  const expected={schema:'ctmesh-v1',id:j.id,from:j.from,to:j.peer,name:j.name,bytes:j.bytes,sha256:verified,createdAt:j.createdAt};
  try{
    fs.writeFileSync(existingManifest,JSON.stringify(expected)+'\n',{flag:'wx',mode:0o600});
  }catch(error){
    if(error?.code!=='EEXIST')throw error;
    const manifest=readTransferManifest(existingManifest);
    assertion(JSON.stringify(manifest)===JSON.stringify(expected),'PUBLISHED_MANIFEST_DIFFERENT');
  }
  j.sha256=verified;j.copiedBytes=j.bytes;j.status='PUBLISHED';save(p,j);return;
 }
 assertInternalFile(p.part);
 const input=fs.openSync(source,fs.constants.O_RDONLY|transferFileFlags);
 let out;
 const buf=Buffer.alloc(4*1024*1024);
 try{
  const sourceBefore=checkedSource(input,source,j);
  out=openPartial(p.part);
  const partial=transferSnapshot(out,p.part);
  assertion(partial.nlink===1n&&partial.size<=BigInt(j.bytes),'PARTIAL_TOO_LARGE');
  let offset=Number(partial.size);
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
  assertion(sameTransferSnapshot(sourceBefore,checkedSource(input,source,j)),'SOURCE_CHANGED');
  const partialAfter=transferSnapshot(out,p.part);
  assertion(partialAfter.nlink===1n&&partialAfter.size===BigInt(j.bytes),
   'TRANSFER_FILE_CHANGED');
 }finally{buf.fill(0);fs.closeSync(input);if(out!==undefined)fs.closeSync(out);}
 checkInput(j);
 j.status='VERIFYING';j.copiedBytes=j.bytes;save(p,j);
 const sourceSha=hash(source,j),partSha=hash(p.part);
 assertion(sourceSha===partSha,'STAGING_HASH_MISMATCH');
 checkInput(j);
 const recent=recordRead(p);
 if(['CANCEL_REQUESTED','CANCELLED'].includes(recent.status)){j.status='CANCELLED';save(p,j);return;}
 assertInternalDirectories(p);
 fs.mkdirSync(path.dirname(p.destination),{recursive:true});
 if(fs.existsSync(p.destination)){
  const entry=fs.lstatSync(p.destination);
  assertion(entry.isDirectory()&&!entry.isSymbolicLink(),'TRANSFER_PUBLICATION_PATH_UNSAFE');
  assertion(fs.readdirSync(p.destination).length===0,'TRANSFER_ALREADY_PUBLISHED');
 }else fs.mkdirSync(p.destination,{recursive:false});
 const payload=path.join(p.destination,'payload.bin');
 atomicRename(p.part,payload);
 const manifest={schema:'ctmesh-v1',id:j.id,from:j.from,to:j.peer,name:j.name,bytes:j.bytes,sha256:sourceSha,createdAt:j.createdAt};
 fs.writeFileSync(path.join(p.destination,'manifest.json'),JSON.stringify(manifest)+'\n',{flag:'wx',mode:0o600});
 j.sha256=sourceSha;j.status='PUBLISHED';save(p,j);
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
  // The worker can commit a newer journal before its exit is observed.
  const latest=recordRead(p);
  if(JSON.stringify(latest)!==JSON.stringify(j))return latest;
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
  // Do not turn a completed or otherwise changed journal into a stale recovery state.
  const latest=recordRead(p);
  if(JSON.stringify(latest)!==JSON.stringify(j))return latest;
  j.status='INTERRUPTED';j.errorCode='WORKER_EXITED';save(p,j);
 }
 return j;
}
try{
 if(command==='capabilities'){
  reply({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,
    supports:['enqueue','job-status','resume','cancel'],supportedPeers:[...peers],workerPersistence:true,hashVerification:'sha256'});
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
 }else if(command==='work'){worker(p);}
 else if(command==='job-status'){
  reply(summary(inspect(p)));
 }else if(command==='resume'){
  const j=inspect(p);
  assertion(['FAILED','INTERRUPTED'].includes(j.status),'NOT_RESUMABLE');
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
