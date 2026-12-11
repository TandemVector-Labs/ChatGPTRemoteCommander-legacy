import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';

const G=1024n**3n;
export const TEN_GIB=10n*G;
const PEERS=new Set(['PC','Linux','MMZ','EmadServer','Amirreza']);
const LEGACY_DURABLE_PEERS=[...PEERS].filter(peer=>peer!=='MMZ');
const str=v=>typeof v==='string'&&v.length>0;
export function evaluateLargeTransfer({bytes,freeBytes,pendingBytes=0n,maxSourceBytes=16n*G,maxPendingBytes=64n*G,activeJobs=0,maxActiveJobs=3,role='send',backendCompatible=true}){
  if(typeof bytes!=='bigint'||bytes<=0n||!['send','receive'].includes(role))throw Error('INVALID_PREFLIGHT_REQUEST');
  if([freeBytes,pendingBytes,maxSourceBytes,maxPendingBytes].some(x=>typeof x!=='bigint'||x<0n))throw Error('INVALID_PREFLIGHT_STORAGE');
  if(!Number.isSafeInteger(activeJobs)||activeJobs<0||!Number.isSafeInteger(maxActiveJobs)||maxActiveJobs<1)throw Error('INVALID_PREFLIGHT_CONCURRENCY');
  // Conservative per-device estimate only: sender stages locally and publishes to its pair folder;
  // receiver may need Syncthing incoming temp + completed payload + a separate final copy.
  const multiplier=role==='receive'?3n:2n;
  const reservedBytes=bytes*multiplier+pendingBytes+2n*G;
  const checks={
    configuredFileSize:bytes<=maxSourceBytes,
    pendingCapacity:pendingBytes+bytes<=maxPendingBytes,
    singleLargeJobSlot:activeJobs<maxActiveJobs,
    diskHeadroom:freeBytes>=reservedBytes,
    compatibleDurableBackend:backendCompatible
  };
  return {safeToAttempt:Object.values(checks).every(Boolean),checks,reservedBytes,role,networkValidated:false,
    note:'Read-only local preflight, not a reservation. Run on BOTH sender and receiver; network throughput is not assessed.'};
}

function opt(a,k,def){const i=a.indexOf('--'+k);return i<0?def:a[i+1];}
function sameCanonicalPath(canonical,requested){
  const normalized=path.normalize(requested);
  return process.platform==='win32'
    ? canonical.toLowerCase()===normalized.toLowerCase()
    : canonical===normalized;
}
// The elected root, journal directories, and records must never be reached
// through lexical aliases. File accesses below use only the native real path.
function checkedDirectory(directory,{missing=false,root=false}={}){
  let canonical;
  try{canonical=fs.realpathSync.native(directory);}
  catch(error){
    if(missing&&error?.code==='ENOENT'){
      // A dangling symlink cannot impersonate an absent jobs directory.
      try{fs.lstatSync(directory);throw Error('PREFLIGHT_DIRECTORY_UNSAFE');}
      catch(e){if(e?.code==='ENOENT')return false;throw e;}
    }
    throw error;
  }
  if(!sameCanonicalPath(canonical,directory))throw Error('PREFLIGHT_DIRECTORY_UNSAFE');
  const entry=fs.lstatSync(canonical);
  if(!entry.isDirectory()||entry.isSymbolicLink())throw Error('PREFLIGHT_DIRECTORY_UNSAFE');
  if(root&&typeof process.getuid==='function'&&
    (entry.uid!==process.getuid()||(entry.mode&0o022)!==0))throw Error('PREFLIGHT_DIRECTORY_UNSAFE');
  return canonical;
}
function checkedRoot(root){
  const chain=[];
  for(let dir=root;;dir=path.dirname(dir)){
    chain.push(dir);
    if(path.dirname(dir)===dir)break;
  }
  for(const dir of chain.reverse())checkedDirectory(dir,{root:dir===root});
}
const MAX_RECORD_BYTES=1024*1024;
function readRecord(file){
  const deny=()=>{throw Error('PREFLIGHT_RECORD_UNSAFE');};
  // Open the untrusted leaf before its name can be used as evidence. A race
  // to a FIFO cannot block because the descriptor is nonblocking.
  const fd=fs.openSync(file,fs.constants.O_RDONLY
    |(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.nlink===b.nlink
    &&a.mode===b.mode&&a.size===b.size&&a.mtimeNs===b.mtimeNs
    &&a.ctimeNs===b.ctimeNs;
  try{
    const opened=fs.fstatSync(fd,{bigint:true});
    const leaf=fs.lstatSync(file,{bigint:true});
    const canonical=fs.realpathSync.native(file);
    if(!sameCanonicalPath(canonical,file)
      ||!opened.isFile()||opened.nlink!==1n
      ||opened.size<1n||opened.size>BigInt(MAX_RECORD_BYTES)
      ||!leaf.isFile()||leaf.isSymbolicLink()||!same(opened,leaf))deny();
    // Read exactly the pinned inode length; the extra EOF byte rejects growth.
    const data=Buffer.alloc(Number(opened.size)),probe=Buffer.alloc(1);
    let offset=0;
    while(offset<data.length){
      const n=fs.readSync(fd,data,offset,data.length-offset,offset);
      if(n<=0)deny();
      offset+=n;
    }
    if(fs.readSync(fd,probe,0,1,data.length)!==0)deny();
    const after=fs.fstatSync(fd,{bigint:true});
    const linked=fs.lstatSync(file,{bigint:true});
    if(!same(opened,after)||!same(opened,linked)
      ||!sameCanonicalPath(fs.realpathSync.native(file),canonical))deny();
    return JSON.parse(data.toString('utf8'));
  }finally{fs.closeSync(fd);}
}
function readJournal(root){
  let pending=0n,active=0;
  const jobs=path.join(root,'jobs');
  const canonicalJobs=checkedDirectory(jobs,{missing:true});
  if(!canonicalJobs)return {pending,active};
  for(const p of fs.readdirSync(canonicalJobs,{withFileTypes:true})){
    if(!PEERS.has(p.name))continue;
    const peerDir=checkedDirectory(path.join(canonicalJobs,p.name));
    for(const j of fs.readdirSync(peerDir,{withFileTypes:true})){
      if(!j.name.endsWith('.json'))continue;
      if(!j.isFile()||j.isSymbolicLink())throw Error('UNSAFE_JOB_RECORD');
      const v=readRecord(path.join(peerDir,j.name));
      if(!Number.isSafeInteger(v.bytes)||v.bytes<0)throw Error('INVALID_JOB_RECORD');
      if(['PUBLISHED','CANCELLED'].includes(v.status))continue;
      pending+=BigInt(v.bytes);
      if(['QUEUED','COPYING','VERIFYING','CANCEL_REQUESTED'].includes(v.status))active++;
    }
  }
  return {pending,active};
}
// The caller-selected transfer root is data, NEVER a source of executable code.
// Check deployed worker bytes against this command's trusted bundled sibling,
// then run only the trusted executable for read-only capabilities.
// This is source identity, not an authorization or runtime-version promotion.
const MAX_TRUSTED_BACKEND_BYTES=1024*1024;
function checkedScriptDigest(file){
 let fd;
 const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.nlink===b.nlink
   &&a.mode===b.mode&&a.size===b.size&&a.mtimeNs===b.mtimeNs
   &&a.ctimeNs===b.ctimeNs;
 try{
  // Fail closed on renamed, hardlinked and non-regular backend source; digest
  // only data from the same descriptor that passed the independent lstat.
  fd=fs.openSync(file,fs.constants.O_RDONLY
    |(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  const opened=fs.fstatSync(fd,{bigint:true}),leaf=fs.lstatSync(file,{bigint:true});
  if(!opened.isFile()||opened.nlink!==1n||opened.size<1n
    ||opened.size>BigInt(MAX_TRUSTED_BACKEND_BYTES)
    ||!leaf.isFile()||leaf.isSymbolicLink()||!same(opened,leaf)
    ||!sameCanonicalPath(fs.realpathSync.native(file),file))return null;
  const h=createHash('sha256'),buffer=Buffer.alloc(65536);
  let remaining=Number(opened.size);
  try{
    while(remaining>0){
      const n=fs.readSync(fd,buffer,0,Math.min(remaining,buffer.length),null);
      if(n<=0)return null;
      h.update(buffer.subarray(0,n));remaining-=n;
    }
    // A longer file, including an appended payload, is never accepted.
    if(fs.readSync(fd,buffer,0,1,null)!==0)return null;
    if(!same(opened,fs.fstatSync(fd,{bigint:true}))
      ||!same(opened,fs.lstatSync(file,{bigint:true}))
      ||!sameCanonicalPath(fs.realpathSync.native(file),file))return null;
    return h.digest('hex');
  }finally{buffer.fill(0);}
 }catch{return null;}
 finally{if(fd!==undefined)fs.closeSync(fd);}
}
function compatible(root,alias,peer){
 const candidate=path.join(root,'durable-send.mjs');
 const trusted=fileURLToPath(new URL('./durable-send.mjs',import.meta.url));
 const expected=checkedScriptDigest(trusted);
 if(!expected||checkedScriptDigest(candidate)!==expected)return false;
 try{
   const out=execFileSync(process.execPath,[trusted,'capabilities'],{env:{...process.env,COMMANDER_TRANSFER_HOME:root},encoding:'utf8',timeout:4000,maxBuffer:4096,windowsHide:true,stdio:['ignore','pipe','ignore']});
   const v=JSON.parse(out);
   if(!v||v.schema!=='ctmesh-durable-v1'||v.contractVersion!==2||v.admissionQuotas!==true) return false;
   const peers=Object.hasOwn(v,'supportedPeers')?v.supportedPeers:LEGACY_DURABLE_PEERS;
   return Array.isArray(peers)&&peers.length>0&&peers.length<=PEERS.size&&
     peers.every(p=>PEERS.has(p))&&new Set(peers).size===peers.length&&peers.includes(alias)&&peers.includes(peer);
 }catch{return false;}
}
function main(){
 const argv=process.argv.slice(2);
 const requestedRoot=path.resolve(opt(argv,'root',process.env.COMMANDER_TRANSFER_HOME||
   (process.platform==='win32'?path.join(process.env.LOCALAPPDATA||os.homedir(),'CommanderTransferPilot'):path.join(os.homedir(),'.local/share/commander-transfer-pilot'))));
 const root=fs.realpathSync.native(requestedRoot);
 if(!sameCanonicalPath(root,requestedRoot))throw Error('PREFLIGHT_DIRECTORY_UNSAFE');
 const role=opt(argv,'role','send'),peer=opt(argv,'peer'),num=opt(argv,'bytes',TEN_GIB.toString());
 if(!PEERS.has(peer)||!/^[1-9][0-9]*$/.test(num))throw Error('INVALID_PREFLIGHT_ARGUMENTS');
 checkedRoot(root);
 const bytes=BigInt(num);
 const alias=readRecord(path.join(root,'node.json')).alias;
 if(!PEERS.has(alias)||alias===peer)throw Error('PREFLIGHT_PEER_IDENTITY_INVALID');
 const stat=fs.statfsSync(root,{bigint:true}),j=readJournal(root);
 const configMax=BigInt(opt(argv,'max-source-bytes',(16n*G).toString()));
 const configPending=BigInt(opt(argv,'max-pending-bytes',(64n*G).toString()));
 const maxJobs=Number(opt(argv,'max-active-jobs','3'));
 const result=evaluateLargeTransfer({bytes,freeBytes:stat.bavail*stat.bsize,pendingBytes:j.pending,
  maxSourceBytes:configMax,maxPendingBytes:configPending,activeJobs:j.active,maxActiveJobs:maxJobs,role,
  backendCompatible:compatible(root,alias,peer)});
 const response={schema:'ctmesh-large-preflight-v1',alias,peer,root,bytes:bytes.toString(),
   freeBytes:(stat.bavail*stat.bsize).toString(),pendingBytes:j.pending.toString(),
   reservedBytes:result.reservedBytes.toString(),safeToAttempt:result.safeToAttempt,
   checks:result.checks,networkValidated:false,warning:result.note};
 console.log(JSON.stringify(response));
 if(!response.safeToAttempt)process.exitCode=2;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{main()}catch(e){console.error('CTMESH_PREFLIGHT_ERROR:'+String(e.message||e));process.exitCode=1;}
}
