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
// Structural owner-local guard: reject aliases before reading out-of-root
// journal bytes. Same-UID concurrent namespace mutation is outside this scope.
function safeDirectory(dir){
 if(!path.isAbsolute(dir))throw Error('PREFLIGHT_STORAGE_UNSAFE');
 for(let at=dir;;at=path.dirname(at)){
  const st=fs.lstatSync(at);
  if(!st.isDirectory()||st.isSymbolicLink())throw Error('PREFLIGHT_STORAGE_UNSAFE');
  if(path.dirname(at)===at)break;
 }
}
function readScopedRecord(file){
 safeDirectory(path.dirname(file));
 const before=fs.lstatSync(file);
 if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1||before.size<1||before.size>65536)
  throw Error('PREFLIGHT_RECORD_UNSAFE');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
 try{
  const live=fs.fstatSync(fd);
  if(!live.isFile()||live.nlink!==1||live.dev!==before.dev||live.ino!==before.ino||live.size!==before.size)
   throw Error('PREFLIGHT_RECORD_CHANGED');
  return JSON.parse(fs.readFileSync(fd,'utf8'));
 }finally{fs.closeSync(fd);}
}
function readJournal(root){
 let pending=0n,active=0;
 const jobs=path.join(root,'jobs');
 try{fs.lstatSync(jobs);}catch(e){if(e?.code==='ENOENT')return {pending,active};throw e;}
 safeDirectory(jobs);
 for(const p of fs.readdirSync(jobs,{withFileTypes:true})){
  if(!PEERS.has(p.name))continue;
  if(!p.isDirectory()||p.isSymbolicLink())throw Error('PREFLIGHT_STORAGE_UNSAFE');
  const peerJobs=path.join(jobs,p.name);
  safeDirectory(peerJobs);
  for(const j of fs.readdirSync(peerJobs,{withFileTypes:true})){
   if(!j.name.endsWith('.json'))continue;
   if(!j.isFile()||j.isSymbolicLink())throw Error('PREFLIGHT_RECORD_UNSAFE');
   const v=readScopedRecord(path.join(peerJobs,j.name));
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
 try{
  const before=fs.lstatSync(file);
  if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1
    ||before.size<1||before.size>MAX_TRUSTED_BACKEND_BYTES)return null;
  fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
  const live=fs.fstatSync(fd);
  if(!live.isFile()||live.nlink!==1||live.dev!==before.dev||live.ino!==before.ino
    ||live.size!==before.size)return null;
  const h=createHash('sha256'),buffer=Buffer.allocUnsafe(65536);
  let total=0;
  for(;;){
   const n=fs.readSync(fd,buffer,0,buffer.length,null);
   if(!n)break;
   total+=n;
   if(total>MAX_TRUSTED_BACKEND_BYTES)return null;
   h.update(buffer.subarray(0,n));
  }
  return total===before.size?h.digest('hex'):null;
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
 const root=path.resolve(opt(argv,'root',process.env.COMMANDER_TRANSFER_HOME||
   (process.platform==='win32'?path.join(process.env.LOCALAPPDATA||os.homedir(),'CommanderTransferPilot'):path.join(os.homedir(),'.local/share/commander-transfer-pilot'))));
 const role=opt(argv,'role','send'),peer=opt(argv,'peer'),num=opt(argv,'bytes',TEN_GIB.toString());
 if(!PEERS.has(peer)||!fs.existsSync(root)||!/^[1-9][0-9]*$/.test(num))throw Error('INVALID_PREFLIGHT_ARGUMENTS');
 const bytes=BigInt(num);
 safeDirectory(root);
 const alias=readScopedRecord(path.join(root,'node.json')).alias;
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
