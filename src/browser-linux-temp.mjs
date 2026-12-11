import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {findProcessesUsingBrowserProfile} from './browser-owned-processes.mjs';

// Conservative byte budget for Chromium's native private socket directory.
const SOCKET_TEMP_BUDGET=60;
const RECORD='.remote-commander-private-temp.json';
const kind='remote-commander-private-chromium-temp';
const validTemp=p=>typeof p==='string'&&/^\/tmp\/rcb-[A-Za-z0-9]{6}$/.test(p);
const fail=code=>{throw Error(code);};
function privateDirectory(dir){
 const s=fs.lstatSync(dir,{bigint:true});
 if(!s.isDirectory()||s.uid!==BigInt(process.getuid())||(s.mode&0o777n)!==0o700n)
  fail('BROWSER_PRIVATE_TEMP_IDENTITY_CHANGED');
 return {dev:String(s.dev),ino:String(s.ino)};
}
function sameIdentity(a,b){return a.dev===b.dev&&a.ino===b.ino;}
function readRecord(file){
 let fd;
 try{
  fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 }catch(e){if(e.code==='ENOENT')return null;throw e;}
 try{
  const s=fs.fstatSync(fd);
  if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o777)!==0o600||s.size<1||s.size>4096)
   fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
  const buf=Buffer.alloc(4097),n=fs.readSync(fd,buf,0,buf.length,0);
  if(n!==s.size||n>4096)fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
  try{return JSON.parse(buf.subarray(0,n).toString('utf8'));}
  catch{fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');}
 }finally{fs.closeSync(fd);}
}
function syncDirectory(dir){
 const fd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
 try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function writeRecord(dir,value){
 const file=path.join(dir,RECORD),fd=fs.openSync(file,'wx',0o600);
 try{fs.writeFileSync(fd,JSON.stringify(value)+'\n','utf8');fs.fsyncSync(fd);}
 catch(e){try{fs.unlinkSync(file);}catch{}throw e;}
 finally{fs.closeSync(fd);}
 syncDirectory(dir);
}
function verifyRoot(){
 const root=fs.lstatSync('/tmp');
 if(!root.isDirectory()||root.uid!==0||(root.mode&0o1000)!==0o1000)
  fail('BROWSER_PRIVATE_TEMP_UNAVAILABLE');
}
function removeExactTemp(dir,identity){
 let current;
 try{current=privateDirectory(dir);}catch(e){if(e.code==='ENOENT')fail('BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED');throw e;}
 if(!sameIdentity(current,identity))fail('BROWSER_PRIVATE_TEMP_IDENTITY_CHANGED');
 fs.rmSync(dir,{recursive:true,force:true,maxRetries:2,retryDelay:50});
}

// Only the existing exact owned profile is a recovery locator. Never enumerate
// or reap other /tmp directories by prefix, age, or PID from a disk record.
// Caller must already own/reconcile the profile; local same-UID tampering is
// not cryptographically authenticated by these records.
export function recoverOwnedChromiumTemp(profileDir,{expectedRecord}={}){
 if(process.platform!=='linux')return {status:'NOT_APPLICABLE'};
 const profile=path.resolve(profileDir),file=path.join(profile,RECORD);
 const record=readRecord(file);
 if(record===null)return {status:'NO_RECORD'};
 if(expectedRecord&&JSON.stringify(record)!==JSON.stringify(expectedRecord))
  fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
 verifyRoot();
 if(record?.schema!==1||record.kind!==kind||record.profile!==profile||
    record.uid!==process.getuid()||!validTemp(record.temp)||
    typeof record.nonce!=='string'||!(/^[a-f0-9]{64}$/.test(record.nonce))||
    !sameIdentity(privateDirectory(profile),record.profileIdentity??{}))
  fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
 if(findProcessesUsingBrowserProfile(profile).length)
  fail('BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED');
 let identity;
 try{identity=privateDirectory(record.temp);}
 catch(e){if(e.code==='ENOENT')fail('BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED');throw e;}
 if(!sameIdentity(identity,record.tempIdentity??{}))fail('BROWSER_PRIVATE_TEMP_IDENTITY_CHANGED');
 const proof=readRecord(path.join(record.temp,RECORD));
 if(!proof||JSON.stringify(proof)!==JSON.stringify(record))
  fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
 removeExactTemp(record.temp,record.tempIdentity);
 fs.unlinkSync(file);
 syncDirectory(profile);
 return {status:'REMOVED'};
}

export function prepareOwnedChromiumTemp({platform=process.platform,isolated,headless,
 tmpdir=os.tmpdir(),env=process.env,profileDir}={}){
 if(platform!=='linux'||isolated!==true||headless!==true||
    Buffer.byteLength(tmpdir)<=SOCKET_TEMP_BUDGET)
   return {env,policy:'INHERITED',privateTempDir:null,release(){}};
 verifyRoot();
 const profile=profileDir===undefined?null:path.resolve(profileDir);
 const profileIdentity=profile?privateDirectory(profile):null;
 if(profile&&readRecord(path.join(profile,RECORD))!==null)
  fail('BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED');
 const dir=fs.mkdtempSync('/tmp/rcb-');
 const identity=privateDirectory(dir);
 let record=null;
 if(profile){
  record={schema:1,kind,profile,profileIdentity,temp:dir,tempIdentity:identity,
   uid:process.getuid(),nonce:randomBytes(32).toString('hex')};
  try{writeRecord(dir,record);writeRecord(profile,record);}
  catch(e){removeExactTemp(dir,identity);throw e;}
 }
 let released=false;
 const release=()=>{
  if(released)return;
  if(profile){
   const result=recoverOwnedChromiumTemp(profile,{expectedRecord:record});
   if(result.status!=='REMOVED')fail('BROWSER_PRIVATE_TEMP_RECORD_INVALID');
  }else removeExactTemp(dir,identity);
  released=true;
 };
 return {env:{...env,TMPDIR:dir},policy:'PRIVATE_SHORT_TEMP',privateTempDir:dir,release};
}
