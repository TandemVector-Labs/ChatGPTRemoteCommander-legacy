// Crash-safe, user-owned one-install-per-host lock and bounded receipt journal.
// Never automatically clears an interrupted native operation or its lock.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';

const id=/^[a-f0-9]{64}$/;
const finiteString=s=>typeof s==='string'&&s.length<180
  &&!/[\u0000-\u001f\u007f]/.test(s);
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
// Native account identity is the authority. Environment overrides must not
// select a second lock or make an unrelated directory appear owner-local.
function nativeHome(){
  const home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.isAbsolute(home))
    fail('UNIVERSAL_NATIVE_JOURNAL_OWNER_HOME_INVALID');
  return path.resolve(home);
}
function defaultJournalDirectory(){
  const home=nativeHome();
  if(path.relative(home,os.homedir())!=='')
    fail('UNIVERSAL_NATIVE_JOURNAL_OWNER_HOME_MISMATCH');
  if(process.platform==='win32'){
    const local=path.join(home,'AppData','Local');
    // Refuse a relocated legacy lock instead of silently starting a second
    // transaction journal. Nonstandard profiles require explicit migration.
    if(!process.env.LOCALAPPDATA||path.relative(local,process.env.LOCALAPPDATA)!=='')
      fail('UNIVERSAL_NATIVE_JOURNAL_LOCALAPPDATA_MISMATCH');
    return path.join(local,'ChatGPTRemoteCommander','rc-universal-native-journal');
  }
  return path.join(home,'.local','state','chatgpt-remote-commander','rc-universal-native-journal');
}
function ownerRoot(dir){
  if(typeof dir!=='string'||!path.isAbsolute(dir))
    fail('UNIVERSAL_NATIVE_JOURNAL_OUTSIDE_OWNER');
  const relative=path.relative(nativeHome(),path.resolve(dir));
  if(!relative||relative==='..'||relative.startsWith('..'+path.sep)||path.isAbsolute(relative))
    fail('UNIVERSAL_NATIVE_JOURNAL_OUTSIDE_OWNER');
  let cur=path.parse(path.resolve(dir)).root;
  for(const part of path.resolve(dir).slice(cur.length).split(path.sep).filter(Boolean)){
    cur=path.join(cur,part);
    if(fs.existsSync(cur)&&fs.lstatSync(cur).isSymbolicLink())
      fail('UNIVERSAL_NATIVE_JOURNAL_ALIAS_REJECTED');
  }
  return path.resolve(dir);
}
export function createNativeFileJournal({
  directory=defaultJournalDirectory()
}={}){
  const root=ownerRoot(directory);
  let lockHandle=null,lockPath=path.join(root,'install.lock'),txn=null,terminal=false,recordAttempted=false,lockRecord=null;
  function checkLock(){
    if(!lockHandle||!id.test(txn||''))
      fail('UNIVERSAL_NATIVE_JOURNAL_LOCK_REQUIRED');
  }
  return Object.freeze({
    async claim(transactionId){
      if(lockHandle||!id.test(transactionId))
        fail('UNIVERSAL_NATIVE_JOURNAL_INVALID_CLAIM');
      fs.mkdirSync(root,{recursive:true,mode:0o700});
      ownerRoot(root);
      try{lockHandle=fs.openSync(lockPath,'wx',0o600);}
      catch(e){if(e.code==='EEXIST')fail('UNIVERSAL_NATIVE_INSTALL_LOCK_BUSY');throw e;}
      txn=transactionId;
      terminal=false;
      recordAttempted=false;
      const bytes=Buffer.from(JSON.stringify({
        schema:'rc-universal-native-lock-v1',transactionId,
        pid:process.pid,openedAt:new Date().toISOString()
      })+'\n');
      try{fs.writeSync(lockHandle,bytes);fs.fsyncSync(lockHandle);lockRecord=Buffer.from(bytes);}
      catch(e){fs.closeSync(lockHandle);lockHandle=null;lockRecord=null;throw e;}
    },
    async write(stage,data){
      checkLock();
      if(!/^[A-Z][A-Z_]{2,50}$/.test(stage)||!data||typeof data!=='object')
        fail('UNIVERSAL_NATIVE_JOURNAL_INVALID_STAGE');
      if(stage==='PRE_EFFECT_ABORTED'&&(recordAttempted||terminal||data.reason!=='PRE_EFFECT_SNAPSHOT_REJECTED'))
        fail('UNIVERSAL_NATIVE_PRE_EFFECT_ABORT_INVALID');
      // Never journal full manifests, absolute account paths or authorization.
      const summary=Object.create(null);
      for(const [k,v] of Object.entries(data)){
        // An optional digest-only activation baseline is evidence, never
        // authorization. Accept it only on the first activation intent.
        if(k==='baselineServiceSha256'){
          if(stage!=='INTENT_COMMITTED'||data.action!=='activate'
            ||recordAttempted||terminal||typeof v!=='string'||!id.test(v)
            ||(Object.hasOwn(data,'transactionId')&&data.transactionId!==txn))
            fail('UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED');
          summary[k]=v;
          continue;
        }
        if(!['transactionId','action','version','reason'].includes(k)
          ||!(finiteString(v)||(k==='version'&&v===null)))
          fail('UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED');
        summary[k]=v;
      }
      const line=JSON.stringify({
        schema:'rc-universal-native-event-v1',txn,stage,summary,
        time:new Date().toISOString()
      })+'\n';
      // Set before I/O so a partial write cannot be treated as a clean abort.
      recordAttempted=true;
      // Journal appends are security evidence. Never follow a substituted
      // owner-path symlink/FIFO or accept a replaced inode between checks.
      ownerRoot(root);
      const events=path.join(root,'events.jsonl');
      let baseline;
      try{baseline=fs.lstatSync(events);}catch(error){
        if(error?.code!=='ENOENT')throw error;
      }
      const safe=file=>file.isFile()&&!file.isSymbolicLink()
        &&file.nlink===1
        &&(process.platform==='win32'||file.uid===process.getuid())
        &&(process.platform==='win32'||(file.mode&0o077)===0);
      if(baseline&&!safe(baseline))
        fail('UNIVERSAL_NATIVE_JOURNAL_EVENT_UNTRUSTED');
      let fd;
      try{
        fd=fs.openSync(events,fs.constants.O_WRONLY|fs.constants.O_APPEND|
          fs.constants.O_CREAT|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0),0o600);
      }catch{fail('UNIVERSAL_NATIVE_JOURNAL_EVENT_UNTRUSTED');}
      try{
        const opened=fs.fstatSync(fd);
        if(!safe(opened)||(baseline&&(baseline.dev!==opened.dev||baseline.ino!==opened.ino)))
          fail('UNIVERSAL_NATIVE_JOURNAL_EVENT_UNTRUSTED');
        fs.writeSync(fd,line);
        fs.fsyncSync(fd);
      }finally{fs.closeSync(fd);}
      if(['VERIFIED','ROLLBACK_VERIFIED','NO_CHANGE_VERIFIED','PRE_EFFECT_ABORTED'].includes(stage))
        terminal=true;
    },
    async readActivationBaseline({packageVersion,activationTransactionId}={}){
      // A previous verified activation is a rollback source, not a new
      // permission grant. Only the exact owner-private, one-link journal is
      // eligible; an incomplete or superseded activation is never replayed.
      checkLock();
      const reject=()=>fail('UNIVERSAL_NATIVE_JOURNAL_BASELINE_NOT_VERIFIED');
      if(!finiteString(packageVersion)||!id.test(activationTransactionId??''))reject();
      ownerRoot(root);
      const events=path.join(root,'events.jsonl');
      let st;
      try{st=fs.lstatSync(events,{bigint:true});}catch{reject();}
      if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n||
         (process.platform!=='win32'&&(st.uid!==BigInt(process.getuid())||
         (st.mode&0o077n)!==0n))||st.size<2n||st.size>4194304n)reject();
      let bytes;
      try{bytes=readPinnedFileSync(events,4194304,st,
        'UNIVERSAL_NATIVE_JOURNAL_BASELINE_NOT_VERIFIED');}catch{reject();}
      const raw=bytes.toString('utf8');
      if(!raw.endsWith('\n')||raw.includes('\r')||raw.includes('\0'))reject();
      let active=null,pending=new Map();
      for(const line of raw.slice(0,-1).split('\n')){
        if(!line||line.length>4096)reject();
        let event;
        try{event=JSON.parse(line);}catch{reject();}
        if(!event||typeof event!=='object'||Array.isArray(event)||
          JSON.stringify(event)!==line||event.schema!=='rc-universal-native-event-v1'||
          !id.test(event.txn??'')||typeof event.stage!=='string'||
          !event.summary||typeof event.summary!=='object'||
          Array.isArray(event.summary))reject();
        const {stage,txn,summary}=event;
        if(stage==='INTENT_COMMITTED'&&summary.action==='activate'){
          if(pending.has(txn))reject();
          pending.set(txn,{digest:summary.baselineServiceSha256,
            version:summary.version,activationTransactionId:txn});
          active=null; // newer unresolved activation invalidates earlier receipt
        }else if(stage==='VERIFIED'&&summary.action==='activate'){
          const intent=pending.get(txn);
          if(!intent||!id.test(intent.digest??'')||
            intent.version!==summary.version)reject();
          active=intent;pending.delete(txn);
        }else if(stage==='ROLLBACK_VERIFIED'&&
          ['activate','rollback'].includes(summary.action)){
          active=null;pending.delete(txn);
        }else if(stage==='PRE_EFFECT_ABORTED'&&summary.action==='activate'){
          pending.delete(txn);
        }
      }
      if(pending.size||!active||active.version!==packageVersion||
        active.activationTransactionId!==activationTransactionId||
        !id.test(active.digest??''))reject();
      return active.digest;
    },
    async close(){
      if(!lockHandle)return;
      const h=lockHandle;lockHandle=null;
      let held;
      try{held=fs.fstatSync(h);}
      finally{fs.closeSync(h);}
      // An owner lock is one exact transaction inode. Reading a substituted
      // pathname (or merely finding its transaction ID as a substring) does
      // not authorize unlinking a foreign lock. Preserve uncertain effects.
      if(terminal){
        ownerRoot(root);
        let fd;
        try{fd=fs.openSync(lockPath,fs.constants.O_RDONLY|
          (fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));}
        catch{fail('UNIVERSAL_NATIVE_LOCK_OWNER_DRIFT');}
        try{
          const live=fs.fstatSync(fd);
          if(!live.isFile()||live.nlink!==1||live.dev!==held.dev||live.ino!==held.ino
            ||(process.platform!=='win32'&&live.uid!==process.getuid())
            ||live.size!==lockRecord?.length)
            fail('UNIVERSAL_NATIVE_LOCK_OWNER_DRIFT');
          const saved=fs.readFileSync(fd);
          if(!saved.equals(lockRecord))fail('UNIVERSAL_NATIVE_LOCK_OWNER_DRIFT');
        }finally{fs.closeSync(fd);}
        const beforeUnlink=fs.lstatSync(lockPath);
        if(!beforeUnlink.isFile()||beforeUnlink.isSymbolicLink()
          ||beforeUnlink.dev!==held.dev||beforeUnlink.ino!==held.ino)
          fail('UNIVERSAL_NATIVE_LOCK_OWNER_DRIFT');
        fs.unlinkSync(lockPath);
      }
      lockRecord=null;
    }
  });
}
