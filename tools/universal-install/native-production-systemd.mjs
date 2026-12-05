// The only Linux systemd --user effect adapter for the shared post-install
// activation transaction. Never starts a second Tunnel, changes the primary
// 0.11 Core or accepts an arbitrary shell command / environment from MCP.
// No implicit elevation. Must be invoked AFTER the shared transaction checks
// independent release/rollback and native owner approval and owns the journal.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
const sha=x=>createHash('sha256').update(x).digest('hex');
const ID=/^[a-f0-9]{64}$/;
const MOD=/rc012-owner-native-(?:scoped-canary|production)-bootstrap-linux\.mjs$/;
const CANARY='OWNER_PINNED_READ_ONLY_CANARY';
const PROD='OWNER_PINNED_OPERATIONS_V1';
const dropin='10-private-ingress-no-grant.conf';
const allowed=['default-v012'];
const witness='rc012-native-witness-default.service';
function trustedTree(file,uid){
 const canonical=path.resolve(file);
 let cur=path.parse(canonical).root;
 for(const seg of canonical.slice(cur.length).split(path.sep).filter(Boolean)){
  cur=path.join(cur,seg);
  const st=fs.lstatSync(cur);
  if(st.isSymbolicLink())fail('RC012_SYSTEMD_SYMLINK_DENIED');
 }
 const st=fs.lstatSync(canonical);
 if(!st.isFile()||st.uid!==uid||st.mode&0o077||st.size<100||st.size>8192)
  fail('RC012_SYSTEMD_DROPIN_OWNER_UNTRUSTED');
 return canonical;
}
function parseFile(bytes,modules){
 const s=bytes.toString('utf8');
 if(s.length<100||s.length>8192||s.includes('\0')||s.includes('\r')||!s.endsWith('\n'))
  fail('RC012_SYSTEMD_DROPIN_SCHEMA_INVALID');
 const lines=s.split('\n');
 const scope=lines.filter(l=>l.startsWith('Environment=RC012_OWNER_BOOTSTRAP_SCOPE='));
 const boot=lines.filter(l=>l.startsWith('Environment=REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE='));
 if(scope.length!==1||boot.length!==1)
  fail('RC012_SYSTEMD_DROPIN_SCHEMA_INVALID');
 const state=scope[0].slice('Environment=RC012_OWNER_BOOTSTRAP_SCOPE='.length);
 const module=boot[0].slice('Environment=REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE='.length);
 if(![CANARY,PROD].includes(state)||!MOD.test(module)
    ||module!==modules[state]||!path.posix.isAbsolute(module))
  fail('RC012_SYSTEMD_BOOTSTRAP_POLICY_INVALID');
 // The two module/scope lines are unique. Production may also add only the
 // exact pinned Witness BindsTo dependency; rollback restores the baseline.
 return {state,scopeLine:scope[0],moduleLine:boot[0]};
}
// A production Core must never remain active after its pinned Witness stops.
// The owner-approved transaction owns this one standard systemd dependency;
// rollback restores the byte-for-byte owner baseline from its retained copy.
// Never replace the existing native Witness with a parallel supervisor.
function bindPinnedWitness(bytes){
 const lines=bytes.toString('utf8').split('\n');
 const unit=lines.indexOf('[Unit]');
 const next=lines.indexOf('[Service]');
 if(unit<0||next<=unit||lines.lastIndexOf('[Unit]')!==unit)
  fail('RC012_SYSTEMD_WITNESS_DEPENDENCY_UNTRUSTED');
 const section=lines.slice(unit+1,next);
 for(const dep of ['After','Wants','PartOf']){
  if(section.filter(line=>line===dep+'='+witness).length!==1)
   fail('RC012_SYSTEMD_WITNESS_DEPENDENCY_UNTRUSTED');
 }
 const binds=section.filter(line=>line.startsWith('BindsTo='));
 if(binds.length>1||(binds.length===1&&binds[0]!=='BindsTo='+witness))
  fail('RC012_SYSTEMD_WITNESS_DEPENDENCY_UNTRUSTED');
 if(binds.length===0)lines.splice(unit+1+section.indexOf('PartOf='+witness)+1,0,
   'BindsTo='+witness);
 return Buffer.from(lines.join('\n'),'utf8');
}
function verifyPinnedWitnessLifecycle(run,unit){
 const raw=run('systemctl',['--user','show',unit,
   '-p','BindsTo','-p','After','-p','PartOf']);
 if(typeof raw!=='string'||raw.length>8192)
  fail('RC012_SYSTEMD_WITNESS_NOT_BOUND');
 const props=Object.create(null);
 for(const line of raw.split(/\r?\n/).filter(Boolean)){
  const index=line.indexOf('=');
  if(index<1)fail('RC012_SYSTEMD_WITNESS_NOT_BOUND');
  const name=line.slice(0,index);
  if(Object.hasOwn(props,name))fail('RC012_SYSTEMD_WITNESS_NOT_BOUND');
  props[name]=line.slice(index+1);
 }
 if(Object.keys(props).sort().join('|')!=='After|BindsTo|PartOf'
   ||['BindsTo','After','PartOf'].some(key=>
    !props[key].split(/\s+/).includes(witness)))
  fail('RC012_SYSTEMD_WITNESS_NOT_BOUND');
}
function render(bytes,old,next,modules){
 const from=parseFile(bytes,modules);
 if(from.state!==old)fail('RC012_SYSTEMD_SCOPE_PRECONDITION_FAILED');
 const out=bytes.toString('utf8')
  .replace(from.scopeLine,'Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+next)
  .replace(from.moduleLine,'Environment=REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE='+modules[next]);
 const nextBytes=next===PROD?bindPinnedWitness(Buffer.from(out,'utf8'))
   :Buffer.from(out,'utf8');
 if(parseFile(nextBytes,modules).state!==next)fail('RC012_SYSTEMD_SCOPE_TRANSITION_INVALID');
 return nextBytes;
}
function defaultRun(cmd,args){
 const r=spawnSync(cmd,args,{encoding:'utf8',windowsHide:true,timeout:20000,maxBuffer:8192});
 if(r.error||r.signal||r.status!==0)fail('RC012_SYSTEMD_USER_COMMAND_FAILED');
 return String(r.stdout||'');
}
function exactUnit(raw,dropinPath,{allowStoppedCandidate=false}={}){
 if(typeof raw!=='string'||raw.length>8192)fail('RC012_SYSTEMD_UNIT_STATUS_UNTRUSTED');
 const lines=raw.split(/\r?\n/).filter(Boolean);
 const props=Object.create(null);
 for(const line of lines){
  const eq=line.indexOf('=');if(eq<1)fail('RC012_SYSTEMD_UNIT_STATUS_UNTRUSTED');
  const key=line.slice(0,eq);if(Object.hasOwn(props,key))fail('RC012_SYSTEMD_UNIT_STATUS_UNTRUSTED');
  props[key]=line.slice(eq+1);
 }
 if(Object.keys(props).sort().join('|')!=='ActiveState|DropInPaths|MainPID'
  ||props.DropInPaths!==dropinPath)
  fail('RC012_SYSTEMD_UNIT_NOT_READY');
 const running=props.ActiveState==='active'&&/^[1-9]\d*$/.test(props.MainPID);
 const stopped=allowStoppedCandidate
  &&['failed','inactive'].includes(props.ActiveState)&&props.MainPID==='0';
 if(!running&&!stopped)fail('RC012_SYSTEMD_UNIT_NOT_READY');
 return Number(props.MainPID);
}
function fixedPlan(plan,action,from,to){
 if(!plan||plan.action!==action||plan.platform!=='linux'||
   !ID.test(plan.transactionId??'')||plan.baselineBootstrapScope!==from||
   plan.desiredBootstrapScope!==to||plan.status!=='READY'||
   plan.mainMcpCutover!==false||plan.packageEffect!==false||
   plan.originalTunnelChangeAllowed!==false)
  fail('RC012_SYSTEMD_TRANSACTION_NOT_ACCEPTED');
}
// Both module selectors are pinned by the installed source, not arguments.
const modules=Object.freeze({
 [CANARY]:'/usr/lib/chatgpt-remote-commander/app/src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs',
 [PROD]:'/usr/lib/chatgpt-remote-commander/app/src/rc012-owner-native-production-bootstrap-linux.mjs'
});
export function createNativeLinuxProductionService({
 home=os.homedir(),profile='default-v012',uid=process.getuid?.(),
 run=defaultRun
}={}){
 if(process.platform!=='linux'||!Number.isInteger(uid)||uid<1
   ||uid!==process.getuid?.()||!path.posix.isAbsolute(home)
   ||typeof run!=='function'||!allowed.includes(profile))
  fail('RC012_SYSTEMD_OWNER_PLATFORM_REQUIRED');
 const unit='chatgpt-remote-commander@'+profile+'.service';
 const file=path.join(home,'.config','systemd','user',unit+'.d',dropin);
 const backup=file+'.rc012-baseline';
 let observedDigest=null;
 function read({allowStoppedCandidate=false}={}){
  trustedTree(file,uid);
  const raw=fs.readFileSync(file);
  const observed=parseFile(raw,modules);
  if(observedDigest!==null&&observedDigest!==sha(raw))
   fail('RC012_SYSTEMD_DROPIN_OUT_OF_BAND_CHANGED');
  const pid=exactUnit(run('systemctl',['--user','show',unit,
    '-p','MainPID','-p','ActiveState','-p','DropInPaths']),file,{allowStoppedCandidate});
  // The independent 0.11 legacy unit is never a target of service mutation.
  const old=run('systemctl',['--user','show','chatgpt-remote-commander.service',
    '-p','MainPID','-p','ActiveState']);
  const match=/^MainPID=([1-9]\d*)$/m.exec(old);
  if(!match||!/^ActiveState=active$/m.test(old))fail('RC012_SYSTEMD_LEGACY_CORE_REQUIRED');
  if(observedDigest===null)observedDigest=sha(raw);
  return Object.freeze({scope:observed.state,sha256:sha(raw),
    mainPid:pid,legacyPid:Number(match[1]),
    installedModule:observed.moduleLine.split('=').slice(1).join('='),
    unit,ownerUid:uid});
 }
 function transition(plan,action){
  const from=action==='activate'?CANARY:PROD;
  const to=action==='activate'?PROD:CANARY;
  fixedPlan(plan,action,from,to);
  // Rollback must still be callable if a failed production bootstrap made the
  // candidate service failed/0-PID. The protected legacy Core MUST remain active.
  const before=read({allowStoppedCandidate:action==='rollback'});
  if(before.scope!==from)fail('RC012_SYSTEMD_SCOPE_PRECONDITION_FAILED');
  const raw=fs.readFileSync(file);
  if(sha(raw)!==before.sha256)fail('RC012_SYSTEMD_DROPIN_CHANGED');
  // Preflight the complete production unit BEFORE creating backup/staging files.
  const rendered=action==='activate'?render(raw,from,to,modules):null;
  if(action==='activate'){
   if(fs.existsSync(backup)){
    trustedTree(backup,uid);
    if(!fs.readFileSync(backup).equals(raw))
      fail('RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT');
   }else{
    const fd=fs.openSync(backup,'wx',0o600);
    try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
    trustedTree(backup,uid);
    const backupDir=fs.openSync(path.dirname(backup),'r');
    try{fs.fsyncSync(backupDir);}finally{fs.closeSync(backupDir);}
   }
  }else{
   trustedTree(backup,uid);
   const saved=fs.readFileSync(backup);
   if(parseFile(saved,modules).state!==CANARY)
    fail('RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT');
   // Restore EXACT preserved bytes, not a made-up reset template.
  }
  const target=action==='activate'?rendered:fs.readFileSync(backup);
  const dir=path.dirname(file);
  const temp=path.join(dir,'.rc012-staging-'+plan.transactionId.slice(0,32));
  try{
   const fd=fs.openSync(temp,'wx',0o600);
   try{fs.writeFileSync(fd,target);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
   if(sha(fs.readFileSync(file))!==before.sha256)
    fail('RC012_SYSTEMD_PRE_RENAME_CHANGED');
   fs.renameSync(temp,file);
   observedDigest=sha(target);
   const dirfd=fs.openSync(dir,'r');
   try{fs.fsyncSync(dirfd);}finally{fs.closeSync(dirfd);}
  }finally{if(fs.existsSync(temp))fs.unlinkSync(temp);}
  run('systemctl',['--user','daemon-reload']);
  run('systemctl',['--user','restart',unit]);
  const after=read();
  if(action==='activate')verifyPinnedWitnessLifecycle(run,unit);
  if(after.scope!==to||after.legacyPid!==before.legacyPid||after.mainPid===before.mainPid)
    fail('RC012_SYSTEMD_SCOPE_OR_LEGACY_DRIFT');
  return Object.freeze({from,to,scope:after.scope,
    legacyPidUnchanged:true,originalLegacyContinues:true});
 }
 return Object.freeze({read,
   activate:plan=>transition(plan,'activate'),
   restore:plan=>transition({...plan,action:'rollback',
      baselineBootstrapScope:PROD,desiredBootstrapScope:CANARY},'rollback'),
   verify:()=>read().scope===PROD,
   verifyRestored:()=>read().scope===CANARY});
}
