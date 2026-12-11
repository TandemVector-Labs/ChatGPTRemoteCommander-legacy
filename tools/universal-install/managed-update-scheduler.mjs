#!/usr/bin/env node
// Per-user scheduled signed-release staging. Never grants admin privileges,
// approves a package, or promotes a QA artifact automatically.
import fs from 'node:fs';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {assertUnaliasedDirectoryChain,nativeUpdaterOwnerHome,nativeUpdaterWindowsLocal} from './managed-updates.mjs';

const me=path.dirname(fileURLToPath(import.meta.url));
const sourceNames=['release-admission-0.12.mjs','signed-native-provenance.mjs','managed-updates.mjs',
  'sigstore-tuf-bootstrap-root.json'];
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
function sha(data){return createHash('sha256').update(data).digest('hex');}
function cp(binary,argv){
  const r=spawnSync(binary,argv,{encoding:'utf8',timeout:20000,
    maxBuffer:128*1024,windowsHide:true});
  if(r.error||r.signal||r.status!==0)
    fail('RC012_UPDATE_TIMER_OS_REGISTRATION_FAILED');
  return r.stdout||'';
}
function located(command){
  const program=process.platform==='win32'?'where.exe':'/usr/bin/which';
  const result=cp(program,[command]).trim().split(/\r?\n/)[0];
  if(!path.isAbsolute(result)||!fs.existsSync(result))
    fail('RC012_UPDATE_TIMER_BINARY_NOT_FOUND');
  return result;
}
// A native Linux DEB owns one immutable Node runtime. Never let a dev23 QA
// runtime or a mutable PATH selection become the future updater dependency.
// A not-yet-installed / clean OS can use the Node running this reviewed CLI.
const LINUX_PACKAGED_NODE='/usr/lib/chatgpt-remote-commander/runtime/node';
export function trustedLinuxPackagedNodeMetadata(st){
  if(!st||typeof st.isFile!=='function'
    ||typeof st.isSymbolicLink!=='function'
    ||!st.isFile()||st.isSymbolicLink())return false;
  try{
    return BigInt(st.uid)===0n&&BigInt(st.nlink)===1n
      &&(BigInt(st.mode)&0o022n)===0n
      &&(BigInt(st.mode)&0o111n)!==0n;
  }catch{return false;}
}
export function selectScheduledNodeBinary({
  platform=process.platform,currentExecutable=process.execPath,
  linuxPackageNode=LINUX_PACKAGED_NODE,
  stat=file=>fs.lstatSync(file,{bigint:true,throwIfNoEntry:false}),
  checkChain=assertUnaliasedDirectoryChain
}={}){
  const code='RC012_AUTO_UPDATE_TIMER_NODE_RUNTIME_UNTRUSTED';
  if(platform!=='linux'&&platform!=='win32')fail(code);
  if(platform==='linux'){
    const installed=stat(linuxPackageNode);
    if(installed){
      if(!trustedLinuxPackagedNodeMetadata(installed))fail(code);
      checkChain(path.posix.dirname(linuxPackageNode),code);
      return linuxPackageNode;
    }
  }
  // No PATH lookup and no obsolete runtime registration. process.execPath is
  // the executable that has already started this owner-invoked script.
  const absolute=platform==='win32'?path.win32.isAbsolute: path.posix.isAbsolute;
  if(typeof currentExecutable!=='string'||!absolute(currentExecutable))
    fail(code);
  const current=stat(currentExecutable);
  if(!current||!current.isFile()||current.isSymbolicLink()
     ||BigInt(current.nlink)!==1n)fail(code);
  checkChain(platform==='win32'
    ?path.win32.dirname(currentExecutable):path.posix.dirname(currentExecutable),code);
  return currentExecutable;
}
export function targetRoot(){
  return process.platform==='win32'
    ?path.join(nativeUpdaterWindowsLocal(),
      'ChatGPTRemoteCommander','native-auto-updater')
    :path.join(nativeUpdaterOwnerHome(),'.local','lib',
      'ChatGPTRemoteCommander','native-auto-updater');
}
// Linux units have their own parser, not shell syntax or host-OS paths.
// Keep a single literal argument per path and escape systemd specifiers.
// Reject ambiguous PATH separators, variable expansion and control syntax.
function validLinuxUnitPath(s){
  return typeof s==='string'&&path.posix.isAbsolute(s)
    &&!/[\u0000-\u001f\u007f"\\$:]/.test(s)
    &&s.split('/').slice(1).every(p=>p&&p!=='.'&&p!=='..'&&p.trim()===p);
}
const unitLiteral=s=>s.replaceAll('%','%%');
const execWord=s=>/[\s']/.test(s)?'"'+unitLiteral(s)+'"':unitLiteral(s);
export function linuxUnitFiles({nodeBinary,ghBinary,runner}){
  if(![nodeBinary,ghBinary,runner].every(validLinuxUnitPath))
    fail('RC012_AUTO_UPDATE_TIMER_UNSAFE_PATH');
  const root=path.posix.dirname(runner);
  const service=[
    '[Unit]','Description=ChatGPT Commander approved signed-release staging (no installation)',
    '[Service]','Type=oneshot',
    'Environment="PATH='+unitLiteral(path.posix.dirname(ghBinary))+':'+unitLiteral(path.posix.dirname(nodeBinary))+':/usr/bin:/bin"',
    'WorkingDirectory='+unitLiteral(root),
    'ExecStart='+execWord(nodeBinary)+' '+execWord(runner)+' --stage',
    'NoNewPrivileges=true','PrivateTmp=true','ProtectSystem=full',
    '',
  ].join('\n');
  const timer=[
    '[Unit]','Description=Periodic ChatGPT Commander signed-release check',
    '[Timer]','OnBootSec=10min','OnUnitActiveSec=6h',
    'OnCalendar=*-*-* 00/6:00:00',
    'Persistent=true','RandomizedDelaySec=20min',
    'Unit=chatgpt-commander-native-autoupdate.service',
    '[Install]','WantedBy=timers.target',''
  ].join('\n');
  return {service,timer};
}
// A packaged application may be immutable root-owned input on Linux while
// the per-user destination must remain writable exclusively by that user.
export function trustedLinuxUpdaterSourceMetadata(st,{ownerUid=typeof process.getuid==='function'?process.getuid():null}={}){
  if(!st?.isFile()||st.isSymbolicLink())return false;
  const uid=BigInt(st.uid),nlink=BigInt(st.nlink),size=BigInt(st.size),mode=BigInt(st.mode);
  return nlink===1n&&size<=262144n&&(mode&0o022n)===0n
    &&(ownerUid===null||uid===BigInt(ownerUid)||uid===0n);
}
function ownerRegularFile(file,{privateMode=true,allowTrustedRootSource=false}={}){
  const st=fs.lstatSync(file,{bigint:true,throwIfNoEntry:false});
  if(!st||!st.isFile()||st.isSymbolicLink()||st.nlink!==1n
    ||st.size>262144n
    ||(allowTrustedRootSource&&process.platform==='linux'
      ?!trustedLinuxUpdaterSourceMetadata(st)
      :(typeof process.getuid==='function'
        &&(st.uid!==BigInt(process.getuid())
          ||(privateMode&&(st.mode&0o077n)!==0n)))))
    fail('RC012_AUTO_UPDATE_TIMER_INSTALLED_SOURCE_UNTRUSTED');
  return st;
}
function atomicOwnerReplace(target,raw){
  const staged=target+'.next-'+process.pid;
  if(fs.existsSync(staged))
    fail('RC012_AUTO_UPDATE_TIMER_PARTIAL_SOURCE_PRESENT');
  let done=false;
  try{
    fs.writeFileSync(staged,raw,{flag:'wx',mode:0o600});
    ownerRegularFile(staged);
    if(sha(fs.readFileSync(staged))!==sha(raw))
      fail('RC012_AUTO_UPDATE_TIMER_INSTALL_DRIFT');
    fs.renameSync(staged,target);
    done=true;
  }finally{
    if(!done&&fs.existsSync(staged))fs.rmSync(staged);
  }
}
export function deployManagedUpdaterSources({
  sourceDir=me,destinationDir=targetRoot()
}={}){
  if(!path.isAbsolute(sourceDir)||!path.isAbsolute(destinationDir))
    fail('RC012_AUTO_UPDATE_TIMER_ROOT_INVALID');
  assertUnaliasedDirectoryChain(sourceDir,'RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  assertUnaliasedDirectoryChain(destinationDir,'RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  const root=fs.lstatSync(destinationDir,{throwIfNoEntry:false});
  if(root&&(root.isSymbolicLink()||!root.isDirectory()
    ||(typeof process.getuid==='function'&&root.uid!==process.getuid())))
    fail('RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  fs.mkdirSync(destinationDir,{recursive:true,mode:0o700});
  assertUnaliasedDirectoryChain(destinationDir,'RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  // Preflight all source files before changing either dependency.
  const files=sourceNames.map(name=>{
    const src=path.join(sourceDir,name),target=path.join(destinationDir,name);
    const sourceSnapshot=ownerRegularFile(src,{privateMode:false,allowTrustedRootSource:true});
    const raw=readPinnedFileSync(src,256*1024,sourceSnapshot,
      'RC012_AUTO_UPDATE_TIMER_INSTALLED_SOURCE_UNTRUSTED');
    if(raw.length<100)fail('RC012_AUTO_UPDATE_TIMER_SOURCE_TOO_SHORT');
    const st=fs.lstatSync(target,{throwIfNoEntry:false});
    if(st)ownerRegularFile(target);
    return {name,target,raw};
  });
  for(const {target,raw} of files){
    if(fs.existsSync(target)){
      const original=fs.readFileSync(target);
      if(sha(original)===sha(raw))continue;
      // A SINGLE owner-local previous source is retained for recovery,
      // rather than creating a new competing updater on every revision.
      const previous=target+'.previous';
      if(fs.existsSync(previous))ownerRegularFile(previous);
      atomicOwnerReplace(previous,original);
    }
    atomicOwnerReplace(target,raw);
    ownerRegularFile(target);
    if(sha(fs.readFileSync(target))!==sha(raw))
      fail('RC012_AUTO_UPDATE_TIMER_INSTALL_DRIFT');
  }
  return path.join(destinationDir,'managed-updates.mjs');
}
function linuxEnable(runner){
  const node=selectScheduledNodeBinary(),gh=located('gh');
  const units=linuxUnitFiles({nodeBinary:node,ghBinary:gh,runner});
  const root=path.join(nativeUpdaterOwnerHome(),'.config','systemd','user');
  assertUnaliasedDirectoryChain(root,'RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  fs.mkdirSync(root,{recursive:true,mode:0o700});
  assertUnaliasedDirectoryChain(root,'RC012_AUTO_UPDATE_TIMER_ALIAS_DENIED');
  for(const [name,content] of [
    ['chatgpt-commander-native-autoupdate.service',units.service],
    ['chatgpt-commander-native-autoupdate.timer',units.timer]]){
    const file=path.join(root,name);
    try{
      fs.writeFileSync(file,content,{flag:'wx',mode:0o600});
    }catch(error){
      if(error?.code!=='EEXIST')throw error;
      const before=fs.lstatSync(file,{bigint:true});
      const reason='RC012_AUTO_UPDATE_TIMER_EXISTING_UNIT_DIFFERENT';
      if(!before.isFile()||before.nlink!==1n||before.uid!==BigInt(process.getuid())
        ||(before.mode&0o022n)!==0n)fail(reason);
      const pinned=readPinnedFileSync(file,256*1024,before,reason);
      if(!pinned.equals(Buffer.from(content)))fail(reason);
    }
  }
  cp('systemctl',['--user','daemon-reload']);
  cp('systemctl',['--user','enable','--now','chatgpt-commander-native-autoupdate.timer']);
}
// Schtasks is XML 1.0; parse only a strict, bounded self-owned task template.
const xmlTag=(xml,name)=>{
  const pattern=new RegExp('<'+name+'(?:\\s+[^>]*)?>([^<>]*)</'+name+'>','g');
  const found=[...xml.matchAll(pattern)];
  if(found.length!==1)return null;
  const raw=found[0][1].replace(/&(?:amp|quot|apos|lt|gt);/g,s=>({
    '&amp;':'&','&quot;':'"','&apos;':"'",'&lt;':'<','&gt;':'>'
  })[s]);
  return /&(?:#|[A-Za-z])/.test(raw)?null:raw;
};
const xmlTags=(xml,name)=>[...xml.matchAll(new RegExp(
  '<'+name+'(?:\\s+[^>]*)?>','g'))].length;
// Task Scheduler XML defaults an omitted Enabled element to true for BOTH
// Settings and Trigger. Explicit false/0 must fail closed instead of returning
// a success receipt for an existing disabled task that we did not enable.
// Source: Microsoft Task Scheduler XSD settingsType/triggerBaseType.
const xmlSingleSection=(xml,name)=>{
  const pattern=new RegExp('<'+name+'(?:\\s+[^>]*)?>([\\s\\S]*?)</'+name+'>','g');
  const found=[...xml.matchAll(pattern)];
  return found.length===1?found[0][1]:null;
};
const xmlEnabledOrSchemaDefault=section=>{
  if(typeof section!=='string'||/<[A-Za-z_][\\w.-]*:Enabled\b/.test(section)
    ||/<Enabled(?:\s+[^>]*)?\/>/.test(section))return false;
  const n=xmlTags(section,'Enabled');
  if(n===0)return !/<Enabled\b/.test(section);
  // Only canonical XML booleans. Reject attributes, entities, duplicate
  // values, alternate casing, empty/self-closing tags and ambiguity.
  return n===1&&/<Enabled>(?:true|1)<\/Enabled>/.test(section);
};
// Exactly one native time/calendar trigger. Never silently adopt extra
// IdleTrigger, disabled/ambiguous scheduling, or missing StartBoundary.
const exactOwnerStageTrigger=xml=>{
  const section=xmlSingleSection(xml,'Triggers');
  if(section===null)return false;
  const single=/^\s*<(TimeTrigger|CalendarTrigger)(?:\s+[^>]*)?>([\s\S]*?)<\/\1>\s*$/.exec(section);
  if(!single)return false;
  const body=single[2];
  if(/<\/?[A-Za-z_:][\w:.-]*Trigger\b/.test(body)
    ||!xmlEnabledOrSchemaDefault(body))return false;
  if(xmlTags(body,'StartBoundary')!==1)return false;
  const boundary=xmlTag(body,'StartBoundary');
  if(typeof boundary!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})?$/.test(boundary))
    return false;
  const repetition=xmlSingleSection(body,'Repetition');
  if(repetition===null||!/^\s*<Interval>PT6H<\/Interval>\s*$/.test(repetition))return false;
  const remainder=body
    .replace(/<Enabled>(?:true|1)<\/Enabled>/,'')
    .replace(/<StartBoundary>[^<]+<\/StartBoundary>/,'')
    .replace(/<Repetition(?:\s+[^>]*)?>[\s\S]*?<\/Repetition>/,'').trim();
  return remainder==='';
};
const exactOwnerStageSettings=xml=>{
  if(/<Settings\b[^>]*\/>/.test(xml))return false;
  const n=xmlTags(xml,'Settings');
  if(n>1)return false;
  const settings=n===0?'':xmlSingleSection(xml,'Settings');
  if(!xmlEnabledOrSchemaDefault(settings))return false;
  return !/<(?:RunOnlyIfIdle|RunOnlyIfNetworkAvailable)\b[^>]*>(?:true|1)<\/(?:RunOnlyIfIdle|RunOnlyIfNetworkAvailable)>/.test(settings);
};
// schtasks can serialize an exact executable as one outer quoted path.
const schtasksCommandPath=value=>{
  if(typeof value!=='string'||!value)return null;
  const wrapped=value.length>=2&&value.startsWith('"')&&value.endsWith('"');
  const raw=wrapped?value.slice(1,-1):value;
  return raw&&raw===raw.trim()&&!raw.includes('"')?raw:null;
};
const sameWindowsPath=(a,b)=>{
  const raw=schtasksCommandPath(a);
  return raw!==null&&typeof b==='string'&&!b.includes('"')
    &&path.win32.isAbsolute(raw)&&path.win32.isAbsolute(b)
    &&path.win32.normalize(raw).toLowerCase()===path.win32.normalize(b).toLowerCase();
};

// Only a single, native Task Scheduler XML root with its exact namespace
// can prove ownership of an already-registered task. A substring in an
// unrelated attribute or a foreign namespace is not authority.
function hasNativeTaskXmlRoot(xml) {
  const match=/^\uFEFF?\s*(?:<\?xml\s+[^?<>]*\?>\s*)?<Task(?=\s|>)([^<>]*)>[\s\S]*<\/Task>\s*$/.exec(xml);
  if(!match||xmlTags(xml,'Task')!==1
    ||(xml.match(/<\/Task\s*>/g)??[]).length!==1)return false;
  const attributes=match[1];
  const pattern=/\s+([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"<>&]*)"|'([^'<>&]*)')/g;
  const parsed=[...attributes.matchAll(pattern)];
  if(parsed.map(m=>m[0]).join('')!==attributes)return false;
  const names=new Set();
  for(const entry of parsed) {
    if(names.has(entry[1]))return false;
    names.add(entry[1]);
  }
  const namespaces=parsed.filter(m=>m[1]==='xmlns'||m[1].startsWith('xmlns:'));
  // Child xmlns rebindings change the identity of otherwise unprefixed
  // scheduler elements. Fail closed unless the root has the sole declaration.
  if ((xml.match(/\s+xmlns(?::[A-Za-z_][\w.-]*)?\s*=/g)??[]).length!==1)return false;
  return namespaces.length===1 && namespaces[0][1]==='xmlns' &&
    (namespaces[0][2]??namespaces[0][3])==='http://schemas.microsoft.com/windows/2004/02/mit/task';
}
// A registered task is not rewritten merely because this installer was
// invoked again. Accept only the EXACT current user, action and schedule;
// custom/legacy task actions still demand separate owner reconciliation.
export function isExactOwnerWindowsStageTask({
  xml,ownerSid,nodeBinary,runner
}={}){
  if(typeof xml!=='string'||xml.length>128*1024||!hasNativeTaskXmlRoot(xml)
    ||typeof ownerSid!=='string'||!/^S-1-5-(?:[0-9]+-)*[0-9]+$/.test(ownerSid)
    ||xmlTags(xml,'Principal')!==1||xmlTags(xml,'Exec')!==1
    ||xmlTags(xml,'Actions')!==1||xmlTags(xml,'ComHandler')!==0
    ||xmlTags(xml,'Triggers')!==1
    ||!exactOwnerStageTrigger(xml)||!exactOwnerStageSettings(xml)
    ||xmlTags(xml,'CalendarTrigger')+xmlTags(xml,'TimeTrigger')!==1
    ||xmlTags(xml,'BootTrigger')!==0||xmlTags(xml,'LogonTrigger')!==0
    ||xmlTags(xml,'EventTrigger')!==0||xmlTags(xml,'RegistrationTrigger')!==0
    ||xmlTags(xml,'SessionStateChangeTrigger')!==0
    // Self-closing extra actions or triggers must not evade exact tag counts.
    ||/<(?:Exec|ComHandler|Principal|Actions|BootTrigger|LogonTrigger|EventTrigger|RegistrationTrigger|SessionStateChangeTrigger)\b[^>]*\/>/.test(xml))
    return false;
  // Actions contains a nested Exec, so retrieve the exact block separately.
  const section=/<Actions(?:\s+[^>]*)?>([\s\S]*?)<\/Actions>/.exec(xml);
  const exec=/^\s*<Exec(?:\s+[^>]*)?>([\s\S]*?)<\/Exec>\s*$/.exec(section?.[1]??'');
  if(!exec)return false;
  const action=exec[1];
  const principal=xmlSingleSection(xml,'Principal');
  if(principal===null||xmlTags(principal,'UserId')!==1
    ||xmlTags(principal,'LogonType')!==1
    ||xmlTags(principal,'RunLevel')>1
    ||xmlTags(xml,'RunLevel')!==xmlTags(principal,'RunLevel')
    ||/<[A-Za-z_][\w.-]*:RunLevel\b|<RunLevel\b[^>]*\/>/.test(xml)
    ||/<(?:RequiredPrivileges|ProcessTokenSidType|GroupId)\b/.test(principal))
    return false;
  const args=xmlTag(action,'Arguments');
  const runlevel=xmlTag(principal,'RunLevel');
  const owner=xmlTag(principal,'UserId');
  const logon=xmlTag(principal,'LogonType');
  const interval=xmlTag(xml,'Interval');
  // Existing native task may omit the two Enabled elements: schema defaults
  // to true. A disabled Task/Trigger must instead be reconciled by the owner.
  if(/<[A-Za-z_][\w.-]*:(?:Enabled|Settings|TimeTrigger|CalendarTrigger)\b/.test(xml))
    return false;
  const countSettings=xmlTags(xml,'Settings');
  if(countSettings>1)return false;
  const settings=countSettings===0?'':xmlSingleSection(xml,'Settings');
  const trigger=xmlSingleSection(xml,
    xmlTags(xml,'TimeTrigger')===1?'TimeTrigger':'CalendarTrigger');
  if(!xmlEnabledOrSchemaDefault(settings)
    ||!xmlEnabledOrSchemaDefault(trigger))return false;
  return owner===ownerSid&&logon==='InteractiveToken'
    // The Windows Task Scheduler schema defaults an omitted RunLevel to LUA.
    // Elevation, a foreign/group principal, malformed or duplicate XML is denied.
    &&(runlevel==='LeastPrivilege'
      ||(xmlTags(principal,'RunLevel')===0&&!/<RunLevel\b/.test(xml)))
    &&interval==='PT6H'
    &&sameWindowsPath(xmlTag(action,'Command'),nodeBinary)
    &&args==='"'+runner+'" --stage'
    &&xmlTags(action,'WorkingDirectory')===0;
}
function currentWindowsOwnerSid(){
  const output=cp('whoami.exe',['/user','/fo','csv','/nh']).trim();
  const matches=[...output.matchAll(/S-1-5-(?:[0-9]+-)*[0-9]+/g)];
  if(matches.length!==1)fail('RC012_AUTO_UPDATE_TIMER_OWNER_SID_UNVERIFIED');
  return matches[0][0];
}
function windowsEnable(runner){
  const node=selectScheduledNodeBinary();
  if(!/^[A-Za-z]:\\/.test(node)||!/^[A-Za-z]:\\/.test(runner))
    fail('RC012_AUTO_UPDATE_TIMER_WINDOWS_PATH_INVALID');
  const name='ChatGPTCommander-SignedNativeAutoStage';
  const command='"'+node+'" "'+runner+'" --stage';
  // Never overwrite a customized user task or adopt an unrelated principal.
  const present=spawnSync('schtasks.exe',['/Query','/TN',name,'/XML'],{
    encoding:'utf8',timeout:15000,maxBuffer:128*1024,windowsHide:true});
  if(present.error||present.signal)
    fail('RC012_AUTO_UPDATE_TIMER_TASK_EXISTS_RECONCILE');
  if(present.status===0){
    if(!isExactOwnerWindowsStageTask({
      xml:present.stdout,ownerSid:currentWindowsOwnerSid(),
      nodeBinary:node,runner
    }))fail('RC012_AUTO_UPDATE_TIMER_TASK_EXISTS_RECONCILE');
    return;
  }
  // Missing: only the documented 'task not found' native result may create.
  // Never recreate after access denied or another unexpected query failure.
  if(present.status!==1||!/cannot find|does not exist|not found/i.test(
    String(present.stderr)+' '+String(present.stdout)))
    fail('RC012_AUTO_UPDATE_TIMER_TASK_QUERY_UNCERTAIN');
  cp('schtasks.exe',['/Create','/TN',name,'/SC','HOURLY','/MO','6',
    '/TR',command,'/RL','LIMITED']);
}
export function enableScheduledUpdates(){
  if(typeof process.getuid==='function'&&process.getuid()===0)
    fail('RC012_AUTO_UPDATE_TIMER_NO_ROOT');
  if(!['linux','win32'].includes(process.platform))
    fail('RC012_AUTO_UPDATE_TIMER_OS_UNSUPPORTED');
  const runner=deployManagedUpdaterSources();
  if(process.platform==='linux')linuxEnable(runner);
  else windowsEnable(runner);
  return {status:'OWNER_LOCAL_SIGNED_UPDATE_TIMER_ENABLED',platform:process.platform,
    installed:false,ownerApprovalBypassed:false,runner};
}
function main(){
  if(process.argv.length!==3||!['--enable','--refresh-source'].includes(process.argv[2]))
    fail('RC012_AUTO_UPDATE_TIMER_USAGE');
  if(process.argv[2]==='--refresh-source'){
    if(typeof process.getuid==='function'&&process.getuid()===0)
      fail('RC012_AUTO_UPDATE_TIMER_NO_ROOT');
    if(!['linux','win32'].includes(process.platform))
      fail('RC012_AUTO_UPDATE_TIMER_OS_UNSUPPORTED');
    const runner=deployManagedUpdaterSources();
    console.log(JSON.stringify({status:'OWNER_LOCAL_UPDATE_SOURCE_REFRESHED',
      installed:false,ownerApprovalBypassed:false,runner}));
  }else console.log(JSON.stringify(enableScheduledUpdates()));
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  try{main();}
  catch(e){console.error(JSON.stringify({status:'RC012_AUTO_UPDATE_TIMER_DENIED',
    code:e.code||'RC012_AUTO_UPDATE_TIMER_FAILED'}));process.exitCode=2;}
