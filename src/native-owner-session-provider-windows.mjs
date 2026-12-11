// Native Windows owner/session evidence for V1-01/J01.
// Owner-token/WTS evidence is observational; an ordinary WinForms typed challenge
// cannot prove an independent human owner approval for J01.
// This is not ChatGPT identity proof, administrator elevation or a shell grant.
import path from 'node:path';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import {execFile as execFileDefault} from 'node:child_process';
import {createHash} from 'node:crypto';
import {isProxy} from 'node:util/types';
import {normalizeV2Route} from './v2-routing-contract.mjs';
import {compactNativeOwnerBindingMessage} from './native-owner-consent-summary.mjs';
import {WINDOWS_SYSTEM_ROOT,WINDOWS_SYSTEM_POWERSHELL_EXE} from './platform.mjs';

const HERE=path.dirname(fileURLToPath(import.meta.url));
const SCRIPT=path.join(HERE,'native-owner-session-windows.ps1');
const NATIVE_HELLO_MODE='OWNER_PINNED_OPERATIONS_V1';
const NATIVE_HELLO_BIN=path.join(HERE,'..','tools','native-owner-hello-windows.exe');
// Hash-pin the source-owned, statically linked WinRT helper. No external
// executable, PowerShell approval or client-supplied path can authorize J01.
const NATIVE_HELLO_SHA256='42b07810614916cf0c08ad418503af6cb462602236bc004a080142503e8aefdd';
function verifyNativeHelloHelper(){
  let fd;
  try{
    // Verify the exact opened helper bytes; pathname checks alone are
    // vulnerable to substitution between lstat and readFile.
    fd=fs.openSync(NATIVE_HELLO_BIN,fs.constants.O_RDONLY
      |(process.platform==='win32'?0:fs.constants.O_NOFOLLOW));
    const st=fs.fstatSync(fd),leaf=fs.lstatSync(NATIVE_HELLO_BIN);
    if(!st.isFile()||st.nlink!==1||st.size!==239616
      ||!leaf.isFile()||leaf.isSymbolicLink()
      ||leaf.dev!==st.dev||leaf.ino!==st.ino)
      fail('NATIVE_OWNER_WINDOWS_HELLO_HELPER_UNTRUSTED');
    const actual=path.win32.normalize(fs.realpathSync.native(NATIVE_HELLO_BIN)).toLowerCase();
    if(actual!==path.win32.normalize(NATIVE_HELLO_BIN).toLowerCase()
      ||createHash('sha256').update(fs.readFileSync(fd)).digest('hex')
        !==NATIVE_HELLO_SHA256)
      fail('NATIVE_OWNER_WINDOWS_HELLO_HELPER_UNTRUSTED');
    // Signed installed helper custody and CreateProcess race remain separate
    // release gates; a descriptor-scoped digest alone is not owner consent.
    return NATIVE_HELLO_BIN;
  }catch{fail('NATIVE_OWNER_WINDOWS_HELLO_HELPER_UNTRUSTED')}
  finally{if(fd!==undefined)fs.closeSync(fd);}
}
const SID=/^(?:S-1-5-21-(?:[0-9]+-){3}[0-9]+|S-1-12-1-(?:[0-9]+-){4})$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH=/^[a-f0-9]{64}$/;
const BINDING=/^[a-f0-9]{32,64}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};

// Prefer the installed, OS-protected PowerShell 7 runtime for native owner
// dialogs and snapshots. Some Windows PowerShell 5.1 hosts have a stricter
// script policy than PowerShell 7 and the deliberately minimal child env must
// not forge a Process ExecutionPolicy override to compensate. Preserve the
// pinned System32 Windows PowerShell fallback for systems without pwsh 7.
const SYSTEM_DRIVE=path.win32.parse(WINDOWS_SYSTEM_ROOT).root;
const OWNER_PWSH7=path.win32.join(
  SYSTEM_DRIVE,'Program Files','PowerShell','7','pwsh.exe'
);
export function selectWindowsNativeOwnerPowerShell({
  modern=OWNER_PWSH7,legacy=WINDOWS_SYSTEM_POWERSHELL_EXE,
  lstat=fs.lstatSync
}={}){
  if(typeof modern!=='string'||!path.win32.isAbsolute(modern)
    ||typeof legacy!=='string'||!path.win32.isAbsolute(legacy)
    ||typeof lstat!=='function')
    fail('NATIVE_OWNER_WINDOWS_POWERSHELL_SELECTOR_INVALID');
  try{
    const stat=lstat(modern);
    if(stat.isFile()&&!stat.isSymbolicLink())return modern;
  }catch(error){
    if(!['ENOENT','ENOTDIR'].includes(error?.code))throw error;
  }
  return legacy;
}

const clean=(v,max=5000)=>typeof v==='string'&&v.length>0&&v.length<=max
  &&!/[\u0000-\u0008\u000b-\u001f\u007f]/.test(v);
function exact(value,fields,code){
  if(!value||typeof value!=='object'||Array.isArray(value)||isProxy(value)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(value))
    ||Reflect.ownKeys(value).length!==fields.length)fail(code);
  const out=Object.create(null);
  for(const k of fields){
    const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d||!Object.hasOwn(d,'value')||!d.enumerable)fail(code);
    out[k]=d.value;
  }
  return out;
}
function trustedFile(file){
  const st=fs.lstatSync(file);
  if(!st.isFile()||st.isSymbolicLink())fail('NATIVE_OWNER_WINDOWS_FILE_UNTRUSTED');
}

// Preserve real native J01 owner consent visibility; snapshot stays hidden.
function execute(impl,file,args,timeoutMs,{ownerDialog=false}={}){
  return new Promise(resolve=>{
    try{
      impl(file,args,{encoding:'utf8',timeout:timeoutMs,maxBuffer:8192,
        windowsHide:!ownerDialog,env:{SystemRoot:WINDOWS_SYSTEM_ROOT,
          WINDIR:WINDOWS_SYSTEM_ROOT,
          PATH:[path.win32.join(WINDOWS_SYSTEM_ROOT,'System32'),
            WINDOWS_SYSTEM_ROOT,
            path.win32.join(WINDOWS_SYSTEM_ROOT,'System32','WindowsPowerShell','v1.0')].join(';'),
          TEMP:process.env.TEMP??'',TMP:process.env.TMP??''}},
      (error,stdout,stderr)=>resolve({
        ok:!error,stdout:typeof stdout==='string'?stdout:'',
        stderr:typeof stderr==='string'?stderr:''
      }));
    }catch{resolve({ok:false,stdout:'',stderr:''});}
  });
}
export async function resolveWindowsNativeOwnerRoamingDirectory(){
  const code='NATIVE_OWNER_WINDOWS_ROAMING_DIRECTORY_UNTRUSTED';
  if(process.platform!=='win32')fail(code);
  const powershell=selectWindowsNativeOwnerPowerShell();
  trustedFile(powershell);
  // Look up the current token's Known Folder without inherited APPDATA.
  const result=await execute(execFileDefault,powershell,[
    '-NoLogo','-NoProfile','-NonInteractive','-Command',
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"+
      "[Console]::Write([Environment]::GetFolderPath('ApplicationData'))"
  ],5000);
  const folder=result.stdout;
  if(!result.ok||result.stderr.trim()!==''||folder.length>4096
    ||/[\u0000-\u001f\u007f]/.test(folder)||!path.isAbsolute(folder))fail(code);
  try{
    const stat=fs.lstatSync(folder);
    const canonical=fs.realpathSync.native(folder);
    if(stat.isDirectory()&&!stat.isSymbolicLink()
      &&path.relative(canonical,folder)==='')return canonical;
  }catch{fail(code);}
  fail(code);
}
function parseSnapshot(result){
  if(!result.ok||result.stderr.trim()!==''||result.stdout.length>4096)
    fail('NATIVE_OWNER_WINDOWS_SNAPSHOT_FAILED');
  let raw;
  try{raw=JSON.parse(result.stdout);}catch{fail('NATIVE_OWNER_WINDOWS_SNAPSHOT_INVALID');}
  const o=exact(raw,['schema','ownerSid','sessionId','active','interactive'],
    'NATIVE_OWNER_WINDOWS_SNAPSHOT_INVALID');
  if(o.schema!==1||!SID.test(o.ownerSid)||!Number.isSafeInteger(o.sessionId)
    ||o.sessionId<1||o.active!==true||o.interactive!==true)
    fail('NATIVE_OWNER_WINDOWS_SESSION_NOT_ACTIVE');
  const ownerSidHash=createHash('sha256').update(
    'commander.os-owner.sid.v1\0win32\0sid='+o.ownerSid).digest('hex');
  return Object.freeze({
    source:'native-windows-owner-session',ownerSidHash,
    osSessionId:'windows-wts-'+o.sessionId,
    seatId:'wts-'+o.sessionId,displayId:'WinSta0/Default',
    sessionType:'windows'
  });
}
function same(a,b){
  return a.ownerSidHash===b.ownerSidHash&&a.osSessionId===b.osSessionId
    &&a.seatId===b.seatId&&a.displayId===b.displayId;
}
export function createWindowsNativeOwnerSessionProvider({
  platform=process.platform,execFileImpl=execFileDefault,
  powershell=selectWindowsNativeOwnerPowerShell(),script=SCRIPT,verifyFile=trustedFile,
  snapshotTimeoutMs=5000,dialogTimeoutMs=65000,
  nativeHelloApproval=null
}={}){
  if(platform!=='win32'||typeof execFileImpl!=='function'
    ||typeof powershell!=='string'||!path.win32.isAbsolute(powershell)
    ||typeof script!=='string'||!path.win32.isAbsolute(script)
    ||typeof verifyFile!=='function'
    ||!Number.isSafeInteger(snapshotTimeoutMs)||snapshotTimeoutMs<250
    ||snapshotTimeoutMs>10000
    ||!Number.isSafeInteger(dialogTimeoutMs)||dialogTimeoutMs<5000
    ||dialogTimeoutMs>120000
    ||![null,NATIVE_HELLO_MODE].includes(nativeHelloApproval)
    ||(nativeHelloApproval!==null
      &&(platform!==process.platform
        ||execFileImpl!==execFileDefault
        ||verifyFile!==trustedFile
        ||powershell!==selectWindowsNativeOwnerPowerShell()
        ||script!==SCRIPT)))
    fail('NATIVE_OWNER_WINDOWS_BOOTSTRAP_REQUIRED');
  function inspectFiles(){
    verifyFile(powershell);verifyFile(script);
  }
  async function getOwnerSessionSnapshot(){
    inspectFiles();
    return parseSnapshot(await execute(execFileImpl,powershell,[
      '-NoLogo','-NoProfile','-NonInteractive','-File',script,
      '-Mode','Snapshot'
    ],snapshotTimeoutMs));
  }
  async function requestConsent(value){
    try{
      const r=exact(value,['title','message','expectedOwnerSidHash','expectedOsSessionId'],
        'NATIVE_OWNER_WINDOWS_CONSENT_REQUEST_INVALID');
      if(!clean(r.title,120)||!clean(r.message)
        ||!/^[a-f0-9]{64}$/.test(r.expectedOwnerSidHash)
        ||typeof r.expectedOsSessionId!=='string'
        ||!/^windows-wts-[1-9][0-9]*$/.test(r.expectedOsSessionId))return false;
      const before=await getOwnerSessionSnapshot();
      if(before.ownerSidHash!==r.expectedOwnerSidHash
        ||before.osSessionId!==r.expectedOsSessionId)return false;
      // Default/Canary remains strict NO_GRANT. A promptable owner desktop
      // alone is not consent. The Production-only native bootstrap explicitly
      // selects an OS-authenticated Windows Hello verifier; typed WinForms
      // and synthetic mouse/keyboard approval are NEVER consulted.
      if(nativeHelloApproval!==NATIVE_HELLO_MODE)return false;
      const helper=verifyNativeHelloHelper();
      const scopeHash=createHash('sha256').update(JSON.stringify([
        'commander.native-windows-hello.owner-approval.v1',
        r.title,r.message,r.expectedOwnerSidHash,r.expectedOsSessionId
      ])).digest('hex');
      const summary=r.title+'\n'+r.message.slice(0,350);
      if(Buffer.byteLength(summary,'utf8')>900)return false;
      const reply=await execute(execFileDefault,helper,[
        '--verify-owner-binding',scopeHash,
        Buffer.from(summary,'utf8').toString('base64')
      ],dialogTimeoutMs,{ownerDialog:true});
      if(reply.ok!==true||reply.stderr.trim()!==''
        ||reply.stdout.trim()!=='RC012_WINDOWS_HELLO_OWNER_VERIFIED')
        return false;
      // Re-pin after the native OS proof; neither a substituted helper nor a
      // changed SID/WTS seat is an approved J01 owner binding.
      verifyNativeHelloHelper();
      const after=await getOwnerSessionSnapshot();
      return same(before,after);
    }catch{return false;}
  }
  async function observedNativeSession(route){
    normalizeV2Route(route);
    return (await getOwnerSessionSnapshot()).osSessionId;
  }
  async function authorizeBinding(value){
    try{
      const r=exact(value,['sessionHandle','tokenSha256','route','osSessionId',
        'ownerSidHash','bindingId'],'NATIVE_OWNER_WINDOWS_BINDING_REQUEST_INVALID');
      if(typeof r.sessionHandle!=='string'||!ID.test(r.sessionHandle)
        ||!HASH.test(r.tokenSha256)||!HASH.test(r.ownerSidHash)
        ||!BINDING.test(r.bindingId))return false;
      const route=normalizeV2Route(r.route);
      if(route.conversationId!==r.sessionHandle)return false;
      const snapshot=await getOwnerSessionSnapshot();
      if(snapshot.osSessionId!==r.osSessionId
        ||snapshot.ownerSidHash!==r.ownerSidHash)return false;
      const pairScope=/^pair-[a-f0-9]{32}$/.test(route.conversationId);
      const message=compactNativeOwnerBindingMessage({
        route,seatId:snapshot.seatId,bindingId:r.bindingId,pairScope,action:'bind'
      });
      return requestConsent({title:'Commander - Bind Windows owner session',
        message,expectedOwnerSidHash:r.ownerSidHash,
        expectedOsSessionId:r.osSessionId});
    }catch{return false;}
  }
  async function authorizeRevocation(value){
    try{
      const r=exact(value,['sessionHandle','route','osSessionId','ownerSidHash',
        'bindingId','adminProof'],'NATIVE_OWNER_WINDOWS_REVOCATION_REQUEST_INVALID');
      if(typeof r.sessionHandle!=='string'||!ID.test(r.sessionHandle)
        ||!HASH.test(r.ownerSidHash)||!BINDING.test(r.bindingId))return false;
      const route=normalizeV2Route(r.route);
      if(route.conversationId!==r.sessionHandle)return false;
      const snapshot=await getOwnerSessionSnapshot();
      if(snapshot.osSessionId!==r.osSessionId
        ||snapshot.ownerSidHash!==r.ownerSidHash)return false;
      const message=compactNativeOwnerBindingMessage({
        route,seatId:snapshot.seatId,bindingId:r.bindingId,
        pairScope:/^pair-[a-f0-9]{32}$/.test(route.conversationId),action:'revoke'
      });
      return requestConsent({title:'Commander - Revoke Windows owner binding',
        message,expectedOwnerSidHash:r.ownerSidHash,
        expectedOsSessionId:r.osSessionId});
    }catch{return false;}
  }
  return Object.freeze({
    getOwnerSessionSnapshot,resolveOwnerSidHash:async()=>
      (await getOwnerSessionSnapshot()).ownerSidHash,
    observedNativeSession,requestConsent,authorizeBinding,authorizeRevocation
  });
}
