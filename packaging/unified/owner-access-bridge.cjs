'use strict';
// A user-visible Control Center bridge to the EXISTING native owner admin.
// No renderer input selects a profile, tool, entitlement or IPC transport.
// The owner-only Native Core verifies the signed Worker policy, prompts for
// native consent, and returns an explicit receipt. This UI grants nothing.
const fs=require('node:fs');
const path=require('node:path');
const {execFile}=require('node:child_process');
const CLIENT='chatgpt-remote-commander';
const SCRIPT='tools/v012-owner-grant-admin-cli-windows.mjs';
const HASH=/^[a-f0-9]{64}$/;
const COMMIT=/^[a-f0-9]{40}$/;
const error=code=>Object.assign(Error(code),{code});
const fail=code=>{throw error(code);};
function createOwnerAccessBridge({
 platform=process.platform,packaged=false,coreRoot,
 validateCore,executable=process.execPath,run=execFile,
 environment=process.env
}={}){
 let mutating=false;
 function trustedCli(){
  if(platform!=='win32'||packaged!==true)
   fail('RC012_OWNER_ACCESS_PACKAGED_WINDOWS_REQUIRED');
  if(typeof coreRoot!=='string'||!path.win32.isAbsolute(coreRoot)||
     typeof executable!=='string'||!path.win32.isAbsolute(executable)||
     typeof validateCore!=='function'||typeof run!=='function')
   fail('RC012_OWNER_ACCESS_EXECUTION_CONTEXT_INVALID');
  // The actual installed Core manifest pins the exact immutable admin CLI.
  const m=validateCore(coreRoot);
  if(!m||!COMMIT.test(m.head??'')||!HASH.test(m.files?.[SCRIPT]??''))
   fail('RC012_OWNER_ACCESS_NATIVE_CLI_NOT_PINNED');
  const cli=path.join(coreRoot,...SCRIPT.split('/'));
  const st=fs.lstatSync(cli,{throwIfNoEntry:false});
  if(!st?.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size<100)
   fail('RC012_OWNER_ACCESS_NATIVE_CLI_UNTRUSTED');
  return cli;
 }
 function invoke(action){
  if(!['--status','--enable-once','--revoke-policy'].includes(action))
   fail('RC012_OWNER_ACCESS_ACTION_DENIED');
  const cli=trustedCli();
  // Windows treats environment-variable names case-insensitively. A mixed-
  // case inherited Node/Electron key must not re-enable loader hooks or
  // override the explicit Electron-as-Node launch. Keep other owner OS
  // environment values unchanged and never accept renderer-supplied keys.
  const entries=new Map();
  for(const [name,value] of Object.entries(environment)){
   if(/^(?:NODE_|ELECTRON_)/i.test(name)||
      /^(?:__proto__|constructor)$/i.test(name))continue;
   entries.set(name,value);
  }
  entries.set('ELECTRON_RUN_AS_NODE','1');
  const env=Object.setPrototypeOf(Object.fromEntries(entries),null);
  return new Promise((resolve,reject)=>{
   run(executable,[cli,action,CLIENT],{
    cwd:coreRoot,env,timeout:95000,maxBuffer:2048,
    windowsHide:true,shell:false
   },(err,stdout,stderr)=>{
    if(err||stderr){
     const denial=typeof stderr==='string'?stderr.trim():'';
     const code=/^RC012_[A-Z0-9_]{2,90}$/.test(denial)
       ?denial:'RC012_OWNER_ACCESS_NATIVE_CHANNEL_UNAVAILABLE';
     reject(error(code));return;
    }
    if(typeof stdout!=='string'||Buffer.byteLength(stdout)>512){
     reject(error('RC012_OWNER_ACCESS_RESPONSE_BOUNDS'));return;
    }
    resolve(stdout.trim());
   });
  });
 }
 async function status(){
  const raw=await invoke('--status');
  let s;
  try{s=JSON.parse(raw);}catch{fail('RC012_OWNER_ACCESS_STATUS_UNTRUSTED');}
  if(!s||Object.keys(s).sort().join(',')!==
      'canaryAllowed,nativeOwnerBound,result,workerActive'||
     s.result!=='RC012_WINDOWS_ADMIN_STATUS_PASS'||
     ['nativeOwnerBound','workerActive','canaryAllowed']
       .some(k=>typeof s[k]!=='boolean'))
   fail('RC012_OWNER_ACCESS_STATUS_UNTRUSTED');
  return Object.freeze({schema:'rc012-owner-access-ui-v1',
   channelReady:true,nativeOwnerBound:s.nativeOwnerBound,
   workerActive:s.workerActive,canaryAllowed:s.canaryAllowed,
   currentChatBound:false,administratorGranted:false});
 }
 async function mutate(action,expected){
  if(mutating)fail('RC012_OWNER_ACCESS_MUTATION_BUSY');
  mutating=true;
  try{
   const before=await status();
   if(before.nativeOwnerBound!==true)
    fail('RC012_OWNER_ACCESS_NATIVE_OWNER_NOT_BOUND');
   if(await invoke(action)!==expected)
    fail('RC012_OWNER_ACCESS_RECEIPT_UNTRUSTED');
   const after=await status();
   if(!after.nativeOwnerBound||
      (action==='--enable-once'
        &&(after.workerActive!==true||after.canaryAllowed!==true))||
      (action==='--revoke-policy'&&after.canaryAllowed!==false))
    fail('RC012_OWNER_ACCESS_POST_EFFECT_NOT_VERIFIED');
   // The Core's signed receipt is NOT proof of a ChatGPT connector cutover.
   return Object.freeze({...after,
    policyApprovalConfirmed:action==='--enable-once',
    policyRevocationConfirmed:action==='--revoke-policy',
    currentChatBound:false,administratorGranted:false});
  }finally{mutating=false;}
 }
 return Object.freeze({status,
  enable:()=>mutate('--enable-once','RC012_WINDOWS_ADMIN_ONE_TIME_OWNER_POLICY_APPROVED'),
  revoke:()=>mutate('--revoke-policy','RC012_WINDOWS_ADMIN_POLICY_REVOKED')});
}
module.exports={createOwnerAccessBridge};
