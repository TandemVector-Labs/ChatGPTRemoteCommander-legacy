// V1-09: Windows read-only IP Helper + WMI owner proof via fixed bundled PowerShell script.
// Never trust a caller-supplied PID or a loopback URL as proof of the owner's process.
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {normalizeOllamaEndpoint} from './local-ai-provider.mjs';

const SCRIPT=fileURLToPath(new URL('../tools/win32-local-ai-owner.ps1', import.meta.url));
const BINARIES=Object.freeze([
 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'
]);
const OWNER=/^[A-Za-z0-9._-]{1,100}\\[A-Za-z0-9._-]{1,100}$/;
function denied(){return {verified:false,reason:'OWNER_PROCESS_NOT_ATTESTED'};}

export function createWindowsOllamaOwnerAttestor({
 platform=process.platform,filesystem=fs,spawn=spawnSync,
 scriptPath=SCRIPT,binaries=BINARIES,clock=Date.now
}={}) {
 return async function attestProvider({endpoint,authorization}={}) {
  if(platform!=='win32')return denied();
  let base;
  try{base=normalizeOllamaEndpoint(endpoint);}catch{return denied();}
  const url=new URL(base);
  if(url.hostname!=='127.0.0.1'||!url.port
    ||typeof authorization?.hostId!=='string'||!authorization.hostId
    ||typeof authorization?.ownerOsPrincipalId!=='string'
    ||!OWNER.test(authorization.ownerOsPrincipalId))return denied();
  try{
   const script=filesystem.lstatSync(scriptPath);
   if(!script.isFile()||script.isSymbolicLink())return denied();
   const executable=binaries.find(file=>{
    try{const st=filesystem.lstatSync(file);return st.isFile()&&!st.isSymbolicLink();}
    catch{return false;}
   });
   if(!executable)return denied();
   const result=spawn(executable,[
    '-NoProfile','-NonInteractive','-File',scriptPath,
    '-Port',String(url.port),'-ExpectedOwner',authorization.ownerOsPrincipalId
   ],{encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,shell:false});
   if(!result||result.error||result.status!==0||typeof result.stdout!=='string'
      ||result.stdout.length>8192)return denied();
   const value=JSON.parse(result.stdout.trim());
   const age=clock()-value?.observedAtMs;
   if(!value||value.verified!==true||value.scope!=='OWNER_PROVIDER'
     ||value.endpoint!==base
     ||typeof value.osPrincipalId!=='string'
     ||value.osPrincipalId.toLowerCase()!==authorization.ownerOsPrincipalId.toLowerCase()
     ||!Number.isSafeInteger(value.pid)||value.pid<1
     ||!Number.isSafeInteger(value.observedAtMs)||age<0||age>15000)return denied();
   return {verified:true,scope:'OWNER_PROVIDER',endpoint:base,
     hostId:authorization.hostId,osPrincipalId:authorization.ownerOsPrincipalId,
     pid:value.pid,observedAtMs:value.observedAtMs};
  }catch{return denied();}
 };
}
