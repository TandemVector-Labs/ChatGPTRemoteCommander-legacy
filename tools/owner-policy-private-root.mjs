// User-local Windows policy-output admission. Never widens an existing ACL.
// Derive the target from native Windows user-folder identity, not from caller
// mutable LOCALAPPDATA, USERPROFILE, PATH or a CLI-selected directory.
// The trusted updater also independently verifies the StateRoot parent ACL.
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';

const deny=()=>{throw new Error('PRIMARY_POLICY_PRIVATE_ROOT_UNTRUSTED');};
const POWERSHELL=String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
function nativeOwnerLocalAppData(){
  let local;
  try{
    local=execFileSync(POWERSHELL,['-NoLogo','-NoProfile','-NonInteractive',
      '-Command',"[Console]::Out.Write([Environment]::GetFolderPath('LocalApplicationData'))"],{
      encoding:'utf8',timeout:15000,maxBuffer:2048,windowsHide:true
    });
  }catch{deny();}
  if(typeof local!=='string'||!path.win32.isAbsolute(local)
    ||local!==path.win32.resolve(local)||! /^[A-Za-z]:[\\/]/.test(local))deny();
  return local;
}
try{
  if(process.platform!=='win32'||process.argv.length!==2)deny();
  const nativeLocal=nativeOwnerLocalAppData();
  const inherited=process.env.LOCALAPPDATA;
  // A poisoned inherited environment must fail *before* any filesystem write,
  // even when a valid native owner-local directory exists.
  if(typeof inherited!=='string'||!path.win32.isAbsolute(inherited)
    ||inherited!==path.win32.resolve(inherited)
    ||inherited.toLowerCase()!==nativeLocal.toLowerCase())deny();
  const stateRoot=path.join(nativeLocal,'ChatGPTRemoteCommander');
  const current=fs.lstatSync(stateRoot);
  if(!current.isDirectory()||current.isSymbolicLink())deny();
  const privateRoot=path.join(stateRoot,'owner-policy-private');
  // Create only the exact fixed child with a protected owner DACL.
  // Existing directories are checked, never repaired.
  await ensureWindowsMonitorDirectories([privateRoot],{create:true});
  console.log('PRIMARY_POLICY_PRIVATE_ROOT_READY');
}catch{
  console.error('PRIMARY_POLICY_PRIVATE_ROOT_UNTRUSTED');
  process.exitCode=1;
}
