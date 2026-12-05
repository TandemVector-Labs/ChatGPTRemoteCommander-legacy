import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import { reconfigureProfileInstance } from '../src/profile-reconfigure.mjs';

const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const sameWindowsPath=(a,b)=>typeof a==='string'&&path.win32.isAbsolute(a)
  &&path.win32.normalize(a).toLowerCase()===path.win32.normalize(b).toLowerCase();
function nativeOwnerLocal(){
  if(process.platform!=='win32')throw Error('PROFILE_RECONFIGURE_WINDOWS_ONLY');
  const home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.win32.isAbsolute(home))
    throw Error('PROFILE_RECONFIGURE_OWNER_HOME_UNTRUSTED');
  const local=path.win32.join(home,'AppData','Local');
  // Inherited LOCALAPPDATA selects no file, state or backup root.
  if(!sameWindowsPath(process.env.LOCALAPPDATA,local))
    throw Error('PROFILE_RECONFIGURE_OWNER_LOCALAPPDATA_UNTRUSTED');
  return local;
}
// The native home is an OS-identity root, not a path chosen by argv or
// LOCALAPPDATA. Check every existing directory component before permitting
// the core reconfigure writer to create backups or replace config files.
// This is an admission precondition; it does not claim race-free isolation
// from another process already running with the same OS identity.
function assertNativeOwnerDirectoryChain(home,target,code){
  const relative=path.win32.relative(home,target);
  if(!relative||relative==='..'||relative.startsWith('..'+path.win32.sep)
    ||path.win32.isAbsolute(relative))throw Error(code);
  let cursor=home;
  for(const name of [null,...relative.split(path.win32.sep).filter(Boolean)]){
    if(name!==null)cursor=path.win32.join(cursor,name);
    let entry;
    try{entry=fs.lstatSync(cursor);}
    catch(error){
      if(error?.code==='ENOENT')return;
      throw Error(code);
    }
    if(!entry.isDirectory()||entry.isSymbolicLink())throw Error(code);
    let real;
    try{real=fs.realpathSync.native(cursor);}catch{throw Error(code);}
    if(!sameWindowsPath(real,cursor))throw Error(code);
  }
}
function parse(args){
  const o={roots:[],powerMode:undefined,guiControl:undefined,disableCapabilities:[],enableCapabilities:[]};
  for(let i=0;i<args.length;i++){
    const a=args[i];
    if(a==='--power'){o.powerMode=true;continue;}
    if(a==='--standard'){o.powerMode=false;continue;}
    if(a==='--gui'){o.guiControl=true;continue;}
    if(a==='--gui-off'){o.guiControl=false;continue;}
    const v=args[++i]; if(v===undefined)throw new Error('PROFILE_RECONFIGURE_ARGUMENT');
    if(a==='--profile')o.profile=v;
    else if(a==='--root')o.roots.push(v);
    else if(a==='--state-dir')o.stateDirectory=v;
    else if(a==='--base-config')o.baseConfigPath=v;
    else if(a==='--disable-capability')o.disableCapabilities.push(v);
    else if(a==='--enable-capability')o.enableCapabilities.push(v);
    else throw new Error('PROFILE_RECONFIGURE_ARGUMENT');
  }
  if(!o.profile)throw new Error('PROFILE_RECONFIGURE_PROFILE_REQUIRED');
  if(!PROFILE.test(o.profile)||o.profile.includes('..'))
    throw Error('PROFILE_RECONFIGURE_PROFILE_INVALID');
  if(o.guiControl===true&&o.powerMode===false)throw new Error('PROFILE_RECONFIGURE_GUI_REQUIRES_POWER');
  const nativeLocal=nativeOwnerLocal();
  const installed=path.win32.join(nativeLocal,'ChatGPTRemoteCommander');
  const state=path.win32.join(installed,'instances',o.profile);
  const app=path.win32.join(installed,'app');
  const local=path.win32.join(app,'config.local.json');
  const pub=path.win32.join(app,'config.json');
  if(o.stateDirectory!==undefined&&!sameWindowsPath(o.stateDirectory,state))
    throw Error('PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED');
  if(o.baseConfigPath!==undefined&&!sameWindowsPath(o.baseConfigPath,local)
    &&!sameWindowsPath(o.baseConfigPath,pub))
    throw Error('PROFILE_RECONFIGURE_BASE_CONFIG_UNTRUSTED');
  const nativeHome=path.win32.dirname(path.win32.dirname(nativeLocal));
  assertNativeOwnerDirectoryChain(nativeHome,state,
    'PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED');
  assertNativeOwnerDirectoryChain(nativeHome,path.win32.join(state,'backups'),
    'PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED');
  assertNativeOwnerDirectoryChain(nativeHome,app,
    'PROFILE_RECONFIGURE_BASE_CONFIG_UNTRUSTED');
  o.stateDirectory=state;
  // Even an explicitly supplied path is a selector for source-defined files,
  // never a writable arbitrary filesystem destination.
  o.baseConfigPath=o.baseConfigPath===undefined
    ?(fs.existsSync(local)?local:pub)
    :(sameWindowsPath(o.baseConfigPath,local)?local:pub);
  return o;
}
const args=parse(process.argv.slice(2));
const result=reconfigureProfileInstance({
  ...args,
  allowedRoots:args.roots.length?args.roots:undefined,
  disableCapabilities:args.disableCapabilities,
  enableCapabilities:args.enableCapabilities
});
console.log(JSON.stringify(result));
