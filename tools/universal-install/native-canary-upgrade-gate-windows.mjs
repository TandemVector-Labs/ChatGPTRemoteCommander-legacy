// P0 fail-closed admission for Windows package upgrades until the shared
// transaction owns exact-source Canary configuration + Task migration.
// An NSIS success alone must not leave the existing owner Canary unstartable.
import fs from 'node:fs';
import path from 'node:path';
import {resolveWindowsNativeOwnerRoamingDirectory}
  from '../../src/native-owner-session-provider-windows.mjs';
import {createNativeWindowsOwnerService}
  from './native-production-windows.mjs';

const deny=code=>{throw Object.assign(Error(code),{code});};
const allowedTaskScopes=new Set(['NOT_INSTALLED','REGISTERED_READ_ONLY_CANARY',
  'REGISTERED_DISABLED_INERT']);
const safeStat=file=>fs.lstatSync(file,{throwIfNoEntry:false});

/** Read-only, with injectable test observers. A matched Canary is never
 * silently rewritten here; only a future journaled migration may admit it. */
export async function assertWindowsCanaryUpgradeSafe({
  platform=process.platform==='win32'?'windows':process.platform,
  installationKind,
  resolveRoaming=resolveWindowsNativeOwnerRoamingDirectory,
  stat=safeStat,
  taskStatus=()=>createNativeWindowsOwnerService().read()
}={}){
  if(platform!=='windows'||installationKind!=='upgrade')
    return Object.freeze({scope:'NOT_APPLICABLE',effectsApplied:false});
  if(typeof resolveRoaming!=='function'||typeof stat!=='function'
    ||typeof taskStatus!=='function')
    deny('RC012_WINDOWS_CANARY_OBSERVER_INVALID');
  const roaming=await resolveRoaming();
  if(typeof roaming!=='string'||!/^[A-Za-z]:[\\/]/.test(roaming)
    ||roaming.includes('\0')||roaming.includes('"')
    ||path.win32.normalize(roaming)!==roaming)
    deny('RC012_WINDOWS_CANARY_OWNER_ROOT_UNTRUSTED');
  const root=path.win32.join(roaming,'ChatGPTRemoteCommander');
  const profiles=path.win32.join(root,'unified-profiles');
  const profile=path.win32.join(profiles,'default');
  // Do not follow a substituted profile parent even for read-only admission.
  for(const directory of [roaming,root,profiles,profile]){
    const s=stat(directory);
    if(s&&(!s.isDirectory()||s.isSymbolicLink()))
      deny('RC012_WINDOWS_CANARY_PROFILE_UNTRUSTED');
  }
  const config=stat(path.win32.join(profile,'config.json'));
  if(config&&(!config.isFile()||config.isSymbolicLink()))
    deny('RC012_WINDOWS_CANARY_PROFILE_UNTRUSTED');
  const task=await taskStatus();
  if(!task||typeof task!=='object'||Array.isArray(task)
    ||Object.getPrototypeOf(task)!==Object.prototype
    ||!allowedTaskScopes.has(task.scope))
    deny('RC012_WINDOWS_CANARY_TASK_UNTRUSTED');
  if(config||task.scope!=='NOT_INSTALLED')
    deny('RC012_WINDOWS_CANARY_UPGRADE_MIGRATION_REQUIRED');
  return Object.freeze({
    scope:'NO_EXISTING_CANARY',canaryUpgradeSupported:true,effectsApplied:false
  });
}
