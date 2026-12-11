import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Automatic discovery is not executable authorization. Never search ambient
// PATH here: a transient/mutated PATH must not choose a program to launch.
// Windows browsers use the explicit vendor/owner locations already checked by
// the callers; explicit owner-pinned paths remain a separate opt-in.
const NAMES=new Set([
  'firefox','firefox.exe','geckodriver','geckodriver.exe',
  'google-chrome','chromium','brave-browser','msedge'
]);
const POSIX_SYSTEM_BINS=Object.freeze([
  '/usr/bin','/usr/local/bin','/bin','/snap/bin','/opt/homebrew/bin'
]);

export function findTrustedSystemBrowserExecutable(name){
  if(typeof name!=='string'||!NAMES.has(name)||process.platform==='win32')
    return null;
  for(const directory of POSIX_SYSTEM_BINS){
    try{
      const parent=fs.lstatSync(directory);
      if(!parent.isDirectory()||parent.isSymbolicLink()||(parent.mode&0o002)!==0)
        continue;
      const full=path.join(directory,name);
      if(fs.statSync(full).isFile())return full;
    }catch{}
  }
  return null;
}
// Windows vendor locations must not come from mutable ProgramFiles,
// LOCALAPPDATA, USERPROFILE, or PATH. os.userInfo() gets the owner home from
// the OS rather than an environment variable. Derive system-drive fallbacks
// from that verified home; never reinterpret an attacker-provided vendor root.
export function windowsOwnerBrowserRoots(){
  if(process.platform!=='win32')return null;
  let home;
  try{home=path.resolve(os.userInfo().homedir);}catch{return null;}
  const drive=path.parse(home).root;
  if(!/^[A-Za-z]:\\$/.test(drive))return null;
  return Object.freeze({
    home,
    programFiles:path.join(drive,'Program Files'),
    programFilesX86:path.join(drive,'Program Files (x86)'),
    localAppData:path.join(home,'AppData','Local')
  });
}