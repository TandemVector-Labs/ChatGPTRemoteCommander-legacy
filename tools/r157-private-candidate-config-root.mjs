// R157 hosted Windows NoPromote only: a fresh owner-private config root.
// Production updater paths, grants and security policy are never changed here.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';

const deny = () => { throw Object.assign(Error('R157_PRIVATE_CONFIG_ROOT_DENIED'),
  {code:'R157_PRIVATE_CONFIG_ROOT_DENIED'}); };
const key = value => path.win32.resolve(value).toLowerCase();

export function r157ConfigRootAdmission({platform=process.platform,
  env=process.env,tempRoot=os.tmpdir()}={}){
  if(platform!=='win32' || env?.CI!=='true' || env?.GITHUB_ACTIONS!=='true'
    ||env?.RUNNER_OS!=='Windows'||env?.RUNNER_ENVIRONMENT!=='github-hosted'
    ||typeof env?.RUNNER_TEMP!=='string'||!path.win32.isAbsolute(env.RUNNER_TEMP)
    ||typeof tempRoot!=='string'||!path.win32.isAbsolute(tempRoot))deny();
  const root=path.win32.resolve(env.RUNNER_TEMP,'remote-commander-updater-r157');
  const expectedTemp=path.win32.join(root,'TEMP');
  const expectedHome=path.win32.join(root,'USERPROFILE');
  const expectedState=path.win32.join(root,'STATE');
  if([env.TEMP,env.TMP,tempRoot].some(s=>typeof s!=='string'
      ||!path.win32.isAbsolute(s)||key(s)!==key(expectedTemp))
    ||key(env.USERPROFILE??'')!==key(expectedHome)
    ||key(env.LOCALAPPDATA??'')!==key(expectedState))deny();
  return Object.freeze({expectedTemp});
}

export async function makeR157PrivateConfigRoot({
  platform=process.platform,env=process.env,tempRoot=os.tmpdir(),
  realpath=fs.realpathSync.native,
  makePrivate=ensureWindowsMonitorDirectories
}={}){
  const admission=r157ConfigRootAdmission({platform,env,tempRoot});
  let canonical;
  try{canonical=realpath(admission.expectedTemp);}catch{deny();}
  if(key(canonical)!==key(admission.expectedTemp))deny();
  const dir=path.win32.join(canonical,'rc-r157-candidate-'+randomUUID());
  if(fs.existsSync(dir))deny();
  await makePrivate([dir],{create:true});
  if(key(realpath(dir))!==key(dir))deny();
  await makePrivate([dir],{create:false});
  return dir;
}
const self=fileURLToPath(import.meta.url);
if(process.argv[1] && path.resolve(process.argv[1])===self){
  try{
    if(process.argv.length!==2)deny();
    const dir=await makeR157PrivateConfigRoot();
    process.stdout.write(dir+'\n');
  }catch{
    process.stderr.write('R157_PRIVATE_CONFIG_ROOT_DENIED\n');
    process.exitCode=2;
  }
}
