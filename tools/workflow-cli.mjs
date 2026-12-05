// Local read/export helper; no execution and no project creation from CLI.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {readBoundHostConfiguration} from '../src/file-write-guard.mjs';
import { createHash } from 'node:crypto';
import { WorkflowStore } from '../src/workflow-store.mjs';
import { deriveCapabilitySet } from '../src/capability-profile.mjs';

const OWNER_HOME=path.resolve(os.userInfo().homedir);
const OWNER_PATH_VARIABLES=new Map([
  ['HOME',OWNER_HOME],['USERPROFILE',OWNER_HOME],
  ['APPDATA',path.join(OWNER_HOME,'AppData','Roaming')],
  ['LOCALAPPDATA',path.join(OWNER_HOME,'AppData','Local')],
  ['XDG_CONFIG_HOME',path.join(OWNER_HOME,'.config')],
  ['XDG_DATA_HOME',path.join(OWNER_HOME,'.local','share')],
  ['XDG_STATE_HOME',path.join(OWNER_HOME,'.local','state')]
]);
function expandConfiguredPath(value,configDirectory){
  if(typeof value!=='string')return value;
  const expand=name=>{
    const pinned=OWNER_PATH_VARIABLES.get(name.toUpperCase());
    if(pinned)return pinned;
    // Legacy owner-defined RC_* roots may refer only to a child of the
    // already verified configuration directory. Never accept arbitrary env
    // values as a new filesystem authority outside that owner-controlled root.
    if(!/^RC_[A-Z][A-Z0-9_]{0,63}$/.test(name))
      throw Error('WORKFLOW_CONFIG_PATH_ENV_UNSUPPORTED');
    const value=process.env[name];
    if(typeof value!=='string'||value.length>4096||!path.isAbsolute(value))
      throw Error('WORKFLOW_CONFIG_PATH_ENV_UNSUPPORTED');
    const boundRoot=path.resolve(configDirectory),candidate=path.resolve(value);
    const relative=path.relative(boundRoot,candidate);
    if(!relative||relative==='..'||relative.startsWith('..'+path.sep)
      ||path.isAbsolute(relative))throw Error('WORKFLOW_CONFIG_PATH_ENV_UNSUPPORTED');
    return candidate;
  };
  let out=value.replace(/%([^%]+)%/g,(_,name)=>expand(name));
  out=out.replace(/\$\{([^}]+)\}/g,(_,name)=>expand(name));
  if(out==='~'||out.startsWith('~/')||out.startsWith('~\\'))out=path.join(OWNER_HOME,out.slice(2));
  return out;
}

const [configPath, action, id] = process.argv.slice(2);
if(!configPath || !['list','get','resume','export','status'].includes(action)) {
  console.error('Usage: node tools/workflow-cli.mjs CONFIG.json list|get|resume|export|status [workflow-id]');
  process.exit(1);
}

let store;
try {
  // Config is a control-plane input: bind bytes to one no-alias, single-link
  // file and recheck identity around the read instead of following CLI paths.
  const projectDir=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
  const {configPath:boundConfigPath,configRaw: configText}=await readBoundHostConfiguration({
    explicitConfigPath:path.resolve(configPath),
    defaultConfigPath:path.join(projectDir,'config.json'),
    localConfigPath:path.join(projectDir,'config.local.json')
  });
  const cfg=JSON.parse(configText);
  const settings=cfg.durableWorkflows;
  if(settings?.enabled!==true || typeof settings.directory!=='string') throw Error('WORKFLOW_CLI_CONFIG_REQUIRED');
  if(!fs.existsSync(path.join(settings.directory,'workflows.sqlite'))) throw Error('Existing workflow database required');

  const authority={
    profileId:cfg.capabilityProfile?.id ?? cfg.instance?.profile ?? 'default',
    tier:cfg.capabilityProfile?.tier ?? (cfg.powerMode?.enabled&&cfg.powerMode?.fullFilesystem?'FULL_POWER':'STANDARD'),
    capabilities:deriveCapabilitySet(cfg)
  };
  store=new WorkflowStore({
    directory:settings.directory,
    rootLeaseDirectory:settings.rootLeaseDirectory ?? settings.directory,
    allowedRoots:Array.isArray(cfg.allowedRoots)
      ?cfg.allowedRoots.map(root=>expandConfiguredPath(root,path.dirname(boundConfigPath))):[],
    device:cfg.deviceName ?? 'workflow-cli',
    configSha256:createHash('sha256').update(configText).digest('hex'),
    authority,
    executionProfile:settings.executionProfile?.default ?? {},
    schedulerPolicy:settings.scheduler ?? {enabled:false}
  });
  const result=action==='list'?store.list():action==='status'?store.capabilities():store[action](id);
  console.log(JSON.stringify(result,null,2));
  if(action==='resume'&&result.blockers.length)process.exitCode=2;
}catch(e){
  console.error(e.workflowCode??e.message??'WORKFLOW_CLI_FAILED');
  process.exitCode=1;
}finally{
  store?.close();
}
