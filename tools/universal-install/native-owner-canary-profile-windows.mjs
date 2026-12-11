// One owner-local, nonoperational Windows Native Canary profile.
// Strictly stages a read-only owner-pinned candidate for a future signed
// installed package. Does not grant J01/Worker, register a Task or switch Core.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolveWindowsNativeOwnerRoamingDirectory}
  from '../../src/native-owner-session-provider-windows.mjs';
import {ensureWindowsMonitorDirectories}
  from '../../src/browser-companion-windows-private.mjs';
import {readBoundHostConfiguration}
  from '../../src/file-write-guard.mjs';
import {observeWindowsActivationWitness}
  from './native-activation-witness-windows.mjs';

const fail=code=>{throw Object.assign(Error(code),{code});};
const HEAD=/^[a-f0-9]{40}$/;
const HOST=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const LEGACY_TUNNEL='chatgpt-remote-commander';
const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export function proposedOwnerProfile(value){
  if(typeof value!=='string'||!PROFILE.test(value)||value.includes('..')
    ||value.endsWith('.')
    ||/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(value)
    ||value.toLowerCase()==='default'
    ||(value.toLowerCase()===LEGACY_TUNNEL&&value!==LEGACY_TUNNEL))
    fail('RC012_WIN_CANARY_TUNNEL_PROFILE_INVALID');
  return value;
}
const port=p=>Number.isSafeInteger(p)&&p>=49152&&p<=65535;
const hash=x=>createHash('sha256').update(x).digest('hex');
const isPlain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)
  &&Object.getPrototypeOf(x)===Object.prototype;

/** Pure canonical proposal; no credentials, arbitrary roots or task effects. */
export function planWindowsNativeCanaryProfile({
  platform=process.platform,roaming,sourceConfig,sourceHead,hostId,
  corePort,httpsPort,tunnelProfile=LEGACY_TUNNEL
}={}){
  const selected=proposedOwnerProfile(tunnelProfile);
  const named=selected!==LEGACY_TUNNEL;
  if(platform!=='win32'||typeof roaming!=='string'
    ||!/^[A-Za-z]:[\\/]/.test(roaming)
    ||path.win32.normalize(roaming)!==roaming
    ||roaming.includes('\0'))
    fail('RC012_WIN_CANARY_OWNER_ROOT_UNTRUSTED');
  if(!HEAD.test(sourceHead??'')||!HOST.test(hostId??'')
    ||!port(corePort)||!port(httpsPort)||corePort===httpsPort
    ||!isPlain(sourceConfig)||sourceConfig.host!=='127.0.0.1'
    ||sourceConfig.powerMode?.enabled!==false
    ||sourceConfig.autoUpdate?.enabled!==true
    ||!Array.isArray(sourceConfig.allowedRoots)
    ||sourceConfig.allowedRoots.length<1)
    fail('RC012_WIN_CANARY_PROFILE_INPUT_UNTRUSTED');
  const ownerRoot=path.win32.join(roaming,'ChatGPTRemoteCommander');
  const profilesRoot=path.win32.join(ownerRoot,'unified-profiles');
  const dir=path.win32.join(profilesRoot,named?selected:'default');
  const configPath=path.win32.join(dir,'config.json');
  const config=JSON.parse(JSON.stringify(sourceConfig));
  config.host='127.0.0.1';
  config.port=corePort;
  config.deviceName=hostId;
  config.instance={profile:named?selected:'default',isolated:true};
  config.allowedRoots=[dir];
  config.requireTrustedIngress=true;
  config.autoUpdate={...config.autoUpdate,enabled:false};
  config.powerMode={...config.powerMode,enabled:false,
    fullFilesystem:false,allowShell:false,allowProcessControl:false,
    allowPermanentDelete:false};
  config.browserCompanionMonitor={enabled:false};
  config.durableWorkflows={enabled:false};
  config.auditLog=path.win32.join(dir,'audit.jsonl');
  config.runtimeState=path.win32.join(dir,'mcp-runtime.json');
  config.nativeOwnerService={schema:'rc012-windows-owner-canary-v1',
    tunnelProfile:selected,httpsPort,sourceHead};
  const bytes=JSON.stringify(config,null,2)+'\n';
  if(Buffer.byteLength(bytes,'utf8')>131072)
    fail('RC012_WIN_CANARY_PROFILE_TOO_LARGE');
  return Object.freeze({schema:'rc012-win-owner-canary-profile-plan-v1',
    platform:'windows',sourceHead,ownerRoot,profilesRoot,dir,configPath,
    bytes,sha256:hash(bytes),corePort,httpsPort,
    // Named proposals are pure metadata only until a profile-bound native
    // Task, owner enrollment and transition contract have been qualified.
    profileBoundTaskRequired:named,
    ownerConsentGranted:false,workerGrantIssued:false,
    nativeTaskRegistered:false,mainChatCutover:false});
}
async function available(portNumber){
  await new Promise((resolve,reject)=>{
    const server=net.createServer();
    server.once('error',()=>reject(Object.assign(
      Error('RC012_WIN_CANARY_PORT_NOT_AVAILABLE'),
      {code:'RC012_WIN_CANARY_PORT_NOT_AVAILABLE'})));
    server.listen({host:'127.0.0.1',port:portNumber,exclusive:true},
      ()=>server.close(e=>e?reject(e):resolve()));
  });
}
/** The native WTS, mTLS and PIN proof is read-only. Source and ancestry are
 * checked again before an atomic no-overwrite owner-local profile write. */
export async function stageWindowsNativeCanaryProfile({
  corePort,httpsPort,sourceHead,sourceConfig,hostId=os.hostname(),
  tunnelProfile=LEGACY_TUNNEL,
  verifyWitness=observeWindowsActivationWitness,
  readRoaming=resolveWindowsNativeOwnerRoamingDirectory,
  ensurePrivate=ensureWindowsMonitorDirectories,
  readBound=readBoundHostConfiguration,
  checkPort=available
}={}){
  if(process.platform!=='win32')
    fail('RC012_WIN_CANARY_PLATFORM_REQUIRED');
  // Do not silently substitute the legacy account for a named request, and
  // never publish a candidate that the installed Task cannot bind exactly.
  if(proposedOwnerProfile(tunnelProfile)!==LEGACY_TUNNEL)
    fail('RC012_WIN_CANARY_PROFILE_BOUND_TASK_REQUIRED');
  // This is a source-side provisioning step, not an installer effect or a
  // public Core endpoint. Refuse fabricated source identity and dirty inputs.
  const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
  let head,template;
  try{
    const gitOpts={cwd:repo,encoding:'utf8',timeout:10000,maxBuffer:262144,
      env:{...process.env,GIT_NO_LAZY_FETCH:'1',GIT_NO_REPLACE_OBJECTS:'1'}};
    head=execFileSync('git',['rev-parse','HEAD'],gitOpts).trim();
    if(!HEAD.test(head)||sourceHead!==head)
      fail('RC012_WIN_CANARY_SOURCE_NOT_VERIFIED');
    // Compare the captured bytes to the immutable commit, not a second read
    // of the mutable pathname. Only platform line endings may differ.
    const committed=execFileSync('git',['cat-file','blob',head+':config.json'],
      {...gitOpts,encoding:'buffer'});
    const working=await fs.readFile(path.join(repo,'config.json'));
    const utf8=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
    const canonical=utf8.decode(committed);
    if(utf8.decode(working).replace(/\r\n/g,'\n')!==canonical.replace(/\r\n/g,'\n')
      ||execFileSync('git',['rev-parse','HEAD'],gitOpts).trim()!==head)
      fail('RC012_WIN_CANARY_SOURCE_NOT_VERIFIED');
    template=JSON.parse(canonical);
  }catch{fail('RC012_WIN_CANARY_SOURCE_NOT_VERIFIED');}
  if(sourceHead!==head||!isPlain(sourceConfig)
    ||JSON.stringify(sourceConfig)!==JSON.stringify(template))
    fail('RC012_WIN_CANARY_SOURCE_NOT_VERIFIED');
  const roaming=await readRoaming();
  const plan=planWindowsNativeCanaryProfile({platform:process.platform,
    roaming,sourceConfig:template,sourceHead,hostId,corePort,httpsPort});
  // Refuse existing content: never silently adopt or overwrite another owner
  // profile or an uncertain previous attempt.
  try{await fs.lstat(plan.configPath);
    fail('RC012_WIN_CANARY_PROFILE_ALREADY_EXISTS');
  }catch(e){if(e.code!=='ENOENT')throw e;}
  await ensurePrivate([plan.ownerRoot,plan.profilesRoot],{create:false});
  const proof=await verifyWitness({profile:'chatgpt-remote-commander'});
  if(proof?.authenticated!==true||proof?.controlPlanePollOk!==true
    ||proof?.healthzStatus!==200||proof?.readyzStatus!==200)
    fail('RC012_WIN_CANARY_TUNNEL_WITNESS_REQUIRED');
  await checkPort(corePort);await checkPort(httpsPort);
  await ensurePrivate([plan.dir],{create:true});
  // Private Windows ACL on the directory must exist BEFORE creating a file.
  await ensurePrivate([plan.dir],{create:false});
  // Exclusive file creation refuses existing owner state without clobbering.
  // If a later check fails, leave the private profile for owner reconciliation:
  // pathname-based cleanup could delete a swapped-in file (CWE-367).
  try{
    const handle=await fs.open(plan.configPath,'wx',0o600);
    try{await handle.writeFile(plan.bytes,'utf8');await handle.sync();}
    finally{await handle.close();}
    await ensurePrivate([plan.dir],{create:false,
      ownerFiles:[plan.configPath]});
    const bound=await readBound({
      explicitConfigPath:plan.configPath,
      defaultConfigPath:path.resolve('config.json')
    });
    if(hash(bound.configRaw)!==plan.sha256||bound.configPath.toLowerCase()
      !==plan.configPath.toLowerCase())
      fail('RC012_WIN_CANARY_PROFILE_READBACK_DRIFT');
    return Object.freeze({schema:'rc012-win-owner-canary-staging-receipt-v1',
      profilePath:plan.configPath,sha256:plan.sha256,
      sourceHead,corePort,httpsPort,
      witnessAuthenticated:true,registeredTask:false,
      protectedCoreStarted:false,workerGrantIssued:false,
      mainChatCutover:false});
  }catch(e){
    // No pathname-based deletion after any asynchronous verification.
    // Retry fails closed on the exclusive wx file, including partial writes.
    throw e;
  }
}
