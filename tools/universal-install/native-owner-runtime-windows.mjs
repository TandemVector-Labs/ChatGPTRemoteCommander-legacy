// Shared product readiness: prove one installed Windows owner Canary and its
// already-enrolled TLS Tunnel without promoting a package or granting actions.
// A Task entry, TCP socket or HTTP health response alone is NOT evidence.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';
import {resolveWindowsNativeOwnerRoamingDirectory}
  from '../../src/native-owner-session-provider-windows.mjs';
import {ensureWindowsMonitorDirectories}
  from '../../src/browser-companion-windows-private.mjs';
import {createNativeWindowsOwnerService}
  from './native-production-windows.mjs';
import {windowsNativePowerShell}
  from './signed-native-provenance.mjs';
import {inspectConnectionStatus}
  from './native-connection-preflight.mjs';
import {proposedOwnerProfile} from './native-owner-canary-profile-windows.mjs';

export const WINDOWS_CANARY_ATTESTATION_SCHEMA='rc-native-owner-canary-attestation-v1';
const SHA=/^[a-f0-9]{64}$/;
const COMMIT=/^[a-f0-9]{40}$/;
const VERSION=/^\d+\.\d+\.\d+(?:-dev\.[1-9]\d*)?$/;
const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const fail=code=>{throw Object.assign(Error(code),{code});};
const sha=data=>createHash('sha256').update(data).digest('hex');
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'
  &&path.win32.normalize(a).toLowerCase()===path.win32.normalize(b).toLowerCase();

function pinnedFile(file,max){
  const canonical=fs.realpathSync.native(file);
  if(!eq(canonical,file))fail('RC_NATIVE_CANARY_FILE_ALIAS');
  const st=fs.lstatSync(file,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n
    ||st.size<1n||st.size>BigInt(max))fail('RC_NATIVE_CANARY_FILE_UNTRUSTED');
  return readPinnedFileSync(file,max,st,'RC_NATIVE_CANARY_FILE_CHANGED');
}
function sourceFile(base,manifest,name,max=524288){
  const file=path.win32.join(base,...name.split('/'));
  const bytes=pinnedFile(file,max);
  if(typeof manifest.files?.[name]!=='string'
    ||!SHA.test(manifest.files[name])||sha(bytes)!==manifest.files[name])
    fail('RC_NATIVE_CANARY_SOURCE_FILE_NOT_PINNED');
  return bytes;
}
export async function readInstalledWindowsCanary({
  resolveRoaming=resolveWindowsNativeOwnerRoamingDirectory
}={}){
  if(process.platform!=='win32')fail('RC_NATIVE_CANARY_WINDOWS_REQUIRED');
  const home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.win32.isAbsolute(home))
    fail('RC_NATIVE_CANARY_OWNER_HOME_REQUIRED');
  const base=path.win32.join(home,'AppData','Local','Programs',
    'remote-commander-unified');
  const core=path.win32.join(base,'resources','core');
  const roam=await resolveRoaming();
  if(!eq(roam,path.win32.join(home,'AppData','Roaming')))
    fail('RC_NATIVE_CANARY_OWNER_DIRECTORY_MISMATCH');
  const ownerRoot=path.win32.join(roam,'ChatGPTRemoteCommander');
  const profilesRoot=path.win32.join(ownerRoot,'unified-profiles');
  const dir=path.win32.join(profilesRoot,'default');
  const cfgFile=path.win32.join(dir,'config.json');
  await ensureWindowsMonitorDirectories([ownerRoot,profilesRoot,dir],
    {create:false,ownerFiles:[cfgFile]});
  const raw=pinnedFile(cfgFile,131072);
  const manifest=JSON.parse(pinnedFile(
    path.win32.join(core,'source-manifest.json'),524288).toString('utf8'));
  let config;
  try{config=JSON.parse(raw.toString('utf8'));}catch{
    fail('RC_NATIVE_CANARY_CONFIG_INVALID');
  }
  const opts=config?.nativeOwnerService;
  let coreProfile;
  try {
    const id=proposedOwnerProfile(opts?.tunnelProfile);
    coreProfile=id==='chatgpt-remote-commander'?'default':id;
  }catch{fail('RC_NATIVE_CANARY_CONFIG_NOT_QUALIFIED');}
  if(manifest?.schema!==2||!COMMIT.test(manifest.head??'')
    ||!Number.isSafeInteger(manifest.count)||manifest.count<100
    ||!config||config.host!=='127.0.0.1'
    ||config.instance?.profile!==coreProfile||config.instance?.isolated!==true
    ||config.requireTrustedIngress!==true
    ||config.powerMode?.enabled!==false
    ||config.autoUpdate?.enabled!==false
    ||opts?.schema!=='rc012-windows-owner-canary-v1'
    ||opts.sourceHead!==manifest.head
    ||typeof opts.tunnelProfile!=='string'||!PROFILE.test(opts.tunnelProfile)
    ||['.','..'].includes(opts.tunnelProfile)
    ||!Number.isSafeInteger(config.port)||config.port<49152||config.port>65535
    ||!Number.isSafeInteger(opts.httpsPort)||opts.httpsPort<49152
    ||opts.httpsPort>65535||opts.httpsPort===config.port)
    fail('RC_NATIVE_CANARY_CONFIG_NOT_QUALIFIED');
  // Do not infer the installed executable/source from package metadata alone.
  sourceFile(core,manifest,'src/server-v0.3.mjs');
  sourceFile(core,manifest,
    'tools/universal-install/native-owner-service-launcher-windows.ps1');
  return Object.freeze({
    schema:'rc-native-owner-canary-installed-binding-v1',platform:'windows',
    configPath:cfgFile,configSha256:sha(raw),sourceHead:manifest.head,
    corePort:config.port,protectedPort:opts.httpsPort,
    profile:opts.tunnelProfile,installedExecutable:path.win32.join(base,
      'Remote Commander.exe'),
    coreEntrypoint:path.win32.join(core,'src','server-v0.3.mjs'),
    ownerLauncher:path.win32.join(core,'tools','universal-install',
      'native-owner-service-launcher-windows.ps1')
  });
}

// Read-only Windows kernel/CIM check of the TWO bound listener sockets, owner
// SID, installed executable, exact Core commandline and the registered
// launcher parent. Outputs no credentials, complete commands or private paths.
const PS=String.raw`$ErrorActionPreference='Stop'
param([int]$CorePort,[int]$ProtectedPort,
      [string]$Exe,[string]$Entrypoint,[string]$Launcher)
function One([int]$port) {
 $items=@(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue)
 if($items.Count -ne 1 -or $items[0].LocalAddress -ne '127.0.0.1') {throw 'LISTENER_MISMATCH'}
 return $items[0]
}
$a=One $CorePort; $b=One $ProtectedPort
if($a.OwningProcess -ne $b.OwningProcess){throw 'PID_MISMATCH'}
$p=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$a.OwningProcess) -ErrorAction Stop
if($null -eq $p -or $p.Name -ne 'Remote Commander.exe') {throw 'PROCESS_MISMATCH'}
$own=(Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop)
if($own.ReturnValue -ne 0 -or $own.Sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {throw 'OWNER_MISMATCH'}
if(-not $p.ExecutablePath.Equals($Exe,[StringComparison]::OrdinalIgnoreCase) -or $p.CommandLine.IndexOf($Entrypoint,[StringComparison]::OrdinalIgnoreCase) -lt 0){throw 'SOURCE_MISMATCH'}
$parent=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$p.ParentProcessId) -ErrorAction Stop
if($null -eq $parent -or $parent.Name -ne 'powershell.exe' -or $parent.CommandLine.IndexOf($Launcher,[StringComparison]::OrdinalIgnoreCase) -lt 0){throw 'TASK_PARENT_MISMATCH'}
[pscustomobject]@{
 schema='rc-native-owner-process-observation-v1'
 pid=[int]$p.ProcessId
 startedAtMs=[long]([DateTimeOffset]$p.CreationDate).ToUnixTimeMilliseconds()
 ownerVerified=$true
 executableVerified=$true
 parentLauncherVerified=$true
 sameOwnerProcessForBothPorts=$true
 loopbackOnly=$true
}|ConvertTo-Json -Compress
`;

export function inspectWindowsCanaryProcess(binding){
  if(process.platform!=='win32'
    ||binding?.schema!=='rc-native-owner-canary-installed-binding-v1')
    fail('RC_NATIVE_CANARY_PROCESS_INPUT_INVALID');
  // The trusted native paths are passed as base64 JSON, never interpreted
  // as PowerShell source, option flags, or an external executable command.
  const parameters=[
    binding.corePort,binding.protectedPort,binding.installedExecutable,
    binding.coreEntrypoint,binding.ownerLauncher
  ];
  const payload=Buffer.from(JSON.stringify(parameters),'utf8').toString('base64');
  const invocation=PS.replace(
    /^\$ErrorActionPreference='Stop'\nparam\([\s\S]*?\)\n/,
    `$ErrorActionPreference='Stop'\n$decoded=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payload}'))\n$inputValues=ConvertFrom-Json -InputObject $decoded\n$CorePort=[int]$inputValues[0];$ProtectedPort=[int]$inputValues[1]\n$Exe=[string]$inputValues[2];$Entrypoint=[string]$inputValues[3];$Launcher=[string]$inputValues[4]\n`
  );
  if(invocation===PS)fail('RC_NATIVE_CANARY_PROCESS_SCRIPT_INVALID');
  const result=spawnSync(windowsNativePowerShell(),[
    '-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
    Buffer.from(invocation,'utf16le').toString('base64')
  ],{encoding:'utf8',windowsHide:true,timeout:14000,maxBuffer:8192});
  if(result.error||result.signal||result.status!==0){
    const reason=/LISTENER_MISMATCH|PID_MISMATCH|PROCESS_MISMATCH|OWNER_MISMATCH|SOURCE_MISMATCH|TASK_PARENT_MISMATCH|ParserError|MethodException|Method invocation|ConvertFrom-Json|ParameterBindingException|Cannot convert|Exception calling|Unexpected token/.exec(result.stderr??'')?.[0]??'UNCLASSIFIED';
    fail('RC_NATIVE_CANARY_PROCESS_UNVERIFIED_'+reason.replace(/[^A-Z_]/gi,'_').toUpperCase());
  }
  let o;
  try{o=JSON.parse(result.stdout.trim());}catch{
    fail('RC_NATIVE_CANARY_PROCESS_UNVERIFIED');
  }
  if(!o||Object.getPrototypeOf(o)!==Object.prototype
    ||Object.keys(o).sort().join(',')!==
       ['schema','pid','startedAtMs','ownerVerified',
        'executableVerified','parentLauncherVerified',
        'sameOwnerProcessForBothPorts','loopbackOnly'].sort().join(',')
    ||o.schema!=='rc-native-owner-process-observation-v1'
    ||!Number.isSafeInteger(o.pid)||o.pid<1
    ||!Number.isSafeInteger(o.startedAtMs)||o.startedAtMs<1
    ||['ownerVerified','executableVerified','parentLauncherVerified',
      'sameOwnerProcessForBothPorts','loopbackOnly'].some(k=>o[k]!==true))
    fail('RC_NATIVE_CANARY_PROCESS_UNVERIFIED');
  return Object.freeze(o);
}
async function boundedHealth(port){
  const resp=await fetch('http://127.0.0.1:'+port+'/health',{
    redirect:'error',signal:AbortSignal.timeout(3000)});
  if(resp.status!==200)fail('RC_NATIVE_CANARY_HEALTH_NOT_READY');
  const chunks=[];let total=0;
  if(!resp.body)fail('RC_NATIVE_CANARY_HEALTH_UNTRUSTED');
  for await(const chunk of resp.body){
    total+=chunk.byteLength;
    if(total>4096)fail('RC_NATIVE_CANARY_HEALTH_UNTRUSTED');
    chunks.push(Buffer.from(chunk));
  }
  if(total<50)fail('RC_NATIVE_CANARY_HEALTH_UNTRUSTED');
  const bytes=Buffer.concat(chunks,total);
  try{return JSON.parse(bytes.toString('utf8'));}catch{
    fail('RC_NATIVE_CANARY_HEALTH_UNTRUSTED');
  }
}
function exactProcess(x,y){
  return x?.schema==='rc-native-owner-process-observation-v1'
    &&y?.schema===x.schema&&x.pid===y.pid
    &&x.startedAtMs===y.startedAtMs;
}
export async function inspectWindowsNativeOwnerCanary({
  readTask=profile=>createNativeWindowsOwnerService({tunnelProfile:profile}).read(),
  readProfile=readInstalledWindowsCanary,
  observeProcess=inspectWindowsCanaryProcess,
  qualifyTransport=inspectConnectionStatus,
  readHealth=boundedHealth
}={}){
  if(process.platform!=='win32')
    fail('RC_NATIVE_CANARY_WINDOWS_REQUIRED');
  const binding=await readProfile();
  if(binding?.schema!=='rc-native-owner-canary-installed-binding-v1'
    ||binding.platform!=='windows'||!PROFILE.test(binding.profile)
    ||!SHA.test(binding.configSha256)||!COMMIT.test(binding.sourceHead))
    fail('RC_NATIVE_CANARY_INSTALLED_BINDING_UNVERIFIED');
  const task=readTask(binding.profile);
  if(task?.scope!=='REGISTERED_READ_ONLY_CANARY'
    ||task.taskRegistered!==true||task.ownerBound!==true
    ||task.schedulerRunning!==true||task.runtimeVerified!==false
    ||task.changesApplied!==false)
    fail('RC_NATIVE_CANARY_OWNER_TASK_NOT_READY');
  const before=await observeProcess(binding);
  const [canary,transport]=await Promise.all([
    readHealth(binding.corePort),
    qualifyTransport({profile:binding.profile,
      protectedPort:binding.protectedPort,platform:'windows'})
  ]);
  if(!canary||canary.ok!==true||!VERSION.test(canary.version??'')
    ||canary.configSha256!==binding.configSha256
    ||canary.instance?.profile!==(binding.profile==='chatgpt-remote-commander'?'default':binding.profile)
    ||canary.instance?.isolated!==true
    ||canary.privilegedLegacyHttpQuarantined!==true
    ||canary.access?.configuredTier!=='STANDARD'
    ||canary.access?.fullAccessActive!==false
    ||canary.protectedIngress?.required!==true
    ||canary.protectedIngress?.wired!==true
    ||canary.protectedIngress?.ready!==false
    ||transport?.schema!=='rc-native-connection-status-v1'
    ||transport.platform!=='windows'||transport.profile!==binding.profile
    ||transport.protectedPort!==binding.protectedPort
    ||transport.pinnedPrivateMcpStatusAuthenticated!==true
    ||transport.ownerNativeTunnelWitnessAuthenticated!==true
    ||transport.authenticatedCurrentChatConnectorVerified!==false
    ||transport.mainChatCutoverVerified!==false
    ||transport.noChangesApplied!==true)
    fail('RC_NATIVE_CANARY_TRANSPORT_NOT_QUALIFIED');
  const old=await readHealth(transport.sourcePort);
  if(old?.ok!==true||typeof old.version!=='string'
    ||old.version===canary.version
    ||old.privilegedLegacyHttpQuarantined===true)
    fail('RC_NATIVE_CANARY_LEGACY_ROUTE_NOT_HEALTHY');
  const after=await observeProcess(binding);
  if(!exactProcess(before,after))
    fail('RC_NATIVE_CANARY_PROCESS_CHANGED_DURING_OBSERVATION');
  const observedTask=readTask(binding.profile);
  if(observedTask?.scope!=='REGISTERED_READ_ONLY_CANARY'
    ||observedTask.schedulerRunning!==true
    ||observedTask.ownerBound!==true)
    fail('RC_NATIVE_CANARY_TASK_CHANGED_DURING_OBSERVATION');
  // This is a genuine runtime/owner-pair proof, but NOT a live ChatGPT
  // connection, an installed-source release admission, or a Worker grant.
  return Object.freeze({
    schema:WINDOWS_CANARY_ATTESTATION_SCHEMA,platform:'windows',
    scope:'OWNER_PINNED_READ_ONLY_CANARY',
    installedVersion:canary.version,profile:binding.profile,
    corePort:binding.corePort,protectedPort:binding.protectedPort,
    sourceHead:binding.sourceHead,
    nativeOwnerProcessVerified:true,legacyCoreProtected:true,
    trustedOwnerTunnelVerified:true,pinnedPrivateIngressVerified:true,
    currentClientConnectionVerified:false,workerGrantIssued:false,
    ownerConsentGranted:false,mainRouteChanged:false
  });
}
