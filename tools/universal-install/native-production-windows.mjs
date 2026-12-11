// Read-only Windows owner-session Task Scheduler adapter. ONE Task per
// verified technical profile, ONE packaged runtime and ZERO grants/elevation.
// A registered task alone never proves a protected owner Core is running.
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {windowsNativePowerShell} from './signed-native-provenance.mjs';
import {proposedOwnerProfile} from './native-owner-canary-profile-windows.mjs';

export const WINDOWS_OWNER_TASK_NAME='ChatGPTRemoteCommander-Unified-NativeOwner-v012';
export const WINDOWS_OWNER_CANARY_ARG='-Mode Canary';
// Preserve the original Task identity for legacy installs. Named technical
// profiles use separate Task Scheduler identities; no display-name inference.
export function windowsOwnerCanaryTaskName(tunnelProfile='chatgpt-remote-commander'){
  const profile=proposedOwnerProfile(tunnelProfile);
  return profile==='chatgpt-remote-commander'
    ?WINDOWS_OWNER_TASK_NAME:WINDOWS_OWNER_TASK_NAME+'-'+profile;
}
export const WINDOWS_TASK_SNAPSHOT_SCHEMA='rc012-native-windows-owner-task-observation-v1';
const FAIL=c=>{throw Object.assign(Error(c),{code:c});};
const ownerCore=home=>path.win32.join(home,'AppData','Local','Programs',
  'remote-commander-unified','resources','core');
const ownerLauncher=home=>path.win32.join(ownerCore(home),'tools',
  'universal-install','native-owner-service-launcher-windows.ps1');
const trustedHome=(home,platform)=>{
  if(platform!=='win32'||typeof home!=='string'||
    !path.win32.isAbsolute(home)||!(/^[A-Za-z]:[\\/]/).test(home)||
    path.win32.normalize(home)!==home||home.includes('\0'))
    FAIL('RC012_WINDOWS_OWNER_SERVICE_PLATFORM_REQUIRED');
  return path.win32.normalize(home);
};
/** Exact task blueprint, never an effect. The Task executes owner-limited
 * PowerShell, which enables the installed Electron runtime's Node mode
 * before invoking the pinned installed Core. Executing Electron directly
 * with a synthetic flag opens the GUI and is NOT a native owner service. */
export function windowsOwnerCanaryTaskDefinition({
  platform=process.platform,home=os.userInfo().homedir,
  powershell=windowsNativePowerShell(),tunnelProfile='chatgpt-remote-commander'
}={}){
  const profile=proposedOwnerProfile(tunnelProfile);
  const dir=trustedHome(home,platform);
  if(typeof powershell!=='string'||!path.win32.isAbsolute(powershell)
    ||powershell.includes('"')||powershell.includes('\0')||
    dir.includes('"'))
    FAIL('RC012_WINDOWS_OWNER_TASK_POWERSHELL_UNTRUSTED');
  const launcher=ownerLauncher(dir);
  const arg='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File '
    +'"'+launcher+'" '+WINDOWS_OWNER_CANARY_ARG
    +(profile==='chatgpt-remote-commander'?'':' -TunnelProfile '+profile);
  return Object.freeze({
    schema:'rc012-native-windows-owner-task-plan-v1',
    taskName:windowsOwnerCanaryTaskName(profile),taskPath:'\\',
    execute:powershell,arguments:arg,workingDirectory:ownerCore(dir),
    principal:'CURRENT_NATIVE_OWNER',logonType:'Interactive',
    runLevel:'Limited',trigger:'CURRENT_OWNER_LOGON',
    multipleInstances:'IgnoreNew',
    taskRegistrationAuthorized:false,liveCoreChanged:false,
    workerGrantIssued:false,mainMcpCutover:false
  });
}
/** Read-only compatibility check for an explicitly selected technical ID.
 * Do not derive identity from the Windows account or display alias.
 * This reports source compatibility, NOT the installed owner's task, signed
 * package, authenticated session, enrollment or registration authority. */
export function inspectWindowsCanaryTaskProfile({tunnelProfile,
  coreProfile,taskProfile='chatgpt-remote-commander'}={}){
  const desired=proposedOwnerProfile(tunnelProfile);
  const observed=proposedOwnerProfile(taskProfile);
  const legacy=desired==='chatgpt-remote-commander';
  const coreMatches=coreProfile===(legacy?'default':desired);
  const taskMatches=desired===observed;
  const sourceCompatible=taskMatches&&coreMatches;
  return Object.freeze({
    tunnelProfile:desired,coreProfile,taskProfile:observed,
    coreProfileMatches:coreMatches,taskProfileMatches:taskMatches,
    status:!coreMatches?'CORE_PROFILE_MISMATCH'
      :!taskMatches?'TASK_PROFILE_MISMATCH'
      :legacy?'LEGACY_TASK_CONTRACT_COMPATIBLE'
      :'NAMED_TASK_SOURCE_CONTRACT_COMPATIBLE',
    currentTaskContractCompatible:sourceCompatible,
    installedTaskVerified:false,
    taskRegistrationAuthorized:false,liveCoreChanged:false,
    workerGrantIssued:false,mainMcpCutover:false
  });
}
const samePath=(a,b)=>typeof a==='string'&&
  path.win32.isAbsolute(a)&&!a.includes('\0')&&
  path.win32.normalize(a).toLowerCase()===path.win32.normalize(b).toLowerCase();

// TaskScheduler is a native read-only observation, not an installer or
// permission authority. The name is derived only from a validated technical ID.
const OBSERVE=String.raw`$ErrorActionPreference='Stop'
$name='ChatGPTRemoteCommander-Unified-NativeOwner-v012'
$task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if($null -eq $task){
  '{"schema":"rc012-native-windows-owner-task-observation-v1","exists":false}'
  exit 0
}
function Same-Owner([string]$user){
  try{
    if([string]::IsNullOrWhiteSpace($user)){return $false}
    $current=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if($user -eq $current){return $true}
    $id=New-Object Security.Principal.NTAccount($user)
    return $id.Translate([Security.Principal.SecurityIdentifier]).Value -eq $current
  }catch{return $false}
}
$actions=@($task.Actions)
$triggers=@($task.Triggers)
$logon=@($triggers|Where-Object {$_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger'})
$matching=@($logon|Where-Object {Same-Owner ([string]$_.UserId)})
$data=[ordered]@{
 schema='rc012-native-windows-owner-task-observation-v1'
 exists=$true
 taskName=[string]$task.TaskName
 taskPath=[string]$task.TaskPath
 state=[string]$task.State
 principalSidMatches=[bool](Same-Owner ([string]$task.Principal.UserId))
 logonType=[string]$task.Principal.LogonType
 runLevel=[string]$task.Principal.RunLevel
 actionCount=$actions.Count
 execute=if($actions.Count -eq 1){[string]$actions[0].Execute}else{''}
 arguments=if($actions.Count -eq 1){[string]$actions[0].Arguments}else{''}
 workingDirectory=if($actions.Count -eq 1){[string]$actions[0].WorkingDirectory}else{''}
 triggerCount=$triggers.Count
 logonTriggerOwnerMatches=[bool]($triggers.Count -eq 1 -and $matching.Count -eq 1)
 enabled=[bool]$task.Settings.Enabled
 allowDemandStart=[bool]$task.Settings.AllowDemandStart
 multipleInstances=[string]$task.Settings.MultipleInstances
}
$data | ConvertTo-Json -Compress -Depth 3
`;
function defaultTaskQuery(taskName=WINDOWS_OWNER_TASK_NAME){
  // The template replaces exactly the static Task literal, with a name
  // produced by windowsOwnerCanaryTaskName (not an MCP-supplied script).
  const script=OBSERVE.replace(
    "$name='"+WINDOWS_OWNER_TASK_NAME+"'","$name='"+taskName+"'");
  const encoded=Buffer.from(script,'utf16le').toString('base64');
  const r=spawnSync(windowsNativePowerShell(),
    ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',encoded],
    {encoding:'utf8',windowsHide:true,timeout:14000,maxBuffer:16384});
  if(r.error||r.signal||r.status!==0)
    FAIL('RC012_WINDOWS_OWNER_TASK_OBSERVATION_FAILED');
  let value;
  try{value=JSON.parse(r.stdout.trim());}
  catch{FAIL('RC012_WINDOWS_OWNER_TASK_OBSERVATION_UNTRUSTED');}
  return value;
}
export function createNativeWindowsOwnerService({
  platform=process.platform,home=os.userInfo().homedir,
  queryTask=defaultTaskQuery,powershell=windowsNativePowerShell(),
  tunnelProfile='chatgpt-remote-commander'
}={}){
  const definition=windowsOwnerCanaryTaskDefinition({platform,home,powershell,tunnelProfile});
  if(typeof queryTask!=='function')
    FAIL('RC012_WINDOWS_OWNER_TASK_QUERY_REQUIRED');
  function read(){
    const s=queryTask(definition.taskName);
    if(!s||typeof s!=='object'||Array.isArray(s)||
      Object.getPrototypeOf(s)!==Object.prototype||
      s.schema!==WINDOWS_TASK_SNAPSHOT_SCHEMA||
      typeof s.exists!=='boolean')
      FAIL('RC012_WINDOWS_OWNER_TASK_OBSERVATION_UNTRUSTED');
    if(s.exists===false){
      if(Object.keys(s).length!==2)
        FAIL('RC012_WINDOWS_OWNER_TASK_OBSERVATION_UNTRUSTED');
      return Object.freeze({scope:'NOT_INSTALLED',taskRegistered:false,
        ownerBound:false,runtimeVerified:false,effectAuthorized:false,
        changesApplied:false});
    }
    const fields=['schema','exists','taskName','taskPath','state',
      'principalSidMatches','logonType','runLevel','actionCount',
      'execute','arguments','workingDirectory','triggerCount',
      'logonTriggerOwnerMatches','enabled','allowDemandStart',
      'multipleInstances'];
    if(Object.keys(s).length!==fields.length||
      fields.some(key=>!Object.hasOwn(s,key))||
      s.taskName!==definition.taskName||
      s.taskPath!=='\\'||!['Running','Ready','Disabled'].includes(s.state)||
      s.principalSidMatches!==true||
      !['Interactive','InteractiveToken'].includes(s.logonType)||
      !['Limited','LeastPrivilege'].includes(s.runLevel)||
      s.actionCount!==1||s.arguments!==definition.arguments||
      !samePath(s.execute,definition.execute)||
      !samePath(s.workingDirectory,definition.workingDirectory)||
      s.triggerCount!==1||s.logonTriggerOwnerMatches!==true||
      typeof s.allowDemandStart!=='boolean'||
      !((s.enabled===true&&s.state!=='Disabled')||
        (s.enabled===false&&s.state==='Disabled'&&
          s.allowDemandStart===false))||
      s.multipleInstances!=='IgnoreNew')
      FAIL('RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED');
    if(s.state==='Disabled'){
      // A deliberately disabled candidate is observable but cannot start at
      // logon or satisfy owner-runtime and production activation admission.
      return Object.freeze({scope:'REGISTERED_DISABLED_INERT',
        taskRegistered:true,ownerBound:true,schedulerRunning:false,
        runtimeVerified:false,effectAuthorized:false,changesApplied:false});
    }
    // TaskScheduler state says nothing about native Witness, actual PID,
    // owner approval or signed Worker; those require independent receipts.
    return Object.freeze({
      scope:'REGISTERED_READ_ONLY_CANARY',
      taskRegistered:true,ownerBound:true,
      schedulerRunning:s.state==='Running',
      runtimeVerified:false,effectAuthorized:false,changesApplied:false
    });
  }
  return Object.freeze({
    read,planCanaryRegistration:()=>definition
  });
}
