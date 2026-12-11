// Owner-limited Native Canary migration during a signed, approved NSIS transaction.
// Never creates a Task, J01/Worker grant, Tunnel binding or another Core.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {createNativeWindowsOwnerService,windowsOwnerCanaryTaskName} from './native-production-windows.mjs';
import {proposedOwnerProfile} from './native-owner-canary-profile-windows.mjs';
import {readInstalledWindowsCanary,inspectWindowsNativeOwnerCanary,
  inspectWindowsCanaryProcess}
  from './native-owner-runtime-windows.mjs';

const COMMIT=/^[a-f0-9]{40}$/;
const VERSION=/^\d+\.\d+\.\d+(?:-dev\.[1-9]\d*)?$/;
const fail=code=>{throw Object.assign(Error(code),{code});};
const sha=b=>createHash('sha256').update(b).digest('hex');
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&
  path.win32.normalize(a).toLowerCase()===path.win32.normalize(b).toLowerCase();
const q=s=>"'"+s.replaceAll("'","''")+"'";
const SHA256_PS=[
  "function Get-Rc012Sha256([string]$file){",
  "  $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)",
  "  try{$digest=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($digest.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$digest.Dispose()}}finally{$stream.Dispose()}",
  "}"
];

export function planWindowsNativeCanarySourcePin(bytes,fromHead,toHead){
  if(!Buffer.isBuffer(bytes)||bytes.length<64||bytes.length>131072||
    !COMMIT.test(fromHead??'')||!COMMIT.test(toHead??'')||
    fromHead===toHead)
    fail('RC012_CANARY_TRANSITION_INPUT_UNTRUSTED');
  let config;
  try{config=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}
  catch{fail('RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED');}
  let ownerProfile;
  try{ownerProfile=proposedOwnerProfile(config?.nativeOwnerService?.tunnelProfile);}
  catch{fail('RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED');}
  const coreProfile=ownerProfile==='chatgpt-remote-commander'?'default':ownerProfile;
  if(!config||typeof config!=='object'||Array.isArray(config)||
    config.nativeOwnerService?.schema!=='rc012-windows-owner-canary-v1'||
    config.nativeOwnerService.sourceHead!==fromHead||
    config.requireTrustedIngress!==true||
    config.instance?.profile!==coreProfile||config.instance?.isolated!==true||
    config.powerMode?.enabled!==false||config.autoUpdate?.enabled!==false)
    fail('RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED');
  const raw=bytes.toString('utf8');
  // Precisely one 40-character pin in the owner's serialized config. This
  // intentionally refuses ambiguous duplicate keys and unrelated matches.
  if(raw.split(fromHead).length!==2||
    (raw.match(/"sourceHead"\s*:\s*"[a-f0-9]{40}"/g)||[]).length!==1)
    fail('RC012_CANARY_TRANSITION_SOURCE_PIN_AMBIGUOUS');
  const updated=Buffer.from(raw.replace(fromHead,toHead),'utf8');
  if(updated.length!==bytes.length||
    JSON.parse(updated.toString('utf8')).nativeOwnerService.sourceHead!==toHead)
    fail('RC012_CANARY_TRANSITION_SOURCE_PIN_INVALID');
  return Object.freeze({originalSha256:sha(bytes),updatedSha256:sha(updated),
    updatedBytes:updated});
}

function ownerFiles(){
  const home=os.userInfo().homedir;
  if(process.platform!=='win32'||!path.win32.isAbsolute(home))
    fail('RC012_CANARY_TRANSITION_OWNER_WINDOWS_REQUIRED');
  const base=path.win32.join(home,'AppData','Local','Programs',
    'remote-commander-unified','resources','core');
  return {
    core:base,
    manifest:path.win32.join(base,'source-manifest.json'),
    package:path.win32.join(base,'package.json'),
    config:path.win32.join(home,'AppData','Roaming',
      'ChatGPTRemoteCommander','unified-profiles','default','config.json')
  };
}
function installed(files,version,expectedHead=null){
  let manifest,meta;
  try{
    manifest=JSON.parse(fs.readFileSync(files.manifest,'utf8'));
    meta=JSON.parse(fs.readFileSync(files.package,'utf8'));
  }catch{fail('RC012_CANARY_TRANSITION_INSTALLED_SOURCE_MISSING');}
  if(!VERSION.test(version??'')||meta.version!==version||
    manifest?.schema!==2||!COMMIT.test(manifest.head??'')||
    (expectedHead!==null&&manifest.head!==expectedHead))
    fail('RC012_CANARY_TRANSITION_INSTALLED_SOURCE_DRIFT');
  return manifest.head;
}
function privateFile(file){
  // Read only a pinned descriptor; never re-open a pathname after lstat.
  const fd=fs.openSync(file,fs.constants.O_RDONLY);
  try{
    const stat=fs.fstatSync(fd,{bigint:true});
    const leaf=fs.lstatSync(file,{bigint:true});
    if(!stat.isFile()||!leaf.isFile()||leaf.isSymbolicLink()
      ||stat.nlink!==1n||leaf.nlink!==1n||stat.size<64n
      ||stat.size>131072n||stat.dev!==leaf.dev||stat.ino!==leaf.ino
      ||!eq(fs.realpathSync.native(file),file))
      fail('RC012_CANARY_TRANSITION_FILE_UNTRUSTED');
    const bytes=fs.readFileSync(fd);
    const after=fs.fstatSync(fd,{bigint:true});
    const current=fs.lstatSync(file,{bigint:true});
    if(bytes.length!==Number(stat.size)||after.size!==stat.size
      ||after.dev!==stat.dev||after.ino!==stat.ino
      ||current.dev!==stat.dev||current.ino!==stat.ino
      ||!current.isFile()||current.nlink!==1n)
      fail('RC012_CANARY_TRANSITION_FILE_UNTRUSTED');
    return bytes;
  }finally{fs.closeSync(fd);}
}
function denyResidualPending(file){
  const pending=path.join(path.dirname(file),'.native-owner-source-pin.pending');
  try{fs.lstatSync(pending);}
  catch(error){
    if(error?.code==='ENOENT')return;
    fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');
  }
  fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');
}
function nativeTask(profile='chatgpt-remote-commander'){
  const state=createNativeWindowsOwnerService({tunnelProfile:profile}).read();
  if(state.scope==='NOT_INSTALLED')return state;
  if(state.scope!=='REGISTERED_READ_ONLY_CANARY'&&
    state.scope!=='REGISTERED_DISABLED_INERT')
    fail('RC012_CANARY_TRANSITION_OWNER_TASK_UNQUALIFIED');
  return state;
}
async function ownerBinding(){
  try{return await readInstalledWindowsCanary();}
  catch{fail('RC012_CANARY_TRANSITION_OWNER_BINDING_UNQUALIFIED');}
}
function taskAction(runPowerShell,action,ports=[],proof=null,binding=null){
  if(!['stop','start'].includes(action))
    fail('RC012_CANARY_TRANSITION_TASK_ACTION_INVALID');
  const start=action==='start';
  let profile;
  try{profile=proposedOwnerProfile(binding?.profile);}
  catch{fail('RC012_CANARY_TRANSITION_PROFILE_UNQUALIFIED');}
  const pinned=!start&&ports.length===2;
  if(pinned&&(
    !Number.isSafeInteger(ports[0])||!Number.isSafeInteger(ports[1])||
    ports[0]!==binding?.corePort||ports[1]!==binding?.protectedPort||
    !Number.isSafeInteger(proof?.pid)||proof.pid<1||
    !Number.isSafeInteger(proof?.startedAtMs)||proof.startedAtMs<1||
    proof?.schema!=='rc-native-owner-process-observation-v1'||
    ['ownerVerified','executableVerified','parentLauncherVerified',
      'sameOwnerProcessForBothPorts','loopbackOnly'].some(k=>proof[k]!==true)||
    typeof binding?.installedExecutable!=='string'||
    !path.win32.isAbsolute(binding.installedExecutable)||
    typeof binding?.coreEntrypoint!=='string'||
    !path.win32.isAbsolute(binding.coreEntrypoint)))
    fail('RC012_CANARY_TRANSITION_PINNED_PROCESS_REQUIRED');
  const lines=[
    "$ErrorActionPreference='Stop'",
    "$name='"+windowsOwnerCanaryTaskName(profile)+"'",
    "$task=Get-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop",
    "$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User",
    "if($null -eq $owner -or $task.Principal.RunLevel -ne 'Limited'){throw 'RC012_CANARY_TRANSITION_OWNER_TASK_CHANGED'}",
    "try{$sid=([Security.Principal.NTAccount]::new([string]$task.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier])}catch{throw 'RC012_CANARY_TRANSITION_OWNER_TASK_CHANGED'}",
    "$expectedCore=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\\remote-commander-unified\\resources\\core'",
    "$launcher=Join-Path $expectedCore 'tools\\universal-install\\native-owner-service-launcher-windows.ps1'",
    "$expectedArgs='-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File \"'+$launcher+'\" -Mode Canary"+(profile==='chatgpt-remote-commander'?'':' -TunnelProfile '+profile)+"'",
    "$a=@($task.Actions)",
    "if($sid.Value -ne $owner.Value -or [string]$task.Principal.LogonType -notin @('Interactive','InteractiveToken') -or $a.Count -ne 1 -or $a[0].Execute -ine 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -or $a[0].Arguments -cne $expectedArgs -or $a[0].WorkingDirectory -ine $expectedCore -or $task.Settings.Enabled -ne $true -or $task.Settings.MultipleInstances -ne 'IgnoreNew'){throw 'RC012_CANARY_TRANSITION_OWNER_TASK_CHANGED'}",
    start
      ?"if($task.State -ne 'Ready'){throw 'RC012_CANARY_TRANSITION_TASK_NOT_READY'};Start-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop"
      :"if($task.State -ne 'Running'){throw 'RC012_CANARY_TRANSITION_TASK_NOT_RUNNING'};Stop-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop",
    "$deadline=[DateTime]::UtcNow.AddSeconds(35)",
    "do{$observed=Get-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop;if([string]$observed.State -eq '"+(start?'Running':'Ready')+"'){break};Start-Sleep -Milliseconds 250}while([DateTime]::UtcNow -lt $deadline)",
    "if([string]$observed.State -ne '"+(start?'Running':'Ready')+"'){throw 'RC012_CANARY_TRANSITION_TASK_STATE_UNVERIFIED'}",
    ...(pinned?[
      "$ports=@("+ports.map(x=>Number(x)).join(',')+")",
      "$listeners=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue|Where-Object {$ports -contains [int]$_.LocalPort})",
      "if($listeners.Count -gt 0){",
      "$pinPid="+proof.pid,
      "$pinStartedAtMs="+proof.startedAtMs,
      "$exactExe="+q(binding.installedExecutable),
      "$exactCore="+q(binding.coreEntrypoint),
      "$all=@(Get-NetTCPConnection -OwningProcess $pinPid -State Listen -ErrorAction SilentlyContinue)",
      "$uniquePorts=@($all|ForEach-Object {$_.LocalPort}|Sort-Object -Unique)",
      "if($listeners.Count -ne 2 -or $all.Count -ne 2 -or $uniquePorts.Count -ne 2 -or @($all|Where-Object {$_.LocalAddress -ne '127.0.0.1' -or $ports -notcontains [int]$_.LocalPort}).Count -ne 0 -or @($listeners|Where-Object {$_.OwningProcess -ne $pinPid -or $_.LocalAddress -ne '127.0.0.1'}).Count -ne 0){throw 'RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT'}",
      "$proc=Get-CimInstance Win32_Process -Filter ('ProcessId='+$pinPid) -ErrorAction Stop",
      "if($null -eq $proc -or $proc.Name -cne 'Remote Commander.exe'){throw 'RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT'}",
      "$sid=Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -ErrorAction Stop",
      "if($sid.ReturnValue -ne 0 -or $sid.Sid -ne $owner.Value){throw 'RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT'}",
      "$expectedCommand='\"'+$exactExe+'\" \"'+$exactCore+'\"'",
      "if(-not [string]::Equals($proc.ExecutablePath,$exactExe,[StringComparison]::OrdinalIgnoreCase) -or -not [string]::Equals($proc.CommandLine.Trim(),$expectedCommand,[StringComparison]::OrdinalIgnoreCase) -or [long]([DateTimeOffset]$proc.CreationDate).ToUnixTimeMilliseconds() -ne $pinStartedAtMs){throw 'RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT'}",
      "Stop-Process -Id $pinPid -Force -ErrorAction Stop",
      "$end=[DateTime]::UtcNow.AddSeconds(12)",
      "do{$alive=$null -ne (Get-Process -Id $pinPid -ErrorAction SilentlyContinue);$rebound=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue|Where-Object {$ports -contains [int]$_.LocalPort});if(-not $alive -and $rebound.Count -eq 0){break};Start-Sleep -Milliseconds 250}while([DateTime]::UtcNow -lt $end)",
      "if($alive -or $rebound.Count -ne 0){throw 'RC012_CANARY_TRANSITION_ORPHAN_RECONCILE_UNVERIFIED'}",
      "}",
      "$taskAfter=Get-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop",
      "if([string]$taskAfter.State -cne 'Ready'){throw 'RC012_CANARY_TRANSITION_TASK_CHANGED_DURING_STOP'}"
    ]:[]),
    "[Console]::Out.Write('RC012_OWNER_TASK_"+(start?'STARTED':'STOPPED')+"')"
  ];
  if(runPowerShell(lines.join('\n'),45000)!==
    'RC012_OWNER_TASK_'+(start?'STARTED':'STOPPED'))
    fail('RC012_CANARY_TRANSITION_TASK_EFFECT_UNVERIFIED');
}
// Task Scheduler reports Running before Electron's loopback listeners exist.
// Retry ONLY the exact absent-listener denial; foreign PID, owner, signer or
// launcher mismatches fail immediately and cannot become startup readiness.
async function waitForCanaryProcess(binding,inspectProcess,sleep,now){
  // Verified owner Task startup can require >25s on the real Windows host.
  // Retry only absent listeners; foreign PID, owner and source still deny now.
  const expires=now()+90000;
  for(;;){
    try{
      const observed=await inspectProcess(binding);
      if(observed?.schema!=='rc-native-owner-process-observation-v1'||
        !Number.isSafeInteger(observed.pid)||observed.pid<1||
        !Number.isSafeInteger(observed.startedAtMs)||observed.startedAtMs<1||
        ['ownerVerified','executableVerified','parentLauncherVerified',
          'sameOwnerProcessForBothPorts','loopbackOnly'].some(k=>observed[k]!==true))
        fail('RC012_CANARY_TRANSITION_STARTUP_PROCESS_UNTRUSTED');
      return observed;
    }catch(error){
      if(error?.code!=='RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH')
        throw error;
      if(now()>=expires)
        fail('RC012_CANARY_TRANSITION_STARTUP_LISTENERS_NOT_VERIFIED');
    }
    await sleep(350);
  }
}

function replacePinAtomic(file,before,after,runPowerShell){
  const dir=path.dirname(file);
  const pending=path.join(dir,'.native-owner-source-pin.pending');
  const backup=path.join(dir,'.native-owner-source-pin.rollback');
  // Creation uses exclusive O_EXCL below; no racy pending-path pre-check.
  if(fs.existsSync(backup))
    fail('RC012_CANARY_TRANSITION_UNRESOLVED_RECOVERY_PRESENT');
  if(sha(privateFile(file))!==sha(before))
    fail('RC012_CANARY_TRANSITION_CONCURRENT_CONFIG_CHANGE');
  let fd;
  try{fd=fs.openSync(pending,'wx',0o600);}
  catch(error){
    if(error?.code==='EEXIST')
      fail('RC012_CANARY_TRANSITION_UNRESOLVED_RECOVERY_PRESENT');
    throw error;
  }
  try{fs.writeSync(fd,after);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  {
    const lines=[
      "$ErrorActionPreference='Stop'",
      ...SHA256_PS,
      "$old="+q(file),
      "$new="+q(pending),
      "$backup="+q(backup),
      "if((Get-Rc012Sha256 $old) -cne '"+sha(before)+"'){throw 'RC012_CANARY_TRANSITION_CAS_MISMATCH'}",
      "if(Test-Path -LiteralPath $backup){throw 'RC012_CANARY_TRANSITION_BACKUP_COLLISION'}",
      "[IO.File]::Replace($new,$old,$backup)",
      "if((Get-Rc012Sha256 $old) -cne '"+sha(after)+"'){throw 'RC012_CANARY_TRANSITION_REPLACE_FAILED'}",
      "if((Get-Rc012Sha256 $backup) -cne '"+sha(before)+"'){throw 'RC012_CANARY_TRANSITION_BACKUP_UNVERIFIED'}",
      "[Console]::Out.Write('RC012_CANARY_PIN_REBOUND')"
    ];
    if(runPowerShell(lines.join('\n'),25000)!=='RC012_CANARY_PIN_REBOUND')
      fail('RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED');
  }
  // An unconsumed pending stage is unresolved evidence; never
  // hash-then-unlink the path after a failed native replacement.
  if(sha(privateFile(file))!==sha(after))
    fail('RC012_CANARY_TRANSITION_READBACK_INVALID');
  return backup;
}
function restorePinFromBackup(file,originalSha,runPowerShell){
  const dir=path.dirname(file);
  const backup=path.join(dir,'.native-owner-source-pin.rollback');
  if(!fs.existsSync(backup))return;
  if(sha(privateFile(backup))!==originalSha)
    fail('RC012_CANARY_TRANSITION_BACKUP_DRIFT');
  const superseded=path.join(dir,'.native-owner-source-pin.superseded');
  if(fs.existsSync(superseded))
    fail('RC012_CANARY_TRANSITION_RECOVERY_COLLISION');
  const lines=[
    "$ErrorActionPreference='Stop'",
    ...SHA256_PS,
    "[IO.File]::Replace("+q(backup)+","+q(file)+","+q(superseded)+")",
    "if((Get-Rc012Sha256 "+q(file)+") -cne '"+originalSha+"'){throw 'RC012_CANARY_TRANSITION_RECOVERY_INVALID'}",
    "[Console]::Out.Write('RC012_CANARY_PIN_RESTORED')"
  ];
  if(runPowerShell(lines.join('\n'),25000)!=='RC012_CANARY_PIN_RESTORED')
    fail('RC012_CANARY_TRANSITION_RECOVERY_INVALID');
  if(sha(privateFile(file))!==originalSha)
    fail('RC012_CANARY_TRANSITION_RECOVERY_INVALID');
  if(sha(privateFile(superseded))===originalSha)
    fail('RC012_CANARY_TRANSITION_RECOVERY_AMBIGUOUS');
  fs.rmSync(superseded);
}

/**
 * Called only inside the exact approved native-transaction's Windows adapter.
 * A pre-enrolled owner Canary is never silently adopted as a new authority.
 */
export async function prepareWindowsCanaryPackageTransition({
  installedVersion,runPowerShell,resolveFiles=ownerFiles,
  inspectTask=nativeTask,inspectBinding=ownerBinding,
  inspectInstalled=installed,inspectWitness=inspectWindowsNativeOwnerCanary,
  inspectProcess=inspectWindowsCanaryProcess,
  sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms)),
  now=()=>performance.now()
}={}){
  if(typeof runPowerShell!=='function')
    fail('RC012_CANARY_TRANSITION_NATIVE_ADAPTER_REQUIRED');
  const files=resolveFiles();
  let requestedProfile='chatgpt-remote-commander';
  if(fs.existsSync(files.config)){
    try{requestedProfile=proposedOwnerProfile(
      JSON.parse(privateFile(files.config).toString('utf8'))?.nativeOwnerService?.tunnelProfile);}
    catch{fail('RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED');}
  }
  const task=inspectTask(requestedProfile);
  if(task.scope==='NOT_INSTALLED'){
    if(fs.existsSync(files.config))
      fail('RC012_CANARY_TRANSITION_ORPHAN_OWNER_CONFIG');
    return null;
  }
  const binding=await inspectBinding();
  if(binding.profile!==requestedProfile)
    fail('RC012_CANARY_TRANSITION_PROFILE_CHANGED');
  if(!eq(binding.configPath,files.config))
    fail('RC012_CANARY_TRANSITION_OWNER_CONFIG_ALIAS');
  const head=inspectInstalled(files,installedVersion);
  if(binding.sourceHead!==head)
    fail('RC012_CANARY_TRANSITION_SOURCE_HEAD_DRIFT');
  const original=privateFile(files.config);
  if(sha(original)!==binding.configSha256)
    fail('RC012_CANARY_TRANSITION_CONFIG_CHANGED');
  let current=original,wasRunning=task.schedulerRunning===true;
  const originalProcess=wasRunning?inspectProcess(binding):null;
  let suspended=false,done=false;
  return Object.freeze({
    originalHead:head,originalVersion:installedVersion,
    wasRunning,sourceConfigSha256:sha(original),
    async suspend(){
      if(done)fail('RC012_CANARY_TRANSITION_ALREADY_FINAL');
      if(wasRunning){
        suspended=true;
        taskAction(runPowerShell,'stop',
          [binding.corePort,binding.protectedPort],originalProcess,binding);
      }
    },
    async prepareRollbackRecovery(){
      if(done)fail('RC012_CANARY_TRANSITION_ALREADY_FINAL');
      denyResidualPending(files.config);
      const taskState=inspectTask(binding.profile);
      if(taskState.schedulerRunning===true){
        const active=await inspectBinding();
        if(active.profile!==binding.profile)
          fail('RC012_CANARY_TRANSITION_PROFILE_CHANGED');
        const observed=await waitForCanaryProcess(active,inspectProcess,sleep,now);
        suspended=true;
        taskAction(runPowerShell,'stop',
          [active.corePort,active.protectedPort],observed,active);
      }
      const backup=path.join(path.dirname(files.config),
        '.native-owner-source-pin.rollback');
      if(fs.existsSync(backup)){
        restorePinFromBackup(files.config,sha(original),runPowerShell);
        current=original;
      }else if(sha(privateFile(files.config))!==sha(current)){
        fail('RC012_CANARY_TRANSITION_RECOVERY_CONFIG_DRIFT');
      }
    },
    async complete({version,expectedHead=null}={}){
      if(done)fail('RC012_CANARY_TRANSITION_ALREADY_FINAL');
      if(!suspended&&wasRunning)
        fail('RC012_CANARY_TRANSITION_TASK_NOT_SUSPENDED');
      const target=inspectInstalled(files,version,expectedHead);
      const old=privateFile(files.config);
      if(sha(old)!==sha(current))
        fail('RC012_CANARY_TRANSITION_CONCURRENT_CONFIG_CHANGE');
      let backup=null;
      if(target!==JSON.parse(current.toString('utf8')).nativeOwnerService.sourceHead){
        const transition=planWindowsNativeCanarySourcePin(current,
          JSON.parse(current.toString('utf8')).nativeOwnerService.sourceHead,target);
        backup=replacePinAtomic(files.config,current,transition.updatedBytes,runPowerShell);
        current=transition.updatedBytes;
      }
      const updated=await inspectBinding();
      if(updated.sourceHead!==target||updated.profile!==binding.profile)
        fail('RC012_CANARY_TRANSITION_NEW_BINDING_DENIED');
      if(wasRunning){
        taskAction(runPowerShell,'start',[],null,updated);
        await waitForCanaryProcess(updated,inspectProcess,sleep,now);
        // One independent pinned private-mTLS/owner witness, not mere port 200.
        const observed=await inspectWitness();
        if((observed?.scope!=='OWNER_PINNED_READ_ONLY_CANARY'||observed.nativeOwnerProcessVerified!==true||observed.legacyCoreProtected!==true||observed.installedVersion!==version||observed.sourceHead!==target))
          fail('RC012_CANARY_TRANSITION_NATIVE_WITNESS_DENIED');
      }
      if(backup){
        if(!fs.existsSync(backup)||sha(privateFile(backup))!==sha(old))
          fail('RC012_CANARY_TRANSITION_BACKUP_DRIFT');
        fs.rmSync(backup);
      }
      done=true; suspended=false;
      return {nativeCanaryRebound:true,sourceHead:target,
        ownerCanaryResumed:wasRunning,workerGrantIssued:false,
        mainChatCutover:false};
    },
    async recoverUnchanged(){
      if(!suspended)return;
      denyResidualPending(files.config);
      if(inspectInstalled(files,installedVersion)!==head)
        fail('RC012_CANARY_TRANSITION_RECOVERY_PACKAGE_CHANGED');
      restorePinFromBackup(files.config,sha(original),runPowerShell);
      if(sha(privateFile(files.config))!==sha(original))
        fail('RC012_CANARY_TRANSITION_RECOVERY_CONFIG_DRIFT');
      current=original;
      if(wasRunning){
        if(inspectTask(binding.profile).schedulerRunning!==true)
          taskAction(runPowerShell,'start',[],null,binding);
        const rebound=await inspectBinding();
        if(rebound.profile!==binding.profile)
          fail('RC012_CANARY_TRANSITION_PROFILE_CHANGED');
        await waitForCanaryProcess(rebound,inspectProcess,sleep,now);
        const observed=await inspectWitness();
        if((observed?.scope!=='OWNER_PINNED_READ_ONLY_CANARY'||observed.nativeOwnerProcessVerified!==true||observed.legacyCoreProtected!==true||observed.installedVersion!==installedVersion||observed.sourceHead!==head))
          fail('RC012_CANARY_TRANSITION_RECOVERY_WITNESS_DENIED');
      }
      suspended=false;done=true;
    }
  });
}
