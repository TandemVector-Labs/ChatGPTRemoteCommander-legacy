// Only this adapter layer knows dpkg/NSIS. Same transaction, invariants,
// Journal, approval, rollback and package identity on every owner's host.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {hashBoundNativeCandidate,windowsNativePowerShell} from './signed-native-provenance.mjs';
export {windowsNativePowerShell};

const fail=c=>{throw Object.assign(new Error(c),{code:c});};
const check=(c,e)=>{if(!c)fail(e);};
const HASH=/^[a-f0-9]{64}$/;
const VERSION=/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-dev\.[1-9][0-9]*)?$/;
const sha=b=>createHash('sha256').update(b).digest('hex');
const PRODUCT='ChatGPTRemoteCommander';
const PKG='chatgpt-remote-commander';
const WIN_KEY='e8b3b1a5-66f7-5b0b-b5ed-ddf867067934';
const metadata={product:PRODUCT,format:'native'};
const shellQuote=s=>"'"+s.replaceAll("'","''")+"'";
// Native OS owner identity, never an inherited LOCALAPPDATA selector, chooses
// the existing per-user NSIS install. Keep a relocated profile a migration
// decision rather than execute an ambient path during a fresh rollback.
function windowsOwnerInstallDir(){
  const home=os.userInfo().homedir;
  check(typeof home==='string'&&path.isAbsolute(home),
    'UNIVERSAL_NATIVE_WINDOWS_OWNER_HOME_INVALID');
  const local=path.join(home,'AppData','Local');
  const roaming=path.join(home,'AppData','Roaming');
  if(process.platform==='win32'){
    const ambient=process.env.LOCALAPPDATA;
    check(typeof ambient==='string'&&path.isAbsolute(ambient)
      &&path.win32.normalize(ambient).toLowerCase()===
        path.win32.normalize(local).toLowerCase(),
      'UNIVERSAL_NATIVE_WINDOWS_LOCALAPPDATA_MISMATCH');
    const ambientRoaming=process.env.APPDATA;
    check(typeof ambientRoaming==='string'&&path.isAbsolute(ambientRoaming)
      &&path.win32.normalize(ambientRoaming).toLowerCase()===
        path.win32.normalize(roaming).toLowerCase(),
      'UNIVERSAL_NATIVE_WINDOWS_APPDATA_MISMATCH');
  }
  return path.join(local,'Programs','remote-commander-unified');
}
function trustedWindowsUninstaller(){
  const base=windowsOwnerInstallDir();
  const file=path.join(base,'Uninstall Remote Commander.exe');
  // Refuse an alias in any parent of this executable. One owned account
  // controls both the path and the installed NSIS manifest. A different
  // Windows user/profile must never choose a program through environment.
  const ancestors=[os.userInfo().homedir,
    path.join(os.userInfo().homedir,'AppData'),
    path.join(os.userInfo().homedir,'AppData','Local'),
    path.join(os.userInfo().homedir,'AppData','Local','Programs'),base];
  for(const directory of ancestors){
    const st=fs.lstatSync(directory,{throwIfNoEntry:false});
    check(st?.isDirectory()&&!st.isSymbolicLink()&&
      (process.platform==='win32'
        ?fs.realpathSync.native(directory).toLowerCase()===path.resolve(directory).toLowerCase()
        :fs.realpathSync.native(directory)===path.resolve(directory)),
      'UNIVERSAL_NATIVE_UNINSTALLER_UNTRUSTED');
  }
  const st=fs.lstatSync(file,{bigint:true,throwIfNoEntry:false});
  check(st?.isFile()&&!st.isSymbolicLink()&&st.nlink===1n
    &&st.size>1024n&&st.size<1024n*1024n*1024n,
    'UNIVERSAL_NATIVE_UNINSTALLER_UNTRUSTED');
  return file;
}

const dpkgVersion=v=>{
  const m=/^((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?:~dev\.([1-9][0-9]*))?$/.exec(v);
  check(!!m,'UNIVERSAL_NATIVE_LINUX_VERSION_INVALID');
  return m[1]+(m[2]?'-dev.'+m[2]:'');
};
function regularArtifact(input,platform,arch){
  check(input&&typeof input.path==='string'&&path.isAbsolute(input.path)
    &&HASH.test(input.sha256)&&VERSION.test(input.version),
    'UNIVERSAL_NATIVE_ARTIFACT_ARGUMENT_INVALID');
  const p=path.resolve(input.path),st=fs.lstatSync(p,{bigint:true});
  check(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n&&st.size>1024n
    &&st.size<1024n*1024n*1024n,'UNIVERSAL_NATIVE_ARTIFACT_UNTRUSTED');
  const artifactArch=platform==='linux'&&arch==='x64'?'amd64':arch;
  const exact='Remote-Commander-Unified-'+input.version+'-'
    +(platform==='linux'?'Linux-':'Windows-')+artifactArch
    +(platform==='linux'?'.deb':'.exe');
  check(path.basename(p)===exact,'UNIVERSAL_NATIVE_ARTIFACT_FAMILY_MISMATCH');
  let sha256;
  try{({sha256}=hashBoundNativeCandidate(p,st));}
  catch{fail('UNIVERSAL_NATIVE_ARTIFACT_CHANGED');}
  check(sha256===input.sha256,'UNIVERSAL_NATIVE_ARTIFACT_SHA256_MISMATCH');
  return p;
}
// Only root may hand a verified, privately staged package to dpkg.
// This fixed -I Python program (not source loaded from a writable script file)
// runs AFTER pkexec consent; it hashes the ROOT-OWNED copy, not the mutable
// owner-side input, and keeps that copy private through dpkg/cleanup.
export const LINUX_PRIVILEGED_DPKG_STAGE=String.raw`import os
import sys
import re
import stat
import hashlib
import tempfile
import shutil
import subprocess
import signal

def deny(reason):
    raise SystemExit("UNIVERSAL_NATIVE_PRIVILEGED_STAGE_" + reason)

if len(sys.argv) != 3 or re.fullmatch("[a-f0-9]{64}", sys.argv[2]) is None:
    deny("ARGUMENTS")
if os.geteuid() != 0:
    deny("ROOT_REQUIRED")
source, expected = sys.argv[1:]
if not os.path.isabs(source):
    deny("SOURCE_NOT_ABSOLUTE")
stage = tempfile.mkdtemp(prefix="rc012-dpkg-root-", dir="/var/tmp")
signal.signal(signal.SIGTERM, lambda sig, frame: (_ for _ in ()).throw(SystemExit(128+sig)))
try:
    st = os.lstat(stage)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        deny("ROOT_DIRECTORY_UNTRUSTED")
    # O_NONBLOCK prevents a swapped FIFO from hanging before fstat rejection.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    sourcefd = os.open(source, flags)
    try:
        st = os.fstat(sourcefd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 1024 < st.st_size < 1024*1024*1024:
            deny("SOURCE_UNTRUSTED")
        dest = os.path.join(stage, "verified.deb")
        outfd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(sourcefd, "rb", closefd=False) as src, os.fdopen(outfd, "wb", closefd=False) as dst:
                remaining = st.st_size
                while remaining:
                    chunk = src.read(min(1024*1024, remaining))
                    if not chunk:
                        deny("SOURCE_CHANGED")
                    dst.write(chunk)
                    remaining -= len(chunk)
                if src.read(1):
                    deny("SOURCE_CHANGED")
                dst.flush()
                os.fsync(dst.fileno())
        finally:
            os.close(outfd)
    finally:
        os.close(sourcefd)
    digest = hashlib.sha256()
    with open(dest, "rb") as f:
        while True:
            chunk = f.read(1024*1024)
            if not chunk:
                break
            digest.update(chunk)
    st = os.lstat(dest)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o077 or digest.hexdigest() != expected:
        deny("SHA256_MISMATCH")
    subprocess.run(["/usr/bin/dpkg", "--install", dest], check=True, timeout=165)
finally:
    shutil.rmtree(stage)
`;
function defaultRun(binary,argv,{timeoutMs=15000,checkExit=true}={}){
  const r=spawnSync(binary,argv,{
    encoding:'utf8',windowsHide:true,timeout:timeoutMs,maxBuffer:256*1024
  });
  check(!r.error&&!r.signal&&Number.isInteger(r.status),
    'UNIVERSAL_NATIVE_OS_COMMAND_UNAVAILABLE');
  if(checkExit)check(r.status===0,'UNIVERSAL_NATIVE_OS_COMMAND_REJECTED');
  return {code:r.status,stdout:r.stdout.trim(),stderr:r.stderr.trim()};
}
function ps(script,run,{timeoutMs=30000}={}){
  const enc=Buffer.from(script,'utf16le').toString('base64');
  return run(windowsNativePowerShell(),['-NoLogo','-NoProfile','-NonInteractive',
    '-EncodedCommand',enc],{timeoutMs}).stdout;
}
function shaOfRuntime(raw){
  check(typeof raw==='string'&&raw.length<100000&&raw.length>0,
    'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
  return sha(raw);
}
// The owner-local transaction journal is allowed on an otherwise empty host.
// A real user profile, native Core service or historic Commander data is NOT.
// Refuse ambiguous links, files in the state root or any unexpected sibling.
export function cleanFreshLinuxOwnerState(home=os.homedir()){
  check(typeof home==='string'&&path.isAbsolute(home),
    'UNIVERSAL_NATIVE_FRESH_OWNER_ROOT_INVALID');
  const existing=[
    path.join(home,'.config','chatgpt-remote-commander'),
    path.join(home,'.local','share','ChatGPTRemoteCommander'),
    path.join(home,'.local','share','chatgpt-remote-commander')
  ];
  for(const root of existing){
    if(fs.existsSync(root))return false;
  }
  const root=path.join(home,'.local','state','chatgpt-remote-commander');
  if(!fs.existsSync(root))return true;
  const stat=fs.lstatSync(root);
  if(!stat.isDirectory()||stat.isSymbolicLink())return false;
  const entries=fs.readdirSync(root);
  if(entries.length!==1||entries[0]!=='rc-universal-native-journal')
    return false;
  const journal=path.join(root,'rc-universal-native-journal');
  const st=fs.lstatSync(journal);
  return st.isDirectory()&&!st.isSymbolicLink();
}
// Track the actual loaded native Core/tunnel profile services, not only old 0.11 Core.
const PROFILE_UNIT=/^chatgpt-remote-commander(?:-tunnel)?@[A-Za-z0-9][A-Za-z0-9._-]{0,62}\.service$/;
const UNIT_STATE=new Set(['active','inactive','activating','deactivating','reloading','failed']);
export function linuxNativeRuntimeFingerprint(run,{requireInactiveForFresh=false}={}){
  check(typeof run==='function','UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
  const list=run('systemctl',['--user','list-units','--all','--plain',
    '--no-legend','--no-pager','--type=service',
    'chatgpt-remote-commander@*.service',
    'chatgpt-remote-commander-tunnel@*.service'],{timeoutMs:8000});
  check(list.code===0&&typeof list.stdout==='string'&&list.stdout.length<32768,
    'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
  const rows=list.stdout.split(/\r?\n/).filter(Boolean);
  check(rows.length<=32,'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
  const names=new Set();
  for(const row of rows){
    const normalized=row.replace(/^●\s+/u,'').trim();
    const m=/^(\S+)\s+(loaded|not-found|error|bad-setting|masked)\s+(active|inactive|activating|deactivating|failed|reloading)\s+(\S+)(?:\s+.*)?$/.exec(normalized);
    check(!!m&&PROFILE_UNIT.test(m[1])&&m[2]==='loaded'&&!names.has(m[1]),
      'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    names.add(m[1]);
  }
  const units=['chatgpt-remote-commander.service',...names].sort();
  const active=[];
  for(const name of units){
    const observed=run('systemctl',['--user','show',name,'-p','MainPID','-p','ExecStart',
      '-p','ActiveState','-p','InvocationID','-p','ActiveEnterTimestampMonotonic'],{timeoutMs:8000});
    check(observed.code===0&&typeof observed.stdout==='string'
      &&observed.stdout.length>0&&observed.stdout.length<32768,
      'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    const props={};
    for(const line of observed.stdout.split(/\r?\n/).filter(Boolean)){
      const at=line.indexOf('=');
      check(at>0&&!Object.hasOwn(props,line.slice(0,at)),
        'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
      props[line.slice(0,at)]=line.slice(at+1);
    }
    const state=props.ActiveState,pid=props.MainPID;
    check(UNIT_STATE.has(state)&&/^(0|[1-9]\d*)$/.test(pid??'')
      &&Number.isSafeInteger(Number(pid)),
      'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    // On a fresh host systemd reports inactive/0-PID for the missing legacy unit
    // without an ExecStart property. No active runtime means no executable to pin.
    if(state==='inactive'&&pid==='0')continue;
    check(typeof props.ExecStart==='string',
      'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    if(requireInactiveForFresh)fail('UNIVERSAL_NATIVE_FRESH_ACTIVE_LEGACY_CORE');
    check(state==='active'&&pid!=='0'
      &&/^[a-f0-9]{32}$/i.test(props.InvocationID??'')
      &&/^\d+$/.test(props.ActiveEnterTimestampMonotonic??''),
      'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    active.push({unit:name,state,mainPID:Number(pid),execStart:props.ExecStart,
      invocationId:props.InvocationID,activeEnter:props.ActiveEnterTimestampMonotonic});
  }
  return shaOfRuntime(JSON.stringify({schema:3,active}));
}
// The NSIS package may still be the old version while the owner-limited
// Canary is stopped. A general process fingerprint is not a Canary witness.
export async function recoverWindowsCanaryOrDeny(canary){
  if(typeof canary?.recoverUnchanged!=='function')
    fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');
  try{await canary.recoverUnchanged();}
  catch{fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');}
}

/** Effects are internal methods; executeNativeTransaction supplies owner
 * approval, exclusive journal and pre/post-effect reconciliation. */
export function createNativeOsAdapter({
  platform=process.platform==='win32'?'windows':process.platform,
  architecture=os.arch(),run=defaultRun
}={}){
  check(['windows','linux'].includes(platform)
    &&['x64','arm64'].includes(architecture)
    &&typeof run==='function','UNIVERSAL_NATIVE_PLATFORM_UNSUPPORTED');
  const win=platform==='windows';
  function getRuntime({requireInactiveForFresh=false}={}){
    if(!win)return linuxNativeRuntimeFingerprint(run,{requireInactiveForFresh});
    // Protect the owner-bound Commander Core/Router/Tunnel identity, not
    // unrelated OS listeners. A positive identity mismatch fails closed.
    const script=[
      "$ErrorActionPreference='Stop'",
      "$ownerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
      "$roles=@('server-v0.3.mjs','stable-router.mjs','tunnel-log-runner.mjs','v2-owner-seat-agent.mjs','workspace-owner-broker.mjs')",
      "$processes=@(Get-CimInstance -ClassName Win32_Process -Filter \"Name='node.exe' OR Name='cloudflared.exe'\" -ErrorAction Stop)",
      "$targets=@()",
      "$hashAlg=[Security.Cryptography.SHA256]::Create()",
      "try {",
      " foreach($process in $processes) {",
      "  $cmd=[string]$process.CommandLine",
      "  if($cmd -notmatch '(?i)ChatGPTRemoteCommander|chatgpt-remote-commander|remote-commander-unified'){continue}",
      "  $role=$null",
      "  foreach($candidate in $roles) {",
      "   if($cmd.IndexOf($candidate,[StringComparison]::OrdinalIgnoreCase) -ge 0){$role=$candidate;break}",
      "  }",
      "  if($null -eq $role){continue}",
      "  $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction Stop",
      "  if($owner.ReturnValue -ne 0 -or $owner.Sid -ne $ownerSid){throw 'UNIVERSAL_NATIVE_PROTECTED_PROCESS_OWNER_INVALID'}",
      "  $cmdHash=[BitConverter]::ToString($hashAlg.ComputeHash([Text.Encoding]::UTF8.GetBytes($cmd))).Replace('-','').ToLowerInvariant()",
      "  $targets += [pscustomobject]@{Pid=[int]$process.ProcessId;Started=[string]$process.CreationDate;Role=$role;Image=[string]$process.ExecutablePath;CommandSha256=$cmdHash}",
      " }",
      " $targetPids=@($targets|ForEach-Object {$_.Pid})",
      " $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {$targetPids -contains [int]$_.OwningProcess} | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalAddress,LocalPort,OwningProcess)",
      " $canonical=([ordered]@{schema=2;OwnerSid=$ownerSid;Processes=@($targets|Sort-Object Pid);Listeners=$listeners}|ConvertTo-Json -Depth 6 -Compress)",
      " $digest=[BitConverter]::ToString($hashAlg.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))).Replace('-','').ToLowerInvariant()",
      " [Console]::Out.Write($digest)",
      "} finally { $hashAlg.Dispose() }"
    ].join('\n');
    const digest=ps(script,run);
    check(HASH.test(digest),'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE');
    return digest;
  }
  async function inspect(input){
    const artifact=regularArtifact(input,platform,architecture);
    if(!win){
      const pkg=run('dpkg-deb',['--field',artifact,'Package']).stdout;
      const version=dpkgVersion(run('dpkg-deb',['--field',artifact,'Version']).stdout);
      const arch=run('dpkg-deb',['--field',artifact,'Architecture']).stdout;
      check(pkg===PKG&&version===input.version
        &&arch===(architecture==='x64'?'amd64':'arm64'),
        'UNIVERSAL_NATIVE_LINUX_PACKAGE_METADATA_MISMATCH');
    }else{
      const script=[
        "$ErrorActionPreference='Stop'",
        "$i=Get-Item -LiteralPath "+shellQuote(artifact)+" -ErrorAction Stop",
        "[Console]::Out.Write($i.VersionInfo.FileVersion)"
      ].join('\n');
      check(ps(script,run)===input.version,
        'UNIVERSAL_NATIVE_WINDOWS_BINARY_VERSION_MISMATCH');
    }
    return {...metadata,platform,architecture,
      sha256:input.sha256,version:input.version};
  }
  async function snapshot(){
    let version,integrity=true;
    if(!win){
      const format='-f='+String.fromCharCode(36)+'{Version}|'+
        String.fromCharCode(36)+'{Status}';
      const q=run('dpkg-query',['-W',format,PKG],{checkExit:false});
      const pair=q.stdout.split('|');
      if(q.code===0&&pair.length===2&&pair[1]==='install ok installed'){
        version=dpkgVersion(pair[0]);
        const v=run('dpkg',['--verify',PKG],{timeoutMs:45000,checkExit:false});
        integrity=v.code===0&&!v.stdout&&!v.stderr;
      }else if(q.code===1&&!q.stdout
        &&/no packages found matching/i.test(q.stderr)){
        // Fresh means no installed identity AND no existing user config.
        // Any orphaned account/tunnel state must use migration, not install.
        check(cleanFreshLinuxOwnerState(),
          'UNIVERSAL_NATIVE_FRESH_OWNER_STATE_PRESENT');
        version=null;
      }else fail('UNIVERSAL_NATIVE_INSTALLED_PACKAGE_MISSING');
    }else{
      const script=[
        "$ErrorActionPreference='Stop'",
        "$root='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall'",
        "$hits=@()",
        // A clean Windows profile may not have any per-user uninstall keys.
        // Treat absence as empty, but still fail closed if the read fails.
        "if(Test-Path -LiteralPath $root -ErrorAction Stop){"+
          " $hits=@(Get-ChildItem -LiteralPath $root | Where-Object {"+
          " $_.PSChildName -eq "+shellQuote(WIN_KEY)+" })}",
        "if($hits.Count -gt 1){throw 'COMMANDER_NSIS_REGISTRY_INVALID'}",
        // One NSIS family per user: never coexist with legacy Inno or HKLM.
        "$legacy=Get-ItemProperty -LiteralPath ($root+'\\RemoteCommander') "+
          "-ErrorAction SilentlyContinue",
        "$machine=Get-ItemProperty -LiteralPath "+
          "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"+WIN_KEY+"' "+
          "-ErrorAction SilentlyContinue",
        "$legacyMachine=Get-ItemProperty -LiteralPath "+
          "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RemoteCommander' "+
          "-ErrorAction SilentlyContinue",
        "$legacyWow=Get-ItemProperty -LiteralPath "+
          "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RemoteCommander' "+
          "-ErrorAction SilentlyContinue",
        "if($legacy -or $machine -or $legacyMachine -or $legacyWow)"+
          "{[Console]::Out.Write('LEGACY_MIGRATION_REQUIRED');exit 0}",
        "$bin=Join-Path "+shellQuote(windowsOwnerInstallDir())+" 'Remote Commander.exe'",
        "$ownerPairs=Join-Path "+shellQuote(path.join(os.userInfo().homedir,'AppData','Roaming'))+" 'ChatGPTRemoteCommander\\private-pair'",
        "if($hits.Count -eq 0){",
        " if((Test-Path -LiteralPath $bin) -or (Test-Path -LiteralPath $ownerPairs))"+
          "{throw 'COMMANDER_FRESH_OWNER_STATE_PRESENT'}",
        " [Console]::Out.Write('ABSENT');exit 0",
        "}",
        "$v=Get-ItemProperty -LiteralPath $hits[0].PSPath",
        "$file=Get-Item -LiteralPath $bin -ErrorAction Stop",
        "if($v.DisplayVersion -cne $file.VersionInfo.FileVersion -or "+
          "$v.DisplayName -cnotlike 'Remote Commander *')"+
          "{throw 'COMMANDER_NSIS_VERSION_DRIFT'}",
        "[Console]::Out.Write($v.DisplayVersion)"
      ].join('\n');
      version=ps(script,run);
      // A verified legacy-family registry hit is NOT a clean fresh
      // install and MUST NOT be auto-uninstalled or silently replaced.
      if(version==='LEGACY_MIGRATION_REQUIRED')
        fail('UNIVERSAL_NATIVE_LEGACY_MIGRATION_REQUIRED');
      if(version!=='ABSENT')
        check(VERSION.test(version),'UNIVERSAL_NATIVE_WINDOWS_INSTALLED_VERSION_INVALID');
      else version=null;
    }
    return {...metadata,version,registeredInstallCount:version===null?0:1,
      integrityVerified:integrity,runtime:{
        fingerprint:getRuntime({requireInactiveForFresh:version===null}),
        liveCoreCutover:false,
        ownerGrantIssued:false,existingTunnelModified:false
      }};
  }
  // A single owner-Canary transition belongs to the same approved package
  // transaction. Hold its recovery witness across a failed install and the
  // transaction engine's exact previous-package restore; never replay effects.
  let activeOwnerCanaryTransition=null;
  async function effect(artifact,plan){
    check(artifact?.version===plan?.candidate?.version
      ||artifact?.version===plan?.previous?.version,
      'UNIVERSAL_NATIVE_UNEXPECTED_EFFECT_TARGET');
    const p=regularArtifact(artifact,platform,architecture);
    if(!win){
      // Linux pkexec is OS-native consent. The fixed, isolated root code
      // validates the STAGED bytes after consent and invokes dpkg only with a
      // root-owned, mode-0600 path. No second read of the owner-writable .deb.
      run('pkexec',['/usr/bin/python3','-I','-c',
        LINUX_PRIVILEGED_DPKG_STAGE,p,artifact.sha256],{timeoutMs:180000});
      return;
    }
    // Real owner Windows only. Injected OS runners remain pure test fixtures.
    // Fresh install cannot silently enroll or start another owner service.
    const eligible=process.platform==='win32'&&run===defaultRun
      &&plan?.installationKind==='upgrade';
    let canary=null;
    if(eligible){
      if(activeOwnerCanaryTransition){
        canary=activeOwnerCanaryTransition;
        try{await canary.prepareRollbackRecovery();}
        catch{fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');}
      }else{
        const {prepareWindowsCanaryPackageTransition}=
          await import('./native-canary-package-transition-windows.mjs');
        const installed=await snapshot();
        canary=await prepareWindowsCanaryPackageTransition({
          installedVersion:installed.version,
          runPowerShell:(script,timeoutMs)=>ps(script,run,{timeoutMs})
        });
        if(canary){
          activeOwnerCanaryTransition=canary;
          try{await canary.suspend();}
          catch(error){
            // No NSIS launch yet. A failed owner Task recovery must retain
            // the transaction lock, even if the package version is unchanged.
            await recoverWindowsCanaryOrDeny(canary);
            activeOwnerCanaryTransition=null;
            throw error;
          }
        }
      }
    }
    try{
      const script=[
        "$ErrorActionPreference='Stop'",
        "$identity=[Security.Principal.WindowsIdentity]::GetCurrent()",
        // GitHub Windows runners can have an already-elevated owner token.
        // Per-user NSIS has NO elevation request and postcheck mandates HKCU.
        // Reject SYSTEM/anonymous service contexts, not valid admin owners.
        "if($identity.IsSystem -or $identity.IsAnonymous)"+
          "{throw 'WINDOWS_NSIS_OWNER_CONTEXT_REQUIRED'}",
        "$p=Start-Process -FilePath "+shellQuote(p)+
          " -ArgumentList '/S' -PassThru -Wait -ErrorAction Stop",
        "if($p.ExitCode -ne 0){throw 'WINDOWS_NSIS_EXIT_NONZERO'}",
        "[Console]::Out.Write('NATIVE_NSIS_EXIT_ZERO')"
      ].join('\n');
      check(ps(script,run,{timeoutMs:180000})==='NATIVE_NSIS_EXIT_ZERO',
        'UNIVERSAL_NATIVE_NSIS_EFFECT_FAILED');
      if(canary){
        // Source pinning is NOT G01 client ingress, J01 or a chat route switch.
        // A real owner-pinned witness is required before reporting package PASS.
        const receipt=await canary.complete({
          version:artifact.version,
          expectedHead:artifact.version===plan.candidate.version
            ?plan.expectedCommit:null
        });
        check(receipt?.nativeCanaryRebound===true
          &&receipt.mainChatCutover===false
          &&receipt.workerGrantIssued===false,
        'RC012_CANARY_TRANSITION_POST_INSTALL_UNVERIFIED');
        activeOwnerCanaryTransition=null;
      }
    }catch(error){
      if(canary){
        // An unreadable package state is unresolved; never translate it to
        // NO_CHANGE_VERIFIED without the independent Canary recovery witness.
        let now;
        try{now=await snapshot();}
        catch{fail('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED');}
        if(now.version===canary.originalVersion){
          await recoverWindowsCanaryOrDeny(canary);
          activeOwnerCanaryTransition=null;
        }
        // New/unknown package state retains the exact original transition
        // for the shared transaction's one verified rollback attempt.
      }
      throw error;
    }
  }
  async function uninstall(_artifact,plan){
    check(plan?.installationKind==='fresh',
      'UNIVERSAL_NATIVE_FRESH_UNINSTALL_NOT_APPROVED');
    if(!win){
      run('pkexec',['/usr/bin/dpkg','--remove',PKG],{timeoutMs:180000});
    }else{
      const uninstaller=trustedWindowsUninstaller();
      const script=[
        "$ErrorActionPreference='Stop'",
        "$me=[Security.Principal.WindowsIdentity]::GetCurrent()",
        "if($me.IsSystem -or $me.IsAnonymous)"+
          "{throw 'WINDOWS_NSIS_OWNER_CONTEXT_REQUIRED'}",
        "$p=Start-Process -FilePath "+shellQuote(uninstaller)+
          " -ArgumentList '/S' -PassThru -Wait -ErrorAction Stop",
        "if($p.ExitCode -ne 0){throw 'WINDOWS_NSIS_UNINSTALL_NONZERO'}",
        "[Console]::Out.Write('NATIVE_NSIS_UNINSTALL_EXIT_ZERO')"
      ].join('\n');
      check(ps(script,run,{timeoutMs:180000})==='NATIVE_NSIS_UNINSTALL_EXIT_ZERO',
        'UNIVERSAL_NATIVE_NSIS_UNINSTALL_FAILED');
    }
  }
  return Object.freeze({
    platform,architecture,inspect,snapshot,
    install:effect,restore:effect,uninstall,verify:async()=>snapshot()
  });
}
