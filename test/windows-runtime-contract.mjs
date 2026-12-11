import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const read = (p) => fs.readFileSync(p, 'utf8');
const hasAll = (text, items, label) => {
  for (const item of items) if (!text.includes(item)) throw new Error(label + ' missing: ' + item);
};

const install = read('install.ps1');
hasAll(install, [
  "Tracked local changes exist in InstallDir",
  "ExpectedCommit",
  "Invoke-ExistingSafeUpdate",
  "auto-update-windows.ps1",
  "capability-migrate.mjs",
  "update-backups",
  "Get-ExpectedConfigHash",
  "mcp-runtime.json",
  "tunnel-client.json",
  "ChatGPTRemoteCommander\\app",
  "SAFE_UPDATE_PASS"
], 'install.ps1');

const updater = read('auto-update-windows.ps1');
hasAll(updater, [
  "Local\\ChatGPTRemoteCommanderAutoUpdater",
  "workflow-shadow",
  "CANDIDATE_DOCTOR_FAIL",
  "Verify-Canonical",
  "Verify-Tunnels",
  "$cutoverCommitted=$true",
  "PROMOTED_MAINTENANCE_REQUIRED",
  "finalize-workflow-schema.mjs"
], 'auto-update-windows.ps1');

// The staged candidate's MCP system_status can be delayed by Windows cold-load
// I/O. Allow bounded warm-up, but require both full staged Doctor checks.
const candidateDoctorLines = updater.split('\n').filter(line=>line.includes("'tools\\doctor.mjs'"));
if(candidateDoctorLines.length!==2 ||
   candidateDoctorLines.some(line=>!line.includes('--timeout-ms 15000 --json')))
  throw new Error('Windows candidate doctor must use explicit bounded 15-second readiness probes');

const enable = read('enable-autostart.ps1');
if (!enable.includes("^tunnel_[0-9a-f]{32}$")) throw new Error('Windows enrollment must enforce official tunnel ID format');
hasAll(enable, [
  "without ..",
  "Pinned tunnel-client state is missing",
  "TunnelId does not match the existing profile",
  "HealthPort does not match the existing profile",
  "saved only after tunnel validation passes",
  "Move-Item -LiteralPath $tmpCred -Destination $CredFile -Force",
  "--profile-dir $ProfileDir",
  "Test-AnyProfileProcess"
], 'enable-autostart.ps1');

const supervisor = read('autostart-windows.ps1');
hasAll(supervisor, [
  "tunnel-client.json",
  "PROFILE_SKIPPED_INVALID",
  "ExecutablePath",
  "TUNNEL_READY",
  "Test-TunnelReady",
  "supervisor-routing.ps1",
  "Ensure-RoutedProfile",
  "Start-AutoUpdateIfDue",
  "tunnel-log-runner.mjs",
  "tunnel-{0}.log.rotation.json",
  "Start-RcTunnelWithRotatingLog",
  "Stop-Process -Id ([int]$ownedTunnel.ProcessId)",
  "logRotation=8MiB/3"
], 'autostart-windows.ps1');

const bootEnable = read('enable-boot-recovery.ps1');
hasAll(bootEnable, [
  "BOOT_RECOVERY_ELEVATION_REQUIRED",
  "DataProtectionScope]::LocalMachine",
  "S-1-5-18",
  "S-1-5-32-544",
  "New-ScheduledTaskTrigger -AtStartup",
  "New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount",
  "CredentialSelfTest",
  "boot-recovery-system-probe.json",
  "Register-ScheduledTask -TaskName $HandoffTaskName",
  "New-ScheduledTaskTrigger -AtLogOn",
  "autoAdminLogonRequired=$false",
  "plaintextCredentialPersisted=$false",
  "ChatGPTRemoteCommander\\app",
  "$stableSupervisor",
  "$stableHandoff"
], 'enable-boot-recovery.ps1');
for (const forbidden of ['AutoAdminLogon =', 'DefaultPassword', '-LogonType Password']) {
  if (bootEnable.includes(forbidden)) throw new Error('boot recovery unsafe marker: ' + forbidden);
}

const handoff = read('handoff-user-session-windows.ps1');
hasAll(handoff, [
  "Get-CommanderBusy",
  "active=$active",
  "leases=$leases",
  "HANDOFF_DEFERRED_BUSY",
  "Test-SystemOwner",
  "autostart-windows\\.ps1",
  "-BootCore",
  "system-tunnel",
  "ChatGPTRemoteCommander\\app",
  "system-mcp",
  "USER_SESSION_HANDOFF_PASS",
  "HANDOFF_BUSY_STATE_UNVERIFIED",
  "HANDOFF_RESOURCE_STATE_UNVERIFIED",
  "HANDOFF_GUI_STATE_UNVERIFIED",
  "HANDOFF_BROWSER_STATE_UNVERIFIED",
  "$ownerCommanderPrefix",
  "$headlessPreload",
  "$headlessSupervisorPids",
  "ParentProcessId -notin $headlessSupervisorPids",
  "return [pscustomobject]@{active=1;queued=1;leases=1}",
  "[string]$OwnerUserProfile = $env:USERPROFILE"
], 'handoff-user-session-windows.ps1');
if (handoff.includes("$commanderPattern='ChatGPTRemoteCommander'")) {
  throw new Error('V1-08 handoff must not kill arbitrary Commander-branded Node processes');
}

const bootDisable = read('disable-boot-recovery.ps1');
hasAll(bootDisable, [
  "BOOT_RECOVERY_ELEVATION_REQUIRED",
  "Unregister-ScheduledTask",
  "*.machine.dpapi",
  "currentUserCredentialsPreserved=$true",
  "autoAdminLogonChanged=$false"
], 'disable-boot-recovery.ps1');

hasAll(supervisor, [
  "OwnerUserProfile",
  "CredentialScope",
  "CurrentUser','LocalMachine",
  "CredentialSelfTest",
  "SelfTestOutput",
  "BootCore",
  "windows-supervisor-runtime.ps1",
  "Initialize-WindowsSupervisorRuntime",
  "Read-RcCredentialPlainText",
  "Test-RcCredential"
], 'autostart-windows.ps1 boot recovery');
if (supervisor.includes('Get-ProfileMcpPort') || supervisor.includes('Get-ProfileHealthPort')) {
  throw new Error('autostart-windows.ps1 contains stale pre-refactor profile helper call');
}
if (!bootEnable.includes("New-Item -ItemType Directory -Force -Path $VarDir")) {
  throw new Error('enable-boot-recovery.ps1 must create its runtime var directory before probe output');
}

const runtime = read('windows-supervisor-runtime.ps1');
hasAll(runtime, [
  "OwnerUserProfile",
  "AppData\\Local",
  "AppData\\Roaming",
  "$env:USERPROFILE = $OwnerUserProfile",
  "$env:LOCALAPPDATA = $local",
  "$env:APPDATA = $roaming",
  "DataProtectionScope]::LocalMachine",
  "Test-RcCredential",
  "Start-RcTunnelWithRotatingLog",
  "'--max-bytes','8388608'",
  "'--max-files','3'",
  "'--log.file','stdout'",
  "CONTROL_PLANE_API_KEY",
  "'--profile-dir',$ProfileDir"
], 'windows-supervisor-runtime.ps1');
if (!runtime.includes("'--profile',$Profile") || runtime.includes('--profile-file'))
  throw new Error('Windows Tunnel logger must derive the exact owner profile from a validated profile id');
for (const name of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','LD_PRELOAD','LD_LIBRARY_PATH','DYLD_INSERT_LIBRARIES']) {
  if (!runtime.includes("'"+name+"'")) throw new Error('Windows Tunnel logger must clear runtime injection variable '+name);
}
if (!runtime.includes('$psi.Environment.Remove($name)'))
  throw new Error('Windows Tunnel logger must clear Node/loader injection before Node starts');
if (!runtime.includes("$windowsRoot='C:\\Windows'")
    || !runtime.includes("$psi.Environment['SystemRoot']=$windowsRoot")
    || !runtime.includes("$psi.Environment['WINDIR']=$windowsRoot"))
  throw new Error('Windows Tunnel logger must pin its own SystemRoot/WINDIR before Node starts');

const routing = read('supervisor-routing.ps1');
hasAll(routing, [
  "Get-RouteState",
  "Start-RoutedBackend",
  "Start-RouterForRoute",
  "ROUTER_READY",
  "AUTO_UPDATE_CHECK_STARTED"
], 'supervisor-routing.ps1');

const disable = read('disable-autostart.ps1');
hasAll(disable, [
  "Get-PinnedTunnelExe",
  "Get-ManagedProfiles",
  "mcp-runtime.json",
  "ExecutablePath"
], 'disable-autostart.ps1');

const account = read('connect-chatgpt-account.ps1');
hasAll(account, [
  "Persistent multi-account enrollment is active",
  "enable-autostart.ps1",
  "CONNECT_ACCOUNT_PASS",
  "HealthPort"
], 'connect-chatgpt-account.ps1');

const profileManager=read('desktop/profile-manager-windows.ps1');
hasAll(profileManager, [
  'Read-TunnelBackendPort',
  'Shared (inherited)',
  'Shared (unverified)',
  'Headless worker (read-only)',
  'Assert-EditableSelection',
  'Selected profile is no longer uniquely present.',
  'Profile route or permission boundary changed. Refresh first.',
  'Profile policy changed after selection. Refresh first.',
  '[void](Assert-EditableSelection $script:selected @(Get-Profiles) $script:selectedFingerprint)'
], 'Windows profile manager fail-closed multi-user contract');
if (!profileManager.includes("throw 'Shared account, headless worker, or unknown profile is read-only.'")) {
  throw new Error('Windows profile manager cannot mutate inherited account tunnels or headless workers');
}

if (process.platform === 'win32') {
  for (const script of ['autostart-windows.ps1','windows-supervisor-runtime.ps1','enable-boot-recovery.ps1','handoff-user-session-windows.ps1','disable-boot-recovery.ps1','desktop/profile-manager-windows.ps1','desktop/build-windows.ps1']) {
    const parse = spawnSync('pwsh.exe', ['-NoLogo','-NoProfile','-Command',
      '$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("'+script+'",[ref]$t,[ref]$e);if($e.Count){$e|ForEach-Object{$_.Message};exit 1}'],
      { encoding:'utf8', windowsHide:true });
    if (parse.status !== 0) throw new Error(script+' parse failed: '+(parse.stderr||parse.stdout));
  }

  const policy = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-File','test/supervisor-recovery-policy-windows.ps1'],{encoding:'utf8',windowsHide:true});
  if(policy.status!==0) throw new Error('supervisor recovery policy failed: '+(policy.stderr||policy.stdout));
  if(!policy.stdout.includes('SUPERVISOR_RECOVERY_POLICY_PASS')) throw new Error('supervisor recovery policy marker missing');
  const desktopNative = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-File','test/desktop-build-version-windows.ps1','-SourcePath','desktop/build-windows.ps1'],{encoding:'utf8',timeout:15000,windowsHide:true});
  if(desktopNative.status!==0 || !desktopNative.stdout.includes('DESKTOP_BUILD_VERSION_PASS'))
    throw new Error('desktop build version fixture failed: '+(desktopNative.stderr||desktopNative.stdout));
  const handoffNative = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-File','test/handoff-headless-protection-windows.ps1','-SourcePath','handoff-user-session-windows.ps1'],{encoding:'utf8',timeout:15000,windowsHide:true});
  if(handoffNative.status!==0 || !handoffNative.stdout.includes('HANDOFF_HEADLESS_PROTECTION_PASS'))
    throw new Error('handoff native protection fixture failed: '+(handoffNative.stderr||handoffNative.stdout));
  const crossSession = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-File','test/supervisor-cross-session-guard.test.ps1'],{encoding:'utf8',timeout:10000,windowsHide:true});
  if(crossSession.status!==0) throw new Error('cross-session supervisor guard failed: '+(crossSession.stderr||crossSession.stdout));
  if(!crossSession.stdout.includes('REGRESSION_PASS cases=7')) throw new Error('cross-session supervisor guard marker missing');
  const stale = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-File','test/stale-drain-policy-windows.ps1'],{encoding:'utf8',windowsHide:true});
  if(stale.status!==0) throw new Error('stale drain policy failed: '+(stale.stderr||stale.stdout));
  if(!stale.stdout.includes('STALE_DRAIN_POLICY_PASS')) throw new Error('stale drain policy marker missing');
  const stdio = spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-File','test/backend-stdio-windows.ps1'],{encoding:'utf8',timeout:15000,windowsHide:true});
  if(stdio.status!==0) throw new Error('backend stdio detach failed: '+(stdio.stderr||stdio.stdout));
  if(!stdio.stdout.includes('BACKEND_STDIO_DETACH_PASS')) throw new Error('backend stdio detach marker missing');
}

const headlessFiles = [
  'test/gui-native-run.mjs',
  'test/profile-reconfigure-windows-parser.test.mjs',
  'test/installer-check.mjs',
  'src/platform.mjs',
  'src/power-tools-v0.3.mjs',
  'src/tools-v0.3.mjs',
  'src/conversation-continuation.mjs',
  'tools/router-source-bootstrap.mjs'
];
for (const file of headlessFiles) {
  const text = read(file);
  for (const match of text.matchAll(/spawnSync\(\s*['"]pwsh\.exe['"][\s\S]{0,900}?\)/g)) {
    if (!match[0].includes('windowsHide')) throw new Error(file+' launches pwsh.exe without windowsHide:true');
  }
  for (const match of text.matchAll(/spawn\(\s*['"]pwsh\.exe['"][\s\S]{0,900}?\)/g)) {
    if (!match[0].includes('windowsHide')) throw new Error(file+' launches pwsh.exe without windowsHide:true');
  }
}
console.log('HEADLESS_PROCESS_LAUNCH_POLICY_PASS');
const pollObserver = spawnSync(process.execPath,['--test','test/tunnel-control-plane-observer.test.mjs'],{
  cwd:process.cwd(),encoding:'utf8',timeout:25000,windowsHide:true
});
if(pollObserver.status!==0)throw new Error('Windows tunnel control-plane observer regression failed: '+
  (pollObserver.stderr||pollObserver.stdout));
console.log('WINDOWS_RUNTIME_CONTRACT_PASS');
