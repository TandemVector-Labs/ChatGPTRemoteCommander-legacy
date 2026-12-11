import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { WorkflowStore } from '../src/workflow-store.mjs';
import {makeOwnerPrivateTestTemp} from './helpers/owner-private-temp.mjs';

const root=path.resolve(import.meta.dirname,'..');
const read=rel=>fs.readFileSync(path.join(root,rel),'utf8');

test('desktop access and operations UI is wired to real guarded backends',()=>{
  const profiles=read('desktop/profile-manager-windows.ps1');
  for(const marker of [
    'Profiles, permissions and runtime authority',
    'auto-update-windows.ps1',
    "'-TargetProfile','default'",
    'reconfigure-profile-instance.ps1',
    '-EnableCapability',
    '-DisableCapability',
    'operations-monitor-windows.ps1',
    'admin-runtime-windows.ps1',
    'stale version labels are not treated as profiles'
  ]) assert.ok(profiles.includes(marker),marker);
  for(const cap of [
    'filesystem.full','shell.execute','process.control','filesystem.permanent_delete',
    'browser.background','browser.navigate','browser.input','browser.screenshot',
    'workflow.scheduler','workflow.project_engine','lifecycle.auto_update','lifecycle.zero_downtime_update'
  ]) assert.ok(profiles.includes(cap),cap);

  // Regression: preserve improved profile-manager visual contrast, focus
  // selection and safe argument-vector child process handling across promotion.
  for(const marker of [
    '$grid.EnableHeadersVisualStyles=$false',
    '$script:selected.Profile',
    'ProcessStartInfo',
    '$psi.ArgumentList.Add',
    'ReadToEndAsync()',
    '[Environment]::ExpandEnvironmentVariables',
    '[IO.Path]::IsPathFullyQualified'
  ]) assert.ok(profiles.includes(marker),'profile manager regression '+marker);
  assert.equal(profiles.includes('Start-Process -FilePath $pwsh -ArgumentList $all -WindowStyle Hidden -Wait'),false,
    'error-obscuring legacy profile launcher must not be restored');
  const monitor=read('desktop/operations-monitor-windows.ps1');
  assert.ok(monitor.includes('tools\\workflow-cli.mjs'));
  assert.ok(monitor.includes('persisted workflow records'));
  assert.ok(monitor.includes("'RUNNING' is persisted lifecycle, not proof of a live process"));

  const admin=read('desktop/admin-runtime-windows.ps1');
  for(const marker of [
    'ChatGPTRemoteCommander-ElevatedRuntime',
    'New-ScheduledTaskPrincipal',
    '-LogonType Interactive',
    '-RunLevel Highest',
    'elevated-runtime-entry-windows.ps1',
    'ADMIN_RUNTIME_ELEVATED_PROBE_FAILED',
    'Remove-ItemProperty -Path $RunKey -Name $RunName',
    'Start-NonElevatedFallback'
  ]) assert.ok(admin.includes(marker),marker);
  for(const forbidden of ['-LogonType Password','-LogonType S4U','DefaultPassword','ConvertFrom-SecureString']) {
    assert.equal(admin.includes(forbidden),false,forbidden);
  }
  assert.ok(admin.indexOf('ADMIN_RUNTIME_ELEVATED_PROBE_FAILED') < admin.indexOf('Remove-ItemProperty -Path $RunKey -Name $RunName'),
    'legacy autostart may be disabled only after elevated readback probe');

  const entry=read('elevated-runtime-entry-windows.ps1');
  assert.ok(entry.includes('WindowsBuiltInRole]::Administrator'));
  assert.ok(entry.includes('ADMIN_RUNTIME_NOT_ELEVATED'));
  assert.ok(entry.includes("autostart-windows.ps1"));

  const build=read('desktop/build-windows.ps1');
  for(const marker of ['Convert-DesktopNumericVersion',
    'DESKTOP_BUILD_SOURCE_VERSION_INVALID','DESKTOP_BUILD_FILE_VERSION_RANGE_INVALID',
    'DESKTOP_BUILD_OUTPUT_EXISTS_NO_DESTRUCTIVE_CLEANUP',
    '-p:FileVersion=$FileVersion','-p:AssemblyVersion=$FileVersion'])
      assert.ok(build.includes(marker),'Windows numeric version safety '+marker);
  assert.equal(build.includes('Remove-Item -LiteralPath $OutputDir -Recurse -Force'),false);
  assert.equal(build.includes('-p:FileVersion="$Version.0"'),false);
  for(const file of [
    'profile-manager-windows.ps1','profile-enrollment-windows.ps1','profile-display-names.ps1',
    'operations-monitor-windows.ps1','admin-runtime-windows.ps1'
  ]) assert.ok(build.includes(file),file);

  const install=read('desktop/install-windows.ps1');
  assert.ok(install.includes("[ValidateSet('Core','ControlMonitoring')][string]$Mode"));
  assert.ok(install.includes("$DashboardShortcut=Join-Path $StartMenu 'Remote Commander.lnk'"));
  assert.ok(install.includes('shortcuts=1'),'desktop installer must expose one public Commander shortcut');
  assert.equal(install.includes("New-RcShortcut 'Remote Commander Profiles & Access'"),false);
  assert.equal(install.includes("New-RcShortcut 'Remote Commander Operations Monitor'"),false);
  assert.equal(install.includes("New-RcShortcut 'Remote Commander Admin Runtime'"),false);
  for(const legacy of [
    'Remote Commander Profiles & Access.lnk',
    'Remote Commander Operations Monitor.lnk',
    'Remote Commander Admin Runtime.lnk'
  ]) assert.ok(install.includes(legacy),'legacy shortcut cleanup '+legacy);
  assert.ok(install.includes('product-install.json'));
  assert.ok(install.includes("controlMonitoring=($Mode -eq 'ControlMonitoring')"));

  const dashboard=read('desktop/RemoteCommanderDashboard/Program.cs');
  for(const marker of [
    'Add Profiles','Profiles & Access','Operations Monitor','Admin Runtime',
    'ToolInstalled','LaunchPendingProfileOnboarding',
    'DashboardRoutingFiles.HasPendingOnboardingRequest(stateRoot)'
  ]) assert.ok(dashboard.includes(marker),marker);
  assert.equal(dashboard.includes('File.ReadLines(queue)'),false,
    'Dashboard must not read an unbounded environment-derived onboarding path');
  const queueGuard=read('desktop/RemoteCommanderDashboard/DashboardRoutingFiles.cs');
  for(const marker of [
    'requested-profiles.txt','maxRequestBytes = 32 * 1024',
    'FileAttributes.ReparsePoint','stream.Length != info.Length',
    'OrdinaryDirectory(directory)'
  ]) assert.ok(queueGuard.includes(marker),'bounded onboarding queue guard '+marker);
});

test('Windows Control Center optional add-ons are checksum-embedded and noninstalling',()=>{
  const project=read('desktop/RemoteCommanderDashboard/RemoteCommanderDashboard.csproj');
  const form=read('desktop/RemoteCommanderDashboard/OptionalAddonsForm.cs');
  const program=read('desktop/RemoteCommanderDashboard/Program.cs');
  const catalog=JSON.parse(read('installer/products.json')).controlCenterAddons;
  assert.ok(project.includes('EmbeddedResource Include="../../installer/products.json" LogicalName="RemoteCommander.OptionalProducts"'));
  assert.ok(program.includes('Button("Optional Add-ons"'));
  for(const marker of [
    'GetManifestResourceStream(ResourceName)',
    'defaultAutoInstall',
    'DISCOVERY_ONLY_UNTIL_SIGNED_ARTIFACT_AND_OWNER_GRANT',
    'GetProperty("downloadDefault")',
    'GetProperty("admission")',
    '"planned"',
    'Planned — disabled',
    'Uri.TryCreate',
    'return Array.Empty<OptionalAddonView>();'
  ]) assert.ok(form.includes(marker),'noninstalling add-on guard '+marker);
  for(const forbidden of ['Process.Start','ProcessStartInfo','HttpClient','WebRequest','Registry.SetValue','File.WriteAllBytes'])
    assert.ok(!form.includes(forbidden),'Control Center add-on dialog cannot install: '+forbidden);
  assert.equal(catalog.defaultAutoInstall,false);
  assert.equal(catalog.items.length,8);
  assert.ok(catalog.items.every(item=>item.admission==='planned'&&item.downloadDefault===false));
});

test('Windows updater can target one named profile without changing default all-profile semantics',()=>{
  const s=read('auto-update-windows.ps1');
  assert.ok(s.includes('[string[]]$TargetProfile = @()'));
  assert.ok(s.includes('$TargetProfile=@($TargetProfile|Select-Object -Unique)'));
  const targets=s.slice(s.indexOf('function Get-Targets'),s.indexOf('function Start-Router'));
  assert.ok(targets.includes("if($TargetProfile.Count -gt 0)"));
  assert.ok(targets.includes('$TargetProfile -contains $_.Profile'));
  assert.ok(targets.includes('TARGET_PROFILE_NOT_FOUND'));
});

test('workflow CLI opens a real store from full Commander config and expands environment roots',async()=>{
  // Local QA roots are admitted under the native Windows home, never
  // through a short-name TMP alias or an existing inherited-ACL child.
  const dir=await makeOwnerPrivateTestTemp('rc-workflow-cli-');
  try{
  const workflows=path.join(dir,'workflows');
  const projectRoot=path.join(dir,'project');
  fs.mkdirSync(projectRoot,{recursive:true});
  const store=new WorkflowStore({
    directory:workflows,
    rootLeaseDirectory:path.join(dir,'leases'),
    allowedRoots:[projectRoot],
    device:'contract-test',
    configSha256:'a'.repeat(64),
    authority:{profileId:'default',tier:'FULL_POWER',capabilities:[]},
    executionProfile:{},
    schedulerPolicy:{enabled:true}
  });
  store.close();

  const config=path.join(dir,'config.json');
  fs.writeFileSync(config,JSON.stringify({
    allowedRoots:['%RC_CLI_TEST_ROOT%'],
    powerMode:{enabled:false},
    capabilityProfile:{id:'default',tier:'STANDARD',explicitlyAuthorized:true},
    durableWorkflows:{
      enabled:true,directory:workflows,rootLeaseDirectory:path.join(dir,'leases'),
      scheduler:{enabled:true,oneWriterPerRoot:true}
    }
  },null,2),{mode:0o600});
  const run=spawnSync(process.execPath,[path.join(root,'tools','workflow-cli.mjs'),config,'status'],{
    encoding:'utf8',env:{...process.env,RC_CLI_TEST_ROOT:projectRoot}
  });
    assert.equal(run.status,0,run.stderr||run.stdout);
    const result=JSON.parse(run.stdout);
    assert.equal(result.scheduler,true);
    assert.equal(result.oneWriterPerRoot,true);
    // A legacy RC_* variable may name a child of the bound config directory,
    // but neither an external RC_* value nor a non-allowlisted variable is accepted.
    const unsupported=path.join(dir,'unsupported-config.json');
    const unsupportedConfig=JSON.parse(fs.readFileSync(config,'utf8'));
    unsupportedConfig.allowedRoots=['%RC_CLI_TEST_ROOT%'];
    fs.writeFileSync(unsupported,JSON.stringify(unsupportedConfig),{mode:0o600});
    const rejectRoot=(env)=>{
      const rejected=spawnSync(process.execPath,[path.join(root,'tools','workflow-cli.mjs'),unsupported,'status'],{
        encoding:'utf8',env
      });
      assert.notEqual(rejected.status,0);
      assert.match(rejected.stderr,/WORKFLOW_CONFIG_PATH_ENV_UNSUPPORTED/);
    };
    rejectRoot({...process.env,RC_CLI_TEST_ROOT:path.dirname(dir)});
    unsupportedConfig.allowedRoots=['%UNAPPROVED_CLI_TEST_ROOT%'];
    fs.writeFileSync(unsupported,JSON.stringify(unsupportedConfig),{mode:0o600});
    rejectRoot({...process.env,UNAPPROVED_CLI_TEST_ROOT:projectRoot});
    // A caller-supplied config alias must not redirect workflow authority.
    const alias=path.join(dir,'config-alias.json');
    try{
      fs.symlinkSync(config,alias,'file');
      const denied=spawnSync(process.execPath,[path.join(root,'tools','workflow-cli.mjs'),alias,'status'],{
        encoding:'utf8',env:{...process.env,RC_CLI_TEST_ROOT:projectRoot}
      });
      assert.notEqual(denied.status,0);
      assert.match(denied.stderr,/HOST_CONFIG_PATH_UNTRUSTED/);
    }catch(error){
      if(process.platform!=='win32'||error.code!=='EPERM')throw error;
    }

  }finally{
    fs.rmSync(dir,{recursive:true,force:true,maxRetries:4,retryDelay:50});
  }
});

test('new Windows desktop/admin scripts parse without execution',t=>{
  if(process.platform!=='win32'){t.skip('Windows-only parser gate');return;}
  for(const script of [
    'desktop/profile-manager-windows.ps1','desktop/profile-enrollment-windows.ps1','desktop/profile-display-names.ps1',
    'desktop/operations-monitor-windows.ps1','desktop/admin-runtime-windows.ps1',
    'desktop/build-windows.ps1','desktop/install-windows.ps1','installer/build-setup.ps1',
    'server-install-windows.ps1','install.ps1','enable-autostart.ps1',
    'elevated-runtime-entry-windows.ps1','auto-update-windows.ps1','reconfigure-profile-instance.ps1'
  ]){
    const command='$t=$null;$e=$null;[Management.Automation.Language.Parser]::ParseFile((Resolve-Path "'+script+'"),[ref]$t,[ref]$e)|Out-Null;if($e.Count){$e|% Message;exit 2}';
    const r=spawnSync('pwsh.exe',['-NoLogo','-NoProfile','-NonInteractive','-Command',command],{cwd:root,encoding:'utf8',windowsHide:true});
    assert.equal(r.status,0,script+'\n'+(r.stdout||'')+(r.stderr||''));
  }
});

test('Dashboard launch routes use fixed native executable paths and literal argument vectors',()=>{
  const program=read('desktop/RemoteCommanderDashboard/Program.cs');
  const launch=program.slice(program.indexOf('private static bool ToolInstalled'),program.indexOf('private void CopyDiagnostics'));
  assert.ok(launch.length>0);
  assert.doesNotMatch(launch,/UseShellExecute\s*=\s*true|Arguments\s*=|ExecutionPolicy\s+Bypass|pwsh\s*=\s*"pwsh\.exe"/);
  assert.match(launch,/Environment\.SpecialFolder\.ProgramFiles/);
  assert.match(launch,/Environment\.SpecialFolder\.Windows/);
  assert.match(launch,/ArgumentList\.Add\(tool\)/);
  assert.match(launch,/ArgumentList\.Add\(directory\)/);
  assert.match(launch,/Path\.IsPathFullyQualified/);
  assert.match(launch,/fileName switch/);
  assert.match(launch,/private void OpenStateDirectory\(bool logs\)/);
  assert.match(program,/OpenStateDirectory\(logs: true\)/);
  assert.match(program,/OpenStateDirectory\(logs: false\)/);
});
