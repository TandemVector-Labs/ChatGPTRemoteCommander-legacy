import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';
import {readPinnedFileSync} from '../src/pinned-file-read-sync.mjs';

const helper=path.resolve(import.meta.dirname,'../tools/owner-policy-private-root.mjs');
const TRUSTED_WINDOWS_POWERSHELL='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';

test('updater retains native owner-root preflight and calls private policy output helper',()=>{
  const text=fs.readFileSync(path.resolve(import.meta.dirname,'../auto-update-windows.ps1'),'utf8');
  assert.match(text,/Assert-OwnerPolicyParentNoForeignWrite \$StateRoot/);
  assert.match(text,/owner-policy-private-root\.mjs/);
  assert.match(text,/PRIMARY_POLICY_PRIVATE_ROOT_READY/);
  assert.match(text,/Join-Path \$StateRoot 'owner-policy-private'/);
  assert.match(text,/PRIMARY_POLICY_PARENT_UNTRUSTED/);
});

test('Windows owner-private policy root is created with native ACL and never repairs an untrusted leaf',
  {skip:process.platform!=='win32'},async t=>{
  const local=path.join(os.homedir(),'rc-owner-policy-private-qa-'+randomUUID());
  assert.equal(fs.existsSync(local),false);
  await ensureWindowsMonitorDirectories([local],{create:true});
  t.after(()=>fs.rmSync(local,{recursive:true,force:true}));
  const stateRoot=path.join(local,'ChatGPTRemoteCommander');
  await ensureWindowsMonitorDirectories([stateRoot],{create:true});
  const ownerPrivate=path.join(stateRoot,'owner-policy-private');
  // Injecting a fake LOCALAPPDATA may not direct the production helper to an
  // arbitrary filesystem location, even when the location looks owner-private.
  const poisoned=spawnSync(process.execPath,[helper],{
    env:{...process.env,LOCALAPPDATA:local},
    encoding:'utf8',timeout:45000,windowsHide:true
  });
  assert.notEqual(poisoned.status,0,'poisoned local root must be denied');
  assert.match(poisoned.stderr,/PRIMARY_POLICY_PRIVATE_ROOT_UNTRUSTED/);
  // Compare the trusted parent inventory after the attempted spoof rather
  // than check-then-create a named child (a filesystem TOCTOU pattern).
  assert.deepEqual(fs.readdirSync(stateRoot),[]);

  // The isolated native ACL primitive still supports exact trusted caller
  // paths and never repairs a substituted leaf object.
  const markerFd=fs.openSync(ownerPrivate,
    fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL,0o600);
  try{fs.writeSync(markerFd,'preserve-denied-object');}
  finally{fs.closeSync(markerFd);}
  await assert.rejects(ensureWindowsMonitorDirectories([ownerPrivate],{create:true}),
    /BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN/);
  assert.equal(readPinnedFileSync(ownerPrivate,128,undefined,
    'PRIMARY_POLICY_PRIVATE_ROOT_UNTRUSTED').toString('utf8'),'preserve-denied-object');
  // Retain the deliberately substituted *file* until fixture teardown.
  // Never perform a check-then-unlink on that pathname. A separate Windows
  // test proves positive protected-directory provisioning and inheritance.
});

test('Windows native policy parent guard executes as PowerShell, not a syntax-only check',
  {skip:process.platform!=='win32'},()=>{
  const text=fs.readFileSync(path.resolve(import.meta.dirname,'../auto-update-windows.ps1'),'utf8');
  const begin=text.indexOf('# An existing app StateRoot');
  const end=text.indexOf('function Get-RoutePath',begin);
  assert.ok(begin>=0&&end>begin,'native parent guard block must be discoverable');
  const block=text.slice(begin,end);
  const executable=TRUSTED_WINDOWS_POWERSHELL;
  const run=source=>{
    const command="$ErrorActionPreference='Stop'\n"+source+
      "\nif(-not (Get-Command Assert-OwnerPolicyParentNoForeignWrite -CommandType Function -ErrorAction SilentlyContinue)){throw 'POLICY_GUARD_MISSING'}\nWrite-Output 'OWNER_POLICY_POWERSHELL_GUARD_EXECUTED'";
    return spawnSync(executable,['-NoLogo','-NoProfile','-NonInteractive',
      '-EncodedCommand',Buffer.from(command,'utf16le').toString('base64')],{
      encoding:'utf8',timeout:15000,windowsHide:true
    });
  };
  const clean=run(block);
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  assert.match(clean.stdout,/OWNER_POLICY_POWERSHELL_GUARD_EXECUTED/);
  const incorrect=block.replace('# An existing app StateRoot','// An existing app StateRoot');
  assert.notEqual(incorrect,block);
  const faulty=run(incorrect);
  assert.notEqual(faulty.status,0,'JavaScript-style comments must break the Windows runtime test');
});

test('native protected policy child does not inherit foreign read access from app StateRoot',
  {skip:process.platform!=='win32'},async t=>{
  const local=path.join(os.homedir(),'rc-owner-policy-shared-read-qa-'+randomUUID());
  await ensureWindowsMonitorDirectories([local],{create:true});
  t.after(()=>fs.rmSync(local,{recursive:true,force:true}));
  const stateRoot=path.join(local,'ChatGPTRemoteCommander');
  await ensureWindowsMonitorDirectories([stateRoot],{create:true});
  const native=TRUSTED_WINDOWS_POWERSHELL;
  const ps=[
    "$ErrorActionPreference='Stop'",
    "$p=$env:RC_TEST_SHARED_PARENT",
    "$dir=[IO.DirectoryInfo]::new($p)",
    "$acl=$dir.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')",
    "$sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-11')",
    "$rights=[Security.AccessControl.FileSystemRights]::ReadAndExecute",
    "$inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'",
    "$allow=[Security.AccessControl.AccessControlType]::Allow",
    "$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,$inherit,",
    "  [Security.AccessControl.PropagationFlags]::None,$allow)",
    "$acl.AddAccessRule($rule)",
    "$dir.SetAccessControl($acl)"
  ].join('\n');
  const grant=spawnSync(native,['-NoLogo','-NoProfile','-NonInteractive',
    '-EncodedCommand',Buffer.from(ps,'utf16le').toString('base64')],{
    env:{...process.env,RC_TEST_SHARED_PARENT:stateRoot},
    encoding:'utf8',timeout:15000,windowsHide:true
  });
  assert.equal(grant.status,0,grant.stderr||grant.stdout);
  await assert.rejects(ensureWindowsMonitorDirectories([stateRoot],{create:false}),
    /BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN/);
  const ownerPrivate=path.join(stateRoot,'owner-policy-private');
  // Isolated fixture invokes the same native protected-DACL primitive.
  // The production helper must never accept this test-selected LOCALAPPDATA.
  await ensureWindowsMonitorDirectories([ownerPrivate],{create:true});
  await ensureWindowsMonitorDirectories([ownerPrivate],{create:false});
  assert.equal(fs.statSync(ownerPrivate).isDirectory(),true);
  const mergeTool=path.resolve(import.meta.dirname,'../tools/merge-primary-policy.mjs');
  const active=path.join(stateRoot,'active.json');
  const localPolicy=path.join(stateRoot,'local.json');
  fs.writeFileSync(active,'{"marker":"active"}',{mode:0o600});
  fs.writeFileSync(localPolicy,'{"marker":"local"}',{mode:0o600});
  const run=out=>spawnSync(process.execPath,[mergeTool,
    '--active',active,'--local',localPolicy,'--output',out],{
    encoding:'utf8',timeout:45000,windowsHide:true
  });
  const output=path.join(ownerPrivate,'owner-policy-effective-qa.json');
  const good=run(output);
  assert.equal(good.status,0,good.stderr||good.stdout);
  assert.equal(JSON.parse(fs.readFileSync(output,'utf8')).marker,'active');
  await ensureWindowsMonitorDirectories([ownerPrivate],{
    create:false,ownerFiles:[output]
  });
  const originalRootSink=path.join(stateRoot,'owner-policy-effective-qa.json');
  const rejected=run(originalRootSink);
  assert.notEqual(rejected.status,0,'read-shared StateRoot is not a trusted output sink');
  assert.match(rejected.stderr,/PRIMARY_POLICY_OUTPUT_UNTRUSTED/);
  assert.equal(fs.existsSync(originalRootSink),false);
});

test('Windows owner policy merge rejects foreign-write input ACL before private stage',{
  skip:process.platform!=='win32'
},async t=>{
  const update=fs.readFileSync(path.resolve(import.meta.dirname,'../auto-update-windows.ps1'),'utf8');
  const mergeStart=update.indexOf('function Merge-OwnerPolicyConfig(');
  const first=update.indexOf('Assert-OwnerPolicyInputNoForeignWrite $activePath',mergeStart);
  const second=update.indexOf('Assert-OwnerPolicyInputNoForeignWrite $canonicalPath',first);
  const rootGuard=update.indexOf('Assert-OwnerPolicyParentNoForeignWrite $StateRoot',second);
  const stage=update.indexOf('$privateTool=Join-Path',rootGuard);
  assert.ok(mergeStart>=0&&first>mergeStart&&second>first
    &&rootGuard>second&&stage>rootGuard,
    'all owner policy inputs must be proven before native output stage');
  const begin=update.indexOf('function Assert-OwnerPolicyInputNoForeignWrite(');
  const end=update.indexOf('function Get-RoutePath(',begin);
  assert.ok(begin>=0&&end>begin);
  const block=update.slice(begin,end);
  const scratch=path.join(os.homedir(),'rc-input-acl-test-'+randomUUID());
  await ensureWindowsMonitorDirectories([scratch],{create:true});
  t.after(()=>fs.rmSync(scratch,{recursive:true,force:true}));
  const file=path.join(scratch,'synthetic-policy.json');
  fs.writeFileSync(file,'{"marker":"synthetic"}',{mode:0o600});
  const command=[
    "$ErrorActionPreference='Stop'",block,
    'Assert-OwnerPolicyInputNoForeignWrite $env:RC_OWNER_POLICY_QA_INPUT',
    "Write-Output 'OWNER_INPUT_ACCEPTED'"
  ].join('\n');
  const run=(input=file)=>spawnSync(TRUSTED_WINDOWS_POWERSHELL,
    ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
      Buffer.from(command,'utf16le').toString('base64')],{
      env:{...process.env,RC_OWNER_POLICY_QA_INPUT:input},
      encoding:'utf8',timeout:15000,windowsHide:true
    });
  const clean=run();
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  assert.match(clean.stdout,/OWNER_INPUT_ACCEPTED/);
  const readOnly=spawnSync('icacls.exe',[file,'/grant','*S-1-1-0:(R)'],{
    encoding:'utf8',timeout:10000,windowsHide:true
  });
  assert.equal(readOnly.status,0,readOnly.stderr||readOnly.stdout);
  const sharedRead=run();
  assert.equal(sharedRead.status,0,
    'foreign READ access alone must not block trusted owner policy');
  const changed=spawnSync('icacls.exe',[file,'/grant','*S-1-1-0:(W)'],{
    encoding:'utf8',timeout:10000,windowsHide:true
  });
  assert.equal(changed.status,0,changed.stderr||changed.stdout);
  const denied=run();
  assert.notEqual(denied.status,0,'Everyone WRITE may not influence owner policy');
  assert.match(denied.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
  assert.ok(!denied.stderr.includes(file),'native diagnostic must omit path');
  const otherInput=path.join(scratch,'second-synthetic.json');
  fs.writeFileSync(otherInput,'{"marker":"second"}',{mode:0o600});
  const baselineParent=run(otherInput);
  assert.equal(baselineParent.status,0,baselineParent.stderr||baselineParent.stdout);
  const directoryChange=spawnSync('icacls.exe',
    [scratch,'/grant','*S-1-1-0:(M)'],{
      encoding:'utf8',timeout:10000,windowsHide:true
    });
  assert.equal(directoryChange.status,0,
    directoryChange.stderr||directoryChange.stdout);
  const parentDenied=run(otherInput);
  assert.notEqual(parentDenied.status,0,
    'a foreign-writable input parent may not authorize owner policy');
  assert.match(parentDenied.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
});

test('Windows Get-PrimaryConfig fallback rejects shared writable route and policy files',{
  skip:process.platform!=='win32'
},async t=>{
  const update=fs.readFileSync(path.resolve(import.meta.dirname,'../auto-update-windows.ps1'),'utf8');
  const begin=update.indexOf('function Assert-OwnerPolicyInputNoForeignWrite(');
  const end=update.indexOf('function Invoke-Mcp(',begin);
  assert.ok(begin>=0&&end>begin,'extract native owner-policy input and selector functions');
  const source=update.slice(begin,end);
  const root=path.join(os.homedir(),'rc-primary-input-admission-'+randomUUID());
  await ensureWindowsMonitorDirectories([root],{create:true});
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const app=path.join(root,'app'),routing=path.join(root,'routing');
  await ensureWindowsMonitorDirectories([app,routing],{create:true});
  const local=path.join(app,'config.local.json');
  const base=path.join(app,'config.json');
  const route=path.join(routing,'default.json');
  const command=[
    "$ErrorActionPreference='Stop'",
    "$InstallDir=Join-Path $env:QA_PRIMARY_ROOT 'app'",
    "$RoutingRoot=Join-Path $env:QA_PRIMARY_ROOT 'routing'",
    "$StateRoot=Join-Path $env:QA_PRIMARY_ROOT 'state'",
    source,
    '$result=Get-PrimaryConfig',
    'Write-Output ("QA_SELECTED="+[IO.Path]::GetFileName($result))'
  ].join('\n');
  const run=()=>spawnSync(TRUSTED_WINDOWS_POWERSHELL,
    ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
      Buffer.from(command,'utf16le').toString('base64')],{
      env:{...process.env,QA_PRIMARY_ROOT:root},
      encoding:'utf8',timeout:15000,windowsHide:true
    });
  const grant=(target,rights)=>{
    const result=spawnSync('icacls.exe',[target,'/grant','*S-1-1-0:'+rights],{
      encoding:'utf8',timeout:10000,windowsHide:true
    });
    assert.equal(result.status,0,result.stderr||result.stdout);
  };
  fs.writeFileSync(local,'{"owner":"local"}',{mode:0o600});
  const cleanLocal=run();
  assert.equal(cleanLocal.status,0,cleanLocal.stderr||cleanLocal.stdout);
  assert.match(cleanLocal.stdout,/QA_SELECTED=config.local.json/);
  grant(local,'(W)');
  const sharedLocal=run();
  assert.notEqual(sharedLocal.status,0,'fallback cannot select foreign-writable local JSON');
  assert.match(sharedLocal.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
  fs.rmSync(local);
  fs.writeFileSync(base,'{"owner":"base"}',{mode:0o600});
  const cleanBase=run();
  assert.equal(cleanBase.status,0,cleanBase.stderr||cleanBase.stdout);
  assert.match(cleanBase.stdout,/QA_SELECTED=config.json/);
  grant(base,'(W)');
  const sharedBase=run();
  assert.notEqual(sharedBase.status,0,'fallback cannot select foreign-writable base JSON');
  assert.match(sharedBase.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
  fs.rmSync(base);
  fs.writeFileSync(local,'{"owner":"local-again"}',{mode:0o600});
  fs.writeFileSync(route,'{"active":{}}',{mode:0o600});
  const cleanRoute=run();
  assert.equal(cleanRoute.status,0,cleanRoute.stderr||cleanRoute.stdout);
  grant(route,'(W)');
  const sharedRoute=run();
  assert.notEqual(sharedRoute.status,0,'foreign-writable routing file must not be parsed');
  assert.match(sharedRoute.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
  fs.rmSync(route);
  fs.rmSync(local);
  fs.writeFileSync(base,'{"owner":"active"}',{mode:0o600});
  fs.writeFileSync(route,JSON.stringify({active:{configPath:base}}),{mode:0o600});
  const cleanActive=run();
  assert.equal(cleanActive.status,0,cleanActive.stderr||cleanActive.stdout);
  assert.match(cleanActive.stdout,/QA_SELECTED=config.json/);
  grant(base,'(W)');
  const sharedActive=run();
  assert.notEqual(sharedActive.status,0,
    'active owner-policy JSON must be checked even without local canonical input');
  assert.match(sharedActive.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
});


test('R157 GitHub-hosted STANDARD account receives exact owner-only synthetic config before credential launch',()=>{
  const script=fs.readFileSync(path.resolve(import.meta.dirname,
    '../tools/run-r157-standard-user.ps1'),'utf8');
  const definition=script.indexOf('function Protect-R157HostedScratchConfigInput {');
  const afterGrant=script.indexOf('  foreach($grant in @(');
  const admit=script.indexOf('Protect-R157HostedScratchConfigInput -Root $Root -InstallDir $InstallDir -OwnerSid $user.SID',afterGrant);
  const child=script.indexOf('Start-Process -FilePath $pwsh -ArgumentList $arguments -Credential $credential',admit);
  assert.ok(definition>=0&&afterGrant>definition&&admit>afterGrant&&child>admit,
    'exact synthetic config owner admission is required before credential switch');
  for(const guard of ['R157_HOSTED_DISPOSABLE_CONFIG_OWNER_UNTRUSTED',
    "RUNNER_ENVIRONMENT -cne 'github-hosted'",
    "RUNNER_TEMP 'remote-commander-updater-r157'",
    "'config.json'",'SetAccessRuleProtection($true,$false)',
    'Set-Acl -LiteralPath $target -AclObject $acl',
    'CONFIG_BYTES_CHANGED','DACL_OWNER_NOT_BOUND','FOREIGN_WRITE']){
    assert.ok(script.includes(guard),'R157 source-only fixture guard missing: '+guard);
  }
  assert.ok(script.indexOf('Protect-R157HostedScratchConfigInput -Root $Root',afterGrant)
    <script.indexOf('if($childProcess.ExitCode -ne 0)',afterGrant),
    'cannot qualify a hosted standard-user run before owner-private input setup');
});


test('Windows PowerShell 7 owner-input ACL guard accepts private/readonly and denies writable inputs', {
  skip:process.platform!=='win32'
}, async t=>{
  const update=fs.readFileSync(path.resolve(import.meta.dirname,'../auto-update-windows.ps1'),'utf8');
  assert.match(update,/if\(\$PSVersionTable\.PSVersion\.Major -lt 6\)/,
    'PS5 native instance ACL contract remains enforced');
  assert.match(update,/\[IO\.FileSystemAclExtensions\]::GetAccessControl\(/,
    'PS7 static native ACL contract remains enforced');
  const begin=update.indexOf('function Assert-OwnerPolicyInputNoForeignWrite(');
  const end=update.indexOf('function Get-RoutePath(',begin);
  assert.ok(begin>=0&&end>begin);
  const code=[
    "$ErrorActionPreference='Stop'",
    update.slice(begin,end),
    'Assert-OwnerPolicyInputNoForeignWrite $env:QA_OWNER_POLICY_FILE',
    "Write-Output 'PS7_OWNER_POLICY_INPUT_ACCEPTED'"
  ].join('\n');
  const root=path.join(os.homedir(),'rc-ps7-ownerpolicy-input-'+randomUUID());
  await ensureWindowsMonitorDirectories([root],{create:true});
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const file=path.join(root,'native-input.json');
  fs.writeFileSync(file,'{"marker":"synthetic"}',{mode:0o600});
  const run=input=>spawnSync('pwsh.exe',
    ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
      Buffer.from(code,'utf16le').toString('base64')],{
      env:{...process.env,QA_OWNER_POLICY_FILE:input},
      encoding:'utf8',timeout:15000,windowsHide:true
    });
  const grant=(target,rights)=>{
    const result=spawnSync('icacls.exe',[target,'/grant','*S-1-1-0:'+rights],{
      encoding:'utf8',timeout:10000,windowsHide:true
    });
    assert.equal(result.status,0,result.stderr||result.stdout);
  };
  const clean=run(file);
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  assert.match(clean.stdout,/PS7_OWNER_POLICY_INPUT_ACCEPTED/);
  grant(file,'(R)');
  const readonly=run(file);
  assert.equal(readonly.status,0,
    'foreign READ-only ACE must not invalidate owner policy on PS7');
  grant(file,'(W)');
  const writable=run(file);
  assert.notEqual(writable.status,0,
    'foreign WRITE ACE must fail closed on PS7');
  assert.match(writable.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
  assert.ok(!writable.stderr.includes(file),'must not reveal owner path');
  const second=path.join(root,'native-second.json');
  fs.writeFileSync(second,'{"marker":"other"}',{mode:0o600});
  assert.equal(run(second).status,0,'clean second file must be accepted');
  grant(root,'(M)');
  const parentWritable=run(second);
  assert.notEqual(parentWritable.status,0,
    'foreign-writable parent must fail closed on PS7');
  assert.match(parentWritable.stderr,/PRIMARY_POLICY_INPUT_ACL_UNTRUSTED/);
});
