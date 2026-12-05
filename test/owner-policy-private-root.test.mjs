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
