import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';
import {WINDOWS_SYSTEM_ROOT} from '../src/platform.mjs';
import {guardFileWrite,readBoundHostConfiguration,readBoundOwnerTunnelProfile} from '../src/file-write-guard.mjs';
import {writeText} from '../src/tools-v0.3.mjs';
import {canonicalizeRoots,isWithin,safeExistingPath,safeWritablePath} from '../src/security-v0.3.mjs';
import {resolveExistingTarget,resolveWritableTarget} from '../src/power-tools-v0.3.mjs';

function fixture(t) {
  const parent=fs.realpathSync.native(os.tmpdir());
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(parent,'rc-write-guard-')));
  t.after(()=>{assert.equal(path.dirname(root),parent);fs.rmSync(root,{recursive:true,force:true});});
  return root;
}
// Windows positive fixtures must be private at creation; the native
// validator deliberately never repairs an existing inherited DACL.
async function privateFixture(t) {
  if(process.platform!=='win32')return fixture(t);
  // Match ownerSelectedConfigFromDisk's native Windows owner-home root.
  // The runner's TEMP directory is not guaranteed to be an admitted owner-private root.
  const parent=fs.realpathSync.native(os.userInfo().homedir);
  const root=path.join(parent,'rc-write-guard-private-'+randomUUID());
  assert.equal(fs.existsSync(root),false);
  await ensureWindowsMonitorDirectories([root],{create:true});
  t.after(()=>{assert.equal(path.dirname(root),parent);fs.rmSync(root,{recursive:true,force:true});});
  await ensureWindowsMonitorDirectories([root],{create:false});
  return root;
}
test('resolved authorization does not treat a stale configured root alias as a canonical root',async t=>{
  const root=fixture(t),inside=path.join(root,'inside'),alias=path.join(root,'alias');
  fs.mkdirSync(inside);fs.writeFileSync(path.join(inside,'fixture.txt'),'inside');
  fs.symlinkSync(inside,alias,process.platform==='win32'?'junction':'dir');
  const roots=await canonicalizeRoots([alias]);
  assert.deepEqual([...roots],[inside]);
  const ctx={roots,config:{capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true},
    powerMode:{enabled:true,fullFilesystem:false}},
    accessStatus:{configuredTier:'FULL_POWER',effectiveTier:'FULL_POWER',
      hostExecution:{mode:'FULL_HOST_USER',hostFilesystem:true,shellAvailable:true},
      nativeRoot:{nonRootTokenVerified:true}}};
  const existing=path.join(alias,'fixture.txt'),missing=path.join(alias,'new.txt');
  assert.equal(isWithin(existing,roots),true);
  assert.equal(await safeExistingPath(existing,roots),path.join(inside,'fixture.txt'));
  assert.equal(await safeWritablePath(existing,roots),existing);
  assert.equal(await safeWritablePath(missing,roots),missing);
  assert.equal(await resolveExistingTarget(ctx,existing),path.join(inside,'fixture.txt'));
  assert.equal(await resolveWritableTarget(ctx,existing),path.join(inside,'fixture.txt'));
  assert.equal(await resolveWritableTarget(ctx,missing),path.join(inside,'new.txt'));
  // Replace only the disposable alias with an unrelated real directory.
  fs.rmSync(alias,{recursive:true,force:true});
  assert.equal(fs.readFileSync(path.join(inside,'fixture.txt'),'utf8'),'inside');
  fs.mkdirSync(alias);fs.writeFileSync(existing,'outside canonical root');
  const cases=[
    ['standard existing read',()=>safeExistingPath(existing,roots)],
    ['standard existing write',()=>safeWritablePath(existing,roots)],
    ['standard missing write',()=>safeWritablePath(missing,roots)],
    ['scoped power existing read',()=>resolveExistingTarget(ctx,existing)],
    ['scoped power existing write',()=>resolveWritableTarget(ctx,existing)],
    ['scoped power missing write',()=>resolveWritableTarget(ctx,missing)]
  ];
  const accepted=[];
  for(const [name,call] of cases){
    try{await call();accepted.push(name);}
    catch(e){assert.match(e.message,/escapes allowed roots/);}
  }
  assert.deepEqual(accepted,[],'STALE_ALIAS_AUTHORIZED: '+accepted.join(', '));
  assert.equal(fs.readFileSync(existing,'utf8'),'outside canonical root');
  assert.equal(fs.existsSync(missing),false);
  assert.equal(await safeExistingPath(path.join(inside,'fixture.txt'),roots),path.join(inside,'fixture.txt'));
});

test('authorized file and missing descendants retain full canonical-path validation',async t=>{
  const root=fixture(t),target=path.join(root,'new','nested','result.txt');
  const initial=await guardFileWrite(target);
  assert.equal(initial.leaf,null);assert.equal(initial.ancestors.at(-1).path,root);
  fs.mkdirSync(path.dirname(target),{recursive:true});
  await guardFileWrite(target,initial);
  fs.writeFileSync(target,'result');
  await assert.rejects(guardFileWrite(target,initial),{code:'FILE_WRITE_TARGET_CHANGED'});
  const present=await guardFileWrite(target);
  assert.equal(present.leaf.nlink,1n);await guardFileWrite(target,present);
});
test('write snapshots are bound to their exact target even when both leaves are absent',async t=>{
  const root=fixture(t),a=path.join(root,'first.txt'),b=path.join(root,'second.txt');
  const snapshot=await guardFileWrite(a);
  assert.equal(snapshot.leaf,null);
  await assert.rejects(guardFileWrite(b,snapshot),{code:'FILE_WRITE_TARGET_CHANGED'});
  assert.equal((await guardFileWrite(a,snapshot)).target,a);
  assert.equal(fs.existsSync(a),false);
  assert.equal(fs.existsSync(b),false);
});
test('restricted-environment authorized text write remains backed up and hash checked',async t=>{
  const root=fixture(t),target=path.join(root,'result.txt');
  const ctx={config:{maxWriteBytes:10000},roots:[root],auditLog:path.join(root,'audit.jsonl')};
  const first=await writeText(ctx,{path:'result.txt',content:'before'});
  const second=await writeText(ctx,{path:'result.txt',content:'after',expectedSha256:first.sha256});
  assert.equal(fs.readFileSync(target,'utf8'),'after');
  assert.equal(fs.readFileSync(second.backupPath,'utf8'),'before');
  await assert.rejects(writeText(ctx,{path:'result.txt',content:'wrong',expectedSha256:first.sha256}),/expectedSha256/);
  assert.equal(fs.readFileSync(target,'utf8'),'after');
});
test('canonical-path compatibility retains hardlink and nonregular target rejection',async t=>{
  const root=fixture(t),target=path.join(root,'result.txt');fs.writeFileSync(target,'untouched');
  fs.linkSync(target,path.join(root,'alias.txt'));
  await assert.rejects(guardFileWrite(target),{code:'FILE_WRITE_HARDLINK'});
  await assert.rejects(guardFileWrite(root),{code:'FILE_WRITE_NOT_REGULAR'});
  assert.equal(fs.readFileSync(target,'utf8'),'untouched');
});
test('a junction ancestor cannot redirect a new target',async t=>{
  const root=fixture(t),outside=path.join(root,'outside'),alias=path.join(root,'alias');fs.mkdirSync(outside);
  fs.symlinkSync(outside,alias,process.platform==='win32'?'junction':'dir');
  await assert.rejects(guardFileWrite(path.join(alias,'new.txt')),{code:'FILE_WRITE_ALIAS'});
  assert.equal(fs.existsSync(path.join(outside,'new.txt')),false);
});
test('replacement of an existing parent or leaf invalidates a write snapshot',async t=>{
  const root=fixture(t),parent=path.join(root,'parent');fs.mkdirSync(parent);
  const target=path.join(parent,'result.txt'),pending=await guardFileWrite(target);
  fs.renameSync(parent,path.join(root,'previous-parent'));fs.mkdirSync(parent);
  await assert.rejects(guardFileWrite(target,pending),{code:'FILE_WRITE_TARGET_CHANGED'});
  fs.writeFileSync(target,'original');const existing=await guardFileWrite(target);
  const replacement=path.join(parent,'replacement.txt');fs.writeFileSync(replacement,'replacement');
  fs.unlinkSync(target);fs.renameSync(replacement,target);
  await assert.rejects(guardFileWrite(target,existing),{code:'FILE_WRITE_TARGET_CHANGED'});
});

test('Host config selection reads exact local or explicit bytes, and falls back only on absence',async t=>{
  const root=fixture(t),localConfigPath=path.join(root,'config.local.json'),
    defaultConfigPath=path.join(root,'config.json');
  const options={localConfigPath,defaultConfigPath};
  fs.writeFileSync(defaultConfigPath,'{"source":"default"}');
  assert.deepEqual(await readBoundHostConfiguration(options),
    {configPath:defaultConfigPath,configRaw:'{"source":"default"}'});
  fs.writeFileSync(localConfigPath,'{"source":"local"}');
  assert.deepEqual(await readBoundHostConfiguration(options),
    {configPath:localConfigPath,configRaw:'{"source":"local"}'});
  assert.deepEqual(await readBoundHostConfiguration({...options,explicitConfigPath:defaultConfigPath}),
    {configPath:defaultConfigPath,configRaw:'{"source":"default"}'});
  await assert.rejects(readBoundHostConfiguration({...options,explicitConfigPath:path.join(root,'absent.json')}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
});
test('an existing nonregular, hardlinked, or aliased local Host config must not fall back',async t=>{
  const root=fixture(t),localConfigPath=path.join(root,'config.local.json'),
    defaultConfigPath=path.join(root,'config.json');
  const options={localConfigPath,defaultConfigPath};
  fs.writeFileSync(defaultConfigPath,'{"source":"default"}');
  fs.mkdirSync(localConfigPath);
  await assert.rejects(readBoundHostConfiguration(options),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  fs.rmdirSync(localConfigPath);
  fs.linkSync(defaultConfigPath,localConfigPath);
  await assert.rejects(readBoundHostConfiguration(options),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  fs.unlinkSync(localConfigPath);
  const dir=path.join(root,'actual'),alias=path.join(root,'alias');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir,'config.json'),'{"source":"alias"}');
  fs.symlinkSync(dir,alias,process.platform==='win32'?'junction':'dir');
  await assert.rejects(readBoundHostConfiguration({...options,explicitConfigPath:path.join(alias,'config.json')}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
  assert.equal(fs.readFileSync(defaultConfigPath,'utf8'),'{"source":"default"}');
});
test('explicit host config is limited to real owner-scoped JSON paths, not aliases or outside roots',async t=>{
  const root=await privateFixture(t),local=path.join(root,'config.local.json'),fallback=path.join(root,'config.json');
  fs.writeFileSync(fallback,'{"source":"approved"}');
  const sibling=root+'-sibling';
  if(process.platform==='win32'){
    assert.equal(fs.existsSync(sibling),false);
    await ensureWindowsMonitorDirectories([sibling],{create:true});
  }else fs.mkdirSync(sibling,{mode:0o700});
  t.after(()=>fs.rmSync(sibling,{recursive:true,force:true}));
  const chosen=path.join(sibling,'config.json');
  fs.writeFileSync(chosen,'{"source":"owner-selected"}',{mode:0o600});
  const absent=path.join(sibling,'intentionally-absent.json');
  assert.equal(await readBoundHostConfiguration({explicitConfigPath:absent,
    defaultConfigPath:fallback,localConfigPath:local,optionalExplicit:true}),null);
  await assert.rejects(readBoundHostConfiguration({explicitConfigPath:absent,
    defaultConfigPath:fallback,localConfigPath:local}),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  assert.equal((await readBoundHostConfiguration({explicitConfigPath:chosen,
    defaultConfigPath:fallback,localConfigPath:local})).configRaw,'{"source":"owner-selected"}');
  const outside=process.platform==='win32'?path.join(process.env.SystemRoot??'C:\\Windows','win.ini'):'/etc/passwd';
  for(const rejected of [path.join(root,'..','outside.json'),path.join(root,'other.json'),outside]){
    await assert.rejects(readBoundHostConfiguration({explicitConfigPath:rejected,
      defaultConfigPath:fallback,localConfigPath:local}),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  }
  assert.equal(fs.readFileSync(fallback,'utf8'),'\{"source":"approved"}');
});

test('owner-selected POSIX Host config rejects group-writable leaf and ancestor',async t=>{
  if(process.platform==='win32')return t.skip('POSIX ownership and mode admission');
  const root=await privateFixture(t);
  const fallback=path.join(root,'fallback.json');
  fs.writeFileSync(fallback,'{"source":"fallback"}',{mode:0o600});
  const parent=path.join(root,'private-child');
  fs.mkdirSync(parent,{mode:0o700});
  const selected=path.join(parent,'selected.json');
  fs.writeFileSync(selected,'{"source":"owner"}',{mode:0o600});
  const read=()=>readBoundHostConfiguration({
    explicitConfigPath:selected,defaultConfigPath:fallback
  });
  assert.equal((await read()).configRaw,'{"source":"owner"}');
  fs.chmodSync(selected,0o622);
  await assert.rejects(read(),{code:'HOST_CONFIG_PERMISSIONS_UNTRUSTED'});
  fs.chmodSync(selected,0o600);
  fs.chmodSync(parent,0o777);
  await assert.rejects(read(),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  fs.chmodSync(parent,0o700);
  assert.equal((await read()).configRaw,'{"source":"owner"}');
});

test('registered POSIX Host profiles obey the same owner ancestry admission as alternate configs',async t=>{
  if(process.platform==='win32')return t.skip('POSIX owner and mode admission');
  const home=fixture(t);
  const nativeUser=os.userInfo();
  t.mock.method(os,'userInfo',()=>({...nativeUser,homedir:home}));
  const profiles=path.join(home,'.local','state','chatgpt-remote-commander','profiles');
  const directory=path.join(profiles,'registered');
  fs.mkdirSync(directory,{recursive:true,mode:0o700});
  // Set explicit modes at all levels to isolate the one changed precondition.
  for(let parent=directory;parent!==home;parent=path.dirname(parent))fs.chmodSync(parent,0o700);
  const selected=path.join(directory,'config.json');
  const fallback=path.join(home,'fallback.json');
  fs.writeFileSync(selected,'{"source":"registered"}',{mode:0o600});
  fs.writeFileSync(fallback,'{"source":"fallback"}',{mode:0o600});
  const read=()=>readBoundHostConfiguration({
    explicitConfigPath:selected,defaultConfigPath:fallback
  });
  assert.equal((await read()).configRaw,'{"source":"registered"}');
  for(const ancestor of [directory,profiles,path.dirname(profiles),home]){
    for(const mode of [0o770,0o777]){
      fs.chmodSync(ancestor,mode);
      try{await assert.rejects(read(),{code:'HOST_CONFIG_PATH_UNTRUSTED'});}
      finally{fs.chmodSync(ancestor,0o700);}
    }
  }
  assert.equal((await read()).configRaw,'{"source":"registered"}');
  fs.unlinkSync(selected);
  assert.equal(await readBoundHostConfiguration({
    explicitConfigPath:selected,defaultConfigPath:fallback,optionalExplicit:true
  }),null);
});

test('Tunnel YAML profile is independently owner-scoped, bounded and requires YAML extension',async t=>{
  const root=await privateFixture(t),file=path.join(root,'owner.yaml'),text='control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n';
  fs.writeFileSync(file,text,{mode:0o600});
  const read=await readBoundOwnerTunnelProfile({explicitProfilePath:file});
  assert.equal(read.configPath,file);
  assert.equal(read.configRaw,text);
  await assert.rejects(readBoundOwnerTunnelProfile({explicitProfilePath:path.join(root,'missing.yaml')}),
    {code:'TUNNEL_PROFILE_UNTRUSTED'});
  await assert.rejects(readBoundOwnerTunnelProfile({explicitProfilePath:path.join(root,'owner.json')}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
});

test('Tunnel YAML symlink aliases are rejected when OS permits a symlink fixture',async t=>{
  const root=await privateFixture(t),file=path.join(root,'owner.yaml');
  fs.writeFileSync(file,'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n',{mode:0o600});
  const alias=path.join(root,'alias.yaml');
  try{fs.symlinkSync(file,alias,'file');}
  catch(error){
    if(process.platform==='win32'&&error?.code==='EPERM'){
      t.skip('Windows policy forbids creating the file symlink fixture');
      return;
    }
    throw error;
  }
  await assert.rejects(readBoundOwnerTunnelProfile({explicitProfilePath:alias}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
});

test('Tunnel YAML hardlink aliases are rejected independently of symlink privileges',async t=>{
  const root=await privateFixture(t),file=path.join(root,'owner.yaml');
  fs.writeFileSync(file,'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n',{mode:0o600});
  const alias=path.join(root,'alias.yaml');
  fs.linkSync(file,alias);
  await assert.rejects(readBoundOwnerTunnelProfile({explicitProfilePath:alias}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
});

test('Tunnel YAML rejects group or other writable owner credentials without weakening Host config defaults',async t=>{
  if(process.platform==='win32')return t.skip('POSIX owner and mode admission');
  const root=fixture(t),file=path.join(root,'owner.yaml');
  const contents='control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n';
  fs.writeFileSync(file,contents,{mode:0o600});
  assert.equal((await readBoundOwnerTunnelProfile({explicitProfilePath:file})).configRaw,contents);
  fs.chmodSync(file,0o622);
  await assert.rejects(readBoundOwnerTunnelProfile({explicitProfilePath:file}),
    {code:'HOST_CONFIG_PERMISSIONS_UNTRUSTED'});
  fs.chmodSync(file,0o600);
  assert.equal((await readBoundOwnerTunnelProfile({explicitProfilePath:file})).configRaw,contents);
});
test('Host config reads are bounded before allocating bytes, without fallback',async t=>{
  const root=fixture(t),localConfigPath=path.join(root,'config.local.json'),
    defaultConfigPath=path.join(root,'config.json');
  fs.writeFileSync(defaultConfigPath,'{}');
  fs.writeFileSync(localConfigPath,'{}');
  fs.truncateSync(localConfigPath,8*1024*1024+1);
  await assert.rejects(readBoundHostConfiguration({localConfigPath,defaultConfigPath}),{code:'HOST_CONFIG_TOO_LARGE'});
});

test('Windows Host config rejects NTFS short-name aliases, junctions and hardlinks',
 {skip:process.platform!=='win32'}, async t=>{
  const root=fixture(t),dir=path.join(root,'Long Configuration Directory');
  fs.mkdirSync(dir);
  const file=path.join(dir,'config.json'),raw='{"source":"canonical"}';
  fs.writeFileSync(file,raw);
  const cmd=path.win32.join(WINDOWS_SYSTEM_ROOT,'System32','cmd.exe');
  const shortDir=execFileSync(cmd,['/d','/c','for %I in ("Long Configuration Directory") do @echo %~sI'],
    {cwd:root,encoding:'utf8',windowsVerbatimArguments:true}).trim();
  assert.equal(fs.realpathSync.native(shortDir).toLowerCase(),dir.toLowerCase());
  if(shortDir.toLowerCase()===dir.toLowerCase())return t.skip('NTFS short-name generation disabled on this test volume');
  const shortFile=path.join(shortDir,'config.json');
  await assert.rejects(readBoundHostConfiguration({explicitConfigPath:shortFile,defaultConfigPath:file}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
  await assert.rejects(guardFileWrite(shortFile),{code:'FILE_WRITE_ALIAS'});
  const alias=path.join(root,'alias');fs.symlinkSync(dir,alias,'junction');
  await assert.rejects(readBoundHostConfiguration({explicitConfigPath:path.join(alias,'config.json'),
    defaultConfigPath:file}),{code:'HOST_CONFIG_PATH_UNTRUSTED'});
  const missing=path.join(dir,'absent.json');
  assert.equal((await readBoundHostConfiguration({localConfigPath:missing,defaultConfigPath:file})).configRaw,raw);
  fs.linkSync(file,path.join(dir,'hard.json'));
  await assert.rejects(readBoundHostConfiguration({explicitConfigPath:file,defaultConfigPath:file}),
    {code:'HOST_CONFIG_PATH_UNTRUSTED'});
});
