import './native-tunnel-supervisor-linux.test.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { createHash, randomUUID } from 'node:crypto';
import { ensureWindowsMonitorDirectories } from '../src/browser-companion-windows-private.mjs';

const root = path.resolve(import.meta.dirname, '..');
const runner = path.join(root, 'tools', 'tunnel-log-runner.mjs');
const envFixture = path.join(root, 'test', 'tunnel-child-environment-fixture.mjs');

// A fresh Windows temp directory created with ordinary mkdir/mkdtemp inherits
// potentially shared ACEs and is deliberately rejected by the product guard.
// Create our disposable fixture with its owner-private ACL atomically instead;
// do not relax production protection or modify an existing directory's DACL.
async function isolatedOwnerPrivateFixture(prefix) {
  const parent=fs.realpathSync.native(os.tmpdir());
  if(process.platform!=='win32')return mkdtemp(path.join(parent,prefix));
  // Hosted Windows CI may mount os.tmpdir() beneath a runner junction;
  // the source guard must continue denying aliased host-config ancestry.
  // Use only the actual native owner's profile root, not the runner Temp mount.
  const nativeHome=path.resolve(os.userInfo().homedir);
  const selected=path.join(nativeHome,prefix+randomUUID().replaceAll('-',''));
  await ensureWindowsMonitorDirectories([selected],{create:true});
  return selected;
}
const fixture = path.join(root, 'test', 'tunnel-log-child-fixture.mjs');

// Preserve exact byte equality, but never ask AssertionError to format
// a megabyte-scale binary diff. Failure metadata is fixed-size.
function assertBytesEqual(actual, expected, label) {
  if (actual.equals(expected)) return;
  let firstMismatch = 0;
  while (firstMismatch < Math.min(actual.length, expected.length) && actual[firstMismatch] === expected[firstMismatch]) firstMismatch++;
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  assert.fail(JSON.stringify({code:'BINARY_EQUALITY_FAILED',label,actualBytes:actual.length,expectedBytes:expected.length,firstMismatch,actualSha256:digest(actual),expectedSha256:digest(expected)}));
}

function assertMergedPipeBytes(actual, { chunks, chunkBytes, marker = Buffer.from('TUNNEL_CHILD_DONE\n') }) {
  const expectedBytes = chunks * chunkBytes + marker.length;
  assert.equal(actual.length, expectedBytes, 'merged logger byte count must be exact');
  const markerIndex = actual.indexOf(marker);
  assert.ok(markerIndex >= 0, 'stdout completion marker must be present');
  assert.equal(actual.indexOf(marker, markerIndex + 1), -1, 'stdout completion marker must occur exactly once');

  const payload = Buffer.concat([actual.subarray(0, markerIndex), actual.subarray(markerIndex + marker.length)]);
  assert.equal(payload.length, chunks * chunkBytes);
  const first = Array(chunks).fill(-1);
  const last = Array(chunks).fill(-1);
  const counts = Array(chunks).fill(0);
  for (let pos = 0; pos < payload.length; pos += 1) {
    const index = payload[pos] - 65;
    if (index < 0 || index >= chunks) {
      assert.fail(JSON.stringify({ code: 'MERGED_PIPE_UNEXPECTED_BYTE', pos, value: payload[pos] }));
    }
    if (first[index] < 0) first[index] = pos;
    last[index] = pos;
    counts[index] += 1;
  }
  for (let index = 0; index < chunks; index += 1) {
    assert.equal(counts[index], chunkBytes, `chunk ${index} byte count must be exact`);
  }

  const assertPipeOrder = indexes => {
    for (let i = 1; i < indexes.length; i += 1) {
      const before = indexes[i - 1], after = indexes[i];
      assert.ok(last[before] < first[after], `pipe order must preserve chunk ${before} before ${after}`);
    }
  };
  assertPipeOrder(Array.from({ length: chunks }, (_, i) => i).filter(i => i % 5 !== 4));
  assertPipeOrder(Array.from({ length: chunks }, (_, i) => i).filter(i => i % 5 === 4));

  let lastFinalStdout = -1;
  const finalStdoutByte = 65 + (chunks - 1);
  for (let pos = 0; pos < actual.length; pos += 1) {
    if (pos >= markerIndex && pos < markerIndex + marker.length) continue;
    if (actual[pos] === finalStdoutByte) lastFinalStdout = pos;
  }
  assert.ok(lastFinalStdout >= 0 && lastFinalStdout < markerIndex, 'completion marker must follow the final stdout chunk');
}

function run(args, options = {}) {
  return new Promise((resolve, reject) => {
    const { testNativeOwnerHome, ...childOptions } = options;
    // The test harness owns the scratch directory. The child receives only
    // numeric workload data and can create one fixed, exclusive PID receipt.
    const fixtureIndex=args.indexOf(fixture);
    if(fixtureIndex!==-1){
      const pidFile=args[fixtureIndex+1];
      assert.equal(path.basename(pidFile),'child.pid');
      childOptions.cwd=fs.realpathSync.native(path.dirname(pidFile));
      args=[...args.slice(0,fixtureIndex+1),...args.slice(fixtureIndex+2)];
    }
    // The test-only preload emulates a native passwd/Windows profile result.
    // Production code never accepts an environment override for os.userInfo().
    const childArgs = testNativeOwnerHome
      ? ['--import', new URL('./fixture-native-owner-home-preload.mjs', import.meta.url).href, ...args]
      : args;
    if (testNativeOwnerHome) childOptions.env = {
      ...childOptions.env, RC_TEST_SYNTHETIC_NATIVE_HOME: testNativeOwnerHome
    };
    const child = spawn(process.execPath, childArgs, { ...childOptions, windowsHide: true });
    let stdout = '', stderr = '';
    child.stdout?.on('data', c => { stdout += c.toString(); });
    child.stderr?.on('data', c => { stderr += c.toString(); });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

test('logger forwards only the verified credential and explicit profile environment references',async t=>{
 const dir=await isolatedOwnerPrivateFixture('rc-tunnel-child-env-');
 t.after(()=>rm(dir,{recursive:true,force:true}));
 const home=path.join(dir,'home');
 const configRoot=process.platform==='win32'
  ? path.join(home,'AppData','Roaming') : path.join(home,'custom-xdg');
 const profileDir=path.join(configRoot,'tunnel-client');
 if(process.platform==='win32')await ensureWindowsMonitorDirectories([profileDir],{create:true});
 else fs.mkdirSync(profileDir,{recursive:true,mode:0o700});
 const profile=path.join(profileDir,'owner.yaml');
 const log=path.join(dir,'tunnel.log'),status=path.join(dir,'status.json');
 await import('node:fs/promises').then(({writeFile})=>writeFile(profile,
  'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n'+
  'mcp:\n  extra_headers:\n    X-Internal-Auth: env:MCP_RUNTIME_HEADER_VALUE\n'+
  '  http_proxy: env:HTTPS_PROXY\n  comspec: env:COMSPEC\n  pathext: env:PATHEXT\n  # env:GITHUB_TOKEN is only a comment\n',{mode:0o600}));
 const env={...process.env,HOME:home,USERPROFILE:home,
  XDG_CONFIG_HOME:process.platform==='win32'?process.env.XDG_CONFIG_HOME:configRoot,
  APPDATA:configRoot,LOCALAPPDATA:path.join(home,'AppData','Local'),
  CONTROL_PLANE_API_KEY:'synthetic-verified-control-key',OPENAI_API_KEY:'ambient-openai-key',
  COMSPEC:'C:\\Users\\owner\\Downloads\\untrusted.cmd',PATHEXT:'.CMD;.JS',
  GITHUB_TOKEN:'ambient-github-token',AWS_SECRET_ACCESS_KEY:'ambient-cloud-secret',
  SSH_AUTH_SOCK:'/run/user/1000/ssh-agent',HTTPS_PROXY:'http://explicit-proxy.example:8080',
  HTTP_PROXY:'http://ambient-proxy.example:8080',MCP_RUNTIME_HEADER_VALUE:'synthetic-profile-header'
 };
 // Foreign-writable YAML must fail before credential-bound child or log effects.
 if(process.platform!=='win32'){
   fs.chmodSync(profile,0o622);
   const denied=await run([runner,'--log-file',log,'--status-file',status,
     '--profile','owner','--',process.execPath,envFixture],
     {env,testNativeOwnerHome:home});
   assert.equal(denied.code,2);
   assert.match(denied.stderr,/HOST_CONFIG_PERMISSIONS_UNTRUSTED/);
   assert.equal(fs.existsSync(log),false,'denial must precede logger effects');
   fs.chmodSync(profile,0o600);
 } const result=await run([runner,'--log-file',log,'--status-file',status,
  '--profile','owner','--',process.execPath,envFixture],{env, testNativeOwnerHome:home});
 assert.equal(result.code,0,result.stderr);
 const received=JSON.parse((await readFile(log,'utf8')).trim());
 assert.equal(received.CONTROL_PLANE_API_KEY,'synthetic-verified-control-key');
 assert.equal(received.HTTPS_PROXY,'http://explicit-proxy.example:8080');
 assert.equal(received.MCP_RUNTIME_HEADER_VALUE,'synthetic-profile-header');
 for(const name of ['OPENAI_API_KEY','GITHUB_TOKEN','AWS_SECRET_ACCESS_KEY','SSH_AUTH_SOCK','HTTP_PROXY','COMSPEC','PATHEXT'])
  assert.equal(Object.hasOwn(received,name),false,`${name} must not reach tunnel child`);
 assert.equal(received.PATH,process.platform==='win32'
  ? 'C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem'
  : '/usr/bin:/bin:/usr/sbin:/sbin');
});

test('tunnel child fixture rejects oversized allocation inputs before creating PID file',async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-fixture-limit-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const pidFile=path.join(dir,'child.pid');
  for(const [chunks,chunkBytes] of [
    ['999999999','1'],['1','999999999'],['128','1048576']
  ]){
    const result=await run([fixture,pidFile,chunks,chunkBytes]);
    assert.equal(result.code,2,result.stderr);
    assert.match(result.stderr,/TUNNEL_FIXTURE_UNBOUNDED_INPUT/);
    assert.equal(fs.existsSync(pidFile),false);
  }
});
test('tunnel child cannot overwrite an existing PID receipt',async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-fixture-receipt-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const pidFile=path.join(dir,'child.pid');
  fs.writeFileSync(pidFile,'preserve',{mode:0o600});
  const result=await run([fixture,pidFile,'1','1']);
  assert.equal(result.code,2,result.stderr);
  assert.match(result.stderr,/TUNNEL_FIXTURE_PID_RECEIPT_DENIED/);
  assert.equal(fs.readFileSync(pidFile,'utf8'),'preserve');
});
test('logger refuses a symlinked output ancestor before any log or child effect',async t=>{
 const base=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-log-ancestor-'));
 t.after(()=>rm(base,{recursive:true,force:true}));
 const outside=path.join(base,'outside'),alias=path.join(base,'alias');
 fs.mkdirSync(outside,{mode:0o700});
 try{fs.symlinkSync(outside,alias,process.platform==='win32'?'junction':'dir');}
 catch(error){if(error?.code==='EPERM'){t.skip('Windows junction creation requires privilege');return;}throw error;}
 const result=await run([runner,'--log-file',path.join(alias,'tunnel.log'),
  '--status-file',path.join(alias,'status.json'),'--',
  process.execPath,fixture,path.join(base,'child.pid'),'1','1024']);
 assert.equal(result.code,2,result.stderr);
 assert.match(result.stderr,/LOG_OUTPUT_ALIAS_DENIED/);
 assert.deepEqual(await readdir(outside),[]);
 assert.equal(fs.existsSync(path.join(base,'child.pid')),false);
});
test('logger refuses a symlinked existing log file without modifying its external target',async t=>{
 const base=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-log-leaf-'));
 t.after(()=>rm(base,{recursive:true,force:true}));
 const outside=path.join(base,'outside-valuable.txt');
 const log=path.join(base,'tunnel.log'),status=path.join(base,'status.json');
 fs.writeFileSync(outside,'external-unchanged',{mode:0o600});
 try{fs.symlinkSync(outside,log);}
 catch(error){if(error?.code==='EPERM'){t.skip('Windows symlink creation requires privilege');return;}throw error;}
 const result=await run([runner,'--log-file',log,
  '--status-file',status,'--',process.execPath,fixture,
  path.join(base,'child.pid'),'1','1024']);
 assert.equal(result.code,2,result.stderr);
 assert.match(result.stderr,/LOG_OUTPUT_FILE_UNSAFE/);
 assert.equal(fs.readFileSync(outside,'utf8'),'external-unchanged');
 assert.equal(fs.existsSync(status),false);
 assert.equal(fs.existsSync(path.join(base,'child.pid')),false);
});
test('Linux log output cannot follow a swapped parent after private-directory admission',async t=>{
 if(process.platform!=='linux'){t.skip('Linux inode-pinned directory test');return;}
 const base=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-postcheck-race-'));
 t.after(()=>rm(base,{recursive:true,force:true}));
 const owner=path.join(base,'owner'),moved=path.join(base,'original');
 const foreign=path.join(base,'foreign'),marker=path.join(base,'race-triggered');
 fs.mkdirSync(owner,{mode:0o700});
 fs.mkdirSync(foreign,{mode:0o700});
 const preload=path.join(base,'simulate-swap.cjs');
 fs.writeFileSync(preload,[
  'const fs=require("node:fs");',
  'const path=require("node:path");',
  'const original=fs.openSync;',
  'let injected=false;',
  'fs.openSync=function(file,flags,...args){',
  '  if(!injected && typeof file==="string"',
  '   && path.basename(file)==="tunnel.log"',
  '   && typeof flags==="number"',
  '   && (flags & fs.constants.O_CREAT)!==0){',
  '    injected=true;',
  '    fs.renameSync(process.env.RC_QA_OWNER_DIR,process.env.RC_QA_MOVED_DIR);',
  '    fs.symlinkSync(process.env.RC_QA_FOREIGN_DIR,process.env.RC_QA_OWNER_DIR,"dir");',
  '    fs.writeFileSync(process.env.RC_QA_SWAP_MARKER,"injected");',
  '  }',
  '  return original.call(this,file,flags,...args);',
  '};'
 ].join('\n'));
 const r=await run([runner,'--log-file',path.join(owner,'tunnel.log'),
  '--status-file',path.join(owner,'status.json'),'--',
  process.execPath,fixture,path.join(base,'child.pid'),'1','1024'],{
   env:{...process.env,NODE_OPTIONS:'--require='+preload,
    RC_QA_OWNER_DIR:owner,RC_QA_MOVED_DIR:moved,
    RC_QA_FOREIGN_DIR:foreign,RC_QA_SWAP_MARKER:marker}
 });
 assert.equal(fs.existsSync(marker),true,'race occurred at the log creation syscall');
 assert.equal(fs.existsSync(path.join(foreign,'tunnel.log')),false,
  'foreign directory must never receive owner log content');
 assert.equal(r.code,2,'swapped public parent should fail closed');
 assert.match(r.stderr,/LOG_OUTPUT_ALIAS_DENIED|LOG_OUTPUT_FILE_UNSAFE/);
 assert.equal(fs.existsSync(path.join(base,'child.pid')),false);
});

test('logger rejects path-like profile ids, relative XDG roots and caller-supplied profile paths before effects', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'rc-tunnel-profile-id-'));
  t.after(() => rm(dir, {recursive:true, force:true}));
  const log = path.join(dir, 'tunnel.log'), status = path.join(dir, 'status.json');
  const pidFile = path.join(dir, 'child.pid');
  const cases = [
    {args:['--profile','../outside'], code:/TUNNEL_PROFILE_INVALID/, env:{}},
    {args:['--profile-file',path.join(dir,'outside.yaml')], code:/unknown argument: --profile-file/, env:{}}
  ];
  if (process.platform === 'win32') {
    cases.push({args:['--profile','owner'], code:/TUNNEL_PROFILE_CONFIG_ROOT_INVALID/, env:{APPDATA:'relative-roaming'}});
    cases.push({args:['--profile','owner'], code:/TUNNEL_PROFILE_CONFIG_ROOT_INVALID/,
      env:{APPDATA:path.join(dir,'other-owners-roaming')}});
  } else {
    cases.push({args:['--profile','owner'], code:/TUNNEL_PROFILE_CONFIG_ROOT_INVALID/, env:{XDG_CONFIG_HOME:'relative-config'}});
    cases.push({args:['--profile','owner'], code:/TUNNEL_PROFILE_CONFIG_ROOT_INVALID|TUNNEL_PROFILE_UNTRUSTED/,
      env:{XDG_CONFIG_HOME:path.dirname(dir)}});
    cases.push({args:['--profile','owner'], code:/TUNNEL_PROFILE_HOME_REQUIRED/,
      env:{HOME:path.join(dir,'spoofed-home')}});
  }
  for (const item of cases) {
    const result = await run([runner, '--log-file', log, '--status-file', status,
      ...item.args, '--', process.execPath, fixture, pidFile, '1', '1024'], {
        env: {...process.env, HOME:process.platform === 'win32' ? dir : os.userInfo().homedir, USERPROFILE:dir,
          CONTROL_PLANE_API_KEY:'synthetic-control', ...item.env}
      });
    assert.equal(result.code, 2, result.stderr);
    assert.match(result.stderr, item.code);
    for (const target of [log, status, pidFile]) assert.equal(fs.existsSync(target), false);
  }
});

test('tunnel log runner rejects nonabsolute or nonfile executable before log mutation', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'rc-tunnel-launch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  for (const exe of [path.basename(process.execPath), dir, path.join(dir, 'missing-executable')]) {
    const log = path.join(dir, 'tunnel.log');
    const status = path.join(dir, 'status.json');
    const pidFile = path.join(dir, 'child.pid');
    const result = await run([runner, '--log-file', log, '--status-file', status,
      '--', exe, fixture, pidFile, '1', '1024']);
    assert.equal(result.code, 2, result.stderr);
    assert.match(result.stderr, /child executable must be an absolute executable file/);
    for (const target of [log, status, pidFile]) assert.equal(fs.existsSync(target), false);
  }
});

test('tunnel log runner rotates without restarting child and preserves the complete stream', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'rc-tunnel-log-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = path.join(dir, 'tunnel-default.log');
  const status = path.join(dir, 'tunnel-default.log.rotation.json');
  const pidFile = path.join(dir, 'child.pid');
  const chunks = 14, chunkBytes = 65536, maxBytes = 262144, maxFiles = 5;

  const result = await run([
    runner,
    '--log-file', log,
    '--status-file', status,
    '--max-bytes', String(maxBytes),
    '--max-files', String(maxFiles),
    '--',
    process.execPath, fixture, pidFile, String(chunks), String(chunkBytes)
  ]);

  assert.equal(result.code, 0, result.stderr);
  const childPid = Number((await readFile(pidFile, 'utf8')).trim());
  assert.ok(Number.isSafeInteger(childPid) && childPid > 0);

  const state = JSON.parse(await readFile(status, 'utf8'));
  assert.equal(state.active, false);
  assert.equal(state.childPid, childPid);
  assert.equal(state.maxBytes, maxBytes);
  assert.equal(state.maxFiles, maxFiles);
  assert.ok(state.rotations >= 3, 'fixture must force multiple live rotations');
  assert.ok(state.archivedFiles <= maxFiles);
  assert.ok(state.currentBytes <= maxBytes);
  assert.equal(state.terminalReason, 'CHILD_EXIT');
  assert.equal(state.errorCode, null);
  assert.ok(!JSON.stringify(state).includes('CONTROL_PLANE_API_KEY'));

  const archiveNames = (await readdir(dir))
    .filter(name => /^tunnel-default[.]log[.]\d+[.]gz$/.test(name))
    .sort((a, b) => Number(b.match(/[.](\d+)[.]gz$/)[1]) - Number(a.match(/[.](\d+)[.]gz$/)[1]));
  assert.ok(archiveNames.length >= 3);
  const parts = [];
  for (const name of archiveNames) parts.push(gunzipSync(await readFile(path.join(dir, name))));
  parts.push(await readFile(log));
  const actual = Buffer.concat(parts);

  assertMergedPipeBytes(actual, { chunks, chunkBytes });
});

test('merged stdout/stderr contract accepts cross-pipe delivery reordering but rejects loss', () => {
  const chunks = 6, chunkBytes = 8;
  const marker = Buffer.from('TUNNEL_CHILD_DONE\n');
  const block = i => Buffer.alloc(chunkBytes, 65 + i);
  const reordered = Buffer.concat([block(0), block(1), block(2), block(3), block(5), marker, block(4)]);
  assertMergedPipeBytes(reordered, { chunks, chunkBytes, marker });

  const lost = Buffer.from(reordered.subarray(1));
  assert.throws(
    () => assertMergedPipeBytes(lost, { chunks, chunkBytes, marker }),
    error => error.code === 'ERR_ASSERTION'
  );
});

test('tunnel log runner bounds and archives an oversized legacy current log before child startup', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'rc-tunnel-log-legacy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = path.join(dir, 'tunnel-default.log');
  const status = path.join(dir, 'tunnel-default.log.rotation.json');
  const pidFile = path.join(dir, 'child.pid');
  const maxBytes = 262144;
  const legacy = Buffer.alloc(maxBytes * 2, 0x4c);
  fs.writeFileSync(log, legacy);

  const result = await run([
    runner, '--log-file', log, '--status-file', status,
    '--max-bytes', String(maxBytes), '--max-files', '2', '--',
    process.execPath, fixture, pidFile, '1', '1024'
  ]);
  assert.equal(result.code, 0, result.stderr);
  const archived = gunzipSync(await readFile(log + '.1.gz'));
  assert.equal(archived.length, maxBytes);
  assertBytesEqual(archived, legacy.subarray(legacy.length - maxBytes), 'only the bounded recent diagnostic tail is retained from legacy oversize logs');
  const state = JSON.parse(await readFile(status, 'utf8'));
  assert.ok(state.rotations >= 1);
  assert.ok(state.archivedFiles <= 2);
});

test('binary failure diagnostics stay bounded while rejecting a one-byte mutation', () => {
  const expected=Buffer.alloc(1048576,65),actual=Buffer.from(expected);actual[524288]=66;
  assert.throws(()=>assertBytesEqual(actual,expected,'injected mismatch'),error=>error.code==='ERR_ASSERTION'&&error.message.length<512&&JSON.parse(error.message).firstMismatch===524288);
  assertBytesEqual(expected,Buffer.from(expected),'identical');
});

test('tunnel logger preserves required control-plane credential but excludes unrelated OpenAI credential before child spawn', async t => {
  const dir = await isolatedOwnerPrivateFixture('rc-tunnel-env-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = path.join(dir, 'tunnel.log');
  const status = path.join(dir, 'status.json');
  const home = path.join(dir, 'home');
  const configRoot = process.platform === 'win32'
    ? path.join(home, 'AppData', 'Roaming') : path.join(home, 'custom-xdg');
  const profileDir = path.join(configRoot, 'tunnel-client');
  if(process.platform==='win32')await ensureWindowsMonitorDirectories([profileDir],{create:true});
  else fs.mkdirSync(profileDir, {recursive:true, mode:0o700});
  await import('node:fs/promises').then(({writeFile}) => writeFile(path.join(profileDir, 'owner.yaml'),
    'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n',{mode:0o600}));
  // Synthetic values only. Report presence booleans, never credential bytes.
  const env = Object.fromEntries(Object.entries(process.env).filter(
    ([key]) => !['CONTROL_PLANE_API_KEY', 'OPENAI_API_KEY'].includes(key.toUpperCase())
  ));
  env.CONTROL_PLANE_API_KEY = 'fixture-control-only';
  env.OpenAI_Api_Key = 'fixture-unrelated';
  const result = await run([
    runner, '--log-file', log, '--status-file', status, '--profile', 'owner', '--',
    process.execPath, '-e',
    "console.log(JSON.stringify({control:process.env.CONTROL_PLANE_API_KEY==='fixture-control-only',unrelated:Object.keys(process.env).some(k=>k.toUpperCase()==='OPENAI_API_KEY')}))"
  ], { env: {...env, HOME:home, USERPROFILE:home,
    XDG_CONFIG_HOME:process.platform==='win32'?process.env.XDG_CONFIG_HOME:configRoot,
    APPDATA:configRoot}, testNativeOwnerHome:home });
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(await readFile(log, 'utf8')), { control: true, unrelated: false });
});

test('owner credential profile rejects a group-writable tunnel directory before child launch',
  {skip:process.platform==='win32'}, async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-profile-mode-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const home=path.join(dir,'home'),configRoot=path.join(home,'custom-xdg');
  const profileDir=path.join(configRoot,'tunnel-client');
  fs.mkdirSync(profileDir,{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(profileDir,'owner.yaml'),
    'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n',{mode:0o600});
  fs.chmodSync(profileDir,0o777);
  const log=path.join(dir,'log.txt'),status=path.join(dir,'status.json');
  const pid=path.join(dir,'child.pid');
  const result=await run([runner,'--log-file',log,'--status-file',status,
    '--profile','owner','--',process.execPath,fixture,pid,'1','1024'],{
      env:{...process.env,HOME:home,USERPROFILE:home,XDG_CONFIG_HOME:configRoot,
        CONTROL_PLANE_API_KEY:'synthetic-mode-guard'},
      testNativeOwnerHome:home
    });
  assert.equal(result.code,2,result.stderr);
  assert.match(result.stderr,/TUNNEL_PROFILE_UNTRUSTED/);
  for(const name of [log,status,pid])assert.equal(fs.existsSync(name),false,name);
});

test('owner tunnel profile rejects writable XDG ancestor even with private YAML',
  {skip:process.platform==='win32'}, async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'rc-tunnel-parent-mode-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const home=path.join(dir,'home'),shared=path.join(home,'shared');
  const configRoot=path.join(shared,'xdg');
  const profileDir=path.join(configRoot,'tunnel-client');
  fs.mkdirSync(profileDir,{recursive:true,mode:0o700});
  fs.chmodSync(shared,0o777);
  fs.writeFileSync(path.join(profileDir,'owner.yaml'),
    'control_plane:\n  api_key: env:CONTROL_PLANE_API_KEY\n',{mode:0o600});
  const log=path.join(dir,'log.txt'),status=path.join(dir,'status.json');
  const pid=path.join(dir,'child.pid');
  const result=await run([runner,'--log-file',log,'--status-file',status,
    '--profile','owner','--',process.execPath,fixture,pid,'1','1024'],{
      env:{...process.env,HOME:home,USERPROFILE:home,XDG_CONFIG_HOME:configRoot,
        CONTROL_PLANE_API_KEY:'synthetic-ancestor-guard'},
      testNativeOwnerHome:home
    });
  assert.equal(result.code,2,result.stderr);
  assert.match(result.stderr,/TUNNEL_PROFILE_UNTRUSTED/);
  for(const name of [log,status,pid])assert.equal(fs.existsSync(name),false,name);
});