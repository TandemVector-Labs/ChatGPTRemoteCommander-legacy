import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const repository = process.cwd();
const linuxOnly = { skip: process.platform !== 'linux' && 'Linux installer execution gate' };
function run(program, args, options = {}) {
  const result = spawnSync(program, args, { encoding: 'utf8', timeout: 30000, windowsHide: true, ...options });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 0, `${program} failed: ${result.stdout}\n${result.stderr}`);
  return result.stdout.trim();
}
function write(file, text, executable = false) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, text, { mode: 0o600 });
  if (executable) fs.chmodSync(file, 0o755);
}
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-linux-install-isolation-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, 'source'), target = path.join(root, 'custom-install');
  fs.mkdirSync(source, { mode: 0o700 });
  for (const name of ['config.json', 'tools/build-candidate-config.mjs', 'tools/capability-migrate.mjs', 'tools/json-field.mjs', 'tools/tunnel-client-pin.json', 'tools/cua-driver-pin.json', 'src/capability-profile.mjs', 'src/project-runner-config.mjs', 'src/no-codex-policy.mjs', 'src/pinned-power-file-read.mjs', 'src/pinned-file-read-sync.mjs', 'src/delivery-store.mjs', 'src/platform.mjs']) {
    write(path.join(source, name), fs.readFileSync(path.join(repository, name)));
  }
  for (const helper of ['install-tunnel-client-linux.sh','install-cua-driver-linux.sh']) {
    write(path.join(source,'tools',helper),fs.readFileSync(path.join(repository,'tools',helper)),true);
  }
  // Test-only pins correspond to harmless local fixture executables. Production
  // pins in the repository are never changed and the offline test still checks hashes.
  const arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  const tunnelPin=JSON.parse(fs.readFileSync(path.join(source,'tools/tunnel-client-pin.json'),'utf8'));
  const cuaPin=JSON.parse(fs.readFileSync(path.join(source,'tools/cua-driver-pin.json'),'utf8'));
  const tunnelAsset=tunnelPin.assets['linux-'+arch], cuaAsset=cuaPin.assets['linux-'+arch];
  const tunnelBody='#!/bin/sh\nprintf "%s\\n" "'+tunnelPin.version+'+'+tunnelPin.upstreamCommit+'"\n';
  const companionBody='#!/bin/sh\nexit 0\n';
  const cuaBody='#!/bin/sh\nprintf "%s\\n" "cua-driver '+cuaPin.version+'"\n';
  const hash=s=>createHash('sha256').update(s).digest('hex');
  tunnelAsset.binarySha256=hash(tunnelBody);
  tunnelAsset.cloudflaredSha256=hash(companionBody);
  cuaAsset.binarySha256=hash(cuaBody);
  write(path.join(source,'tools/tunnel-client-pin.json'),JSON.stringify(tunnelPin));
  write(path.join(source,'tools/cua-driver-pin.json'),JSON.stringify(cuaPin));
  write(path.join(source, 'package.json'), '{"type":"module"}\n');
  write(path.join(source, '.gitignore'), 'config.local.json\nvar/\ntools/tunnel-client-v*/\n');
  const requiredScripts = ['install.sh', 'connect-chatgpt-account.sh', 'run-server.sh', 'autostart-linux.sh',
    'supervisor-routing-linux.sh', 'enable-autostart-linux.sh', 'disable-autostart-linux.sh',
    'tools/gui-control-linux.py', 'tools/install-gnome-gui-extension.sh'];
  for (const name of requiredScripts) write(path.join(source, name), '#!/bin/sh\nprintf unexpected > "$RC_INSTALL_EFFECTS"\nexit 91\n', true);
  write(path.join(source, 'auto-update-linux.sh'), '#!/bin/sh\nprintf updater > "$RC_INSTALL_EFFECTS"\nexit 91\n', true);
  const git = (...args) => run('git', args, { cwd: source });
  git('init'); git('config', 'user.name', 'Installer Fixture'); git('config', 'user.email', 'fixture@example.invalid');
  git('add', '.'); git('commit', '-m', 'fixture');
  run('bash', ['-c', 'umask 077; exec git clone --no-hardlinks "$1" "$2"', 'qa-fixture', source, target]);
  write(path.join(source, 'updated.txt'), 'new source revision\n');
  git('add', 'updated.txt'); git('commit', '-m', 'fixture update');
  const commit = git('rev-parse', 'HEAD');
  const tunnelDir=path.join(target,'tools','tunnel-client-v'+tunnelPin.version+'-linux-'+arch);
  write(path.join(tunnelDir,'tunnel-client'),tunnelBody,true);
  write(path.join(tunnelDir,'cloudflared'),companionBody,true);
  const cuaDir=path.join(target,'var','isolated','data','chatgpt-remote-commander','adapters','cua-driver','v'+cuaPin.version);
  write(path.join(cuaDir,'cua-driver'),cuaBody,true);
  write(path.join(cuaDir,'.verified-archive-sha256'),cuaAsset.sha256+'\n');
  const bin = path.join(root, 'bin'), effects = path.join(root, 'unexpected-effects'), npmCalls = path.join(root, 'npm-calls');
  write(path.join(bin, 'npm'), '#!/bin/sh\nprintf "%s\\n" "$*" >> "$RC_INSTALL_NPM_CALLS"\nexit 0\n', true);
  for (const name of ['curl', 'systemctl', 'nohup', 'gnome-extensions']) {
    write(path.join(bin, name), '#!/bin/sh\nprintf unexpected > "$RC_INSTALL_EFFECTS"\nexit 92\n', true);
  }
  const state = path.join(root, 'production-state');
  const productionData=path.join(root,'production-data');
  const route = path.join(state, 'chatgpt-remote-commander/routing/default.json');
  const activeConfig = path.join(root, 'production-config.json');
  write(route, JSON.stringify({ active: { configPath: activeConfig }, protected: 'production route' }) + '\n');
  write(activeConfig, '{"protected":"production config"}\n');
  const installedScript = path.join(root, 'installer-under-test.sh');
  write(installedScript, fs.readFileSync(path.join(repository, 'install.sh')), true);
  const env = { ...process.env, PATH: bin + path.delimiter + process.env.PATH,
    XDG_STATE_HOME: state, XDG_DATA_HOME: productionData, TMPDIR: root, REMOTE_COMMANDER_REPO_URL: source,
    RC_INSTALL_EFFECTS: effects, RC_INSTALL_NPM_CALLS: npmCalls };
  return { root, target, commit, route, activeConfig, installedScript, env, effects, npmCalls, productionData };
}

for (const mode of ['standard', 'power']) test(`Linux custom no-start ${mode} reuse leaves production routing/config/services/GUI untouched`, linuxOnly, t => {
  const f = fixture(t);
  const routeBefore = fs.readFileSync(f.route), configBefore = fs.readFileSync(f.activeConfig);
  const alias = path.join(f.root, 'custom-alias');
  fs.symlinkSync(f.target, alias, 'dir');
  const args = [f.installedScript, '--install-dir', alias, '--source-ref', 'HEAD', '--expected-commit', f.commit, `--${mode}-mode`];
  let saved;
  for (let repeat = 0; repeat < 2; repeat++) {
    const output = run('bash', repeat ? args.slice(0, -1) : args, { cwd: f.root, env: f.env });
    assert.match(output, /Updating isolated\/custom checkout in place without global routing mutation/);
    assert.match(output, /INSTALL_PASS/);
    assert.ok(output.includes(`Mode: ${mode === 'power' ? 'FULL_POWER' : 'STANDARD'}`));
    if (mode === 'power') assert.match(output, /Linux GUI registration deferred/);
    assert.equal(run('git', ['rev-parse', 'HEAD'], { cwd: f.target }), f.commit);
    assert.deepEqual(fs.readFileSync(f.route), routeBefore);
    assert.deepEqual(fs.readFileSync(f.activeConfig), configBefore);
    assert.equal(fs.existsSync(f.effects), false, 'no updater, network, service or GUI operation may run');
    assert.equal(fs.existsSync(f.productionData),false,'custom CUA provisioning cannot write to shared owner data');
    const config = JSON.parse(fs.readFileSync(path.join(f.target, 'config.local.json')));
    const privateRoot = path.join(f.target, 'var/isolated') + path.sep;
    for (const location of repeat ? [] : [config.runtimeState, config.auditLog, config.powerMode.backupRoot,
      ...(config.durableWorkflows?.enabled ? [config.durableWorkflows.directory] : []),
      config.durableDelivery.directory]) {
      assert.equal(typeof location, 'string');
      assert.ok(location.startsWith(privateRoot), `state must stay local to custom installation: ${location}`);
    }
    assert.equal(fs.existsSync(path.join(f.target, 'var/isolated/routing/default.json')), false);
    if (!repeat) {
      assert.deepEqual(config.allowedRoots, [path.join(f.target, 'workspace')]);
      config.allowedRoots = [path.join(f.root, 'user-selected-workspace')];
      config.allowedPrograms = ['node'];
      config.deviceName = 'custom-device-kept';
      config.port = 49531;
      config.instance = { profile: 'custom-profile', isolated: true };
      config.capabilityProfile.id = 'custom-profile';
      config.runtimeState = path.join(f.root, 'explicit-state/runtime.json');
      config.auditLog = path.join(f.root, 'explicit-state/audit.jsonl');
      config.powerMode.backupRoot = path.join(f.root, 'explicit-state/backups');
      config.durableWorkflows.directory = path.join(f.root, 'explicit-state/workflows');
      config.durableWorkflows.runner = { enabled: false, kind: 'codex', model: 'pinned-model', maxPlannerCalls: 7 };
      config.capabilityProfile.disabledCapabilities = ['shell.execute'];
      config.powerMode.allowShell = false;
      saved = config;
      write(path.join(f.target, 'config.local.json'), JSON.stringify(config));
      write(path.join(f.target, 'var/isolated/workflow-sentinel'), 'preserved');
      write(path.join(config.durableWorkflows.directory, 'workflows.sqlite'), 'must not be opened or migrated');
      write(config.runtimeState, 'must not be opened');
      write(config.auditLog, 'must not be appended');
    } else {
      assert.deepEqual(config.allowedRoots, saved.allowedRoots);
      assert.deepEqual(config.allowedPrograms, saved.allowedPrograms);
      assert.equal(config.deviceName, saved.deviceName);
      for (const key of ['host', 'port', 'instance', 'runtimeState', 'auditLog']) assert.deepEqual(config[key], saved[key]);
      assert.equal(config.capabilityProfile.id, saved.capabilityProfile.id);
      assert.equal(config.powerMode.backupRoot, saved.powerMode.backupRoot);
      assert.equal(config.durableWorkflows.directory, saved.durableWorkflows.directory);
      assert.equal(config.durableWorkflows.runner.enabled, false);
      assert.equal(config.durableWorkflows.runner.autoTick, false);
      assert.equal(config.durableWorkflows.runner.kind, 'disabled');
      assert.deepEqual(config.durableWorkflows.runner.provider, { kind: 'disabled', reason: 'NO_CODEX_VIA_COMMANDER' });
      assert.equal(config.durableWorkflows.runner.model, saved.durableWorkflows.runner.model);
      assert.equal(config.durableWorkflows.runner.maxPlannerCalls, saved.durableWorkflows.runner.maxPlannerCalls);
      assert.deepEqual(config.capabilityProfile.disabledCapabilities, saved.capabilityProfile.disabledCapabilities);
      assert.equal(config.powerMode.allowShell, false);
      assert.equal(fs.existsSync(config.allowedRoots[0]), false, 'preserving a configured root must not create it');
      assert.equal(fs.readFileSync(path.join(f.target, 'var/isolated/workflow-sentinel'), 'utf8'), 'preserved');
      assert.equal(fs.readFileSync(path.join(config.durableWorkflows.directory, 'workflows.sqlite'), 'utf8'), 'must not be opened or migrated');
      assert.equal(fs.readFileSync(config.runtimeState, 'utf8'), 'must not be opened');
      assert.equal(fs.readFileSync(config.auditLog, 'utf8'), 'must not be appended');
      assert.equal(fs.existsSync(config.powerMode.backupRoot), false);
    }
  }
  assert.deepEqual(fs.readFileSync(f.npmCalls, 'utf8').trim().split('\n'), ['run check:qualification', 'run test:qualification', `run audit:staged -- ${f.commit}`, 'run check:qualification', 'run test:qualification', `run audit:staged -- ${f.commit}`]);
});


test('Linux custom no-start skip-tunnel-client fails closed when pinned client is missing', linuxOnly, t => {
  const f = fixture(t);
  const arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  fs.rmSync(path.join(f.target, `tools/tunnel-client-v${JSON.parse(fs.readFileSync(path.join(f.target,'tools/tunnel-client-pin.json'),'utf8')).version}-linux-${arch}`), { recursive: true, force: true });
  const routeBefore = fs.readFileSync(f.route);
  const result = spawnSync('bash', [f.installedScript, '--install-dir', f.target, '--source-ref', 'HEAD',
    '--expected-commit', f.commit, '--standard-mode', '--skip-tunnel-client'], {
    cwd: f.root, env: f.env, encoding: 'utf8', timeout: 30000
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 1, `missing pinned client must reject installation: ${result.stdout}\n${result.stderr}`);
  assert.match(result.stderr, /TUNNEL_CLIENT_EXISTING_PROVENANCE_INVALID/);
  assert.doesNotMatch(result.stdout, /INSTALL_PASS/);
  assert.equal(fs.existsSync(f.effects), false, 'missing pinned client must not invoke curl or mutate production services');
  assert.deepEqual(fs.readFileSync(f.route), routeBefore, 'failed install must preserve routing');
  assert.equal(fs.existsSync(f.npmCalls), false, 'missing binary rejects before qualification begins');
});

test('Linux existing custom installation with explicit start retains candidate-first path', linuxOnly, t => {
  const f = fixture(t);
  const routeBefore = fs.readFileSync(f.route);
  const result = spawnSync('bash', [f.installedScript, '--install-dir', f.target, '--source-ref', 'HEAD',
    '--expected-commit', f.commit, '--standard-mode', '--start-server'], {
    cwd: f.root, env: f.env, encoding: 'utf8', timeout: 30000
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 91, `fixture updater must be reached: ${result.stdout}\n${result.stderr}`);
  assert.equal(fs.readFileSync(f.effects, 'utf8'), 'updater');
  assert.deepEqual(fs.readFileSync(f.route), routeBefore);
  assert.equal(fs.existsSync(f.npmCalls), false, 'in-place gates must not replace explicit candidate-first update');
});

test('Linux canonical installation reached through an alias retains candidate-first no-start behavior', linuxOnly, t => {
  const f = fixture(t);
  const alias = path.join(f.root, 'canonical-alias');
  fs.symlinkSync(f.target, alias, 'dir');
  // Substitute only the canonical-home lookup; real readlink still resolves
  // the supplied alias. No files or environment under the real home change.
  const realReadlink = run('sh', ['-c', 'command -v readlink']);
  write(path.join(f.root, 'bin/readlink'), '#!/bin/sh\nfor item do last="$item"; done\nif [ "$last" = "$RC_CANONICAL_LOOKUP" ]; then\n  printf "%s\\n" "$RC_CANONICAL_FIXTURE"\nelse\n  exec "$RC_REAL_READLINK" "$@"\nfi\n', true);
  const routeBefore = fs.readFileSync(f.route);
  const result = spawnSync('bash', [f.installedScript, '--install-dir', alias, '--source-ref', 'HEAD',
    '--expected-commit', f.commit, '--standard-mode'], {
    cwd: f.root, env: { ...f.env, RC_REAL_READLINK: realReadlink, RC_CANONICAL_FIXTURE: f.target,
      RC_CANONICAL_LOOKUP: path.join(os.homedir(), '.local/share/ChatGPTRemoteCommander') },
    encoding: 'utf8', timeout: 30000
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 91, `canonical updater must be reached: ${result.stdout}\n${result.stderr}`);
  assert.equal(fs.readFileSync(f.effects, 'utf8'), 'updater');
  assert.deepEqual(fs.readFileSync(f.route), routeBefore);
  assert.equal(fs.existsSync(f.npmCalls), false);
});


function installFailureFixture(t) {
  const f = fixture(t);
  const source = path.join(f.root, 'source');
  // This stub guarantees a post-checkout, pre-activation failure without any
  // network access or privileged operations.
  write(path.join(source, 'tools/install-tunnel-client-linux.sh'),
    "#!/bin/sh\nprintf 'FIXTURE_TUNNEL_FAILURE\\n' >&2\nexit 79\n", true);
  run('git', ['add', 'tools/install-tunnel-client-linux.sh'], { cwd: source });
  run('git', ['commit', '-m', 'test: simulate preactivation dependency failure'], { cwd: source });
  const commit = run('git', ['rev-parse', 'HEAD'], { cwd: source });
  return { ...f, source, commit };
}

test('new Linux installation quarantines only its own incomplete checkout after dependency failure', linuxOnly, t => {
  const f = installFailureFixture(t);
  // fixture() creates an older existing test installation; discard only this
  // fixture-owned directory to exercise true first installation semantics.
  fs.rmSync(f.target, { recursive: true, force: true });
  const route = fs.readFileSync(f.route), config = fs.readFileSync(f.activeConfig);
  const result = spawnSync('bash', [f.installedScript, '--install-dir', f.target, '--source-ref', 'HEAD',
    '--expected-commit', f.commit, '--standard-mode'], { cwd: f.root, env: f.env, encoding: 'utf8', timeout: 30000 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 79, result.stdout + '\n' + result.stderr);
  assert.match(result.stderr, /FIXTURE_TUNNEL_FAILURE/);
  assert.match(result.stderr, /FRESH_INSTALL_QUARANTINED/);
  assert.equal(fs.existsSync(f.target), false, 'failed new installation must not remain active at target');
  const quarantines = fs.readdirSync(f.root).filter(name => name.startsWith('custom-install.failed-install-'));
  assert.equal(quarantines.length, 1, 'preserve exactly one recoverable quarantine');
  const saved = path.join(f.root, quarantines[0]);
  assert.equal(run('git', ['rev-parse', 'HEAD'], { cwd: saved }), f.commit);
  assert.equal(fs.existsSync(path.join(saved, 'config.local.json')), false);
  assert.deepEqual(fs.readFileSync(f.route), route);
  assert.deepEqual(fs.readFileSync(f.activeConfig), config);
  assert.equal(fs.existsSync(f.effects), false, 'no production services or GUIs may be touched');
});

test('existing custom Linux install is preserved when a later dependency fails', linuxOnly, t => {
  const f = installFailureFixture(t);
  const sentinel = path.join(f.target, 'owner-sentinel');
  write(sentinel, 'user data must survive\n');
  const before = fs.readFileSync(sentinel);
  const result = spawnSync('bash', [f.installedScript, '--install-dir', f.target, '--source-ref', 'HEAD',
    '--expected-commit', f.commit, '--standard-mode'], { cwd: f.root, env: f.env, encoding: 'utf8', timeout: 30000 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 79, result.stdout + '\n' + result.stderr);
  assert.match(result.stderr, /FIXTURE_TUNNEL_FAILURE/);
  assert.doesNotMatch(result.stderr, /FRESH_INSTALL_QUARANTINED/);
  assert.equal(fs.existsSync(f.target), true);
  assert.deepEqual(fs.readFileSync(sentinel), before);
  assert.equal(run('git', ['rev-parse', 'HEAD'], { cwd: f.target }), f.commit);
  assert.equal(fs.readdirSync(f.root).filter(name => name.startsWith('custom-install.failed-install-')).length, 0);
  assert.equal(fs.existsSync(f.effects), false);
});


test('portable Node reuses a patched runtime offline only without explicit prerequisite refresh',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-bootstrap-reuse-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const body=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const funcs=body.slice(body.indexOf('node_version_patched() {'),body.indexOf('ensure_node_path() {'));
 write(path.join(dir,'functions.sh'),funcs);
 const arch=process.arch==='arm64'?'arm64':'x64';
 const release='node-v22.23.5-linux-'+arch;
 write(path.join(dir,'.runtime',release,'bin','node'),'#!/bin/sh\nprintf "v22.23.5\\n"\n',true);
 write(path.join(dir,'.runtime',release,'bin','npm'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 write(path.join(dir,'.runtime',release,'bin','npx'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 fs.symlinkSync(release,path.join(dir,'.runtime','node-current'));
 write(path.join(dir,'stale-bin','node'),'#!/bin/sh\nprintf "v22.23.2\\n"\n',true);
 const script=['set -euo pipefail','source "$1/functions.sh"','INSTALL_DIR="$1"','INSTALL_PREREQS=0',
  'need(){ command -v "$1" >/dev/null 2>&1; }',
  'curl_fetch(){ printf called > "$INSTALL_DIR/unexpected"; return 33; }',
  'install_portable_node',
  'test "$(node --version)" = v22.23.5',
  'test "$(readlink "$INSTALL_DIR/.runtime/node-current")" = "node-v22.23.5-linux-"$(uname -m | sed "s/x86_64/x64/;s/aarch64/arm64/")',
  'test ! -e "$INSTALL_DIR/unexpected"','echo REUSE_PASS'].join('\n');
 const proc=spawnSync('bash',['-c',script,'bash',dir],{encoding:'utf8',timeout:10000,
   env:{...process.env,PATH:path.join(dir,'stale-bin')+':'+process.env.PATH}});
 assert.equal(proc.status,0,proc.stdout+'\n'+proc.stderr);
 assert.match(proc.stdout,/REUSE_PASS/);
});

test('portable Node refresh checks upstream and reuses an already latest LTS without downloading',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-bootstrap-reuse-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const body=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const funcs=body.slice(body.indexOf('node_version_patched() {'),body.indexOf('ensure_node_path() {'));
 write(path.join(dir,'functions.sh'),funcs);
 const arch=process.arch==='arm64'?'arm64':'x64';
 const release='node-v26.14.0-linux-'+arch;
 write(path.join(dir,'.runtime',release,'bin','node'),'#!/bin/sh\nprintf "v26.14.0\\n"\n',true);
 write(path.join(dir,'.runtime',release,'bin','npm'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 write(path.join(dir,'.runtime',release,'bin','npx'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 fs.symlinkSync(release,path.join(dir,'.runtime','node-current'));
 write(path.join(dir,'stale-bin','node'),'#!/bin/sh\nprintf "v22.23.2\\n"\n',true);
 const script=['set -euo pipefail','source "$1/functions.sh"','INSTALL_DIR="$1"','INSTALL_PREREQS=1',
  'need(){ command -v "$1" >/dev/null 2>&1; }',
  'curl_fetch(){ case "$1" in */index.json) printf \'[{"version":"v26.14.0","lts":"Lithium","files":["linux-x64","linux-arm64"]}]\';; *) printf called > "$INSTALL_DIR/unexpected"; return 33;; esac; }',
  'install_portable_node',
  'test "$(node --version)" = v26.14.0',
  'test "$(readlink "$INSTALL_DIR/.runtime/node-current")" = "node-v26.14.0-linux-"$(uname -m | sed "s/x86_64/x64/;s/aarch64/arm64/")',
  'test ! -e "$INSTALL_DIR/unexpected"','echo UP_TO_DATE_LTS_PASS'].join('\n');
 const proc=spawnSync('bash',['-c',script,'bash',dir],{encoding:'utf8',timeout:10000,
   env:{...process.env,PATH:path.join(dir,'stale-bin')+':'+process.env.PATH}});
 assert.equal(proc.status,0,proc.stdout+'\n'+proc.stderr);
 assert.match(proc.stdout,/UP_TO_DATE_LTS_PASS/);
});

test('portable Node selects highest supported LTS from fresh upstream index, not old 22.x',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-lts-selector-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const body=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 write(path.join(dir,'functions.sh'),body.slice(body.indexOf('node_version_patched() {'),body.indexOf('ensure_node_path() {')));
 const script=['set -euo pipefail','source "$1/functions.sh"',
  'rows=\'[{"version":"v22.23.5","lts":"Jod","files":["linux-x64"]},{"version":"v26.14.0","lts":"Lithium","files":["linux-x64"]},{"version":"v27.0.0","lts":false,"files":["linux-x64"]},{"version":"v24.22.1","lts":"Krypton","files":["linux-x64"]}]\'',
  'test "$(printf "%s" "$rows" | node_lts_latest_compatible linux-x64)" = v26.14.0',
  'if printf "%s" "$rows" | node_lts_latest_compatible linux-arm64 >/dev/null 2>&1; then exit 31; fi',
  'echo LATEST_LTS_SELECTOR_PASS'].join('\n');
 const p2=spawnSync('bash',['-c',script,'bash',dir],{encoding:'utf8',timeout:10000});
 assert.equal(p2.status,0,p2.stdout+'\n'+p2.stderr);
 assert.match(p2.stdout,/LATEST_LTS_SELECTOR_PASS/);
});

test('portable Node refuses untrusted current link without fetching or replacing it',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-bootstrap-bad-link-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const src=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const body=src.slice(src.indexOf('node_version_patched() {'),src.indexOf('ensure_node_path() {'));
 write(path.join(dir,'functions.sh'),body);
 fs.mkdirSync(path.join(dir,'.runtime'),{recursive:true});
 fs.symlinkSync('../untrusted',path.join(dir,'.runtime','node-current'));
 const script=['set -euo pipefail','source "$1/functions.sh"','INSTALL_DIR="$1"','INSTALL_PREREQS=1',
  'need(){ return 1; }',
  'curl_fetch(){ printf touched > "$INSTALL_DIR/unexpected"; return 97; }',
  'if install_portable_node > "$INSTALL_DIR/output" 2>&1; then exit 42; fi',
  'grep -q NODE_BOOTSTRAP_CURRENT_CONFLICT "$INSTALL_DIR/output"',
  'test "$(readlink "$INSTALL_DIR/.runtime/node-current")" = ../untrusted',
  'test ! -e "$INSTALL_DIR/unexpected"','echo UNTRUSTED_DENIED_PASS'].join('\n');
 const output=run('bash',['-c',script,'bash',dir]);
 assert.match(output,/UNTRUSTED_DENIED_PASS/);
});

test('portable Node refresh refuses wrong keyring without replacing a valid older LTS',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-bootstrap-reject-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const source=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const body=source.slice(source.indexOf('node_version_patched() {'),source.indexOf('ensure_node_path() {'));
 write(path.join(dir,'functions.sh'),body);
 const pin=fs.readFileSync(path.join(repository,'tools/node-release-keyring.json'),'utf8');
 write(path.join(dir,'tools/node-release-keyring.json'),pin);
 const arch=process.arch==='arm64'?'arm64':'x64';
 const stem='node-v22.23.5-linux-'+arch;
 write(path.join(dir,'.runtime',stem,'bin','node'),'#!/bin/sh\nprintf "v22.23.5\\n"\n',true);
 write(path.join(dir,'.runtime',stem,'bin','npm'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 write(path.join(dir,'.runtime',stem,'bin','npx'),'#!/bin/sh\nprintf "10.0.0\\n"\n',true);
 write(path.join(dir,'.runtime',stem,'marker'),'old');
 fs.symlinkSync(stem,path.join(dir,'.runtime','node-current'));
 const result=spawnSync('bash',['-c',[
 'set -euo pipefail','source "$1/functions.sh"','INSTALL_DIR="$1"','INSTALL_PREREQS=1',
 'need(){ [[ "$1" != node ]]; }',
 'curl_fetch(){ case "$1" in */index.json) printf \'[{"version":"v26.14.0","lts":"Lithium","files":["linux-x64","linux-arm64"]}]\';; */pubring.kbx) printf wrong > "$3"; printf yes > "$INSTALL_DIR/keyring_requested";; *) printf unexpected > "$INSTALL_DIR/unexpected"; return 5;; esac; }',
 'if install_portable_node > "$INSTALL_DIR/output" 2>&1; then exit 42; fi',
 'test -f "$INSTALL_DIR/keyring_requested"',
 'test "$(readlink "$INSTALL_DIR/.runtime/node-current")" = "'+stem+'"',
 'test -f "$INSTALL_DIR/.runtime/'+stem+'/marker"',
 'test ! -e "$INSTALL_DIR/unexpected"','test -z "$(find "$INSTALL_DIR/.runtime" -maxdepth 1 -name ".node-stage.*" -print)"',
 'echo KEYRING_REJECT_PASS'
 ].join('\n'),'bash',dir],{encoding:'utf8',timeout:10000});
 assert.equal(result.status,0,result.stdout+'\n'+result.stderr+'\n'+fs.readFileSync(path.join(dir,'output'),'utf8'));
 assert.match(result.stdout,/KEYRING_REJECT_PASS/);
 assert.equal(fs.readFileSync(path.join(dir,'.runtime',stem,'marker'),'utf8'),'old');
});


test('APT bootstrap delegates safe planning, applies once and verifies package status',linuxOnly,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-apt-bootstrap-test-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const source=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const server=fs.readFileSync(path.join(repository,'server-install-linux.sh'),'utf8');
 const shellBlock=source.slice(source.indexOf('    # APT owns dependency resolution'),source.indexOf('  elif need dnf; then',source.indexOf('    # APT owns dependency resolution')));
 const serverBlock=server.slice(server.indexOf('    # APT owns dependency resolution'),server.indexOf('  elif need dnf; then',server.indexOf('    # APT owns dependency resolution')));
 assert.equal(serverBlock,shellBlock.replaceAll('$sudo_cmd ','as_root '),'standalone bootstrap APT policies must stay aligned');
 write(path.join(dir,'functions.sh'),source.slice(source.indexOf('install_os_packages() {'),source.indexOf('invoke_existing_safe_update() {')));
 const script=[
 'set -euo pipefail','source "$1/functions.sh"','INSTALL_PREREQS=1','scenario="$2"','export scenario',
 'id(){ printf "0\\n"; }','need(){ [[ "$1" == apt-get ]]; }','sleep(){ :; }',
 'apt-get(){ printf "%s\\n" "$*" >> "$QA_LOG"; if [[ "$*" == *" update" ]]; then [[ "$scenario" != refresh ]]; elif [[ "$*" == *--simulate* ]]; then if [[ "$scenario" == remove ]]; then echo "Remv curl"; elif [[ "$scenario" == solver ]]; then return 100; else echo "0 to remove"; fi; else [[ "$scenario" != effect ]]; fi; }',
 'env(){ shift; "$@"; }',
 'dpkg(){ [[ "$*" == --print-architecture ]] && printf "amd64\\n"; }',
 'dpkg-query(){ local p="${@: -1}"; case "$scenario" in post) printf "%s|amd64|install ok unpacked|1\\n" "$p";; mixed) printf "%s|amd64|install ok installed|1\\n%s|i386|install ok installed|1\\n" "$p" "$p";; foreign) printf "%s|i386|install ok installed|1\\n" "$p";; all) printf "%s|all|install ok installed|1\\n" "$p";; ambiguous) printf "%s|amd64|install ok installed|1\\n%s|all|install ok installed|1\\n" "$p" "$p";; duplicate) printf "%s|amd64|install ok installed|1\\n%s|amd64|install ok installed|1\\n" "$p" "$p";; malformed) printf "%s|amd64|install ok installed|1|unexpected\\n" "$p";; *) printf "%s|amd64|install ok installed|1\\n" "$p";; esac; }',
 'export QA_LOG="$1/log"'
 ].join('\n');
 // Use a normal named environment variable; mock only the package manager
 // boundary and never touch the real package database.
 const fixed=script;
 for(const scenario of ['ok','refresh','remove','solver','effect','post','mixed','foreign','all','ambiguous','duplicate','malformed']){
  fs.writeFileSync(path.join(dir,'log'),'');
  const output=run('bash',['-c',fixed+'\nif install_os_packages; then echo SUCCESS; else echo REJECT; fi','bash',dir,scenario]);
  const calls=fs.readFileSync(path.join(dir,'log'),'utf8').trim().split('\n');
  const effects=calls.filter(x=>x.includes('install -y'));
  assert.equal(effects.length,['ok','effect','post','mixed','foreign','all','ambiguous','duplicate','malformed'].includes(scenario)?1:0,scenario);
  assert.equal(calls.filter(x=>x.endsWith(' update')).length,scenario==='refresh'?3:1);
  assert.match(output,['ok','mixed','all'].includes(scenario)?/SUCCESS/:/REJECT/);
  for(const line of calls.filter(x=>x.includes(' install '))){
   assert.match(line,/--no-remove --no-install-recommends/);
   assert.match(line,/\bgpgv\b/);
  }
 }
});


test('Linux Firefox FULL_POWER bootstrap never creates a public browser profile',linuxOnly,t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-firefox-private-root-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 fs.chmodSync(root,0o755);
 const source=fs.readFileSync(path.join(repository,'install.sh'),'utf8');
 const start=source.indexOf('ensure_private_browser_profile_root() {');
 const back=source.indexOf('ensure_browser_backend() {');
 const end=source.indexOf('install_tunnel_client() {');
 assert.ok(back>0&&end>back,'installer Firefox bootstrap function must exist');
 write(path.join(root,'functions.sh'),source.slice(start>=0&&start<back?start:back,end));
 for(const name of ['firefox','geckodriver'])write(path.join(root,'bin',name),'#!/bin/sh\nexit 0\n',true);
 const script=[
  'set -euo pipefail',
  'QA_ROOT="$1"; export HOME="$QA_ROOT/home" XDG_STATE_HOME="$QA_ROOT/home/state"',
  'source "$QA_ROOT/../functions.sh"',
  'command(){ [[ "$1" == -v ]] || { builtin command "$@"; return; }; case "$2" in firefox|geckodriver) printf "%s\\n" "$QA_ROOT/../bin/$2";; *) return 1;; esac; }',
  'CUSTOM_NO_START=0; POWER_MODE=1; STANDARD_MODE=0; INSTALL_DIR="$QA_ROOT/core"; BROWSER_PROFILE_ROOT=""; BROWSER_EXECUTABLE=""',
  'umask "$2"',
  'ensure_browser_backend',
  'printf "MASK=%s\\n" "$(umask)"'
 ].join('\n');
 const runProbe=(suffix,mask,execute=true)=>{
  const probeRoot=path.join(root,suffix);
  fs.mkdirSync(path.join(probeRoot,'home'),{recursive:true,mode:0o755});
  fs.chmodSync(probeRoot,0o755);
  fs.chmodSync(path.join(probeRoot,'home'),0o755);
  fs.mkdirSync(path.join(probeRoot,'core'),{mode:0o755});
  fs.mkdirSync(path.join(probeRoot,'core','.runtime'),{mode:0o755});
  const result=execute?spawnSync('bash',['-c',script,'firefox-qa',probeRoot,mask],{encoding:'utf8',timeout:10000}):null;
  if(result)assert.equal(result.error,undefined,result.error?.message);
  return {result,probeRoot,privateBase:path.join(probeRoot,'home','state','chatgpt-remote-commander')};
 };
 for(const mask of ['022','077']){
  const {result,probeRoot,privateBase}=runProbe('fresh-'+mask,mask);
  assert.equal(result.status,0,result.stdout+'\n'+result.stderr);
  assert.match(result.stdout,/BROWSER_BACKEND_PASS backend=firefox-webdriver/);
  const profile=path.join(privateBase,'browser-profiles');
  assert.equal(fs.statSync(privateBase).mode&0o777,0o700,'private state root must not be readable by others');
  assert.equal(fs.statSync(profile).mode&0o777,0o700,'Firefox owner profile must remain private');
  assert.equal(fs.statSync(path.join(probeRoot,'core','.runtime')).mode&0o777,0o755,'public Core/Node must remain readable for unprivileged qualification');
  assert.match(result.stdout,new RegExp('MASK=0*'+mask+'$','m'),'Firefox setup cannot change caller umask');
 }
 {
  const {probeRoot,privateBase}=runProbe('existing-public','022',false);
  fs.mkdirSync(privateBase,{recursive:true,mode:0o755});
  fs.chmodSync(privateBase,0o755);
  const result=spawnSync('bash',['-c',script,'firefox-qa',probeRoot,'022'],{encoding:'utf8',timeout:10000});
  assert.notEqual(result.status,0,'existing permissive state directory must fail closed');
  assert.equal(fs.statSync(privateBase).mode&0o777,0o755,'installer must not silently mutate previously existing state');
  assert.equal(fs.existsSync(path.join(privateBase,'browser-profiles')),false,'no private child may be created beneath untrusted public parent');
 }
 {
  const {probeRoot,privateBase}=runProbe('alias-parent','022',false);
  const outside=path.join(probeRoot,'outside');
  fs.mkdirSync(outside,{mode:0o700});
  fs.mkdirSync(path.dirname(privateBase),{recursive:true,mode:0o700});
  fs.symlinkSync(outside,privateBase,'dir');
  const result=spawnSync('bash',['-c',script,'firefox-qa',probeRoot,'022'],{encoding:'utf8',timeout:10000});
  assert.notEqual(result.status,0,'symlinked private state directory must be rejected');
  assert.equal(fs.existsSync(path.join(outside,'browser-profiles')),false);
 }
});
