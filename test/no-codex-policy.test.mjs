import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  assertNoCodexCommand,
  assertNoCodexDelegatingScript,
  assertNoCodexExecutable,
  assertNoCodexShellDelegation,
  commanderChildEnv,
  codexLaunchAuthorized,
  delegationRequirement,
  delegationStatus,
  isCodexExecutable,
  NO_CODEX_POLICY
} from '../src/no-codex-policy.mjs';

const POLICY_CODE='CODEX_DELEGATION_FORBIDDEN';

test('Codex executables and private/package paths are recognized', () => {
  for (const value of [
    'codex','codex.exe',
    'C:\\state\\tools\\codex-cli\\0.156.1\\node_modules\\@openai\\codex-win32-x64\\vendor\\bin\\codex.exe',
    '/state/tools/codex-cli/0.156.1/node_modules/@openai/codex-linux-x64/vendor/bin/codex',
    '/tmp/node_modules/.bin/codex'
  ]) assert.equal(isCodexExecutable(value),true,value);
  assert.equal(isCodexExecutable('code.exe'),false);
  assert.equal(NO_CODEX_POLICY.code,'CODEX_DELEGATION_DEFAULT_DENY');
  assert.equal(NO_CODEX_POLICY.mode,'DEFAULT_DENY');
  assert.equal(NO_CODEX_POLICY.default,'CONTINUE_CHAT');
  assert.equal(NO_CODEX_POLICY.commanderMayLaunchCodex,false);
});

test('handoff gate offers only continue-chat or external Work/Codex and starts nothing', () => {
  const gate=delegationRequirement('Work/Codex may help');
  assert.equal(gate.approvalRequired,true);
  assert.equal(gate.default,'continue_chat');
  assert.deepEqual(gate.options.map(x=>x.id),['work_codex','continue_chat']);
  assert.equal(gate.commanderMayLaunchCodex,false);
  const status=delegationStatus();
  assert.equal(status.active,false);
  assert.equal(status.policy,'external-handoff-only');
  assert.equal(status.commanderMayLaunchCodex,false);
});

test('explicit Full-Power owner opt-in authorizes local Codex launch policy only for that profile', () => {
  const config={powerMode:{enabled:true,codexControl:{allowLaunch:true}},capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true}};
  assert.equal(codexLaunchAuthorized(config),true);
  assert.equal(delegationStatus(config).commanderMayLaunchCodex,true);
  assert.equal(delegationRequirement('requested',config).commanderMayLaunchCodex,true);
  assert.doesNotThrow(()=>assertNoCodexExecutable('codex.exe',{allowCodex:true}));
  assert.doesNotThrow(()=>assertNoCodexCommand('codex exec -',{allowCodex:true}));
  const env=commanderChildEnv(process.cwd(),{PATH:process.env.PATH,CODEX_HOME:'C:/owner-codex'},{allowCodex:true});
  assert.equal(env.REMOTE_COMMANDER_NO_CODEX,undefined);
  assert.equal(env.CODEX_HOME,'C:/owner-codex');
  const inheritedSentinel=path.join(os.tmpdir(),'chatgpt-remote-commander-no-codex','12345');
  const cleaned=commanderChildEnv(process.cwd(),{
    PATH:process.env.PATH,
    CODEX_HOME:inheritedSentinel,
    REMOTE_COMMANDER_NO_CODEX:'1'
  },{allowCodex:true});
  assert.equal(cleaned.REMOTE_COMMANDER_NO_CODEX,undefined);
  assert.equal(cleaned.CODEX_HOME,undefined);
});

test('Codex opt-in is fail-closed outside explicitly authorized Full-Power', () => {
  for (const config of [
    {powerMode:{enabled:true,codexControl:{allowLaunch:true}},capabilityProfile:{tier:'STANDARD',explicitlyAuthorized:true}},
    {powerMode:{enabled:true,codexControl:{allowLaunch:true}},capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:false}},
    {powerMode:{enabled:true,codexControl:{allowLaunch:false}},capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true}}
  ]) assert.equal(codexLaunchAuthorized(config),false);
});

test('direct and package-manager Codex commands fail closed', () => {
  for (const command of [
    'codex exec -',
    'codex.exe login status',
    'npx @openai/codex exec -',
    'npm exec @openai/codex -- exec -',
    'pnpm dlx @openai/codex',
    '& "C:\\state\\tools\\codex-cli\\0.156.1\\bin\\codex.exe" exec -'
  ]) assert.throws(() => assertNoCodexCommand(command), error => error?.code === POLICY_CODE, command);
  assert.doesNotThrow(() => assertNoCodexCommand('git status --short'));
  assert.throws(() => assertNoCodexExecutable('codex.exe'), error => error?.code === POLICY_CODE);
});

test('run-project preflight rejects scripts that launch Codex', async t => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-no-codex-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const bad=path.join(dir,'worker.py');
  const indirect=path.join(dir,'indirect.py');
  const good=path.join(dir,'safe.py');
  const lookalike=path.join(dir,'lookalike.py');
  fs.writeFileSync(lookalike,'import subprocess\nCODEX=\"codex\"\nsubprocess.Popen([CODEX_HELPER])\n');
  fs.writeFileSync(bad,'import subprocess\nsubprocess.run(["codex","exec","-"])\n');
  fs.writeFileSync(indirect,'import subprocess\nCODEX=r"C:\\\\state\\\\tools\\\\codex-cli\\\\0.156.1\\\\bin\\\\codex.exe"\nsubprocess.Popen([CODEX,"exec","-"])\n');
  fs.writeFileSync(good,'print("safe")\n');
  for(const script of [bad,indirect]) {
    await assert.rejects(
      assertNoCodexDelegatingScript(process.platform==='win32'?'python.exe':'python',[script],dir),
      error => error?.code === POLICY_CODE
    );
  }
  await assert.doesNotReject(assertNoCodexDelegatingScript(process.platform==='win32'?'python.exe':'python',[good],dir));
  await assert.doesNotReject(assertNoCodexDelegatingScript(process.platform==='win32'?'python.exe':'python',[lookalike],dir));
});

test('interpreter scripts that cannot be safely inspected are denied before dispatch',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-unverified-script-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const tooBig=path.join(dir,'large.py');
  fs.writeFileSync(tooBig,'# benign synthetic fixture\n'+' '.repeat(2*1024*1024));
  for(const candidate of [tooBig,path.join(dir,'not-readable.py')]){
    await assert.rejects(assertNoCodexDelegatingScript('python',[candidate],dir),
      error=>error?.code===POLICY_CODE,candidate);
  }
});

test('ordinary interpreter inline programs remain allowed without file probes',async()=>{
  const dir=process.cwd();
  for(const [command,args] of [
    ['python',['-c','print(1)']],
    ['node',['-e','console.log(1)']],
    ['bash',['-lc','printf ok']],
    ['python',['-m','json.tool']]
  ])await assert.doesNotReject(assertNoCodexDelegatingScript(command,args,dir));
});

test('attached inline evaluator values are screened and shell -e does not hide file scripts',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-inline-options-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const bad=path.join(dir,'bad.sh');
  fs.writeFileSync(bad,'#!/bin/sh\nnpx @openai/codex exec -\n');
  const deny=[
    ['node',['--eval=require("child_process").execSync("codex")']],
    ['node',['--print=require("child_process").execSync("codex")']],
    ['node',['-erequire("child_process").execSync("codex")']],
    ['node',['-prequire("child_process").execSync("codex")']],
    ['python',['-cimport subprocess;subprocess.run(["codex"])']],
    ['bash',['-lccodex exec -']],
    ['sh',['-ccodex exec -']],
    ['bash',['-e',bad]],
    ['bash',['-p',bad]]
  ];
  for(const [command,args] of deny){
    await assert.rejects(assertNoCodexDelegatingScript(command,args,dir),
      error=>error?.code===POLICY_CODE,command+' '+args.join(' '));
  }
  for(const [command,args] of [
    ['node',['--eval=console.log(1)']],
    ['node',['--print=2']],
    ['node',['-econsole.log(1)']],
    ['node',['-p2+2']],
    ['python',['-cprint(1)']],
    ['bash',['-lcprintf ok']],
    ['sh',['-cprintf ok']]
  ])await assert.doesNotReject(assertNoCodexDelegatingScript(command,args,dir));
  await assert.rejects(assertNoCodexShellDelegation(
    'node --eval=require("child_process").execSync("codex")',dir),
    error=>error?.code===POLICY_CODE);
});

test('shell preflight rejects script-mediated and package-manager Codex launches', async t => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-no-codex-shell-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const bad=path.join(dir,'worker.py');
  fs.writeFileSync(bad,'import subprocess\nsubprocess.Popen(["codex","exec","-"])\n');
  await assert.rejects(
    assertNoCodexShellDelegation(`python "${bad}"`,dir),
    error => error?.code === POLICY_CODE
  );
  await assert.rejects(
    assertNoCodexShellDelegation('npx @openai/codex exec -',dir),
    error => error?.code === POLICY_CODE
  );
});

test('all Commander child environments strip OpenAI/Codex credentials', () => {
  const source={
    PATH:process.env.PATH,
    OPENAI_API_KEY:'secret',
    OPENAI_BASE_URL:'https://example.invalid',
    CODEX_ACCESS_TOKEN:'secret2',
    KEEP_ME:'yes'
  };
  for(const env of [
    commanderChildEnv(source),
    commanderChildEnv(process.cwd(),source)
  ]) {
    assert.equal(env.OPENAI_API_KEY,undefined);
    assert.equal(env.OPENAI_BASE_URL,undefined);
    assert.equal(env.CODEX_ACCESS_TOKEN,undefined);
    assert.equal(env.KEEP_ME,'yes');
    assert.equal(env.REMOTE_COMMANDER_NO_CODEX,'1');
    assert.ok(env.CODEX_HOME.includes('chatgpt-remote-commander-no-codex'));
  }
});


test('Commander child PATH retains its own portable Linux Node runtime, without inheriting model credentials', () => {
  const source = { PATH: '/nonexistent/commander-test-bin', OPENAI_API_KEY: 'test-secret' };
  const env = commanderChildEnv(source);
  assert.equal(source.PATH, '/nonexistent/commander-test-bin');
  assert.equal(env.OPENAI_API_KEY, undefined);
  if (process.platform !== 'linux' || path.basename(process.execPath) !== 'node') {
    assert.equal(env.PATH, source.PATH);
    return;
  }
  const runtimeDir = path.dirname(process.execPath);
  assert.equal(env.PATH.split(path.delimiter)[0], runtimeDir);
  const child = spawnSync('node', ['-p', 'process.execPath'], {
    env, encoding: 'utf8', timeout: 8000, windowsHide: true
  });
  assert.equal(child.status, 0, child.error?.message || child.stderr);
  assert.equal(fs.realpathSync(child.stdout.trim()), fs.realpathSync(process.execPath));
  const repeated = commanderChildEnv({ PATH: env.PATH });
  assert.equal(repeated.PATH, env.PATH);
});

test('script alias detection uses bounded literal identifiers without dynamic regex', async t => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-static-codex-alias-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const script=path.join(dir,'indirect.py');
  const prefix='import subprocess\nRUNNER="codex.exe"\n';
  const check=async (line, shouldDeny) => {
    fs.writeFileSync(script,prefix+line+'\n');
    const promise=assertNoCodexDelegatingScript(
      process.platform==='win32'?'python.exe':'python',[script],dir);
    if (shouldDeny) await assert.rejects(promise,error=>error?.code===POLICY_CODE);
    else await assert.doesNotReject(promise);
  };
  await check('subprocess.Popen([RUNNER,"exec"])',true);
  await check('subprocess.Popen([runner,"exec"])',true);
  await check('spawn(other); subprocess.Popen([RUNNER])',true);
  await check('subprocess.Popen(['+' '.repeat(699)+'RUNNER])',true);
  await check('subprocess.Popen(['+' '.repeat(700)+'RUNNER])',false);
  await check('subprocess.Popen(['+' '.repeat(699)+'RUNNER_EXTRA])',false);
  await check('subprocess.Popen([RUNNER_EXTRA])',false);
  await check('subprocess.Popen([\nRUNNER])',false);
});

test('Codex wrappers and interpreter entrypoints cannot masquerade as non-Codex tools', async () => {
  for (const name of ['codex.cmd','codex.bat','codex.ps1','codex.sh','codex.js','codex.mjs','codex.cjs']) {
    assert.equal(isCodexExecutable('/private/tools/'+name),true,name);
    assert.throws(()=>assertNoCodexExecutable(name),e=>e?.code===POLICY_CODE,name);
    assert.throws(()=>assertNoCodexCommand(name+' exec -'),e=>e?.code===POLICY_CODE,name);
    assert.doesNotThrow(()=>assertNoCodexCommand(name+' exec -',{allowCodex:true}));
  }
  for(const command of [
    '& "C:\\private\\bin\\codex.cmd" exec -',
    'Start-Process codex.bat',
    'pwsh -NoProfile -File C:\\owner\\bin\\codex.ps1',
    'bash /private/bin/codex.sh'
  ])assert.throws(()=>assertNoCodexCommand(command),e=>e?.code===POLICY_CODE,command);
  const {applyProjectRunnerConfig}=await import('../src/project-runner-config.mjs');
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-codex-wrappers-'));
  try{
    for(const extension of ['cmd','bat','ps1','sh']){
      const executable=path.join(root,'codex.'+extension);
      fs.writeFileSync(executable,'stub');
      if(process.platform!=='win32')fs.chmodSync(executable,0o755);
      const config={capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true},
        durableWorkflows:{enabled:true,runner:{enabled:true,autoTick:true,provider:{kind:'command',executable}}}};
      const result=applyProjectRunnerConfig(config,{platform:process.platform});
      assert.equal(result.status,'CODEX_FORBIDDEN',extension);
      assert.equal(result.config.durableWorkflows.runner.enabled,false,extension);
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
