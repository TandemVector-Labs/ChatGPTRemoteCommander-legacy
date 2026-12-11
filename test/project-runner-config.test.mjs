import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { applyProjectRunnerConfig, applyProjectRunnerBoundary, discoverQualifiedProjectProvider, mergeExplicitOwnerRunnerPolicy } from '../src/project-runner-config.mjs';
import { normalizeCapabilityProfile } from '../src/capability-profile.mjs';

function temp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'rc-runner-config-')); }
function base(extra = {}) {
  return {
    powerMode: { enabled: true, fullFilesystem: true },
    durableWorkflows: { enabled: true, ...extra },
    capabilityProfile: {
      id: 'default', tier: 'FULL_POWER', explicitlyAuthorized: true,
      persistAcrossUpdates: true, autoEnableNewCapabilities: true,
      disabledCapabilities: []
    }
  };
}
function makeCommand(root, platform='linux') {
  const file=path.join(root,platform==='win32'?'planner.exe':'planner');
  fs.writeFileSync(file,'stub');
  if(platform!=='win32') fs.chmodSync(file,0o755);
  return file;
}

test('automatic model provider discovery is permanently forbidden', () => {
  const result=discoverQualifiedProjectProvider();
  assert.equal(result.status,'FORBIDDEN');
  assert.equal(result.kind,'codex');
  assert.equal(result.executable,null);
  assert.equal(result.reason,'NO_CODEX_VIA_COMMANDER');
});

test('Full Power does not auto-configure a model runner', () => {
  const result=applyProjectRunnerConfig(base(),{platform:'linux'});
  assert.equal(result.status,'NO_AUTOMATIC_MODEL_PROVIDER');
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
  assert.equal(result.config.durableWorkflows.runner.autoTick,false);
  assert.equal(result.config.durableWorkflows.runner.provider.kind,'disabled');
});

test('legacy Codex runner is migrated fail-closed', () => {
  const cfg=base({runner:{
    enabled:true,autoTick:true,
    provider:{kind:'codex',executable:'/state/tools/codex-cli/0.156.1/bin/codex',timeoutMs:30000}
  }});
  const result=applyProjectRunnerConfig(cfg,{platform:'linux'});
  assert.equal(result.status,'CODEX_FORBIDDEN');
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
  assert.equal(result.config.durableWorkflows.runner.autoTick,false);
  assert.deepEqual(result.config.durableWorkflows.runner.provider,{kind:'disabled',reason:'NO_CODEX_VIA_COMMANDER'});
});

test('legacy top-level runner kind=codex is migrated fail-closed', () => {
  const cfg=base({runner:{enabled:false,autoTick:false,kind:'codex',model:'legacy-model',maxPlannerCalls:7}});
  const result=applyProjectRunnerConfig(cfg,{platform:'linux'});
  assert.equal(result.status,'CODEX_FORBIDDEN');
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
  assert.equal(result.config.durableWorkflows.runner.autoTick,false);
  assert.equal(result.config.durableWorkflows.runner.kind,'disabled');
  assert.deepEqual(result.config.durableWorkflows.runner.provider,{kind:'disabled',reason:'NO_CODEX_VIA_COMMANDER'});
  assert.equal(result.config.durableWorkflows.runner.maxPlannerCalls,7);
});

test('Codex executable is forbidden even if disguised as command provider', () => {
  const cfg=base({runner:{
    enabled:true,autoTick:true,
    provider:{kind:'command',executable:'C:\\state\\tools\\codex-cli\\0.156.1\\bin\\codex.exe'}
  }});
  const result=applyProjectRunnerConfig(cfg,{platform:'win32'});
  assert.equal(result.status,'CODEX_FORBIDDEN');
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
});

test('owner config cannot disguise Codex as an explicit command or Claude provider via executable alias', t => {
  const root=temp();
  try {
    const target=path.join(root,process.platform==='win32'?'codex.exe':'codex');
    const disguised=path.join(root,process.platform==='win32'?'planner.exe':'planner');
    fs.writeFileSync(target,'synthetic codex test executable',{mode:0o700});
    try {fs.symlinkSync(target,disguised,'file');}
    catch(error) {
      if(['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))
        return t.skip('Filesystem does not permit symlinks for this test');
      throw error;
    }
    for(const kind of ['command','claude']){
      const cfg=base({runner:{enabled:true,autoTick:true,provider:{kind,executable:disguised}}});
      const result=applyProjectRunnerConfig(cfg,{platform:process.platform});
      assert.equal(result.status,'CODEX_FORBIDDEN',kind);
      assert.equal(result.config.durableWorkflows.runner.enabled,false,kind);
      assert.equal(result.config.durableWorkflows.runner.autoTick,false,kind);
      assert.equal(result.config.durableWorkflows.runner.provider.kind,'disabled',kind);
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('explicit non-Codex command runner may be preserved but is never auto-created', () => {
  const root=temp();
  try {
    const executable=makeCommand(root,'linux');
    const cfg=base({runner:{enabled:true,autoTick:false,provider:{kind:'command',executable,timeoutMs:120000,maxOutputBytes:2*1024*1024}}});
    const result=applyProjectRunnerConfig(cfg,{platform:'linux'});
    assert.equal(result.status,'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
    assert.equal(result.config.durableWorkflows.runner.enabled,true);
    assert.equal(result.config.durableWorkflows.runner.autoTick,false);
    assert.equal(result.config.durableWorkflows.runner.provider.kind,'command');
    assert.equal(result.config.durableWorkflows.runner.provider.timeoutMs,30000);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});

test('Standard authority disables an inherited runner', () => {
  const cfg=base({runner:{enabled:true,autoTick:true,provider:{kind:'command',executable:'C:/old/planner.exe',timeoutMs:30000}}});
  cfg.capabilityProfile.tier='STANDARD';
  cfg.capabilityProfile.explicitlyAuthorized=true;
  const result=applyProjectRunnerConfig(cfg,{platform:'win32'});
  assert.equal(result.status,'AUTHORITY_DISABLED');
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
  assert.equal(result.config.durableWorkflows.runner.autoTick,false);
});

test('explicit workflow.project_engine opt-out is preserved', () => {
  const cfg=base();
  cfg.capabilityProfile.disabledCapabilities=['workflow.project_engine'];
  const result=applyProjectRunnerConfig(cfg,{platform:'linux'});
  assert.equal(result.status,'EXPLICITLY_DISABLED');
  assert.notEqual(result.config.durableWorkflows.runner?.enabled,true);
});

test('project engine capability represents authority independently of provider readiness', () => {
  const result=applyProjectRunnerConfig(base(),{platform:'linux'});
  result.config.capabilityProfile=normalizeCapabilityProfile(result.config.capabilityProfile,result.config,{id:'default',legacyExplicit:true});
  assert.ok(result.config.capabilityProfile.grantedCapabilities.includes('workflow.project_engine'));
  assert.equal(result.config.durableWorkflows.runner.enabled,false);
  result.config.capabilityProfile.disabledCapabilities=['workflow.project_engine'];
  const optedOut=normalizeCapabilityProfile(result.config.capabilityProfile,result.config,{id:'default',legacyExplicit:true});
  assert.equal(optedOut.grantedCapabilities.includes('workflow.project_engine'),false);
});


test('explicit owner-authorized Full-Power Codex runner is preserved', () => {
  const root=temp();
  try {
    const executable=path.join(root,process.platform==='win32'?'codex.exe':'codex');
    fs.writeFileSync(executable,'stub');
    if(process.platform!=='win32') fs.chmodSync(executable,0o755);
    const cfg=base({runner:{
      enabled:true,autoTick:true,
      provider:{kind:'codex',executable,timeoutMs:120000,maxOutputBytes:2*1024*1024}
    }});
    cfg.powerMode.codexControl={allowLaunch:true};
    const result=applyProjectRunnerConfig(cfg,{platform:process.platform});
    assert.equal(result.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
    assert.equal(result.config.durableWorkflows.runner.enabled,true);
    assert.equal(result.config.durableWorkflows.runner.autoTick,true);
    assert.equal(result.config.durableWorkflows.runner.provider.kind,'codex');
    assert.equal(result.config.durableWorkflows.runner.provider.timeoutMs,30000);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});

test('historical policy-disabled active runner recovers only explicit canonical owner Codex runner', () => {
  const root=temp();
  try {
    const executable=path.join(root,process.platform==='win32'?'codex.exe':'codex');
    fs.writeFileSync(executable,'stub');
    if(process.platform!=='win32') fs.chmodSync(executable,0o755);
    const active=base({runner:{enabled:false,autoTick:false,provider:{kind:'disabled',reason:'NO_CODEX_VIA_COMMANDER'},allowedTools:['read_text']}});
    active.runtimeState='active-runtime';
    active.powerMode.codexControl={allowLaunch:true};
    const canonical=base({runner:{enabled:true,autoTick:true,provider:{kind:'codex',executable,timeoutMs:120000,maxOutputBytes:2*1024*1024},allowedTools:['read_text','write_text']}});
    canonical.powerMode.codexControl={allowLaunch:true};
    canonical.runtimeState='canonical-runtime-must-not-overlay';
    const result=mergeExplicitOwnerRunnerPolicy(active,canonical,{platform:process.platform});
    assert.equal(result.merged,true);
    assert.equal(result.status,'RECOVERED_EXPLICIT_OWNER_CODEX_PROVIDER');
    assert.equal(result.config.runtimeState,'active-runtime');
    assert.equal(result.config.durableWorkflows.runner.enabled,true);
    assert.equal(result.config.durableWorkflows.runner.autoTick,true);
    assert.equal(result.config.durableWorkflows.runner.provider.kind,'codex');
    assert.equal(result.config.durableWorkflows.runner.provider.timeoutMs,30000);
    assert.deepEqual(result.config.durableWorkflows.runner.allowedTools,['read_text','write_text']);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});

test('primary policy merge refuses unauthorized canonical runner and non-historical active disables', () => {
  const root=temp();
  try {
    const executable=path.join(root,process.platform==='win32'?'codex.exe':'codex');
    fs.writeFileSync(executable,'stub');
    if(process.platform!=='win32') fs.chmodSync(executable,0o755);
    const active=base({runner:{enabled:false,autoTick:false,provider:{kind:'disabled',reason:'NO_CODEX_VIA_COMMANDER'}}});
    active.powerMode.codexControl={allowLaunch:true};
    const canonical=base({runner:{enabled:true,autoTick:true,provider:{kind:'codex',executable}}});
    canonical.powerMode.codexControl={allowLaunch:false};
    const denied=mergeExplicitOwnerRunnerPolicy(active,canonical,{platform:process.platform});
    assert.equal(denied.merged,false);
    assert.equal(denied.status,'CANONICAL_OWNER_RUNNER_NOT_AUTHORIZED');
    assert.equal(denied.config.durableWorkflows.runner.enabled,false);

    const explicit=base({runner:{enabled:false,autoTick:false,provider:{kind:'disabled',reason:'EXPLICITLY_DISABLED'}}});
    explicit.powerMode.codexControl={allowLaunch:true};
    canonical.powerMode.codexControl={allowLaunch:true};
    const preserved=mergeExplicitOwnerRunnerPolicy(explicit,canonical,{platform:process.platform});
    assert.equal(preserved.merged,false);
    assert.equal(preserved.status,'ACTIVE_POLICY_PRESERVED');
    assert.equal(preserved.config.durableWorkflows.runner.provider.reason,'EXPLICITLY_DISABLED');
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});

test('explicit single-planner runner stays single-planner across update normalization', () => {
  const root=temp();
  try {
    const executable=makeCommand(root,'linux');
    const original={
      enabled:true, autoTick:false,
      provider:{kind:'command',executable,timeoutMs:30000,maxOutputBytes:4096},
      allowedTools:['read_text'],maxActions:2,maxPlannerCalls:2,maxDurationMs:120000,
      adaptive:{enabled:false,maxExtensions:0},worker:{enabled:false,maxArtifactBytes:4096}
    };
    const result=applyProjectRunnerConfig(base({runner:original}),{platform:'linux'});
    assert.equal(result.status,'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
    const actual=result.config.durableWorkflows.runner;
    assert.equal(Object.hasOwn(actual,'team'),false,'normalization must not opt in a two-worker planner');
    assert.equal(actual.autoTick,false);
    assert.deepEqual(actual.allowedTools,['read_text']);
    assert.equal(actual.maxPlannerCalls,2);
    assert.deepEqual(actual.worker,original.worker);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('explicitly authorized valid team stays unchanged', () => {
  const root=temp();
  try {
    const team={workers:[{id:'reviewer',role:'Review before proposing'}],maxParallel:1};
    const config=base({runner:{enabled:true,autoTick:false,provider:{
      kind:'command',executable:makeCommand(root,'linux')
    },team}});
    const result=applyProjectRunnerConfig(config,{platform:'linux'});
    assert.deepEqual(result.config.durableWorkflows.runner.team,team);
  } finally {fs.rmSync(root,{recursive:true,force:true});}
});

test('explicit runner without optional worker maxArtifactBytes preserves omission across upgrade',()=>{
 const root=temp();
 try{
  const executable=makeCommand(root,'linux');
  const first=base({runner:{
    enabled:true,autoTick:false,provider:{kind:'command',executable,timeoutMs:30000,maxOutputBytes:4096},
    allowedTools:['read_text'],maxActions:2,maxPlannerCalls:2,maxDurationMs:120000,
    adaptive:{enabled:false,maxExtensions:0},worker:{enabled:true}
  }});
  const result=applyProjectRunnerConfig(first,{platform:'linux'});
  assert.equal(result.status,'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
  assert.deepEqual(result.config.durableWorkflows.runner.worker,{enabled:true});
  const second=applyProjectRunnerConfig(result.config,{platform:'linux'});
  assert.deepEqual(second.config.durableWorkflows.runner,result.config.durableWorkflows.runner);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('runner normalization never opts in absent or nonboolean automation flags', () => {
  for (const enabled of [undefined, false, true, 'true', 1, null]) {
    const runner={enabled:true,provider:{kind:'command',executable:process.execPath},
      autoTick:enabled,adaptive:{enabled},worker:{enabled}};
    const actual=applyProjectRunnerConfig(base({runner})).config.durableWorkflows.runner;
    assert.equal(actual.autoTick,enabled===true);
    assert.equal(actual.adaptive.enabled,enabled===true);
    assert.equal(actual.worker.enabled,enabled===true);
  }
});

test('Codex executable admission rejects other-user-mutable binary and retains safe owner symlink', {skip:process.platform==='win32'}, () => {
  const root=temp();
  try{
    const target=path.join(root,'actual-codex-binary');
    const alias=path.join(root,'codex');
    fs.writeFileSync(target,'stub',{mode:0o755});
    fs.symlinkSync(target,alias);
    const cfg=base({runner:{enabled:true,autoTick:false,provider:{kind:'codex',executable:alias}}});
    cfg.powerMode.codexControl={allowLaunch:true};
    const safe=applyProjectRunnerConfig(cfg,{platform:process.platform});
    assert.equal(safe.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
    fs.chmodSync(target,0o777);
    const unsafe=applyProjectRunnerConfig(cfg,{platform:process.platform});
    assert.equal(unsafe.status,'CODEX_FORBIDDEN');
    assert.equal(unsafe.config.durableWorkflows.runner.enabled,false);
    fs.chmodSync(target,0o755);
    fs.chmodSync(root,0o777);
    const parentMutable=applyProjectRunnerConfig(cfg,{platform:process.platform});
    assert.equal(parentMutable.status,'CODEX_FORBIDDEN');
    assert.equal(parentMutable.config.durableWorkflows.runner.enabled,false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner custody cannot be bypassed with a caller-provided platform', () => {
  const root=temp();
  try{
    const executable=path.join(root,process.platform==='win32'?'codex.exe':'codex');
    fs.writeFileSync(executable,'stub');
    if(process.platform!=='win32')fs.chmodSync(executable,0o777);
    const cfg=base({runner:{enabled:true,autoTick:true,provider:{kind:'codex',executable}}});
    cfg.powerMode.codexControl={allowLaunch:true};
    const forgedPlatform=process.platform==='win32'?'linux':'win32';
    const result=applyProjectRunnerConfig(cfg,{platform:forgedPlatform});
    assert.equal(result.status,'CODEX_FORBIDDEN');
    assert.equal(result.config.durableWorkflows.runner.enabled,false);
    assert.equal(result.config.durableWorkflows.runner.autoTick,false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('shared boundary preserves approved runner while isolating unrelated runtime data',()=>{
 const cfg=base({runner:{enabled:true,autoTick:false,provider:{
   kind:'command',executable:process.execPath,timeoutMs:80000
 },allowedTools:['read_text'],maxActions:2}});
 cfg.runtimeState='untrusted-runtime-state';
 cfg.auditLog='untrusted-audit';
 cfg.allowedRoots=['untrusted-root'];
 cfg.durableWorkflows.directory='untrusted-workflow-dir';
 const previous=JSON.stringify(cfg);
 const result=applyProjectRunnerBoundary(cfg);
 assert.equal(JSON.stringify(cfg),previous,'source config must remain immutable');
 assert.equal(result.status,'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
 assert.equal(result.config.durableWorkflows.runner.enabled,true);
 assert.equal(result.config.durableWorkflows.runner.provider.timeoutMs,30000);
 assert.equal(result.config.runtimeState,cfg.runtimeState);
 assert.equal(result.config.auditLog,cfg.auditLog);
 assert.deepEqual(result.config.allowedRoots,cfg.allowedRoots);
 assert.equal(result.config.durableWorkflows.directory,cfg.durableWorkflows.directory);
 const disabled=applyProjectRunnerBoundary({...cfg,capabilityProfile:{
   ...cfg.capabilityProfile,tier:'STANDARD'
 }});
 assert.equal(disabled.config.durableWorkflows.runner.enabled,false);
 assert.equal(disabled.status,'AUTHORITY_DISABLED');
});
test('shared runner boundary retains owner-authorized Codex without enabling unauthorized launch',()=>{
 const root=temp();
 try{
  const executable=path.join(root,process.platform==='win32'?'codex.exe':'codex');
  fs.writeFileSync(executable,'inert never-executed policy test fixture',{mode:0o700});
  if(process.platform!=='win32')fs.chmodSync(executable,0o700);
  const c=base({runner:{enabled:true,autoTick:false,provider:{
   kind:'codex',executable,timeoutMs:30000
  }}});
  c.powerMode.codexControl={allowLaunch:true};
  const original=JSON.stringify(c);
  const allowed=applyProjectRunnerBoundary(c);
  assert.equal(allowed.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
  assert.equal(allowed.config.durableWorkflows.runner.enabled,true);
  assert.equal(allowed.config.durableWorkflows.runner.provider.executable,executable);
  assert.equal(JSON.stringify(c),original,'owner config must be immutable');
  for(const deny of [
    c=>{c.powerMode.enabled=false;},
    c=>{c.powerMode.codexControl.allowLaunch=false;},
    c=>{c.capabilityProfile.explicitlyAuthorized=false;},
    c=>{c.capabilityProfile.tier='STANDARD';}
  ]){
   const candidate=JSON.parse(JSON.stringify(c));
   deny(candidate);
   candidate.runtimeState='untrusted-runtime';
   candidate.allowedRoots=['attacker-controlled-root'];
   const rejected=applyProjectRunnerBoundary(candidate);
   assert.notEqual(rejected.config.durableWorkflows.runner.enabled,true);
   assert.notEqual(rejected.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
  }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('broker-enrolled FULL_ACCESS retains explicit runner policy but never creates a provider',()=>{
 const cfg=base();
 cfg.capabilityProfile.tier='FULL_ACCESS';
 cfg.capabilityProfile.source='native-broker-verified-enrollment';
 const qualified=applyProjectRunnerConfig(cfg,{platform:'linux'});
 assert.equal(qualified.status,'NO_AUTOMATIC_MODEL_PROVIDER');
 assert.equal(qualified.config.durableWorkflows.runner.enabled,false);
 const root=temp();
 try{
  const executable=makeCommand(root,'linux');
  const requested=base({runner:{enabled:true,autoTick:false,provider:{
    kind:'command',executable,timeoutMs:30000}}});
  requested.capabilityProfile.tier='FULL_ACCESS';
  requested.capabilityProfile.source='native-broker-verified-enrollment';
  const accepted=applyProjectRunnerConfig(requested,{platform:'linux'});
  assert.equal(accepted.status,'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
  assert.equal(accepted.config.durableWorkflows.runner.enabled,true);
  for(const mutate of [
    p=>{p.source='unverified-owner';},
    p=>{p.persistAcrossUpdates=false;},
    p=>{p.explicitlyAuthorized=false;}
  ]){
    const altered=structuredClone(requested);
    mutate(altered.capabilityProfile);
    const denied=applyProjectRunnerConfig(altered,{platform:'linux'});
    assert.equal(denied.status,'AUTHORITY_DISABLED');
    assert.equal(denied.config.durableWorkflows.runner.enabled,false);
  }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
