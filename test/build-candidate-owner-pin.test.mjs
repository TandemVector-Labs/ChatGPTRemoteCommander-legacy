import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const builder=path.join(repo,'tools','build-candidate-config.mjs');
const defaults=path.join(repo,'config.json');
const LINUX=process.platform==='linux';
function fixture(t){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-candidate-owner-pin-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const home=path.join(root,'home');
  fs.mkdirSync(home,{mode:0o700});
  const pair=path.join(home,'.config','chatgpt-remote-commander','private-pair','default');
  fs.mkdirSync(pair,{recursive:true,mode:0o700});
  const record={
    schema:1,kind:'linux-owner-private-one-tunnel',
    hostId:'pinned-existing-host',profileId:'Emad',
    ownerSidHash:'a'.repeat(64),
    expectedExecutablePath:'/usr/bin/tunnel-client',
    expectedExecutableSha256:'b'.repeat(64),healthPort:47901,
    expectedClientLeafDerSha256:'c'.repeat(64),
    enrolledAtMs:Date.now()
  };
  const pinFile=path.join(pair,'owner-tunnel-trust.json');
  fs.writeFileSync(pinFile,JSON.stringify(record)+'\n',{mode:0o600});
  const out=path.join(root,'candidate.json');
  const state=path.join(root,'state');
  const args=['--default',defaults,'--output',out,'--profile-id','v012qa',
    '--port','49998','--state-dir',state,'--mode','standard',
    '--owner-pin-profile','Emad'];
  const run=(extra=[],environment={})=>spawnSync(process.execPath,
    [builder,...args,...extra],{
      env:{...process.env,HOME:home,...environment},
      cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:10000
    });
  return {root,home,pair,pinFile,out,record,run};
}

test('candidate builder accepts only the currently pinned exact Linux owner host', {skip:!LINUX},t=>{
  const f=fixture(t);
  const result=f.run();
  assert.equal(result.status,0,result.stderr);
  const data=JSON.parse(fs.readFileSync(f.out,'utf8'));
  assert.equal(data.deviceName,f.record.hostId);
  assert.equal(data.instance.profile,'v012qa');
  assert.equal(data.host,'127.0.0.1');
  assert.equal(data.capabilityProfile.tier,'STANDARD');
  assert.equal(fs.statSync(f.out).mode&0o077,0);
});

test('candidate builder refuses explicit device name with native pinned identity', {skip:!LINUX},t=>{
  const f=fixture(t);
  const result=f.run(['--device-name','unverified-other-host']);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/CANDIDATE_OWNER_PIN_AMBIGUOUS_DEVICE/);
  assert.equal(fs.existsSync(f.out),false);
});

test('candidate builder does not borrow default PIN from another profile', {skip:!LINUX},t=>{
  const f=fixture(t);
  const result=f.run(['--owner-pin-profile','Other']);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/RC012_WORKER_KEY_PINNED_TUNNEL_REQUIRED/);
  assert.equal(fs.existsSync(f.out),false);
});

test('candidate builder rejects publicly readable owner trust PIN before writing', {skip:!LINUX},t=>{
  const f=fixture(t);
  fs.chmodSync(f.pinFile,0o644);
  const result=f.run();
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/RC012_LINUX_OWNER_TRUST_FILE_UNSAFE/);
  assert.equal(fs.existsSync(f.out),false);
});

test('native Linux PIN candidate mode rejects Windows without modifying a config', {skip:LINUX},t=>{
  const f=fixture(t);
  const result=f.run();
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/CANDIDATE_OWNER_PIN_LINUX_REQUIRED/);
  assert.equal(fs.existsSync(f.out),false);
});

test('candidate builder rejects linked and oversized JSON inputs without output',t=>{
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-candidate-input-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const output=path.join(root,'candidate.json'),source=path.join(root,'source.json'),linked=path.join(root,'linked.json');
  fs.copyFileSync(defaults,source);
  const bytes=fs.readFileSync(source);
  fs.linkSync(source,linked);
  const run=(defaultFile,extra=[])=>spawnSync(process.execPath,[builder,
    '--default',defaultFile,'--output',output,'--profile-id','v012qa',
    '--port','49998','--state-dir',path.join(root,'state'),'--mode','standard',...extra],
    {cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:16384});
  const assertDenied=result=>{
    assert.notEqual(result.status,0);
    assert.match(result.stderr,/CANDIDATE_CONFIG_INPUT_UNTRUSTED/);
    assert.equal(fs.existsSync(output),false);
  };
  assertDenied(run(linked));
  assertDenied(run(defaults,['--existing',linked]));
  assert.deepEqual(fs.readFileSync(source),bytes);
  fs.unlinkSync(linked);
  fs.writeFileSync(linked,Buffer.concat([bytes,Buffer.alloc(8*1024*1024,32)]));
  assertDenied(run(linked));
  assertDenied(run(defaults,['--existing',linked]));
});

test('candidate preserve retains owner-approved Codex provider, but never invents or launches it',t=>{
 const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.homedir(),'.rc012-codex-policy-')));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const exe=path.join(root,process.platform==='win32'?'codex.exe':'codex');
 fs.writeFileSync(exe,'inert fixture only, no executable launched',{mode:0o700});
 if(process.platform!=='win32')fs.chmodSync(exe,0o700);
 const old=JSON.parse(fs.readFileSync(defaults,'utf8'));
 old.capabilityProfile={tier:'FULL_POWER',explicitlyAuthorized:true,persistAcrossUpdates:true};
 old.powerMode={...old.powerMode,enabled:true,fullFilesystem:true,
  allowShell:true,codexControl:{allowLaunch:true}};
 old.durableWorkflows={enabled:true,runner:{enabled:true,autoTick:false,
  provider:{kind:'codex',executable:exe,timeoutMs:30000}}};
 const current=path.join(root,'owner-approved.json');
 fs.writeFileSync(current,JSON.stringify(old),{mode:0o600});
 const run=(key,mode='preserve',extra=[])=>{
  const dir=path.join(root,key);
  fs.mkdirSync(dir,{mode:0o700});
  const output=path.join(dir,'candidate.json');
  const result=spawnSync(process.execPath,[builder,'--default',defaults,'--existing',current,
   '--output',output,'--profile-id','v012qa','--port','49998',
   '--state-dir',path.join(dir,'mutable-state'),'--mode',mode,...extra],
   {cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:16384});
  assert.equal(result.status,0,result.stderr);
  return {config:JSON.parse(fs.readFileSync(output,'utf8')),report:JSON.parse(result.stdout)};
 };
 const initial=run('initial');
 assert.equal(initial.report.projectRunner.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
 assert.equal(initial.config.durableWorkflows.runner.enabled,true);
 assert.equal(initial.config.durableWorkflows.runner.provider.executable,exe);
 assert.equal(initial.config.durableWorkflows.runner.autoTick,false);
 const moved=run('changed','preserve',['--workflow-dir',path.join(root,'untrusted-workflow'),
  '--provider-root',path.join(root,'untrusted-provider'),'--device-name','untrusted']);
 assert.deepEqual(moved.config.durableWorkflows.runner,initial.config.durableWorkflows.runner);
 const standard=run('standard','standard');
 assert.notEqual(standard.config.durableWorkflows.runner.enabled,true);
 assert.notEqual(standard.report.projectRunner.status,'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER');
});
test('candidate retains explicitly authorized existing non-Codex runner and ignores CLI transport paths',t=>{
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-runner-preservation-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const active=JSON.parse(fs.readFileSync(defaults,'utf8'));
  active.capabilityProfile={tier:'FULL_POWER',explicitlyAuthorized:true,persistAcrossUpdates:true};
  active.powerMode={...active.powerMode,enabled:true,fullFilesystem:true,allowShell:true};
  active.durableWorkflows={enabled:true,runner:{
    enabled:true,autoTick:false,provider:{kind:'command',executable:process.execPath},
    allowedTools:['read_text'],maxActions:2
  }};
  const saved=path.join(root,'active.json');
  fs.writeFileSync(saved,JSON.stringify(active),{mode:0o600});
  const run=(variant,extra=[])=>{
    const dir=path.join(root,variant);
    fs.mkdirSync(dir,{mode:0o700});
    const output=path.join(dir,'candidate.json');
    const result=spawnSync(process.execPath,[builder,'--default',defaults,'--existing',saved,
      '--output',output,'--profile-id','v012qa','--port','49998',
      '--state-dir',path.join(dir,'mutable-state'),'--mode','preserve',...extra],
      {cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:16384});
    assert.equal(result.status,0,result.stderr);
    return JSON.parse(fs.readFileSync(output,'utf8'));
  };
  const clean=run('baseline');
  const moved=run('moved',['--workflow-dir',path.join(root,'untrusted-workflow'),
    '--provider-root',path.join(root,'untrusted-provider')]);
  assert.equal(clean.durableWorkflows.runner.enabled,true);
  assert.equal(clean.durableWorkflows.runner.provider.kind,'command');
  assert.equal(clean.durableWorkflows.runner.provider.executable,process.execPath);
  assert.equal(clean.durableWorkflows.runner.autoTick,false);
  assert.deepEqual(moved.durableWorkflows.runner,clean.durableWorkflows.runner);
});
test('caller-controlled state and workflow roots are data, not runner authority',t=>{
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-cli-runner-policy-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const run=(variant,extra=[])=>{
    const dir=path.join(root,variant);
    fs.mkdirSync(dir,{mode:0o700});
    const dest=path.join(dir,'candidate.json');
    const args=[builder,'--default',defaults,'--output',dest,'--profile-id','v012qa',
      '--port','49998','--state-dir',path.join(dir,'untrusted-codex-root'),
      '--mode','standard',...extra];
    const result=spawnSync(process.execPath,args,{
      cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:16384
    });
    assert.equal(result.status,0,result.stderr);
    return {config:JSON.parse(fs.readFileSync(dest,'utf8')),report:JSON.parse(result.stdout)};
  };
  const neutral=run('default');
  const changed=run('changed',['--workflow-dir',path.join(root,'untrusted-planner'),
    '--provider-root',path.join(root,'untrusted-provider'),'--device-name','untrusted']);
  assert.deepEqual(changed.config.durableWorkflows.runner,neutral.config.durableWorkflows.runner);
  assert.deepEqual(changed.report.projectRunner,neutral.report.projectRunner);
  assert.notEqual(changed.config.durableWorkflows.runner?.enabled,true);
  assert.equal(changed.config.deviceName,'untrusted');
});
test('unverified device label cannot influence candidate runner authority',t=>{
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-device-runner-separation-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const run=(label,idx)=>{
    const dest=path.join(root,'candidate-'+idx+'.json');
    const args=[builder,'--default',defaults,'--output',dest,'--profile-id','v012qa',
      '--port','49998','--state-dir',path.join(root,'state-'+idx),'--mode','standard'];
    if(label!==null)args.push('--device-name',label);
    const result=spawnSync(process.execPath,args,{
      cwd:repo,encoding:'utf8',timeout:15000,maxBuffer:16384
    });
    assert.equal(result.status,0,result.stderr);
    return {config:JSON.parse(fs.readFileSync(dest,'utf8')),report:JSON.parse(result.stdout)};
  };
  const neutral=run(null,'baseline');
  const label='user-supplied-codex-runner-label';
  const supplied=run(label,'untrusted');
  assert.equal(supplied.config.deviceName,label);
  assert.deepEqual(supplied.config.durableWorkflows.runner,neutral.config.durableWorkflows.runner);
  assert.deepEqual(supplied.report.projectRunner,neutral.report.projectRunner);
  assert.notEqual(supplied.config.durableWorkflows.runner?.enabled,true);
});