import './managed-update-scheduler.test.mjs';
import './managed-updates-policy.test.mjs';
import './universal-native-signed-owner-approval.test.mjs';
import './universal-native-canary-upgrade-gate.test.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const cli=path.join(root,'tools/universal-install/native-cli.mjs');
const osName=process.platform==='win32'?'windows':process.platform;
// Node 22 emits an experimental node:sqlite warning on stderr after the
// native CLI's structured JSON receipt. Silence ONLY ExperimentalWarning in
// child test processes; preserve every other warning and production CLI output.
const nativeCliTestNodeFlags=Number(process.versions.node.split('.')[0])===22
  ?['--disable-warning=ExperimentalWarning']:[];
function run(args,env=process.env,{timeoutMs=12000}={}){
  const r=spawnSync(process.execPath,[...nativeCliTestNodeFlags,cli,...args],{
    encoding:'utf8',windowsHide:true,timeout:timeoutMs,
    maxBuffer:8192,env
  });
  assert.equal(r.error,undefined,String(r.error||''));
  return r;
}
test('Node 22 native CLI fixture hides only experimental SQLite warnings',()=>{
  if(!nativeCliTestNodeFlags.length)return;
  // This is a synthetic process, not an owner grant or deployment.
  const probe=spawnSync(process.execPath,[...nativeCliTestNodeFlags,
    '--input-type=module','-e',
    "import 'node:sqlite'; process.emitWarning('NATIVE_CLI_OTHER_WARNING_SENTINEL')"
  ],{encoding:'utf8',windowsHide:true,timeout:12000,maxBuffer:8192});
  assert.equal(probe.error,undefined);
  assert.equal(probe.status,0,probe.stderr);
  assert.doesNotMatch(probe.stderr,/ExperimentalWarning/);
  assert.match(probe.stderr,/NATIVE_CLI_OTHER_WARNING_SENTINEL/);
});
test('common native CLI rejects wrong argument shape before any external effect',()=>{
  for(const args of [
    ['--apply','--manifest','relative.json'],
    ['--install','--manifest','/tmp/no'],
    ['--rollback'],
    ['--apply','--manifest','/tmp/a','--silent'],
    ['--plan','--manifest','/tmp/a','--gui-approval'],
    ['--constructor','--manifest','/tmp/a'],
    ['--toString','--manifest','/tmp/a'],
    ['--apply ','--manifest','/tmp/a'],
    ['--dependency-verify-staged ','--manifest','/tmp/a']
  ]){
    const r=run(args);
    assert.equal(r.status,2);
    assert.match(r.stderr,/UNIVERSAL_NATIVE_CLI_/);
  }
});
test('native --apply and --rollback refuse absent independent owner provenance even with valid manifest',()=>{
  if(!['linux','windows'].includes(osName))return;
  const dir=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-cli-qa-'));
  try{
    const file=path.join(dir,'valid.json');
    const data={
      schema:'rc-universal-native-install-manifest-v1',
      product:'ChatGPTRemoteCommander',platform:osName,
      architecture:process.arch,expectedCommit:'a'.repeat(40),
      previous:{version:'0.12.0-dev.8',sha256:'b'.repeat(64),
        path:path.join(dir,'old.pkg')},
      candidate:{version:'0.12.0-dev.9',sha256:'c'.repeat(64),
        path:path.join(dir,'new.pkg')}
    };
    fs.writeFileSync(file,JSON.stringify(data),{mode:0o600});
    const env={...process.env};
    delete env.RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256;
    delete env.RC012_OWNER_PINNED_SOURCE_HEAD;
    for(const mode of ['--apply','--rollback']){
      const r=run([mode,'--manifest',file],env);
      assert.equal(r.status,2);
      const result=JSON.parse(r.stderr);
      assert.equal(result.code,'UNIVERSAL_NATIVE_INDEPENDENT_PROVENANCE_REQUIRED');
      assert.equal(result.liveCoreChanged,false);
      assert.equal(result.packageOnly,true);
    }
    assert.equal(fs.readdirSync(dir).length,1);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('native CLI refuses aliased and oversized manifests before provenance or owner approval',()=>{
  if(!['linux','windows'].includes(osName))return;
  const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-native-cli-bound-'));
  try{
    const file=path.join(dir,'manifest.json'),alias=path.join(dir,'alias.json');
    const data={schema:'rc-universal-native-install-manifest-v1',platform:osName,
      architecture:process.arch,expectedCommit:'a'.repeat(40),product:'ChatGPTRemoteCommander',
      installationKind:'fresh',previous:null,candidate:{path:path.join(dir,'candidate.pkg'),sha256:'b'.repeat(64),version:'0.12.0-dev.10'}};
    fs.writeFileSync(file,JSON.stringify(data),{mode:0o600});
    const env={...process.env};
    delete env.RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256;
    delete env.RC012_OWNER_PINNED_SOURCE_HEAD;
    const deny=p=>{
      const r=run(['--apply','--manifest',p],env);
      assert.equal(r.status,2,r.stderr);
      assert.equal(JSON.parse(r.stderr).code,'UNIVERSAL_NATIVE_CLI_MANIFEST_UNTRUSTED');
      assert.equal(JSON.parse(r.stderr).liveCoreChanged,false);
    };
    fs.linkSync(file,alias);
    deny(alias);deny(file);
    fs.unlinkSync(alias);
    if(process.platform==='linux'){
      fs.symlinkSync(file,alias);deny(alias);fs.unlinkSync(alias);
      const linked=path.join(dir,'linked-dir');
      fs.symlinkSync(dir,linked,'dir');deny(path.join(linked,'manifest.json'));fs.unlinkSync(linked);
    }
    fs.writeFileSync(alias,Buffer.alloc(4097,32));deny(alias);
    assert.deepEqual(fs.readdirSync(dir).sort(),['alias.json','manifest.json']);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('GUI native approval rejects an absent owner seat before displaying a dialog',async()=>{
  if(process.platform!=='linux')return;
  const {nativeApproval,resolveLinuxOwnerGuiSession}=await import(
    '../tools/universal-install/native-cli.mjs');
  const oldDisplay=process.env.DISPLAY;
  const oldWayland=process.env.WAYLAND_DISPLAY;
  const oldRuntime=process.env.XDG_RUNTIME_DIR;
  try{
    delete process.env.DISPLAY;
    delete process.env.WAYLAND_DISPLAY;
    delete process.env.XDG_RUNTIME_DIR;
    await assert.rejects(nativeApproval({
      platform:'linux',installedVersion:'0.12.0-dev.9',
      candidate:{version:'0.12.0-dev.10'},transactionId:'fixture-only'
    },{
      guiApproval:true,
      ownerSeatResolver:()=>{
        throw new Error('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
      }
    }),/UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED/);
    assert.throws(()=>resolveLinuxOwnerGuiSession({
      env:{},run:()=>({status:1})
    }),/UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED/);
  }finally{
    for(const [k,v] of [['DISPLAY',oldDisplay],
      ['WAYLAND_DISPLAY',oldWayland],['XDG_RUNTIME_DIR',oldRuntime]]){
      if(v===undefined)delete process.env[k];else process.env[k]=v;
    }
  }
});

test('GUI approval cannot bypass independently established provenance',()=>{
  if(!['linux','windows'].includes(osName))return;
  const dir=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-cli-gui-qa-'));
  try{
    const file=path.join(dir,'manifest.json');
    fs.writeFileSync(file,JSON.stringify({
      schema:'rc-universal-native-install-manifest-v1',
      platform:osName,expectedCommit:'a'.repeat(40),
      architecture:process.arch,product:'ChatGPTRemoteCommander',
      installationKind:'fresh',previous:null,
      candidate:{path:path.join(dir,'candidate.pkg'),sha256:'b'.repeat(64),version:'0.12.0-dev.10'}
    }),{mode:0o600});
    const env={...process.env};
    delete env.RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256;
    delete env.RC012_OWNER_PINNED_SOURCE_HEAD;
    const r=run(['--apply','--manifest',file,'--gui-approval'],env);
    assert.equal(r.status,2);
    assert.equal(JSON.parse(r.stderr).code,'UNIVERSAL_NATIVE_INDEPENDENT_PROVENANCE_REQUIRED');
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('attested upgrades require an independently pinned rollback package before verification',()=>{
  if(!['linux','windows'].includes(osName))return;
  const dir=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-cli-rollback-pin-qa-'));
  try{
    const file=path.join(dir,'manifest.json');
    const expectedCommit='a'.repeat(40);
    fs.writeFileSync(file,JSON.stringify({
      schema:'rc-universal-native-install-manifest-v1',
      platform:osName,expectedCommit,architecture:process.arch,
      product:'ChatGPTRemoteCommander',installationKind:'upgrade',
      candidate:{path:path.join(dir,'candidate.pkg'),sha256:'b'.repeat(64),version:'0.12.0-dev.10'},
      previous:{path:path.join(dir,'previous.pkg'),sha256:'c'.repeat(64),version:'0.12.0-dev.9'},
      provenanceManifestPath:path.join(dir,'provenance.json')
    }),{mode:0o600});
    const env={...process.env};
    delete env.RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256;
    delete env.RC012_OWNER_PINNED_SOURCE_HEAD;
    const args=['--apply','--manifest',file,'--attested-gui-approval'];
    for(const pins of [{},{RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256:'d'.repeat(64),
      RC012_OWNER_PINNED_SOURCE_HEAD:'e'.repeat(40)}]){
      const r=run(args,{...env,...pins});
      assert.equal(r.status,2);
      const receipt=JSON.parse(r.stderr);
      assert.equal(receipt.code,'UNIVERSAL_NATIVE_INDEPENDENT_PROVENANCE_REQUIRED');
      assert.equal(receipt.liveCoreChanged,false);
    }
    assert.deepEqual(fs.readdirSync(dir),['manifest.json']);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('Linux shared CLI rejects foreign/missing owner GUI authority without prompt',async()=>{
  if(process.platform!=='linux')return;
  const {resolveLinuxOwnerGuiSession}=await import('../tools/universal-install/native-cli.mjs');
  const uid=process.getuid();
  assert.throws(()=>resolveLinuxOwnerGuiSession({
    env:{DISPLAY:'localhost:10.0',XDG_RUNTIME_DIR:'/run/user/'+uid},
    ownerUid:uid,run:()=>({status:0,stdout:''})
  }),/UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED/);
  assert.throws(()=>resolveLinuxOwnerGuiSession({
    env:{DISPLAY:':0',XAUTHORITY:'/tmp/absent-commander-owner-auth',
      XDG_RUNTIME_DIR:'/run/user/'+uid},
    ownerUid:uid
  }),/UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED/);
});

test('native CLI verifies staged declared provider bytes without granting install or publisher trust',()=>{
  const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-cli-'));
  try{
    const name='fixture.tgz',file=path.join(dir,name),bytes=Buffer.from('read-only synthetic artifact');
    fs.writeFileSync(file,bytes,{flag:'wx',mode:0o600});
    const target={provider:'nodejs',platform:osName,architecture:process.arch,version:'1.2.3',
      status:'DISCOVERED_NOT_QUALIFIED',compatibilityQualified:false,provenanceVerified:false,executionAuthorized:false,
      artifacts:[{name,digestAlgorithm:'sha256',digest:createHash('sha256').update(bytes).digest('hex'),size:bytes.length}]};
    const args=['--dependency-verify-staged',JSON.stringify(target),dir];
    const ok=run(args);assert.equal(ok.status,0,ok.stderr);
    const receipt=JSON.parse(ok.stdout);
    assert.equal(receipt.declaredArtifactsVerified,true);assert.equal(receipt.artifactCount,1);
    assert.equal(receipt.executionAuthorized,false);assert.equal(receipt.independentProvenanceVerified,false);
    assert.equal(receipt.changesApplied,false);
    fs.writeFileSync(file,Buffer.alloc(bytes.length,42));
    const bad=run(args);assert.equal(bad.status,2);
    assert.equal(JSON.parse(bad.stderr).code,'DEPENDENCY_ARTIFACT_DIGEST_MISMATCH');
    for(const args of [['--dependency-verify-staged','{',dir],['--dependency-verify-staged','{}',dir,'--apply']]){
      const denied=run(args);assert.equal(denied.status,2);assert.match(denied.stderr,/UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID/);
    }
    assert.deepEqual(fs.readdirSync(dir),[name]);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('publication status is read-only and rejects malformed or extra input before GitHub IO',()=>{
 for(const args of [
  ['--publication-status'],
  ['--publication-status','v0.12.0'],
  ['--publication-status','v0.12.0','wrong-commit'],
  ['--publication-status','v0.12.0','a'.repeat(40),'--apply'],
  ['--publication-status','v0.12.0;rm','a'.repeat(40)]
 ]){
  const r=run(args);
  assert.equal(r.status,2);
  const out=JSON.parse(r.stderr);
  assert.equal(out.liveCoreChanged,false);
  assert.match(out.code,/^(?:RC012_PUBLICATION_PIN_INVALID|UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID)$/);
 }
});

test('native service status is inspection-only; cannot embed an owner approval or action',()=>{
 for(const args of [
  ['--activation-service-status','--apply'],
  ['--activation-service-status','--rollback'],
  ['--activation-service-status','--attested-gui-approval']
 ]){
  const r=run(args);
  assert.equal(r.status,2);
  const result=JSON.parse(r.stderr);
  assert.equal(result.liveCoreChanged,false);
  assert.equal(result.code,'UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
 }
 if(process.platform==='win32'){
    // The owner Task query has an independent 14s bounded timeout.
    // Avoid killing the outer CLI subprocess at 12s before its
    // structured fail-closed observation can be returned.
    const r=run(['--activation-service-status'],process.env,{timeoutMs:24000});
    // Windows now supports bounded owner Task inspection, never grant.
    if(r.status===0){
      const result=JSON.parse(r.stdout);
      assert.equal(result.schema,'rc012-native-production-service-status-v1');
      assert.equal(result.platform,'windows');
      assert.equal(result.productionServiceEffectAuthorized,false);
      assert.equal(result.workerGrantIssued,false);
      assert.equal(result.mainMcpCutover,false);
      assert.equal(result.changesApplied,false);
      assert.equal(typeof result.taskRegistered,'boolean');
    }else{
      assert.equal(r.status,2);
      const line=r.stderr.split(/\r?\n/).findLast(s=>
        s.startsWith('{"status":"UNIVERSAL_NATIVE_DENIED"'));
      assert.ok(line,'Windows must return structured denial');
      const result=JSON.parse(line);
      assert.match(result.code,/^(?:RC012_WINDOWS_OWNER_TASK_|RC012_NATIVE_WINDOWS_PRODUCTION_SERVICE_NOT_QUALIFIED)/);
      assert.equal(result.liveCoreChanged,false);
    }
  }
});

test('read-only activation Witness status rejects invalid arguments and foreign paths',()=>{
  for(const args of [
    ['--activation-witness-status'],
    ['--activation-witness-status','test','/tmp/proof.sock'],
    ['--activation-witness-status','test','/tmp/proof.sock','/tmp/public.pem'],
    ['--activation-witness-status','test','--apply']
  ]){
    const r=run(args);
    assert.equal(r.status,2);
    assert.equal(JSON.parse(r.stderr).code,'UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
  }
  const r=run(['--activation-witness-status','test']);
  assert.equal(r.status,2);
  // New Windows observer fails closed for non-enrolled profile; platform
  // warnings may prefix a well-formed last-line denial on hosted Node.
  const line=r.stderr.split(/\r?\n/).findLast(s=>
    s.startsWith('{"status":"UNIVERSAL_NATIVE_DENIED"'));
  assert.ok(line,'Witness must fail closed with one native denial record');
  const result=JSON.parse(line);
  assert.match(result.code,process.platform==='linux'
    ?/^RC012_(?:OWNER_WITNESS|NATIVE_WITNESS|OWNER_PAIR|SELECTED_OWNER_TUNNEL)_/
    :/^RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED$/);
  assert.equal(result.liveCoreChanged,false);
});

test('activation Witness emits only bounded broker denial categories',async()=>{
  const {activationWitnessFailureCode}=await import('../tools/universal-install/native-activation-witness.mjs');
  for(const code of ['RC012_NATIVE_WITNESS_DENIED','RC012_NATIVE_WITNESS_BUSY',
    'RC012_NATIVE_WITNESS_TIMEOUT']){
    assert.equal(activationWitnessFailureCode(new Error(code)),code);
  }
  assert.equal(activationWitnessFailureCode(new Error('untrusted detail')),
    'RC012_ACTIVATION_WITNESS_PROOF_FAILED');
});


test('native approval always displays the effective rollback or removal destination',async()=>{
 const {nativeApprovalDescription,windowsGuiApprovalScript}=await import('../tools/universal-install/native-cli.mjs');
 const plan={installedVersion:'0.12.1',
   candidate:{version:'0.12.1'},rollbackTarget:'0.12.0-dev.98',
   transactionId:'review-rollback-identity'};
 const upgrade=nativeApprovalDescription(plan,{action:'apply'});
 assert.match(upgrade,/APPLY/);
 assert.match(upgrade,/0.12.1 -> 0.12.1/);
 const rollback=nativeApprovalDescription(plan,{action:'rollback'});
 assert.match(rollback,/ROLLBACK/);
 assert.match(rollback,/0.12.1 -> 0.12.0-dev.98/);
 assert.doesNotMatch(rollback,/0.12.1 -> 0.12.1/);
 const win=windowsGuiApprovalScript(plan,'rollback');
 const encoded=win.match(/FromBase64String\('([^']+)'\)/)?.[1];
 assert.ok(encoded);
 assert.match(Buffer.from(encoded,'base64').toString('utf8'),/0.12.1 -> 0.12.0-dev.98/);
 const absent=nativeApprovalDescription({...plan,rollbackTarget:'NATIVE_ABSENCE'},{action:'rollback'});
 assert.match(absent,/NATIVE_ABSENCE.*uninstall/);
 assert.throws(()=>nativeApprovalDescription(plan,{action:'erase'}),/UNIVERSAL_NATIVE_ACTION_INVALID/);
});
