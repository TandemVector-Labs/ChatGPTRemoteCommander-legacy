import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import os from 'node:os';
import {createV012PrivateCoreRuntime} from '../src/private-core-runtime.mjs';
import {assertOwnerPairEnrollmentScope,createOwnerPrivatePairBootstrap,
  resolveOwnerPrivateCoreConfigDirectory}
  from '../src/rc012-owner-enrolled-no-grant-bootstrap-linux.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const core=path.join(root,'tools/qa-v012-broker-core-no-grant-linux.mjs');
const runner=path.join(root,'tools/qa-v012-protected-broker-run-linux.sh');

test('no-grant bootstrap rejects redirected HOME before reading owner PIN or Tunnel', {
 skip:process.platform!=='linux'
},async()=>{
 const old={HOME:process.env.HOME,RC012_OWNER_BOOTSTRAP_SCOPE:process.env.RC012_OWNER_BOOTSTRAP_SCOPE,
  RC012_OWNER_TUNNEL_PROFILE:process.env.RC012_OWNER_TUNNEL_PROFILE,
  RC012_OWNER_PRIVATE_HTTPS_PORT:process.env.RC012_OWNER_PRIVATE_HTTPS_PORT};
 try{
  process.env.HOME='/tmp/rc012-forged-home-no-grant';
  process.env.RC012_OWNER_BOOTSTRAP_SCOPE='OWNER_ENROLLED_NO_GRANT';
  process.env.RC012_OWNER_TUNNEL_PROFILE='Emad';
  process.env.RC012_OWNER_PRIVATE_HTTPS_PORT='47832';
  await assert.rejects(createOwnerPrivatePairBootstrap({
    profileId:'MMZ-test',configSha256:'0'.repeat(64)
  }),{code:'RC012_OWNER_BOOTSTRAP_HOME_UNTRUSTED'});
 }finally{for(const [k,v] of Object.entries(old)){
  if(v===undefined)delete process.env[k];else process.env[k]=v;
 }}
});

test('private native worker registration uses only the Core-owned durable WorkflowStore',()=>{
 const workflow=fs.readFileSync(path.join(root,'src/workflow-tools.mjs'),'utf8');
 const server=fs.readFileSync(path.join(root,'src/server-v0.3.mjs'),'utf8');
 assert.match(workflow,/ownerWorkerRegistry:createWorkflowStoreWorkerIdentityRegistry\(store\)/);
 assert.match(server,/ownerWorkerRegistry:workflowTools\?\.ownerWorkerRegistry\?\?null/);
 assert.doesNotMatch(server,/ownerWorkerRegistry:\s*config\./);
 assert.doesNotMatch(server,/new\s+V2GrantRegistry/);
});

test('no-grant owner native canary uses the EXACT checkout Core runtime, never installed dev.12',()=>{
  assert.equal(typeof createV012PrivateCoreRuntime,'function');
  const src=fs.readFileSync(core,'utf8');
  assert.match(src,/from '\.\.\/src\/private-core-runtime\.mjs';/);
  assert.doesNotMatch(src,/from '\/usr\/lib\/chatgpt-remote-commander\/app\/src\//);
  assert.match(src,/RC012_CORE_BROKER_QA_SCOPE[^\n]+NO_EFFECTS/);
  assert.match(src,/RC012_NATIVE_OWNER_J01_PAIR_BIND_PROBE/);
  assert.match(src,/workerGrantIssued:false,installedCoreToolDispatched:false/);
});

test('no-grant owner canary runner launches EXACT checkout Core without absolute installed import loader',()=>{
  const src=fs.readFileSync(runner,'utf8');
  const coreSource=fs.readFileSync(path.join(root,'tools/qa-v012-broker-core-no-grant-linux.mjs'),'utf8');
  assert.match(src,/root="\$\(cd -- "\$\(dirname -- "\$0"\)\/\.\." && pwd -P\)"/);
  assert.match(src,/"\$node" "\$root\/tools\/qa-v012-broker-core-no-grant-linux\.mjs"/);
  assert.doesNotMatch(src,/--experimental-loader/);
  assert.doesNotMatch(src,/file:\/\/\/usr\/lib\/chatgpt-remote-commander\/app\/src\//);
  assert.match(src,/RC012_CORE_BROKER_QA_SCOPE=NO_EFFECTS/);
  assert.match(src,/RC012_QA_J01_OWNER_BIND:-0/);
  assert.match(src,/RC012_PRODUCTION_CORE_AND_TUNNEL_UNCHANGED_NO_GRANT_QA_COMPLETE/);
  assert.match(coreSource,/resolvePinnedOwnerTunnelDirectory/);
  assert.match(coreSource,/selectOwnerEnrollmentProfile/);
  assert.match(coreSource,/readLinuxOwnerTunnelPin/);
  assert.doesNotMatch(src,/private-pair\/\$profile/);
  assert.doesNotMatch(src,/RC012_OWNER_PAIR_DIR/);
  assert.doesNotMatch(coreSource,/RC012_OWNER_PAIR_DIR/);
  assert.match(src,/qa="\$runtime\/rc012-core-qa"/);
  assert.doesNotMatch(src,/mktemp -d/);
  assert.match(src,/-p RuntimeMaxSec="\$coreMaxAge"/);
  assert.match(src,/systemctl --user stop "\$qaUnit.service"/);
  assert.match(src,/systemctl --user reset-failed "\$qaUnit.service"/);
});

test('production and QA Witness broker entry points have fixed modes and canonical path derivation',()=>{
  const production=fs.readFileSync(path.join(root,'tools/linux-native-tunnel-observer-broker.mjs'),'utf8');
  const qa=fs.readFileSync(path.join(root,'tools/linux-native-tunnel-observer-broker-qa.mjs'),'utf8');
  const core=fs.readFileSync(path.join(root,'tools/linux-native-tunnel-observer-broker-core.mjs'),'utf8');
  const runner=fs.readFileSync(path.join(root,'tools/qa-v012-protected-broker-run-linux.sh'),'utf8');
  assert.match(production,/runLinuxNativeTunnelObserverBroker\(\{qa:false\}\)/);
  assert.match(qa,/runLinuxNativeTunnelObserverBroker\(\{qa:true\}\)/);
  assert.match(core,/resolveLinuxNativeOwnerWitnessPaths\(\{[\s\S]*?qa,\s*socketPath:process\.env\.RC012_OWNER_WITNESS_SOCKET_PATH\s*\}\)/);
  assert.match(core,/RC012_NATIVE_BROKER_LEGACY_PATH_MISMATCH/);
  assert.match(runner,/linux-native-tunnel-observer-broker-qa\.mjs/);
});

test('no-grant bootstrap and installer use the same owner PIN directory resolver',()=>{
  const source=fs.readFileSync(path.join(root,
    'src/rc012-owner-enrolled-no-grant-bootstrap-linux.mjs'),'utf8');
  assert.match(source,/resolvePinnedOwnerTunnelDirectory/);
  assert.doesNotMatch(source,/selected==='chatgpt-remote-commander'\?'default':selected/);
});

test('private owner PIN identity rejects a different host separately from a profile alias',()=>{
  const args={selectedProfile:'Emad',configuredHostId:'host-one',
    enrolledProfile:'Emad',enrolledHostId:'host-one'};
  assert.doesNotThrow(()=>assertOwnerPairEnrollmentScope(args));
  assert.throws(()=>assertOwnerPairEnrollmentScope({
    ...args,enrolledHostId:'host-two'
  }),{code:'RC012_OWNER_BOOTSTRAP_TUNNEL_HOST_MISMATCH'});
  assert.throws(()=>assertOwnerPairEnrollmentScope({
    ...args,enrolledProfile:'another-pair'
  }),{code:'RC012_OWNER_BOOTSTRAP_TUNNEL_PROFILE_MISMATCH'});
  assert.throws(()=>assertOwnerPairEnrollmentScope({
    ...args,configuredHostId:undefined
  }),{code:'RC012_OWNER_BOOTSTRAP_SCOPE_REQUIRED'});
});


test('J01 QA timeouts outlive native dialog and remain fail-closed',()=>{
  const runner=fs.readFileSync(path.join(root,'tools/qa-v012-protected-broker-run-linux.sh'),'utf8');
  const qa=fs.readFileSync(core,'utf8');
  const native=fs.readFileSync(path.join(root,'src/native-owner-session-provider-linux.mjs'),'utf8');
  const nativeMs=Number(native.match(/dialogTimeoutMs=(\d+)/)?.[1]);
  const requestMs=Number(qa.match(/name:'v2_private_owner_bind',timeoutMs:(\d+)/)?.[1]);
  const brokerMs=Number([...runner.matchAll(/brokerMaxAge=(\d+)s/g)].at(-1)?.[1])*1000;
  const coreMs=Number([...runner.matchAll(/coreMaxAge=(\d+)s/g)].at(-1)?.[1])*1000;
  assert.equal(nativeMs,120000);
  assert.ok(requestMs>nativeMs,'request must outlive native dialog');
  assert.ok(coreMs>requestMs,'core unit must outlive HTTP request');
  assert.ok(brokerMs>coreMs,'native broker must outlive core unit');
  assert.match(runner,/RC012_QA_J01_OWNER_BIND:-0/);
  assert.match(runner,/systemctl --user stop "\$qaUnit.service"/);
});

test('owner-private Core profile resolver selects only enumerated owner directories', {
 skip:process.platform!=='linux'
},t=>{
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc-mmz-core-profile-'));
 t.after(()=>{
   const st=fs.lstatSync(home,{throwIfNoEntry:false});
   if(st){
     assert.ok(st.isDirectory()&&!st.isSymbolicLink());
     fs.rmSync(home,{recursive:true,force:true});
   }
   assert.equal(fs.existsSync(home),false);
 });
 const uid=process.getuid();
 const profilesRoot=path.join(home,'.local','state',
   'chatgpt-remote-commander','profiles');
 const trusted=path.join(profilesRoot,'MMZ');
 fs.mkdirSync(trusted,{recursive:true,mode:0o700});
 fs.chmodSync(profilesRoot,0o700);
 fs.chmodSync(trusted,0o700);
 const input={home,uid};
 assert.equal(resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'MMZ'
 }),trusted);
 for(const profileId of ['../MMZ','MMZ/other','MMZ\\other',
   'MMZ\n','MMZ\r\n','/etc/passwd','']){
   assert.throws(()=>resolveOwnerPrivateCoreConfigDirectory({
     ...input,profileId
   }),{code:'RC012_OWNER_BOOTSTRAP_SCOPE_REQUIRED'});
 }
 assert.throws(()=>resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'not-enrolled'
 }),{code:'RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE'});
 fs.symlinkSync(trusted,path.join(profilesRoot,'alias'));
 assert.throws(()=>resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'alias'
 }),{code:'RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE'});
 fs.chmodSync(trusted,0o755);
 assert.throws(()=>resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'MMZ'
 }),{code:'RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE'});
 fs.chmodSync(trusted,0o700);
 fs.chmodSync(profilesRoot,0o777);
 assert.throws(()=>resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'MMZ'
 }),{code:'RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE'});
 fs.chmodSync(profilesRoot,0o700);
 assert.equal(resolveOwnerPrivateCoreConfigDirectory({
   ...input,profileId:'MMZ'
 }),trusted);
});
