import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {assertHostedNativePkexecArgs} from './universal-native-coordinator-hosted.mjs';
import {LINUX_PRIVILEGED_DPKG_STAGE} from '../tools/universal-install/native-os-adapters.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const script=path.join(root,'test','universal-native-coordinator-hosted.mjs');
function invoke(args,env){
  const r=spawnSync(process.execPath,[script,...args],{
    cwd:root,env,encoding:'utf8',windowsHide:true,timeout:12000
  });
  assert.equal(r.error,undefined,String(r.error??''));
  return r;
}
test('the hosted real native executor refuses any owner host and incomplete source pins',()=>{
  const head=spawnSync('git',['-C',root,'rev-parse','HEAD'],
    {encoding:'utf8'}).stdout.trim();
  const env={...process.env,CI:'false',GITHUB_ACTIONS:'false',
    RUNNER_ENVIRONMENT:'local'};
  for(const args of [
    [],
    ['--plan','--expected-commit',head],
    ['--run','--expected-commit','0'.repeat(40)]
  ]){
    const r=invoke(args,env);
    assert.equal(r.status,2);
    assert.equal(JSON.parse(r.stderr).productionPromotion,false);
  }
  const refused=invoke(['--run','--expected-commit',head],env);
  assert.equal(refused.status,2);
  assert.equal(JSON.parse(refused.stderr).reason,
    'RC012_HOSTED_NATIVE_COORDINATOR_CI_ONLY');
});


test('hosted native owner identity rejects a synthetic HOME before any package effect',()=>{
  const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-hosted-home-'));
  try{
    const module=JSON.stringify(new URL('./universal-native-coordinator-hosted.mjs',import.meta.url).href);
    const expression='import {assertHostedNativeOwnerHome} from '+module+
      ';try{assertHostedNativeOwnerHome();process.exit(1)}catch(e){if(e.code!=="RC012_HOSTED_NATIVE_OWNER_HOME_MISMATCH")throw e;}';
    const result=spawnSync(process.execPath,['--input-type=module','-e',expression],{
      env:{...process.env,HOME:scratch,USERPROFILE:scratch},encoding:'utf8',timeout:5000
    });
    assert.equal(result.status,0,result.stderr);
    assert.deepEqual(fs.readdirSync(scratch),[]);
  }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

test('native lifecycle runs on genuine runner account before fixture suites',()=>{
  const yaml=fs.readFileSync(path.join(root,'.github/workflows/unified-installer-pilot.yml'),'utf8');
  const first=yaml.indexOf('Actual native first install and exact uninstall via ONE coordinator');
  const rollback=yaml.indexOf('One common native install/upgrade/rollback lifecycle');
  assert.ok(first>0&&rollback>first);
  for(const name of ['Verify packaged profile reconfiguration','Verify native owner/Worker denial',
    'Verify identical native transaction','Prove bundled Electron MV3 extension']){
    assert.ok(yaml.indexOf(name)>rollback,name);
  }
  const source=fs.readFileSync(script,'utf8');
  assert.doesNotMatch(source,/process[.]env[.]HOME\s*=/);
  assert.match(source,/cleanFreshLinuxOwnerState\(ownerHome\)/);
});

test('hosted native effect admits only signed pinned Python and exact dpkg removal',()=>{
 const path='/tmp/rc-test/core.deb',digest='a'.repeat(64);
 const valid=['/usr/bin/python3','-I','-c',LINUX_PRIVILEGED_DPKG_STAGE,path,digest];
 assert.equal(assertHostedNativePkexecArgs(valid,path,digest),true);
 assert.equal(assertHostedNativePkexecArgs(['/usr/bin/dpkg','--remove','chatgpt-remote-commander'],path,digest),true);
 for(const args of [
   ['/usr/bin/dpkg','--install',path],
   ['/usr/bin/dpkg','--remove','other-package'],
   ['/usr/bin/python3','-I','-c',LINUX_PRIVILEGED_DPKG_STAGE+'\\nprint("unsanctioned")',path,digest],
   ['/usr/bin/python3','-I','-c',LINUX_PRIVILEGED_DPKG_STAGE,'/tmp/other.deb',digest],
   ['/usr/bin/python3','-I','-c',LINUX_PRIVILEGED_DPKG_STAGE,path,'b'.repeat(64)],
   ['/usr/bin/python3','-I','-c',LINUX_PRIVILEGED_DPKG_STAGE,path,digest,'extra'],
   ['bash','-c','sudo dpkg --install ../other.deb']
 ]){
   assert.throws(()=>assertHostedNativePkexecArgs(args,path,digest),{code:'RC012_HOSTED_NATIVE_EFFECT_ARGUMENT_DENIED'});
 }
});
