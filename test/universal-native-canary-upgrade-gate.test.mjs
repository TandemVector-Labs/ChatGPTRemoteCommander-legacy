import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import {assertWindowsCanaryUpgradeSafe} from '../tools/universal-install/native-canary-upgrade-gate-windows.mjs';

const roaming=String.raw`C:\Users\Owner\AppData\Roaming`;
const makeStat=(config='absent',parent='directory')=>p=>{
  const isConfig=path.win32.basename(p).toLowerCase()==='config.json';
  if(isConfig&&config==='absent')return undefined;
  const kind=isConfig?config:parent;
  return {isDirectory:()=>kind==='directory',isFile:()=>kind==='file',
    isSymbolicLink:()=>kind==='symlink'};
};
const scope=s=>()=>({scope:s});
const check=(opts={})=>assertWindowsCanaryUpgradeSafe({
  platform:'windows',installationKind:'upgrade',
  resolveRoaming:async()=>roaming,stat:makeStat(),taskStatus:scope('NOT_INSTALLED'),
  ...opts
});
test('native Windows upgrade probe is read-only and allows only absent private Canary and task',async()=>{
  const r=await check();
  assert.equal(r.scope,'NO_EXISTING_CANARY');
  assert.equal(r.effectsApplied,false);
  assert.equal(r.canaryUpgradeSupported,true);
});
test('already enrolled read-only Canary blocks package-only version advancement before owner consent',async()=>{
  for(const kind of ['file','symlink','directory']){
    await assert.rejects(check({stat:makeStat(kind)}),
      {code:kind==='file'?'RC012_WINDOWS_CANARY_UPGRADE_MIGRATION_REQUIRED':
        'RC012_WINDOWS_CANARY_PROFILE_UNTRUSTED'});
  }
  for(const kind of ['REGISTERED_READ_ONLY_CANARY','REGISTERED_DISABLED_INERT']){
    await assert.rejects(check({taskStatus:scope(kind)}),
      {code:'RC012_WINDOWS_CANARY_UPGRADE_MIGRATION_REQUIRED'});
  }
});
test('missing config with enrolled task, malformed task status, and owner path anomalies fail closed',async()=>{
  await assert.rejects(check({taskStatus:scope('NOT_A_SCOPE')}),
    {code:'RC012_WINDOWS_CANARY_TASK_UNTRUSTED'});
  await assert.rejects(check({taskStatus:async()=>{throw Error('task inaccessible');}}));
  await assert.rejects(check({stat:makeStat('absent','symlink')}),
    {code:'RC012_WINDOWS_CANARY_PROFILE_UNTRUSTED'});
  await assert.rejects(check({resolveRoaming:async()=>String.raw`C:\Users\Owner\..\Other`}),
    {code:'RC012_WINDOWS_CANARY_OWNER_ROOT_UNTRUSTED'});
});
test('non-Windows or fresh operations do not touch the Windows task/profile',async()=>{
  for(const [platform,installationKind] of [['linux','upgrade'],['windows','fresh']]){
    const r=await check({platform,installationKind,
      resolveRoaming:()=>{throw Error('unexpected disk probe');},
      taskStatus:()=>{throw Error('unexpected task probe');}});
    assert.equal(r.scope,'NOT_APPLICABLE');
  }
});
test('native CLI performs read-only Canary admission before package journal and owner consent',()=>{
  const source=fs.readFileSync(new URL('../tools/universal-install/native-cli.mjs',import.meta.url),'utf8');
  const gate=source.indexOf('await assertWindowsCanaryUpgradeSafe({');
  const journal=source.indexOf("const journal=mode==='plan'?undefined:createNativeFileJournal()");
  const effect=source.indexOf('await executeNativeTransaction({');
  const provenance=source.lastIndexOf("fail('UNIVERSAL_NATIVE_PROVENANCE_MISMATCH')");
  assert.ok(provenance>0&&gate>provenance&&journal>gate&&effect>journal);
  assert.match(source.slice(gate,journal),/installationKind:input\.installationKind/);
});
