import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
const coreRoot = process.env.RC_PROFILE_RECONFIGURE_TEST_CORE
  ? path.resolve(process.env.RC_PROFILE_RECONFIGURE_TEST_CORE)
  : fileURLToPath(new URL('..', import.meta.url));
const { buildProfileInstance } = await import(pathToFileURL(path.join(coreRoot,'src/profile-instances.mjs')));
const { reconfigureProfileInstance } = await import(pathToFileURL(path.join(coreRoot,'src/profile-reconfigure.mjs')));

const fixture=()=>{
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc-profile-recfg-')));
  const state=path.join(root,'state');fs.mkdirSync(state,{mode:0o700});
  const base={host:'127.0.0.1',port:47831,allowedRoots:[root],allowedPrograms:['git','node'],auditLog:'var/audit.jsonl',powerMode:{enabled:true,fullFilesystem:true,allowShell:true,allowProcessControl:true,allowPermanentDelete:false,guiControl:{enabled:true}}};
  const baseFile=path.join(root,'base.json');fs.writeFileSync(baseFile,JSON.stringify(base),{mode:0o600});
  const initial=buildProfileInstance({baseConfig:base,profile:'secondary',port:47834,stateDirectory:state});
  const record={...initial.record,configPath:path.join(state,'config.json')};
  fs.writeFileSync(path.join(state,'config.json'),initial.json,{mode:0o600});fs.writeFileSync(path.join(state,'instance.json'),JSON.stringify(record,null,2),{mode:0o600});
  return {root,state,baseFile,initial,dispose(){fs.rmSync(root,{recursive:true,force:true});}};
};

test('reconfigure preserves port/store/runtime paths and enables power+GUI with backup',()=>{
 const f=fixture();try{
  const old=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  const r=reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,powerMode:true,guiControl:true});
  const n=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  assert.equal(n.port,47834);assert.equal(n.powerMode.enabled,true);assert.equal(n.powerMode.fullFilesystem,true);assert.equal(n.powerMode.guiControl.enabled,true);
  assert.equal(n.durableWorkflows.directory,old.durableWorkflows.directory);assert.equal(n.runtimeState,old.runtimeState);
  assert.ok(fs.existsSync(path.join(r.backupDir,'config.json')));assert.ok(fs.existsSync(path.join(r.backupDir,'instance.json')));
 }finally{f.dispose();}
});

test('reconfigure with omitted mode preserves explicit full-power authority',()=>{
 const f=fixture();try{
  reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,powerMode:true,guiControl:true});
  const before=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  before.powerMode.allowPermanentDelete=true;before.powerMode.blockedShellPatterns=[];before.capabilityProfile.explicitlyAuthorized=true;
  fs.writeFileSync(path.join(f.state,'config.json'),JSON.stringify(before,null,2)+'\n');
  const rec=JSON.parse(fs.readFileSync(path.join(f.state,'instance.json'),'utf8'));
  rec.configSha256=createHash('sha256').update(fs.readFileSync(path.join(f.state,'config.json'))).digest('hex');
  fs.writeFileSync(path.join(f.state,'instance.json'),JSON.stringify(rec,null,2)+'\n');
  reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile});
  const n=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  assert.equal(n.powerMode.enabled,true);assert.equal(n.powerMode.allowPermanentDelete,true);assert.deepEqual(n.powerMode.blockedShellPatterns,[]);
 }finally{f.dispose();}
});

test('reconfigure can return to conservative Standard without changing identity',()=>{
 const f=fixture();try{
  reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,powerMode:true,guiControl:true});
  const r=reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,powerMode:false,guiControl:false});
  const n=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  assert.equal(r.profile,'secondary');assert.equal(n.powerMode.enabled,false);assert.deepEqual(n.allowedPrograms,[]);assert.equal(n.instance.profile,'secondary');
 }finally{f.dispose();}
});


test('reconfigure persists explicit per-capability opt-outs and can re-enable them',()=>{
 const f=fixture();try{
  reconfigureProfileInstance({
    profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,powerMode:true,guiControl:true,
    disableCapabilities:['browser.input','filesystem.permanent_delete','workflow.scheduler']
  });
  let n=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  assert.equal(n.powerMode.browserControl.allowInput,false);
  assert.equal(n.powerMode.allowPermanentDelete,false);
  assert.equal(n.durableWorkflows.scheduler.enabled,false);
  assert.ok(n.capabilityProfile.disabledCapabilities.includes('browser.input'));
  assert.ok(n.capabilityProfile.disabledCapabilities.includes('filesystem.permanent_delete'));
  assert.ok(n.capabilityProfile.disabledCapabilities.includes('workflow.scheduler'));

  reconfigureProfileInstance({
    profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile,
    enableCapabilities:['browser.input','filesystem.permanent_delete','workflow.scheduler']
  });
  n=JSON.parse(fs.readFileSync(path.join(f.state,'config.json'),'utf8'));
  assert.equal(n.powerMode.browserControl.allowInput,true);
  assert.equal(n.powerMode.allowPermanentDelete,true);
  assert.equal(n.durableWorkflows.scheduler.enabled,true);
  assert.equal(n.capabilityProfile.disabledCapabilities.includes('browser.input'),false);
  assert.equal(n.capabilityProfile.disabledCapabilities.includes('filesystem.permanent_delete'),false);
  assert.equal(n.capabilityProfile.disabledCapabilities.includes('workflow.scheduler'),false);
 }finally{f.dispose();}
});

test('stale config hash is rejected before backup or any write',()=>{
 const f=fixture();try{
  const configFile=path.join(f.state,'config.json'),recordFile=path.join(f.state,'instance.json');
  const drift=fs.readFileSync(configFile,'utf8')+'\n';
  fs.writeFileSync(configFile,drift);
  const beforeRecord=fs.readFileSync(recordFile,'utf8');
  assert.throws(()=>reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile}),/PROFILE_RECONFIGURE_STALE_CONFIG_HASH/);
  assert.equal(fs.readFileSync(configFile,'utf8'),drift);
  assert.equal(fs.readFileSync(recordFile,'utf8'),beforeRecord);
  assert.equal(fs.existsSync(path.join(f.state,'backups')),false);
 }finally{f.dispose();}
});
test('missing record remains denied without reconstructing identity',()=>{
 const f=fixture();try{
  const configFile=path.join(f.state,'config.json'),recordFile=path.join(f.state,'instance.json');
  const before=fs.readFileSync(configFile,'utf8');
  fs.unlinkSync(recordFile);
  assert.throws(()=>reconfigureProfileInstance({profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile}),/PROFILE_RECONFIGURE_INSTANCE_MISSING/);
  assert.equal(fs.readFileSync(configFile,'utf8'),before);
  assert.equal(fs.existsSync(recordFile),false);
  assert.equal(fs.existsSync(path.join(f.state,'backups')),false);
 }finally{f.dispose();}
});

test('reconfigure rejects aliased or oversized authority inputs before backup or writes',()=>{
 const f=fixture();try{
  const config=path.join(f.state,'config.json'),record=path.join(f.state,'instance.json');
  const originals=new Map([config,record,f.baseFile].map(file=>[file,fs.readFileSync(file)]));
  const options={profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile};
  for(const [file,bytes] of originals){
   const target=path.join(f.root,'linked-input.json');
   fs.writeFileSync(target,bytes,{mode:0o600});
   fs.unlinkSync(file);
   fs.linkSync(target,file);
   try{
    assert.throws(()=>reconfigureProfileInstance(options),/PROFILE_RECONFIGURE_INPUT_UNTRUSTED/);
    assert.deepEqual(fs.readFileSync(target),bytes);
    assert.equal(fs.existsSync(path.join(f.state,'backups')),false);
   }finally{
    fs.unlinkSync(file);fs.unlinkSync(target);fs.writeFileSync(file,bytes);
   }
  }
  fs.writeFileSync(f.baseFile,Buffer.concat([originals.get(f.baseFile),Buffer.alloc(8*1024*1024,32)]));
  assert.throws(()=>reconfigureProfileInstance(options),/PROFILE_RECONFIGURE_INPUT_UNTRUSTED/);
  assert.deepEqual(fs.readFileSync(config),originals.get(config));
  assert.deepEqual(fs.readFileSync(record),originals.get(record));
  assert.equal(fs.existsSync(path.join(f.state,'backups')),false);
 }finally{f.dispose();}
});


test('two reconfigurations in the same clock tick reserve distinct private backups',t=>{
 const f=fixture();
 const nativeDate=globalThis.Date,instant='2026-12-03T06:00:00.000Z';
 t.mock.method(globalThis,'Date',class FrozenDate extends nativeDate{
  constructor(...args){super(...(args.length?args:[instant]));}
  static now(){return nativeDate.parse(instant);}
 });
 try{
  const config=path.join(f.state,'config.json');
  const original=fs.readFileSync(config);
  const options={profile:'secondary',stateDirectory:f.state,baseConfigPath:f.baseFile};
  const first=reconfigureProfileInstance({...options,powerMode:true,guiControl:true});
  const intermediate=fs.readFileSync(config);
  const second=reconfigureProfileInstance({...options,powerMode:false,guiControl:false});
  assert.notEqual(first.backupDir,second.backupDir);
  assert.deepEqual(fs.readFileSync(path.join(first.backupDir,'config.json')),original);
  assert.deepEqual(fs.readFileSync(path.join(second.backupDir,'config.json')),intermediate);
  assert.equal(fs.readdirSync(path.join(f.state,'backups')).length,2);
  for(const entry of [first.backupDir,second.backupDir]){
   assert.deepEqual(fs.readdirSync(entry).sort(),['config.json','instance.json']);
   if(process.platform!=='win32')assert.equal(fs.statSync(entry).mode&0o077,0);
  }
 }finally{t.mock.restoreAll();f.dispose();}
});
