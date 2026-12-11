import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {resolveLinuxOwnerPairEnrollmentDirectory,selectOwnerEnrollmentProfile,activeHealthPort} from '../tools/enroll-owner-private-tunnel-linux.mjs';

test('legacy Emad Tunnel profile resolves to default pair only before canonical profile exists',()=>{
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-linux-owner-pair-'));
 try{
  const config=path.join(home,'.config','tunnel-client');
  fs.mkdirSync(config,{recursive:true});
  fs.writeFileSync(path.join(config,'Emad.yaml'),'health:\n  listen_addr: "127.0.0.1:47832"\n');
  const expected=path.join(home,'.config','chatgpt-remote-commander','private-pair','default');
  assert.equal(resolveLinuxOwnerPairEnrollmentDirectory({home,profileId:'Emad'}),expected);
  fs.writeFileSync(path.join(config,'chatgpt-remote-commander.yaml'),'health:\n  listen_addr: "127.0.0.1:47833"\n');
  assert.equal(resolveLinuxOwnerPairEnrollmentDirectory({home,profileId:'Emad'}),
   path.join(home,'.config','chatgpt-remote-commander','private-pair','Emad'));
 }finally{fs.rmSync(home,{recursive:true,force:true});}
});

test('canonical default and independent account profiles resolve to their own pair directories',()=>{
 const home=path.join(os.tmpdir(),'rc012-linux-owner-pair-root');
 assert.equal(resolveLinuxOwnerPairEnrollmentDirectory({home,profileId:'chatgpt-remote-commander'}),
  path.join(home,'.config','chatgpt-remote-commander','private-pair','default'));
 assert.equal(resolveLinuxOwnerPairEnrollmentDirectory({home,profileId:'MMZ'}),
  path.join(home,'.config','chatgpt-remote-commander','private-pair','MMZ'));
 assert.equal(resolveLinuxOwnerPairEnrollmentDirectory({home,profileId:'saeed-emad'}),
  path.join(home,'.config','chatgpt-remote-commander','private-pair','saeed-emad'));
});

test('owner pair enrollment path rejects traversal and relative home',()=>{
 assert.throws(()=>resolveLinuxOwnerPairEnrollmentDirectory({home:'/tmp/home',profileId:'../default'}),
  {code:'RC012_LINUX_OWNER_PAIR_ENROLLMENT_SCOPE_REQUIRED'});
 assert.throws(()=>resolveLinuxOwnerPairEnrollmentDirectory({home:'relative',profileId:'Emad'}),
  {code:'RC012_LINUX_OWNER_PAIR_ENROLLMENT_SCOPE_REQUIRED'});
});

test('Tunnel enrollment CLI resolves profile from existing private OS-owner YAML inventory', {
 skip:process.platform!=='linux'
},()=>{
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-tunnel-profile-owner-'));
 const dir=path.join(home,'.config','tunnel-client');
 const uid=process.getuid();
 try{
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  fs.chmodSync(dir,0o700);
  fs.writeFileSync(path.join(dir,'Emad.yaml'),'health:\n  listen_addr: "127.0.0.1:47832"\n',{mode:0o600});
  fs.writeFileSync(path.join(dir,'MMZ.yaml'),'health:\n  listen_addr: "127.0.0.1:47833"\n',{mode:0o600});
  assert.equal(selectOwnerEnrollmentProfile({home,requested:'Emad',ownerUid:uid}),'Emad');
  assert.equal(selectOwnerEnrollmentProfile({home,requested:'MMZ',ownerUid:uid}),'MMZ');
  assert.equal(activeHealthPort('Emad',uid,dir).port,47832);
  assert.equal(activeHealthPort('MMZ',uid,dir).port,47833);
  assert.throws(()=>selectOwnerEnrollmentProfile({home,requested:'absent',ownerUid:uid}),
    {code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'});
  assert.throws(()=>selectOwnerEnrollmentProfile({home,requested:'../Emad',ownerUid:uid}),
    {code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'});
  fs.symlinkSync(path.join(dir,'Emad.yaml'),path.join(dir,'alias.yaml'));
  assert.throws(()=>selectOwnerEnrollmentProfile({home,requested:'alias',ownerUid:uid}),
    {code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'});
  fs.chmodSync(path.join(dir,'MMZ.yaml'),0o644);
  assert.throws(()=>selectOwnerEnrollmentProfile({home,requested:'MMZ',ownerUid:uid}),
    {code:'RC012_OWNER_PAIR_FILE_NOT_PRIVATE'});
  fs.chmodSync(path.join(dir,'MMZ.yaml'),0o600);
  fs.chmodSync(dir,0o755);
  assert.throws(()=>selectOwnerEnrollmentProfile({home,requested:'Emad',ownerUid:uid}),
    {code:'RC012_OWNER_PAIR_DIRECTORY_NOT_PRIVATE'});
 }finally{fs.rmSync(home,{recursive:true,force:true});}
});

test('Linux Tunnel migration selects only exact code-owned mode and rejects arity before effects',{
  skip:process.platform!=='linux'
},()=>{
  const script=new URL('../tools/enroll-owner-private-tunnel-linux.mjs',import.meta.url);
  for(const argv of [
    ['--migrate-packaged-executable','Emad'],
    ['--migrate-packaged-executable','Emad','host','extra'],
    ['--constructor','Emad','host'],
    ['--toString','Emad','host'],
    ['--migrate-packaged-executable ','Emad','host']
  ]){
    const result=spawnSync(process.execPath,[script.pathname,...argv],{
      encoding:'utf8',timeout:15000,windowsHide:true
    });
    assert.equal(result.status,2,JSON.stringify({argv,stderr:result.stderr}));
    assert.match(result.stderr,/RC012_LINUX_TUNNEL_OWNER_ENROLL_ARGS_REQUIRED/);
  }
});

// V1->V2 migration must reuse native owner identity and refuse fake HOME
// before loading even the historical owner PIN, cert or live Tunnel.
test('v2 PIN migration denies redirected HOME before any native effects', {
 skip:process.platform!=='linux'
},()=>{
 const script=new URL('../tools/migrate-owner-tunnel-pin-linux-v2.mjs',import.meta.url);
 const result=spawnSync(process.execPath,[script.pathname,'--preflight','Emad'],{
  env:{...process.env,HOME:'/tmp/rc012-forged-home-v2-migration'},
  encoding:'utf8',timeout:10000,windowsHide:true
 });
 assert.equal(result.status,2,result.stderr);
 assert.match(result.stderr,/RC012_V2_PIN_OWNER_HOME_UNTRUSTED/);
});
