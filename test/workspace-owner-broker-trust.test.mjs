import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const broker=fileURLToPath(new URL('../tools/workspace-owner-broker.mjs',import.meta.url));
function execute(input){
 return spawnSync(process.execPath,[broker],{
  encoding:'utf8',timeout:15000,maxBuffer:4096,windowsHide:true,
  env:{...process.env,RC_WORKSPACE_OWNER_CONFIG:input,
   RC_WORKSPACE_CUA_OWNER_PIPE:'1',RC_WORKSPACE_CUA_PIPE:'\\\\.\\pipe\\rc-workspace-cua-v038-active'}
 });
}
test('owner broker rejects an env-selected config outside the native owner root before reading it',{
 skip:process.platform!=='win32'?'native Windows broker':false
},()=>{
 const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'rc-workspace-forged-'));
 try{
  const file=path.join(scratch,'config.json');
  fs.writeFileSync(file,JSON.stringify({schema:1,profile:'active',host:'127.0.0.1',port:40000}));
  const result=execute(file);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/WORKSPACE_OWNER_BROKER_CONFIG_UNTRUSTED/);
  assert.doesNotMatch(result.stderr,/Cannot find module|SyntaxError/);
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});
test('owner broker refuses a nonexistent source-controlled candidate config path not in owner workspace',{
 skip:process.platform!=='win32'?'native Windows broker':false
},()=>{
 const file=path.join(path.dirname(broker),'candidate-0.12.0-dev.98-config.json');
 const result=execute(file);
 assert.notEqual(result.status,0);
 assert.match(result.stderr,/WORKSPACE_OWNER_BROKER_CONFIG_UNTRUSTED/);
});


test('native Windows owner-file ACL proof admits private files and rejects non-files',{
 skip:process.platform!=='win32'?'native Windows ACL':false
},async()=>{
 const root=path.join(os.userInfo().homedir,'rc012-broker-native-qa-'+randomUUID());
 try{
  await ensureWindowsMonitorDirectories([root],{create:true});
  const file=path.join(root,'auth.key');
  fs.writeFileSync(file,'a'.repeat(64),{flag:'wx'});
  await ensureWindowsMonitorDirectories([root],{create:false,ownerFiles:[file]});
  await ensureWindowsMonitorDirectories([root],{
   create:false,allowSystemOwnedRoot:true,ownerFiles:[file]});
  fs.unlinkSync(file);
  fs.mkdirSync(file);
  await assert.rejects(ensureWindowsMonitorDirectories([root],{
   create:false,allowSystemOwnedRoot:true,ownerFiles:[file]
  }),/BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN/);
 }finally{
  const stat=fs.lstatSync(root,{throwIfNoEntry:false});
  if(stat){
   assert.ok(stat.isDirectory()&&!stat.isSymbolicLink());
   assert.equal(fs.realpathSync.native(root).toLowerCase(),path.resolve(root).toLowerCase());
   fs.rmSync(root,{recursive:true,force:true});
  }
 }
});


test('broker selects only source-bound owner config files, never an ambient pathname',()=>{
 const source=fs.readFileSync(broker,'utf8');
 assert.match(source,/import \{CORE_VERSION\} from '\.\.\/src\/runtime-version[.]mjs'/);
 assert.match(source,/const activeConfig=path[.]join\(ownerRoot,'config[.]json'\)/);
 assert.match(source,/const candidateConfig=path[.]join\(ownerRoot,'candidate-'\+CORE_VERSION\+'-config[.]json'\)/);
 assert.match(source,/readOwnerFile\(selectedConfig,2,65536\)/);
 assert.doesNotMatch(source,/readOwnerFile\(CONF,/);
 assert.doesNotMatch(source,/ownerFiles:\[CONF,/);
});
