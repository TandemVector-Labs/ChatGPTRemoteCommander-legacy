import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const dir=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../tools');
const enroll=path.join(dir,'provision-owner-worker-key-windows.mjs');
const ps=path.join(dir,'owner-dpapi-worker-key-windows.ps1');

test('Windows native Worker key enrollment is gated by platform, exact mode and profile before effects',{
  skip:process.platform==='win32'
},()=>{
  for(const args of [
    ['--enroll','chatgpt-remote-commander'],
    ['--preflight','chatgpt-remote-commander'],
    ['--enroll','../bad'],
    ['--grant','MMZ']
  ]){
    const result=spawnSync(process.execPath,[enroll,...args],{
      encoding:'utf8',timeout:10000,maxBuffer:4096
    });
    assert.equal(result.status,2);
    assert.equal(result.stdout,'');
    assert.match(result.stderr,/RC012_WINDOWS_OWNER_WORKER_ARGS_INVALID/);
  }
});
test('Windows key custody binds CurrentUser DPAPI, protects owner ACL and never emits a grant',()=>{
  const a=fs.readFileSync(enroll,'utf8'),p=fs.readFileSync(ps,'utf8');
  assert.match(a,/requestConsent/);
  assert.match(a,/ownerHashMode:'native-j01-v2'/);
  assert.match(a,/createWindowsDpapiWorkerKeyProvider/);
  assert.match(a,/processProof\(profile\)/);
  assert.match(a,/seed\.fill\(0\)/);
  assert.match(a,/workerGrantIssued:false/);
  assert.match(p,/DataProtectionScope\]::CurrentUser/);
  assert.match(p,/SetAccessRuleProtection\(\$true,\$false\)/);
  assert.match(p,/FileMode\]::CreateNew/);
  assert.match(p,/worker-ed25519-seed\.dpapi/);
  assert.match(p,/CryptographicOperations\]::FixedTimeEquals/);
  assert.doesNotMatch(p,/DataProtectionScope\]::LocalMachine/);
  assert.doesNotMatch(p,/Set-ExecutionPolicy|Start-Process\s+-Verb\s+RunAs/);
});

// RC012_OWNED_PWSH_FIXED_BINARY_REGRESSION
test('Worker DPAPI provisioning never resolves its PowerShell executable from mutable ProgramFiles',async()=>{
  const candidate=await import('../tools/provision-owner-worker-key-windows.mjs');
  assert.equal(candidate.ownerWorkerPowerShellBinary(),
    'C:\\Program Files\\PowerShell\\7\\pwsh.exe');
  const source=fs.readFileSync(enroll,'utf8');
  assert.doesNotMatch(source,/process\.env\.ProgramFiles/);
  assert.match(source,/const candidate=ownerWorkerPowerShellBinary\(\);/);
});


test('native Worker trust root is selected from existing canonical private-pair inventory only',async t=>{
  const {resolveWindowsOwnerWorkerPairRoot: select}=await import('../tools/provision-owner-worker-key-windows.mjs');
  assert.equal(typeof select,'function');
  const parent=fs.realpathSync.native(os.tmpdir());
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(parent,'rc012-worker-pair-select-')));
  t.after(()=>{
    assert.equal(path.dirname(root),parent);
    assert.equal(fs.realpathSync.native(root),root);
    fs.rmSync(root,{recursive:true,force:true});
  });
  const inventory=path.join(root,'ChatGPTRemoteCommander','private-pair');
  const def=path.join(inventory,'default');
  fs.mkdirSync(def,{recursive:true});
  assert.equal(select(root,'chatgpt-remote-commander'),def);
  const named=path.join(inventory,'second-owner');fs.mkdirSync(named);
  assert.equal(select(root,'second-owner'),named);
  for(const name of ['../default','bad/path','missing','..','invalid\0profile']){
    assert.throws(()=>select(root,name),{code:'RC012_WINDOWS_OWNER_WORKER_PAIR_INVALID'});
  }
  fs.writeFileSync(path.join(inventory,'file-profile'),'not a directory');
  assert.throws(()=>select(root,'file-profile'),{code:'RC012_WINDOWS_OWNER_WORKER_PAIR_INVALID'});
  const link=path.join(inventory,'linked');
  try{fs.symlinkSync(def,link,process.platform==='win32'?'junction':'dir');
    assert.throws(()=>select(root,'linked'),{code:'RC012_WINDOWS_OWNER_WORKER_PAIR_INVALID'});
  }catch(error){if(!['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))throw error;}
});
