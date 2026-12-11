import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createWindowsNativeOwnerSessionProvider} from '../src/native-owner-session-provider-windows.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const bin=path.join(root,'tools','native-owner-hello-windows.exe');
const source=path.join(root,'tools','native-owner-hello-windows.cpp');
const SHA='42b07810614916cf0c08ad418503af6cb462602236bc004a080142503e8aefdd';

test('OS-backed owner verifier is source-owned, statically linked and exact-SHA pinned',()=>{
  const fd=fs.openSync(bin,fs.constants.O_RDONLY
    |(process.platform==='win32'?0:fs.constants.O_NOFOLLOW));
  try{
    const st=fs.fstatSync(fd),leaf=fs.lstatSync(bin);
    assert.equal(st.isFile(),true);
    assert.equal(leaf.isSymbolicLink(),false);
    assert.equal(st.nlink,1);
    assert.equal(st.size,239616);
    assert.equal(leaf.dev,st.dev);
    assert.equal(leaf.ino,st.ino);
    assert.equal(createHash('sha256').update(fs.readFileSync(fd)).digest('hex'),SHA);
  }finally{fs.closeSync(fd);}
  const cpp=fs.readFileSync(source,'utf8');
  assert.match(cpp,/RequestVerificationForWindowAsync/);
  assert.match(cpp,/CheckAvailabilityAsync/);
  assert.match(cpp,/RC012_WINDOWS_HELLO_OWNER_VERIFIED/);
  assert.doesNotMatch(cpp,/Interaction]::InputBox|MessageBox\s*\(/);
});
test('native J01 Hello is denied unless the trusted Production bootstrap explicitly opts in',()=>{
  const production=fs.readFileSync(path.join(root,'src','rc012-owner-native-production-bootstrap-windows.mjs'),'utf8');
  const provider=fs.readFileSync(path.join(root,'src','native-owner-session-provider-windows.mjs'),'utf8');
  const canary=fs.readFileSync(path.join(root,'src','rc012-owner-native-scoped-canary-bootstrap-windows.mjs'),'utf8');
  assert.match(production,/ownerSessionOptions:Object.freeze\(\{nativeHelloApproval:'OWNER_PINNED_OPERATIONS_V1'\}\)/);
  assert.match(provider,/nativeHelloApproval!==NATIVE_HELLO_MODE\)return false/);
  assert.match(provider,/execFileImpl!==execFileDefault/);
  assert.match(provider,/verifyNativeHelloHelper\(\);[\s\S]*?const after=await getOwnerSessionSnapshot\(\)/);
  assert.doesNotMatch(canary,/ownerSessionOptions/);
  assert.throws(()=>createWindowsNativeOwnerSessionProvider({
    platform:'win32',nativeHelloApproval:'UNTRUSTED'
  }),/BOOTSTRAP_REQUIRED/);
  assert.throws(()=>createWindowsNativeOwnerSessionProvider({
    platform:'win32',nativeHelloApproval:'OWNER_PINNED_OPERATIONS_V1',
    execFileImpl:()=>{}
  }),/BOOTSTRAP_REQUIRED/);
});
test('invalid native owner proof cannot call OS Hello or gain authority',{
  skip:process.platform!=='win32'
},()=>{
  for(const args of [
    ['--verify-owner-binding','a'.repeat(64),'not-base64!*'],
    ['--verify-owner-binding','not-a-hash','Zm9vYmFy'],
    ['--unknown'],
  ]){
    const r=spawnSync(bin,args,{encoding:'utf8',timeout:15000,windowsHide:true});
    assert.equal(r.status,32);
    assert.doesNotMatch(r.stdout??'',/RC012_WINDOWS_HELLO_OWNER_VERIFIED/);
  }
});
test('the native Hello executable can only report live system availability on Windows',{
  skip:process.platform!=='win32'
},()=>{
  const r=spawnSync(bin,['--check'],{encoding:'utf8',timeout:20000,windowsHide:true});
  assert.ok([0,3,5].includes(r.status));
  assert.match(r.stdout??'',/RC012_WINDOWS_HELLO_(AVAILABLE|UNAVAILABLE|SYSTEM_DENIED)/);
  assert.doesNotMatch(r.stdout??'',/OWNER_VERIFIED/);
});