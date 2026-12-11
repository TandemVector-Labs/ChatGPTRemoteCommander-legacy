import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolveNativePackageOutput,verifyNativePackageOutput} from '../tools/native-package-output-guard.mjs';
const relative='dist/installer/Remote-Commander-Linux-amd64.deb';
function withRoot(fn){const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-guard-'));
try{return fn(root,path.join(root,relative));}
finally{fs.rmSync(root,{recursive:true,force:true});}}
test('fixed output with no existing package',()=>withRoot((root,output)=>{
  assert.equal(resolveNativePackageOutput(root,relative),path.join(fs.realpathSync.native(root),relative));
  assert.throws(()=>resolveNativePackageOutput(root,'../other.deb'),{code:'NATIVE_PACKAGE_OUTPUT_OUTSIDE_ROOT'});
}));
test('external option cannot bypass absence check',()=>withRoot((root,output)=>{
  fs.mkdirSync(path.dirname(output),{recursive:true});
  fs.writeFileSync(output,Buffer.alloc(2048,0x33));
  assert.throws(()=>resolveNativePackageOutput(root,relative),{code:'NATIVE_PACKAGE_OUTPUT_ALREADY_EXISTS'});
  assert.throws(()=>resolveNativePackageOutput(root,relative,{mustBeAbsent:false}),{code:'NATIVE_PACKAGE_OUTPUT_ALREADY_EXISTS'});
}));
test('existing output verified against independent SHA',()=>withRoot((root,output)=>{
  fs.mkdirSync(path.dirname(output),{recursive:true});
  const bytes=Buffer.alloc(2048,0x33);
  fs.writeFileSync(output,bytes);
  const digest=createHash('sha256').update(bytes).digest('hex');
  assert.equal(verifyNativePackageOutput(root,relative,digest),digest);
  assert.throws(()=>verifyNativePackageOutput(root,relative,'0'.repeat(64)),{code:'NATIVE_PACKAGE_OUTPUT_SHA256_MISMATCH'});
}));
test('rejects symlink package parent',()=>withRoot((root)=>{
  const elsewhere=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-other-'));
  try{fs.mkdirSync(path.join(root,'dist'));
    try{fs.symlinkSync(elsewhere,path.join(root,'dist','installer'),'dir');}
    catch(e){if(process.platform==='win32'&&e.code==='EPERM')return;throw e;}
    assert.throws(()=>resolveNativePackageOutput(root,relative),{code:'NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE'});
  }finally{fs.rmSync(elsewhere,{recursive:true,force:true});}
}));
test('separate CLI entrypoints forbid legacy mode bypass',()=>withRoot((root,output)=>{
  const guard=new URL('../tools/native-package-output-guard.mjs',import.meta.url);
  const verifier=new URL('../tools/native-package-output-verify.mjs',import.meta.url);
  const initial=spawnSync(process.execPath,[fileURLToPath(guard),root,relative],{encoding:'utf8'});
  assert.equal(initial.status,0,initial.stderr);
  fs.mkdirSync(path.dirname(output),{recursive:true});
  const data=Buffer.alloc(2048,0x33),sha=createHash('sha256').update(data).digest('hex');
  fs.writeFileSync(output,data);
  const bypass=spawnSync(process.execPath,[fileURLToPath(guard),'verify',root,relative,sha],{encoding:'utf8'});
  assert.notEqual(bypass.status,0,'legacy verify-mode must be rejected');
  const absent=spawnSync(process.execPath,[fileURLToPath(guard),root,relative],{encoding:'utf8'});
  assert.notEqual(absent.status,0,'existing package must not pass absent admission');
  const verified=spawnSync(process.execPath,[fileURLToPath(verifier),root,relative,sha],{encoding:'utf8'});
  assert.equal(verified.status,0,verified.stderr);
  assert.equal(verified.stdout.trim(),sha);
}));
