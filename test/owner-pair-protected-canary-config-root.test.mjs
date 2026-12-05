import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs/promises';
import {createPrivateCanaryTemp,createOwnerPrivateCanaryConfigTemp} from '../tools/owner-pair-private-source-canary.mjs';
async function skipMissingOwnerHome(t){
  if(process.platform==='win32')return false;
  let st;
  try{st=await fs.lstat(path.resolve(os.userInfo().homedir));}catch{}
  if(st?.isDirectory()&&!st.isSymbolicLink()&&
     st.uid===process.getuid()&&(st.mode&0o022)===0)return false;
  await assert.rejects(createOwnerPrivateCanaryConfigTemp(),
    {code:'RC012_PROTECTED_CANARY_TEMP_PARENT_UNSAFE'});
  t.skip('Native owner-private home unavailable in unprivileged container');
  return true;
}
test('CodeQL #1000 owner config uses canonical private OS home, not shared temp', async t=>{
  if(await skipMissingOwnerHome(t))return;
  const nativeHome=path.resolve(os.userInfo().homedir);
  const target=await createPrivateCanaryTemp('owner-config');
  try{
    assert.equal(path.dirname(target),nativeHome);
    const st=await fs.lstat(target);
    assert.ok(st.isDirectory()&&!st.isSymbolicLink());
    if(process.platform!=='win32'){
      assert.equal(st.uid,process.getuid());
      assert.equal(st.mode&0o077,0);
    }
    assert.ok(path.basename(target).startsWith('rc012-owner-canary-config-'));
  }finally{await fs.rm(target,{recursive:true,force:true});}
  await assert.rejects(fs.lstat(target),{code:'ENOENT'});
});
test('CodeQL #1000 Core/transport QA stage still lives under OS temp', async()=>{
  const target=await createPrivateCanaryTemp('core');
  try{
    assert.equal(path.dirname(target),path.resolve(os.tmpdir()));
  }finally{await fs.rm(target,{recursive:true,force:true});}
  await assert.rejects(fs.lstat(target),{code:'ENOENT'});
});

test('CodeQL #1000 private Host config constructor never uses the OS temporary root',async t=>{
  if(await skipMissingOwnerHome(t))return;
  const selected=await createOwnerPrivateCanaryConfigTemp();
  const fallback=await createOwnerPrivateCanaryConfigTemp();
  try{
    assert.notEqual(selected,fallback);
    for(const item of [selected,fallback]){
      assert.equal(path.dirname(item),path.resolve(os.userInfo().homedir));
      if(process.platform!=='win32')assert.equal((await fs.lstat(item)).mode&0o077,0);
    }
  }finally{
    await fs.rm(selected,{recursive:true,force:true});
    await fs.rm(fallback,{recursive:true,force:true});
  }
  await assert.rejects(fs.lstat(selected),{code:'ENOENT'});
  await assert.rejects(fs.lstat(fallback),{code:'ENOENT'});
});
