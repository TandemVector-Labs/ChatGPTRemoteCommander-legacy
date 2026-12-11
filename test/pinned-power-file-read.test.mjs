import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {readPinnedPowerFile} from '../src/pinned-power-file-read.mjs';

const fixture=()=>fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pinned-power-'));

test('descriptor-bound Power read returns verified regular bytes and bounds size',async t=>{
  const root=fixture();
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const file=path.join(root,'safe.txt');
  fs.writeFileSync(file,'safe-bytes');
  assert.equal((await readPinnedPowerFile(file,10)).toString(),'safe-bytes');
  await assert.rejects(readPinnedPowerFile(file,4),/POWER_FILE_CHANGED/);
});

test('Power reader opens descriptor before the first pathname stat',async t=>{
 const root=fixture();
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const file=path.join(root,'safe.txt');
 fs.writeFileSync(file,'owner-bytes');
 let descriptorOpened=false;
 const result=await readPinnedPowerFile(file,64,{
  openFile:async(...args)=>{
   const handle=await fsp.open(...args);
   descriptorOpened=true;
   return handle;
  },
  lstatFile:async(...args)=>{
   assert.equal(descriptorOpened,true,
    'metadata must validate an already opened descriptor, not a path to reopen');
   return fsp.lstat(...args);
  }
 });
 assert.equal(result.toString('utf8'),'owner-bytes');
});

test('same-owner inode replacement after file check never yields substituted bytes',
 async t=>{
  const root=fixture();
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const file=path.join(root,'selected.txt');
  const original=path.join(root,'old.txt');
  const substitute=path.join(root,'substitute.txt');
  fs.writeFileSync(file,'trusted-initial');
  fs.writeFileSync(substitute,'untrusted-new!!');
  let swapped=false;
  await assert.rejects(readPinnedPowerFile(file,1024,{
    lstatFile:async target=>{
      const st=await fsp.lstat(target);
      if(!swapped&&target===file){
        swapped=true;
        await fsp.rename(file,original);
        await fsp.rename(substitute,file);
      }
      return st;
    }
  }),/POWER_FILE_CHANGED/);
  assert.equal(swapped,true);
});

test('file mutation after descriptor read is detected before disclosing bytes',
 async t=>{
  const root=fixture();
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const file=path.join(root,'selected.bin');
  fs.writeFileSync(file,Buffer.alloc(64,65));
  await assert.rejects(readPinnedPowerFile(file,1024,{
    openFile:async (...args)=>{
      const handle=await fsp.open(...args);
      const realRead=handle.read.bind(handle);
      let modified=false;
      handle.read=async (...opts)=>{
        const result=await realRead(...opts);
        if(!modified){
          modified=true;
          await fsp.writeFile(file,Buffer.alloc(64,66));
        }
        return result;
      };
      return handle;
    }
  }),/POWER_FILE_CHANGED/);
});

test('symlink leaf is rejected even when it targets a regular file',async t=>{
  const root=fixture();
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const file=path.join(root,'file.txt');
  const alias=path.join(root,'alias.txt');
  fs.writeFileSync(file,'hello');
  try{fs.symlinkSync(file,alias);}catch(e){if(process.platform==='win32'&&e.code==='EPERM')return;throw e;}
  await assert.rejects(readPinnedPowerFile(alias,100),/POWER_FILE_CHANGED/);
});


test('a symlinked or junctioned parent is rejected even when its leaf is regular',async t=>{
  const root=fixture();
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const directory=path.join(root,'actual');
  const alias=path.join(root,'redirected');
  fs.mkdirSync(directory);
  fs.writeFileSync(path.join(directory,'safe.txt'),'safe-bytes');
  try{fs.symlinkSync(directory,alias,process.platform==='win32'?'junction':'dir');}
  catch(error){if(process.platform==='win32'&&error.code==='EPERM')return;throw error;}
  await assert.rejects(readPinnedPowerFile(path.join(alias,'safe.txt'),100),/POWER_FILE_CHANGED/);
});
