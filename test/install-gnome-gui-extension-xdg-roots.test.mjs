import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const source=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../tools/install-gnome-gui-extension.sh');
const testLinux=process.platform==='linux'?test:test.skip;
const XDG=['XDG_DATA_HOME','XDG_CONFIG_HOME','XDG_STATE_HOME'];
const run=(overrides={})=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-gnome-installer-xdg-'));
  const home=path.join(base,'home'),cwd=path.join(base,'cwd'),bin=path.join(base,'bin');
  fs.mkdirSync(home);fs.mkdirSync(cwd);fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin,'pgrep'),'#!/bin/sh\nexit 1\n',{mode:0o700});
  const env={...process.env,HOME:home,XDG_CURRENT_DESKTOP:'XFCE',
    XDG_DATA_HOME:'',XDG_CONFIG_HOME:'',XDG_STATE_HOME:'',
    PATH:bin+path.delimiter+process.env.PATH};
  for(const [k,v] of Object.entries(overrides))env[k]=typeof v==='function'?v(base):v;
  try{
    const r=spawnSync('bash',[source],{cwd,env,encoding:'utf8',timeout:4000});
    return {status:r.status,stdout:r.stdout,stderr:r.stderr,
      homeEntries:fs.readdirSync(home),cwdEntries:fs.readdirSync(cwd),
      signal:r.signal,error:r.error};
  }finally{fs.rmSync(base,{recursive:true,force:true});}
};
for(const name of XDG)
  for(const value of ['relative','./relative','../relative'])
    testLinux(name+'='+value+' denied before installer effect',()=>{
      const r=run({[name]:value});
      assert.equal(r.error,undefined);
      assert.equal(r.signal,null);
      assert.equal(r.status,2);
      assert.equal(r.stderr,'GNOME_GUI_XDG_ROOT_INVALID\n');
      assert.deepEqual(r.homeEntries,[]);
      assert.deepEqual(r.cwdEntries,[]);
      assert.doesNotMatch(r.stdout,/GNOME_GUI_EXTENSION_SKIP/);
    });
testLinux('empty XDG values retain the non-GNOME skip',()=>{
  const r=run();
  assert.equal(r.status,0);
  assert.equal(r.stdout,'GNOME_GUI_EXTENSION_SKIP desktop=XFCE\n');
  assert.deepEqual(r.homeEntries,[]);
});
testLinux('absolute XDG values remain accepted',()=>{
  const r=run(Object.fromEntries(XDG.map((name,i)=>[name,base=>path.join(base,'abs'+i)])));
  assert.equal(r.status,0);
  assert.equal(r.stdout,'GNOME_GUI_EXTENSION_SKIP desktop=XFCE\n');
  assert.deepEqual(r.homeEntries,[]);
});
