import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {findTrustedSystemBrowserExecutable} from '../src/browser-trusted-executable-search.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
function probe(file,args,env,input){
  const result=spawnSync(process.execPath,[path.join(root,file),...args],{
    env,encoding:'utf8',input,timeout:15000,windowsHide:true,maxBuffer:1024*1024,
    shell:false
  });
  assert.equal(result.status,0,result.stderr||result.stdout);
  return JSON.parse(result.stdout.trim());
}

test('discovery only accepts fixed browser command names',()=>{
  for(const name of ['../firefox','evil','firefox/../evil','chromium.exe','x\\firefox'])
    assert.equal(findTrustedSystemBrowserExecutable(name),null);
  if(process.platform==='win32')
    assert.equal(findTrustedSystemBrowserExecutable('firefox.exe'),null);
});

test('both browser adapters ignore a caller-injected executable directory on PATH',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-browser-untrusted-path-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const fakeFirefox=path.join(dir,'firefox.exe');
  fs.writeFileSync(fakeFirefox,'not-an-executable',{flag:'wx'});
  fs.writeFileSync(path.join(dir,'firefox'),'not-an-executable',{flag:'wx'});
  fs.writeFileSync(path.join(dir,'chromium'),'not-an-executable',{flag:'wx'});
  const env={...process.env,PATH:'',RC_BROWSER_EXECUTABLE:'',
    ProgramFiles:dir,['ProgramFiles(x86)']:dir,LOCALAPPDATA:dir};
  const known=probe('tools/browser-control-firefox.mjs',[],env,JSON.stringify({action:'status'}));
  const baseline=probe('tools/browser-hybrid/cli.mjs',['doctor'],env);
  const hostile={...env,PATH:dir+path.delimiter+(process.env.PATH??'')};
  const firefox=probe('tools/browser-control-firefox.mjs',[],hostile,JSON.stringify({action:'status'}));
  const hybrid=probe('tools/browser-hybrid/cli.mjs',['doctor'],hostile);
  assert.notEqual(firefox.executable,fakeFirefox,'injected browser binary must never be selected');
  assert.equal(firefox.executable,known.executable,'PATH must not change Firefox selection');
  assert.equal(hybrid.nativeFirefox,baseline.nativeFirefox,'PATH must not introduce Firefox');
  assert.equal(hybrid.nativeChromium,baseline.nativeChromium,'PATH must not introduce Chromium');
  assert.equal(hybrid.geckodriver,baseline.geckodriver,'PATH must not introduce GeckoDriver');
  assert.equal(hybrid.status,'PASS');
});