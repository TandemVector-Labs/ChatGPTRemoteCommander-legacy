import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {windowsOwnerBrowserRoots} from '../src/browser-trusted-executable-search.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
function probe(file,args,env,input){
 const result=spawnSync(process.execPath,[path.join(root,file),...args],{
  env,input,encoding:'utf8',timeout:15000,maxBuffer:1024*1024,
  windowsHide:true,shell:false
 });
 assert.equal(result.status,0,result.stderr||result.stdout);
 return JSON.parse(result.stdout.trim());
}
test('environment overrides cannot load a forged Playwright dependency or browser binary',t=>{
 const stage=fs.mkdtempSync(path.join(os.tmpdir(),'rc-browser-env-provenance-'));
 t.after(()=>fs.rmSync(stage,{recursive:true,force:true}));
 const vendor=path.join(stage,'vendor');
 const fakeFirefox=path.join(vendor,'Mozilla Firefox','firefox.exe');
 const fakeChrome=path.join(vendor,'Google','Chrome','Application','chrome.exe');
 for(const name of [fakeFirefox,fakeChrome]){
  fs.mkdirSync(path.dirname(name),{recursive:true});
  fs.writeFileSync(name,'not-an-executable',{flag:'wx'});
 }
 const deps=path.join(stage,'deps');
 const fakePackage=path.join(deps,'node_modules','playwright-core');
 fs.mkdirSync(fakePackage,{recursive:true});
 fs.writeFileSync(path.join(deps,'package.json'),'{"name":"untrusted-stage","version":"0.0.1"}',{flag:'wx'});
 fs.writeFileSync(path.join(fakePackage,'package.json'),
  '{"name":"playwright-core","version":"0.0.1","main":"index.cjs"}',{flag:'wx'});
 const marker=path.join(stage,'untrusted-module-loaded.txt');
 fs.writeFileSync(path.join(fakePackage,'index.cjs'),
  'require("node:fs").writeFileSync('+JSON.stringify(marker)+',"LOADED");module.exports={chromium:{}};',
  {flag:'wx'});
 const cleanEnv={...process.env,PATH:'',RC_BROWSER_DEPS:'',RC_BROWSER_EXECUTABLE:'',
  RC_BROWSER_CORE:''};
 const hybrid=probe('tools/browser-hybrid/cli.mjs',['doctor'],cleanEnv);
 const firefox=probe('tools/browser-control-firefox.mjs',[],cleanEnv,
  '{"action":"status"}');
 const poisoned={...cleanEnv,ProgramFiles:vendor,['ProgramFiles(x86)']:vendor,
  LOCALAPPDATA:path.join(stage,'fake-local'),USERPROFILE:path.join(stage,'fake-home'),
  RC_BROWSER_DEPS:deps,RC_BROWSER_EXECUTABLE:fakeChrome,
  RC_BROWSER_CORE:path.join(stage,'untrusted-browser-tools.mjs')};
 const observed=probe('tools/browser-hybrid/cli.mjs',['doctor'],poisoned);
 const observedFirefox=probe('tools/browser-control-firefox.mjs',[],poisoned,
  '{"action":"status"}');
 assert.equal(fs.existsSync(marker),false,'untrusted dependency code must never execute');
 assert.equal(observed.nativeChromium,hybrid.nativeChromium);
 assert.equal(observed.nativeFirefox,hybrid.nativeFirefox);
 assert.equal(observed.geckodriver,hybrid.geckodriver);
 assert.equal(observedFirefox.executable,firefox.executable);
 assert.notEqual(observedFirefox.executable,fakeFirefox);
 assert.equal(observed.status,'PASS');
 if(process.platform==='win32'){
  assert.equal(windowsOwnerBrowserRoots().home,path.resolve(os.userInfo().homedir));
  assert.equal(windowsOwnerBrowserRoots().localAppData,
   path.join(path.resolve(os.userInfo().homedir),'AppData','Local'));
 }
});
test('native fallback imports its co-located pinned core, not RC_BROWSER_CORE',()=>{
 const cli=fs.readFileSync(path.join(root,'tools','browser-hybrid','cli.mjs'),'utf8');
 assert.match(cli,/await import\('\.\.\/\.\.\/src\/browser-tools\.mjs'\)/);
 assert.doesNotMatch(cli,/import\(corePath\)/);
 assert.doesNotMatch(cli,/createRequire\(.*RC_BROWSER_DEPS/);
});

test('ambient HOME cannot select a forged owner-local geckodriver',t=>{
 const stage=fs.mkdtempSync(path.join(os.tmpdir(),'rc-browser-home-custody-'));
 t.after(()=>fs.rmSync(stage,{recursive:true,force:true}));
 const fake=path.join(stage,'.local','bin','geckodriver');
 fs.mkdirSync(path.dirname(fake),{recursive:true});
 fs.writeFileSync(fake,'#!/bin/sh\nexit 42\n',{mode:0o755,flag:'wx'});
 const ownerHome=os.userInfo().homedir;
 const input=JSON.stringify({action:'status'});
 const base=probe('tools/browser-control-firefox.mjs',[],{...process.env,HOME:ownerHome},input);
 const observed=probe('tools/browser-control-firefox.mjs',[],{...process.env,HOME:stage},input);
 assert.notEqual(observed.driverExecutable,fake,
  'environment-selected HOME must not authorize an executable');
 assert.equal(observed.driverExecutable,base.driverExecutable,
  'automatic geckodriver discovery must use the OS owner identity');
});
