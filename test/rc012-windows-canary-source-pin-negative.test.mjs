import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';

// Fully isolated Git repository: exact source copied from the candidate,
// but none of the real owner's profile/Task/Tunnel/Worker is accessed.
const sourceRoot=path.resolve(fileURLToPath(new URL('../',import.meta.url)));
const runGit=(root,args)=>execFileSync('git',['-C',root,...args],{
  cwd:root,encoding:'utf8',timeout:10000,windowsHide:true,
  env:{...process.env,GIT_NO_LAZY_FETCH:'1'}
}).trim();

test('Windows Canary staging pins a tracked config template to Git HEAD before owner effects',
  {skip:process.platform!=='win32'?'requires native Windows Git and Node':false},
  async t=>{
    const temp=await fs.mkdtemp(path.join(os.tmpdir(),'rc012-win-source-pin-'));
    t.after(async()=>fs.rm(temp,{recursive:true,force:true}));
    const targetSource=path.join(temp,'tools','universal-install','native-owner-canary-profile-windows.mjs');
    const configPath=path.join(temp,'config.json');
    await fs.mkdir(path.dirname(targetSource),{recursive:true});
    await fs.mkdir(path.join(temp,'src'),{recursive:true});
    await fs.copyFile(path.join(sourceRoot,'tools','universal-install','native-owner-canary-profile-windows.mjs'),targetSource);
    const original=await fs.readFile(path.join(sourceRoot,'config.json'),'utf8');
    await fs.writeFile(configPath,original);
    // Stub only the imported defaults. The tested function receives an injected
    // halt-before-native callback; default dependencies MUST never execute.
    for(const [rel,exportName] of [
      ['src/native-owner-session-provider-windows.mjs','resolveWindowsNativeOwnerRoamingDirectory'],
      ['src/browser-companion-windows-private.mjs','ensureWindowsMonitorDirectories'],
      ['src/file-write-guard.mjs','readBoundHostConfiguration'],
      ['tools/universal-install/native-activation-witness-windows.mjs','observeWindowsActivationWitness']
    ]){
      await fs.writeFile(path.join(temp,...rel.split('/')),
        'export async function '+exportName+'(){throw Error("RC012_QA_DEFAULT_EFFECT_FORBIDDEN");}\n');
    }
    runGit(temp,['init','-q','-b','qa']);
    runGit(temp,['-c','core.autocrlf=false','add','.']);
    runGit(temp,['-c','commit.gpgsign=false','-c','user.name=IsolatedQA',
      '-c','user.email=qa@localhost','commit','-q','-m','synthetic source preflight fixture']);
    assert.equal(runGit(temp,['status','--porcelain']),'');
    const sourceHead=runGit(temp,['rev-parse','HEAD']);
    const {stageWindowsNativeCanaryProfile}=await import(pathToFileURL(targetSource).href);
    const base=JSON.parse(original);
    const halt=async()=>{
      throw Object.assign(Error('RC012_QA_STOP_BEFORE_OWNER_ROOT'),{code:'RC012_QA_STOP_BEFORE_OWNER_ROOT'});
    };
    const call=(sourceConfig,overrides={})=>stageWindowsNativeCanaryProfile({
      sourceHead,sourceConfig,corePort:60011,httpsPort:60012,readRoaming:halt,...overrides
    });
    // Valid clean source reaches only the injected pre-effect sentinel.
    await assert.rejects(call(base),{code:'RC012_QA_STOP_BEFORE_OWNER_ROOT'});
    // Different caller config cannot be accepted, even with a clean template.
    const changed={...base,maxReadBytes:base.maxReadBytes+1};
    await assert.rejects(call(changed),{code:'RC012_WIN_CANARY_SOURCE_NOT_VERIFIED'});
    try{
      await fs.writeFile(configPath,JSON.stringify(changed,null,2)+'\n');
      assert.match(runGit(temp,['status','--porcelain','--','config.json']),/config\.json/);
      // The caller AND worktree agree; only immutable HEAD prevents false pinning.
      await assert.rejects(call(changed),{code:'RC012_WIN_CANARY_SOURCE_NOT_VERIFIED'});
    }finally{
      await fs.writeFile(configPath,original);
    }
    assert.equal(runGit(temp,['status','--porcelain','--','config.json']),'');
    await t.test('compare the actual captured template, not a subsequent path read',async st=>{
      const realRead=fs.readFile;
      const mock=st.mock.method(fs,'readFile',async (file,...args)=>{
        if(path.resolve(String(file))===configPath){
          const bytes=Buffer.from(JSON.stringify(changed,null,2)+'\n');
          return args[0]==='utf8'?bytes.toString('utf8'):bytes;
        }
        return realRead(file,...args);
      });
      try{
        await assert.rejects(call(changed),{code:'RC012_WIN_CANARY_SOURCE_NOT_VERIFIED'});
      }finally{mock.mock.restore();}
      assert.equal(runGit(temp,['status','--porcelain','--','config.json']),'');
    });
    await t.test('staging uses the committed copy after asynchronous caller drift',async ()=>{
      const caller=structuredClone(base);
      await assert.rejects(call(caller,{
        readRoaming:async()=>{caller.host='not-the-pinned-host';return temp;},
        ensurePrivate:async()=>{throw Object.assign(Error('RC012_QA_STOP_BEFORE_PRIVATE_EFFECT'),
          {code:'RC012_QA_STOP_BEFORE_PRIVATE_EFFECT'});}
      }),{code:'RC012_QA_STOP_BEFORE_PRIVATE_EFFECT'});
      await assert.rejects(fs.lstat(path.join(temp,'ChatGPTRemoteCommander')),{code:'ENOENT'});
    });
  });
