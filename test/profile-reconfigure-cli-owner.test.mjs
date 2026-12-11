import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';

const cli=fileURLToPath(new URL('../tools/reconfigure-profile-instance.mjs',import.meta.url));
const nativeHome=os.userInfo().homedir;
const nativeLocal=path.win32.join(nativeHome,'AppData','Local');
const id='rc012-qa-'+randomUUID();
const run=(args,env={})=>spawnSync(process.execPath,[cli,...args],{
  encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,
  env:{...process.env,...env}
});
const win=process.platform==='win32';

test('native CLI refuses injected LOCALAPPDATA before any configuration file is inspected',{
  skip:!win?'native Windows profile reconfiguration':false
},()=>{
  const forged=path.join(os.tmpdir(),'rc012-reconfigure-forged-'+randomUUID());
  const result=run(['--profile',id],{LOCALAPPDATA:forged});
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_OWNER_LOCALAPPDATA_UNTRUSTED/);
  assert.equal(result.stdout,'');
  assert.equal(fs.existsSync(forged),false);
});

test('native CLI refuses profile traversal before deriving state or backup root',{
  skip:!win?'native Windows profile reconfiguration':false
},()=>{
  const result=run(['--profile','../outside']);
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_PROFILE_INVALID/);
  assert.equal(result.stdout,'');
});

test('native CLI rejects explicit state root outside exact profile directory',{
  skip:!win?'native Windows profile reconfiguration':false
},()=>{
  const result=run(['--profile',id,'--state-dir',path.join(os.tmpdir(),'external-state')],{LOCALAPPDATA:nativeLocal});
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED/);
  assert.equal(result.stdout,'');
});

test('native CLI rejects base config outside native installed app',{
  skip:!win?'native Windows profile reconfiguration':false
},()=>{
  const result=run(['--profile',id,'--base-config',path.join(os.tmpdir(),'external-config.json')],{LOCALAPPDATA:nativeLocal});
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_BASE_CONFIG_UNTRUSTED/);
  assert.equal(result.stdout,'');
});

test('native CLI admits exact native owner roots but refuses a missing profile without effects',{
  skip:!win?'native Windows profile reconfiguration':false
},()=>{
  const state=path.win32.join(nativeLocal,'ChatGPTRemoteCommander','instances',id);
  const base=path.win32.join(nativeLocal,'ChatGPTRemoteCommander','app','config.json');
  const result=run(['--profile',id,'--state-dir',state,'--base-config',base],{LOCALAPPDATA:nativeLocal});
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_INSTANCE_MISSING/);
  assert.equal(result.stdout,'');
  assert.equal(fs.existsSync(state),false);
});


// Synthetic owner HOME lives entirely below a disposable private QA root.
// A test-only preload changes os.userInfo only in the child process; it never
// touches the real installed profile or the user's AppData ACL.
function syntheticAliasCase(t,kind){
  const parent=fs.realpathSync.native(os.tmpdir());
  const root=fs.realpathSync.native(fs.mkdtempSync(path.join(parent,'rc012-reconfigure-alias-')));
  t.after(()=>{
    assert.equal(path.dirname(root),parent);
    assert.equal(fs.realpathSync.native(root),root);
    fs.rmSync(root,{recursive:true,force:true});
  });
  const home=path.join(root,'native-owner');
  const installed=path.join(home,'AppData','Local','ChatGPTRemoteCommander');
  const instanceParent=path.join(installed,'instances');
  const app=path.join(installed,'app');
  fs.mkdirSync(instanceParent,{recursive:true});
  const external=path.join(root,'unrelated');fs.mkdirSync(external);
  if(kind==='state'){
    fs.mkdirSync(app);
    fs.symlinkSync(external,path.join(instanceParent,id),'junction');
  }else if(kind==='base'){
    fs.symlinkSync(external,app,'junction');
    fs.writeFileSync(path.join(external,'config.local.json'),'{}');
  }else if(kind==='backup'){
    const state=path.join(instanceParent,id);fs.mkdirSync(state);
    fs.mkdirSync(app);
    fs.symlinkSync(external,path.join(state,'backups'),'junction');
  }else{throw Error('UNSUPPORTED_QA_CASE');}
  const nativeLocal=path.join(home,'AppData','Local');
  // The preload is constant code. The disposable native HOME is delivered
  // as a separate environment *data value*, never interpolated into JS.
  const preload="import os from 'node:os';const original=os.userInfo.bind(os);os.userInfo=(...args)=>({...original(...args),homedir:process.env.RC012_QA_MOCK_OWNER_HOME});";
  const result=spawnSync(process.execPath,['--import','data:text/javascript,'+encodeURIComponent(preload),
    cli,'--profile',id],{
    encoding:'utf8',timeout:12000,maxBuffer:8192,windowsHide:true,
    env:{...process.env,LOCALAPPDATA:nativeLocal,RC012_QA_MOCK_OWNER_HOME:home}
  });
  return {result,root,external};
}

test('native reconfigure refuses a junction in the exact owner state path before effects',{
  skip:!win?'native Windows alias guard':false
},t=>{
  const {result,external}=syntheticAliasCase(t,'state');
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED/);
  assert.equal(result.stdout,'');
  assert.deepEqual(fs.readdirSync(external),[]);
});

test('native reconfigure refuses a junctioned installed app directory before config selection',{
  skip:!win?'native Windows alias guard':false
},t=>{
  const {result,external}=syntheticAliasCase(t,'base');
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_BASE_CONFIG_UNTRUSTED/);
  assert.equal(result.stdout,'');
  assert.deepEqual(fs.readdirSync(external),['config.local.json']);
});


test('native reconfigure refuses an existing linked backup directory before any snapshot',{
  skip:!win?'native Windows alias guard':false
},t=>{
  const {result,external}=syntheticAliasCase(t,'backup');
  assert.equal(result.status,1);
  assert.match(result.stderr,/PROFILE_RECONFIGURE_STATE_PATH_UNTRUSTED/);
  assert.equal(result.stdout,'');
  assert.deepEqual(fs.readdirSync(external),[]);
});
