import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {executeNativeTransaction,verifyNativePlanInput}
  from '../tools/universal-install/native-transaction.mjs';
import {createNativeFileJournal}
  from '../tools/universal-install/native-journal.mjs';

const H='a'.repeat(64),P='b'.repeat(64),C='c'.repeat(64);
function fixture(platform='linux'){
  const input={
    product:'ChatGPTRemoteCommander',platform,architecture:'x64',
    expectedCommit:'d'.repeat(40),
    candidate:{path:'/qa/new.pkg',sha256:C,version:'0.12.0-dev.9'},
    previous:{path:'/qa/old.pkg',sha256:P,version:'0.12.0-dev.8'}
  };
  let version=input.previous.version,invocations=[],drift=false,mode='normal';
  const snapshot=()=>({
    product:input.product,format:'native',
    registeredInstallCount:version===null?0:1,
    integrityVerified:mode!=='uncertain-integrity',version,
    runtime:{fingerprint:drift?'0'.repeat(64):H,
      liveCoreCutover:false,ownerGrantIssued:false,existingTunnelModified:false}
  });
  const adapter={
    inspect:async artifact=>({
      ...artifact,product:input.product,format:'native',
      platform,architecture:'x64'
    }),
    snapshot:async()=>snapshot(),
    install:async()=>{invocations.push('install');version=input.candidate.version;
      if(mode==='throw-after-effect')throw Error('unknown native exit');},
    restore:async()=>{invocations.push('restore');version=input.previous.version;
      if(mode==='bad-restore')throw Error('rollback interrupted');},
    uninstall:async()=>{invocations.push('uninstall');version=null;
      if(mode==='bad-restore')throw Error('uninstall interrupted');},
    verify:async()=>{if(mode==='wrong-postcheck')drift=true;return snapshot();}
  };
  const events=[],journal={
    claim:async x=>events.push('claim'),
    write:async x=>events.push(x),
    close:async()=>events.push('close')
  };
  const approve=async plan=>({
    kind:'native-owner-install-approval',transactionId:plan.transactionId,approved:true
  });
  return {input,adapter,journal,approve,events,invocations,
    setMode:x=>{mode=x;},setDrift:x=>{drift=x;},
    setVersion:x=>{version=x;},getVersion:()=>version};
}
test('one OS-neutral plan identity and DENY-by-default for Windows/Linux',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    const result=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(result.status,'READY_TO_APPLY');
    assert.equal(result.plan.rollbackArtifactVerified,true);
    assert.equal(result.productionCutover,false);
    assert.equal(result.plan.platform,platform);
    assert.equal(f.invocations.length,0);
    await assert.rejects(executeNativeTransaction({
      action:'apply',input:f.input,adapter:f.adapter
    }),{code:'UNIVERSAL_NATIVE_EFFECT_AUTHORITY_REQUIRED'});
    assert.equal(f.invocations.length,0);
  }
});
test('one identical shared upgrade + verify + explicit rollback state machine per OS',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    const outcome=await executeNativeTransaction({
      action:'apply',...f
    });
    assert.equal(outcome.status,'NATIVE_PACKAGE_UPGRADED');
    assert.equal(outcome.observedVersion,'0.12.0-dev.9');
    assert.deepEqual(f.invocations,['install']);
    assert.deepEqual(f.events,['claim','INTENT_COMMITTED','NATIVE_EFFECT_STARTED',
      'VERIFIED','close']);
    const already=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(already.status,'ALREADY_INSTALLED');
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f
    }),{code:'UNIVERSAL_NATIVE_ACTION_BASELINE_MISMATCH'});
    assert.deepEqual(f.invocations,['install']);
    const back=await executeNativeTransaction({
      action:'rollback',...f
    });
    assert.equal(back.status,'NATIVE_PACKAGE_ROLLED_BACK');
    assert.deepEqual(f.invocations,['install','restore']);
    assert.equal(f.getVersion(),'0.12.0-dev.8');
  }
});
test('native install failure with candidate present triggers verified exact rollback only once',async()=>{
  const f=fixture();
  f.setMode('throw-after-effect');
  await assert.rejects(executeNativeTransaction({
    action:'apply',...f
  }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
  assert.deepEqual(f.invocations,['install','restore']);
  assert.equal(f.getVersion(),'0.12.0-dev.8');
  assert.ok(f.events.includes('ROLLBACK_VERIFIED'));
});
test('native failures are classified before rollback with bounded secret-free journal evidence',async()=>{
  const cases=[
    {code:'RC012_CANARY_TRANSITION_NATIVE_WITNESS_DENIED',
      expected:'NATIVE_EFFECT:RC012_CANARY_TRANSITION_NATIVE_WITNESS_DENIED'},
    {code:'RC012_CANARY_TRANSITION_PRIVATE_SECRET_AAAAA',
      expected:'NATIVE_EFFECT:FAILED_VERIFICATION'}
  ];
  for(const sample of cases){
    const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
    try{
      const f=fixture('windows'),dir=path.join(root,'journal');
      const originalInstall=f.adapter.install;
      f.adapter.install=async(...args)=>{
        await originalInstall(...args);
        throw Object.assign(Error('PRIVATE_AUTH_TOKEN=not-for-logs'),{code:sample.code});
      };
      await assert.rejects(executeNativeTransaction({
        action:'apply',...f,journal:createNativeFileJournal({directory:dir})
      }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
      assert.deepEqual(f.invocations,['install','restore']);
      const raw=fs.readFileSync(path.join(dir,'events.jsonl'),'utf8');
      const events=raw.trim().split('\n').map(JSON.parse);
      const stages=events.map(x=>x.stage);
      const at=stages.indexOf('NATIVE_EFFECT_FAILURE_CLASSIFIED');
      assert.ok(at>stages.indexOf('NATIVE_EFFECT_STARTED'));
      assert.ok(at<stages.indexOf('ROLLBACK_STARTED'));
      assert.equal(events[at].summary.reason,sample.expected);
      assert.equal(events.find(x=>x.stage==='ROLLBACK_VERIFIED').summary.reason,
        sample.expected.split(':')[1]);
      assert.equal(raw.includes('PRIVATE_AUTH_TOKEN'),false);
      assert.equal(raw.includes('PRIVATE_SECRET_AAAAA'),false);
      assert.equal(fs.existsSync(path.join(dir,'install.lock')),false);
    }finally{fs.rmSync(root,{recursive:true,force:true});}
  }
});
test('post-effect verification failure records its distinct phase before rollback',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  try{
    const f=fixture('windows'),dir=path.join(root,'journal');
    const originalVerify=f.adapter.verify;
    let first=true;
    f.adapter.verify=async(...args)=>{
      if(first){first=false;throw Object.assign(Error('PRIVATE_PATH=C:/Users/owner'),
        {code:'UNIVERSAL_NATIVE_POST_EFFECT_VERIFICATION_FAILED'});}
      return originalVerify(...args);
    };
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f,journal:createNativeFileJournal({directory:dir})
    }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
    const raw=fs.readFileSync(path.join(dir,'events.jsonl'),'utf8');
    const events=raw.trim().split('\n').map(JSON.parse);
    const classified=events.find(x=>x.stage==='NATIVE_EFFECT_FAILURE_CLASSIFIED');
    assert.equal(classified.summary.reason,
      'POST_EFFECT_VERIFY:UNIVERSAL_NATIVE_POST_EFFECT_VERIFICATION_FAILED');
    assert.ok(events.findIndex(x=>x.stage==='NATIVE_EFFECT_FAILURE_CLASSIFIED')
      <events.findIndex(x=>x.stage==='ROLLBACK_STARTED'));
    assert.equal(raw.includes('PRIVATE_PATH='),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('failed verification + failed rollback is retained as unresolved, never called PASS',async()=>{
  const f=fixture();
  f.setMode('wrong-postcheck');
  await assert.rejects(executeNativeTransaction({
    action:'apply',...f
  }),{code:'UNIVERSAL_NATIVE_EFFECT_OUTCOME_UNKNOWN'});
  assert.deepEqual(f.invocations,['install']);
  assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'));
});
test('tampering, duplicate registration, drift and unapproved effects fail before native mutation',async()=>{
  const f=fixture('windows');
  for(const mutant of [
    {...f.input,product:'Other'},
    {...f.input,expectedCommit:'not-a-sha'},
    {...f.input,candidate:{...f.input.candidate,version:'0.12.0-dev.7'}},
    {...f.input,candidate:{...f.input.candidate,sha256:f.input.previous.sha256}},
    {...f.input,previous:{...f.input.previous,extra:true}}
  ])assert.throws(()=>verifyNativePlanInput(mutant));
  const denial=async()=>({approved:false});
  await assert.rejects(executeNativeTransaction({
    action:'apply',input:f.input,adapter:f.adapter,journal:f.journal,approve:denial
  }),{code:'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED'});
  assert.deepEqual(f.invocations,[]);
  f.setDrift(true);
  const bad=await executeNativeTransaction({action:'plan',input:f.input,adapter:f.adapter});
  assert.equal(bad.plan.baselineRuntimeFingerprint,'0'.repeat(64));
});

test('pre-effect drift aborts without native effect and releases only its own new lock',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  try{
    const f=fixture(),dir=path.join(root,'journal');
    const journal=createNativeFileJournal({directory:dir});
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f,journal,approve:async plan=>{
        f.setDrift(true);
        return f.approve(plan);
      }
    }),{code:'UNIVERSAL_NATIVE_PRE_EFFECT_DRIFT'});
    assert.deepEqual(f.invocations,[]);
    assert.equal(fs.existsSync(path.join(dir,'install.lock')),false);
    const events=fs.readFileSync(path.join(dir,'events.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
    assert.deepEqual(events.map(e=>e.stage),['PRE_EFFECT_ABORTED']);
    assert.equal(events[0].summary.reason,'PRE_EFFECT_SNAPSHOT_REJECTED');
    const next=createNativeFileJournal({directory:dir});
    await next.claim('b'.repeat(64));
    await next.write('PRE_EFFECT_ABORTED',{action:'apply',reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
    await next.close();
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('journal refuses pre-effect abort after any intent or native effect record',async()=>{
  for(const stage of ['INTENT_COMMITTED','NATIVE_EFFECT_STARTED']){
    const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
    try{
      const dir=path.join(root,'journal'),j=createNativeFileJournal({directory:dir});
      await j.claim('a'.repeat(64));
      await j.write(stage,{action:'apply'});
      await assert.rejects(j.write('PRE_EFFECT_ABORTED',{action:'apply',reason:'PRE_EFFECT_SNAPSHOT_REJECTED'}),
        {code:'UNIVERSAL_NATIVE_PRE_EFFECT_ABORT_INVALID'});
      await j.close();
      assert.equal(fs.existsSync(path.join(dir,'install.lock')),true);
    }finally{fs.rmSync(root,{recursive:true,force:true});}
  }
});


test('a reused journal never inherits terminal authorization from a previous claim',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  try{
    const dir=path.join(root,'journal'),j=createNativeFileJournal({directory:dir});
    await j.claim('a'.repeat(64));
    await j.write('PRE_EFFECT_ABORTED',{action:'apply',reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
    await j.close();
    await j.claim('b'.repeat(64));
    await j.write('NATIVE_EFFECT_STARTED',{action:'apply',version:'0.12.0-dev.9'});
    await j.close();
    assert.equal(fs.existsSync(path.join(dir,'install.lock')),true);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir,'install.lock'),'utf8')).transactionId,'b'.repeat(64));
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('real file journal uses exclusive lock and does not remove unknown-effect lock',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  const dir=path.join(root,'journal');
  try{
    const j=createNativeFileJournal({directory:dir});
    const id='c'.repeat(64);
    await j.claim(id);
    await assert.rejects(createNativeFileJournal({directory:dir}).claim(id),
      {code:'UNIVERSAL_NATIVE_INSTALL_LOCK_BUSY'});
    await j.write('NATIVE_EFFECT_STARTED',{action:'apply',version:'0.12.0-dev.9'});
    await j.close();
    assert.ok(fs.existsSync(path.join(dir,'install.lock')));
    assert.equal(fs.readFileSync(path.join(dir,'events.jsonl'),'utf8')
      .includes('NATIVE_EFFECT_STARTED'),true);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('native journal event append cannot follow a substituted symlink',async t=>{
 const parent=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-symlink-'));
 t.after(()=>fs.rmSync(parent,{recursive:true,force:true}));
 const dir=path.join(parent,'journal'),outside=path.join(parent,'important-owner-notes');
 const j=createNativeFileJournal({directory:dir}),transaction='f'.repeat(64);
 await j.claim(transaction);
 fs.writeFileSync(outside,'owner-information-must-remain',{mode:0o600});
 try{fs.symlinkSync(outside,path.join(dir,'events.jsonl'));}
 catch(error){if(error.code==='EPERM'){t.skip('symlink privileges unavailable');return;}throw error;}
 await assert.rejects(j.write('VERIFIED',{action:'apply'}),
   {code:'UNIVERSAL_NATIVE_JOURNAL_EVENT_UNTRUSTED'});
 assert.equal(fs.readFileSync(outside,'utf8'),'owner-information-must-remain');
 await j.close();
 assert.equal(fs.existsSync(path.join(dir,'install.lock')),true);
});
test('verified journal cannot release a replacement lock inode',async t=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-lock-swap-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const dir=path.join(root,'journal'),j=createNativeFileJournal({directory:dir});
 const tx='a'.repeat(64);
 await j.claim(tx);
 await j.write('VERIFIED',{action:'apply'});
 const lock=path.join(dir,'install.lock'),original=path.join(dir,'original-owner-lock');
 try{fs.renameSync(lock,original);}
 catch(error){if(process.platform==='win32'&&['EPERM','EACCES'].includes(error.code)){
  t.skip('Windows open lock cannot be renamed by OS policy');return;
 }throw error;}
 fs.writeFileSync(lock,JSON.stringify({schema:'rc-universal-native-lock-v1',
  transactionId:tx,pid:999999,openedAt:'synthetic'})+'\n',{mode:0o600,flag:'wx'});
 await assert.rejects(j.close(),{code:'UNIVERSAL_NATIVE_LOCK_OWNER_DRIFT'});
 assert.equal(fs.existsSync(lock),true,'replacement lock must not be unlinked');
 assert.equal(fs.existsSync(original),true,'original owner record must be retained');
});
test('success journal releases only the owned lock, never records secrets',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  try{
    const dir=path.join(root,'journal'),j=createNativeFileJournal({directory:dir});
    await j.claim('a'.repeat(64));
    await assert.rejects(j.write('VERIFIED',{secret:'private value'}),
      {code:'UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED'});
    await j.write('VERIFIED',{action:'apply',version:'0.12.0-dev.9'});
    await j.close();
    assert.equal(fs.existsSync(path.join(dir,'install.lock')),false);
    assert.equal(fs.readFileSync(path.join(dir,'events.jsonl'),'utf8')
      .includes('private value'),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('fresh first-install uses SAME Windows/Linux transaction and native uninstall rollback',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    f.input.installationKind='fresh';
    f.setVersion(null);
    const plan=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(plan.status,'READY_TO_FIRST_INSTALL');
    assert.equal(plan.plan.installedVersion,null);
    assert.equal(plan.plan.rollbackTarget,'NATIVE_ABSENCE');
    assert.equal(plan.plan.rollbackExecutionVerified,false);
    assert.equal(f.invocations.length,0);
    const installed=await executeNativeTransaction({
      action:'apply',...f
    });
    assert.equal(installed.status,'NATIVE_PACKAGE_FIRST_INSTALLED');
    assert.equal(installed.beforeVersion,null);
    assert.deepEqual(f.invocations,['install']);
    const result=await executeNativeTransaction({
      action:'rollback',...f
    });
    assert.equal(result.status,'NATIVE_PACKAGE_ROLLED_BACK');
    assert.equal(result.observedVersion,null);
    assert.equal(f.getVersion(),null);
    assert.deepEqual(f.invocations,['install','uninstall']);
  }
});

test('fresh installation refuses wrong baseline, missing native uninstall and unapproved effects',async()=>{
  const f=fixture('windows');
  f.input.installationKind='fresh';
  await assert.rejects(executeNativeTransaction({
    action:'plan',input:f.input,adapter:f.adapter
  }),{code:'UNIVERSAL_NATIVE_INSTALLED_VERSION_DRIFT'});
  f.setVersion(null);
  const bad={...f.adapter};delete bad.uninstall;
  await assert.rejects(executeNativeTransaction({
    action:'plan',input:f.input,adapter:bad
  }),{code:'UNIVERSAL_NATIVE_FRESH_UNINSTALL_ADAPTER_REQUIRED'});
  await assert.rejects(executeNativeTransaction({
    action:'apply',input:f.input,adapter:f.adapter,journal:f.journal,
    approve:async()=>({approved:false})
  }),{code:'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED'});
  assert.deepEqual(f.invocations,[]);
});

test('fresh installation unknown effect reconciles via one verified native uninstall',async()=>{
  const f=fixture('linux');f.input.installationKind='fresh';
  f.setVersion(null);f.setMode('throw-after-effect');
  await assert.rejects(executeNativeTransaction({
    action:'apply',...f
  }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
  assert.deepEqual(f.invocations,['install','uninstall']);
  assert.equal(f.getVersion(),null);
  assert.ok(f.events.includes('ROLLBACK_VERIFIED'));
});

test('owner-only receipt journal permits version=null exclusively for clean first-install recovery',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-qa-'));
  try{
    const dir=path.join(root,'journal'),j=createNativeFileJournal({directory:dir});
    await j.claim('a'.repeat(64));
    await j.write('ROLLBACK_STARTED',{action:'rollback',version:null});
    await assert.rejects(j.write('VERIFIED',{action:null}),{
      code:'UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED'
    });
    await j.write('ROLLBACK_VERIFIED',{action:'rollback',version:null});
    await j.close();
    assert.equal(fs.existsSync(path.join(dir,'install.lock')),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('general release ordering handles dev-to-stable, next minor and 1.0 without host patches',()=>{
  const original=fixture('linux').input;
  for(const [previous,candidate] of [
    ['0.12.0-dev.9','0.12.0'],
    ['0.12.0','0.13.0-dev.1'],
    ['0.13.0-dev.50','0.13.0'],
    ['0.19.9','1.0.0'],
    ['0.99.0','1.0.0-dev.1']
  ]){
    const result=verifyNativePlanInput({...original,
      previous:{...original.previous,version:previous},
      candidate:{...original.candidate,version:candidate}
    });
    assert.equal(result.candidate.version,candidate);
  }
  for(const [previous,candidate] of [
    ['0.12.0','0.12.0-dev.99'],
    ['0.13.0-dev.10','0.13.0-dev.9'],
    ['1.0.0','0.99.0'],
    ['1.0.0','1.0.0'],
    ['0.12.0','v1.0.0'],
    ['0.12.0','1.0.0-rc.1']
  ]){
    assert.throws(()=>verifyNativePlanInput({...original,
      previous:{...original.previous,version:previous},
      candidate:{...original.candidate,version:candidate}
    }));
  }
});

test('fresh single artifact: no historical package, one common install/uninstall on both OSes',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    f.input.installationKind='fresh';
    f.input.previous=null;
    f.setVersion(null);
    let inspected=0;
    const original=f.adapter.inspect;
    f.adapter.inspect=async input=>{inspected++;return original(input);};
    const plan=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(plan.status,'READY_TO_FIRST_INSTALL');
    assert.equal(plan.plan.previous,null);
    assert.equal(plan.plan.rollbackArtifactVerified,false);
    assert.equal(plan.plan.rollbackTarget,'NATIVE_ABSENCE');
    assert.equal(inspected,1);
    assert.equal(f.invocations.length,0);
    const upgraded=await executeNativeTransaction({action:'apply',...f});
    assert.equal(upgraded.status,'NATIVE_PACKAGE_FIRST_INSTALLED');
    assert.equal(f.getVersion(),'0.12.0-dev.9');
    const undone=await executeNativeTransaction({action:'rollback',...f});
    assert.equal(undone.status,'NATIVE_PACKAGE_ROLLED_BACK');
    assert.equal(f.getVersion(),null);
    assert.deepEqual(f.invocations,['install','uninstall']);
  }
});

test('an upgrade with no previous artifact must fail before native effect',async()=>{
  const f=fixture('windows');
  f.input.previous=null;
  assert.throws(()=>verifyNativePlanInput(f.input),
    {code:'UNIVERSAL_NATIVE_UPGRADE_PREVIOUS_REQUIRED'});
  assert.equal(f.invocations.length,0);
});


test('same scoped approval cannot be replayed for rollback on either OS',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    const first=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(first.status,'READY_TO_APPLY');
    const applied=await executeNativeTransaction({action:'apply',...f});
    assert.equal(applied.status,'NATIVE_PACKAGE_UPGRADED');
    assert.equal(applied.transactionId,first.transactionId);
    const installed=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(installed.status,'ALREADY_INSTALLED');
    assert.notEqual(installed.transactionId,first.transactionId);
    const count=f.invocations.length;
    await assert.rejects(executeNativeTransaction({
      action:'rollback',input:f.input,adapter:f.adapter,journal:f.journal,
      approve:async()=>({kind:'native-owner-install-approval',approved:true,
        transactionId:first.transactionId})
    }),{code:'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED'});
    assert.equal(f.invocations.length,count);
    assert.equal(f.getVersion(),f.input.candidate.version);
    const rollback=await executeNativeTransaction({action:'rollback',...f});
    assert.equal(rollback.status,'NATIVE_PACKAGE_ROLLED_BACK');
    assert.equal(rollback.transactionId,installed.transactionId);
    assert.equal(f.getVersion(),f.input.previous.version);
  }
});

test('fresh first install and native uninstall require distinct owner approval',async()=>{
  for(const platform of ['windows','linux']){
    const f=fixture(platform);
    f.input.installationKind='fresh';
    f.setVersion(null);
    const first=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(first.status,'READY_TO_FIRST_INSTALL');
    await executeNativeTransaction({action:'apply',...f});
    const installed=await executeNativeTransaction({
      action:'plan',input:f.input,adapter:f.adapter
    });
    assert.equal(installed.status,'ALREADY_INSTALLED');
    assert.notEqual(first.transactionId,installed.transactionId);
    const count=f.invocations.length;
    await assert.rejects(executeNativeTransaction({
      action:'rollback',input:f.input,adapter:f.adapter,journal:f.journal,
      approve:async()=>({kind:'native-owner-install-approval',approved:true,
        transactionId:first.transactionId})
    }),{code:'UNIVERSAL_NATIVE_OWNER_APPROVAL_REQUIRED'});
    assert.equal(f.invocations.length,count);
    const rollback=await executeNativeTransaction({action:'rollback',...f});
    assert.equal(rollback.status,'NATIVE_PACKAGE_ROLLED_BACK');
    assert.equal(rollback.transactionId,installed.transactionId);
    assert.equal(f.getVersion(),null);
  }
});


test('native journal rejects environment-selected alternate owner roots before creating a lock',()=>{
  const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'rc-native-journal-env-'));
  try{
    const module=new URL('../tools/universal-install/native-journal.mjs',import.meta.url).href;
    const outside=path.parse(os.userInfo().homedir).root;
    const script=`import {createNativeFileJournal} from ${JSON.stringify(module)};
      const fail=(fn,code)=>{try{fn();throw Error('UNEXPECTED_ACCEPTANCE')}catch(e){if(e.code!==code)throw e;}};
      fail(()=>createNativeFileJournal(), 'UNIVERSAL_NATIVE_JOURNAL_OWNER_HOME_MISMATCH');
      fail(()=>createNativeFileJournal({directory:process.argv[1]}), 'UNIVERSAL_NATIVE_JOURNAL_OUTSIDE_OWNER');`;
    const check=script;
    const env={...process.env,HOME:scratch,USERPROFILE:scratch,LOCALAPPDATA:scratch};
    const r=spawnSync(process.execPath,['--input-type=module','-e',check,outside],{env,encoding:'utf8',timeout:5000});
    assert.equal(r.status,0,r.stderr);
    if(process.platform==='win32'){
      const onlyLocal={...process.env,LOCALAPPDATA:scratch};
      const result=spawnSync(process.execPath,['--input-type=module','-e',
        'import {createNativeFileJournal} from '+JSON.stringify(module)+';try{createNativeFileJournal();process.exit(1)}catch(e){if(e.code!=="UNIVERSAL_NATIVE_JOURNAL_LOCALAPPDATA_MISMATCH")throw e;}'],
        {env:onlyLocal,encoding:'utf8',timeout:5000});
      assert.equal(result.status,0,result.stderr);
    }
    assert.deepEqual(fs.readdirSync(scratch),[]);
  }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

test('pinned 0.12.0-dev.98 install advances to dev.99 with independent rollback, never same-version replacement',async()=>{
 for(const platform of ['linux','windows']){
  const f=fixture(platform);
  f.input.previous={...f.input.previous,version:'0.12.0-dev.98'};
  f.input.candidate={...f.input.candidate,version:'0.12.0-dev.99'};
  f.setVersion('0.12.0-dev.98');
  assert.equal(verifyNativePlanInput(f.input).candidate.version,'0.12.0-dev.99');
  const ready=await executeNativeTransaction({action:'plan',input:f.input,adapter:f.adapter});
  assert.equal(ready.status,'READY_TO_APPLY');
  assert.equal(ready.productionCutover,false);
  const completed=await executeNativeTransaction({action:'apply',...f});
  assert.equal(completed.productionCutover,false);
  assert.equal(f.getVersion(),'0.12.0-dev.99');
  const restored=await executeNativeTransaction({action:'rollback',...f});
  assert.equal(restored.status,'NATIVE_PACKAGE_ROLLED_BACK');
  assert.equal(f.getVersion(),'0.12.0-dev.98');
  assert.throws(()=>verifyNativePlanInput({...f.input,
    candidate:{...f.input.candidate,version:'0.12.0-dev.98'}
  }),{code:'UNIVERSAL_NATIVE_VERSION_ORDER_INVALID'});
 }
});

test('native journal can retain exact activation baseline digest on first intent only',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-baseline-qa-'));
 try{
  const j=createNativeFileJournal({directory:root}),tx='a'.repeat(64),digest='b'.repeat(64);
  await j.claim(tx);
  await j.write('INTENT_COMMITTED',{action:'activate',version:'0.12.0-dev.102',
    transactionId:tx,baselineServiceSha256:digest});
  await assert.rejects(j.write('INTENT_COMMITTED',{action:'activate',
    baselineServiceSha256:'c'.repeat(64)}),{code:'UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED'});
  await assert.rejects(j.write('VERIFIED',{action:'activate',
    baselineServiceSha256:digest}),{code:'UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED'});
  await j.write('VERIFIED',{action:'activate',version:'0.12.0-dev.102'});
  await j.close();
  const records=fs.readFileSync(path.join(root,'events.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(records.length,2);
  assert.equal(records[0].txn,tx);
  assert.equal(records[0].summary.baselineServiceSha256,digest);
  assert.equal(Object.hasOwn(records[1].summary,'baselineServiceSha256'),false);
  assert.equal(fs.existsSync(path.join(root,'install.lock')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('native journal rejects malformed or unrelated activation baseline digest',async()=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-native-baseline-qa-'));
 try{
  const j=createNativeFileJournal({directory:root}),tx='a'.repeat(64),digest='b'.repeat(64);
  await j.claim(tx);
  for(const [stage,data] of [
   ['INTENT_COMMITTED',{action:'activate',baselineServiceSha256:[digest]}],
   ['INTENT_COMMITTED',{action:'activate',baselineServiceSha256:'B'.repeat(64)}],
   ['INTENT_COMMITTED',{action:'activate',baselineServiceSha256:'/private/config'}],
   ['INTENT_COMMITTED',{action:'apply',baselineServiceSha256:digest}],
   ['INTENT_COMMITTED',{action:'activate',transactionId:'c'.repeat(64),baselineServiceSha256:digest}],
   ['VERIFIED',{action:'activate',baselineServiceSha256:digest}]
  ])await assert.rejects(j.write(stage,data),{code:'UNIVERSAL_NATIVE_JOURNAL_DATA_REJECTED'});
  assert.equal(fs.existsSync(path.join(root,'events.jsonl')),false);
  await j.write('PRE_EFFECT_ABORTED',{action:'activate',reason:'PRE_EFFECT_SNAPSHOT_REJECTED'});
  await j.close();
  assert.equal(fs.existsSync(path.join(root,'install.lock')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Windows Canary recovery uncertainty retains native journal and avoids false NO_CHANGE',async()=>{
  for(const observed of ['baseline','candidate']){
    const f=fixture('windows');
    const unresolved=Object.assign(new Error('RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'),
      {code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'});
    f.adapter.install=async()=>{
      f.invocations.push('install');
      if(observed==='candidate')f.setVersion(f.input.candidate.version);
      throw unresolved;
    };
    await assert.rejects(executeNativeTransaction({action:'apply',...f}),
      {code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'});
    assert.deepEqual(f.invocations,['install'],
      'uncertain Canary state must not trigger a second package effect');
    assert.ok(f.events.includes('NEEDS_MANUAL_RECONCILIATION'),
      'native journal must retain unresolved recovery for owner reconciliation');
    assert.equal(f.events.includes('NO_CHANGE_VERIFIED'),false);
    assert.equal(f.events.includes('ROLLBACK_VERIFIED'),false);
    assert.equal(f.events.at(-1),'close');
  }
});
test('failed NSIS with independently recovered owner Canary may still close cleanly',async()=>{
  const f=fixture('windows');
  f.adapter.install=async()=>{f.invocations.push('install');
    throw new Error('NSIS_FAILED_BEFORE_PACKAGE_SWAP_CANARY_RECOVERED')};
  await assert.rejects(executeNativeTransaction({action:'apply',...f}),
    {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_BASELINE_PRESERVED'});
  assert.deepEqual(f.invocations,['install']);
  assert.ok(f.events.includes('NO_CHANGE_VERIFIED'));
  assert.equal(f.events.includes('NEEDS_MANUAL_RECONCILIATION'),false);
});

test('unverified owner Canary recovery retains a real exclusive journal lock',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-canary-unresolved-qa-'));
  try{
    const f=fixture('windows'),directory=path.join(root,'journal');
    f.adapter.install=async()=>{throw Object.assign(
      new Error('Canary owner Task restoration failed'),
      {code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'}
    )};
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f,journal:createNativeFileJournal({directory})
    }),{code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'});
    const lock=path.join(directory,'install.lock');
    assert.equal(fs.existsSync(lock),true);
    const stages=fs.readFileSync(path.join(directory,'events.jsonl'),'utf8')
      .trim().split('\n').map(line=>JSON.parse(line).stage);
    assert.deepEqual(stages,['INTENT_COMMITTED','NATIVE_EFFECT_STARTED',
      'NATIVE_EFFECT_FAILURE_CLASSIFIED','NEEDS_MANUAL_RECONCILIATION']);
    await assert.rejects(createNativeFileJournal({directory}).claim('a'.repeat(64)),
      {code:'UNIVERSAL_NATIVE_INSTALL_LOCK_BUSY'});
  }finally{fs.rmSync(root,{recursive:true,force:true})}
});
test('rollback journal retains only bounded native failure codes, never private messages',async()=>{
  for(const [code,expected] of [
    ['RC012_CANARY_TRANSITION_SOURCE_PIN_EFFECT_UNVERIFIED',
      'RC012_CANARY_TRANSITION_SOURCE_PIN_EFFECT_UNVERIFIED'],
    ['C:\\Users\\owner\\private-config.json','FAILED_VERIFICATION']
  ]){
    const f=fixture('windows'),written=[];
    f.adapter.install=async()=>{
      f.setVersion(f.input.candidate.version);
      throw Object.assign(Error('Sensitive local path: '+code),{code});
    };
    const j={...f.journal,write:async(stage,data)=>{
      written.push({stage,...data});
      await f.journal.write(stage,data);
    }};
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f,journal:j
    }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
    assert.equal(written.find(x=>x.stage==='ROLLBACK_STARTED')?.reason,expected);
    assert.equal(written.find(x=>x.stage==='ROLLBACK_VERIFIED')?.reason,expected);
    assert.ok(!JSON.stringify(written).includes('Sensitive local path'));
    assert.equal(f.getVersion(),f.input.previous.version);
  }
});
test('failed native effect before package change logs only sanitized denial',async()=>{
  const f=fixture('windows'),written=[];
  f.adapter.install=async()=>{
    throw Object.assign(Error('Do not log private host settings'),{
      code:'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED'
    });
  };
  const j={...f.journal,write:async(stage,data)=>{
    written.push({stage,...data});
    await f.journal.write(stage,data);
  }};
  await assert.rejects(executeNativeTransaction({
    action:'apply',...f,journal:j
  }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_BASELINE_PRESERVED'});
  assert.equal(written.find(x=>x.stage==='NO_CHANGE_VERIFIED')?.reason,
    'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED');
  assert.ok(!JSON.stringify(written).includes('private host settings'));
  assert.equal(f.getVersion(),f.input.previous.version);
});

test('journal never persists attacker-shaped uppercase codes, even with trusted-looking prefixes',async()=>{
  for(const fakeSecret of [
    'EXAMPLE_TOKEN_DO_NOT_PERSIST_XYZZY123456',
    'RC012_CANARY_TRANSITION_EXAMPLE_SECRET_DO_NOT_LOG'
  ]){
    const f=fixture('windows'),written=[];
    f.adapter.install=async()=>{
      f.setVersion(f.input.candidate.version);
      throw Object.assign(Error('untrusted boundary'),{code:fakeSecret});
    };
    const j={...f.journal,write:async(stage,data)=>{
      written.push({stage,...data});
      await f.journal.write(stage,data);
    }};
    await assert.rejects(executeNativeTransaction({
      action:'apply',...f,journal:j
    }),{code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
    assert.equal(written.find(x=>x.stage==='ROLLBACK_STARTED')?.reason,'FAILED_VERIFICATION');
    assert.equal(written.find(x=>x.stage==='ROLLBACK_VERIFIED')?.reason,'FAILED_VERIFICATION');
    assert.equal(JSON.stringify(written).includes(fakeSecret),false);
  }
});

test('journal snapshots an untrusted code getter once before rollback and never reads a secret return',async()=>{
  const f=fixture('windows'),written=[];
  let reads=0;
  const e=Error('opaque synthetic');
  Object.defineProperty(e,'code',{get(){
    return ++reads===1
      ?'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED'
      :'EXAMPLE_TOKEN_SHOULD_NEVER_BE_READ_OR_JOURNALED';
  }});
  f.adapter.install=async()=>{
    f.setVersion(f.input.candidate.version);
    throw e;
  };
  const j={...f.journal,write:async(stage,data)=>{
    written.push({stage,...data});
    await f.journal.write(stage,data);
  }};
  await assert.rejects(executeNativeTransaction({action:'apply',...f,journal:j}),
    {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
  assert.equal(written.find(x=>x.stage==='ROLLBACK_STARTED')?.reason,
    'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED');
  assert.equal(written.find(x=>x.stage==='ROLLBACK_VERIFIED')?.reason,
    'RC012_CANARY_TRANSITION_REPLACE_NOT_VERIFIED');
  assert.equal(reads,1,'snapshot error.code just once before rollback decisions');
  assert.equal(JSON.stringify(written).includes('EXAMPLE_TOKEN'),false);
});
test('journal falls back to generic denial for a throwing code getter',async()=>{
  const f=fixture('windows'),written=[];
  const e=Error('untrusted accessor');
  Object.defineProperty(e,'code',{get(){throw Error('SECRET_ACCESSOR_TRAP');}});
  f.adapter.install=async()=>{
    f.setVersion(f.input.candidate.version);
    throw e;
  };
  const j={...f.journal,write:async(stage,data)=>{
    written.push({stage,...data});
    await f.journal.write(stage,data);
  }};
  await assert.rejects(executeNativeTransaction({action:'apply',...f,journal:j}),
    {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
  assert.equal(written.find(x=>x.stage==='ROLLBACK_STARTED')?.reason,'FAILED_VERIFICATION');
  assert.equal(written.find(x=>x.stage==='ROLLBACK_VERIFIED')?.reason,'FAILED_VERIFICATION');
  assert.ok(!JSON.stringify(written).includes('SECRET_ACCESSOR_TRAP'));
});

test('an installer adapter cannot spoof route-drift to skip exact native rollback',async()=>{
  const f=fixture('windows'),written=[];
  f.adapter.install=async()=>{
    f.setVersion(f.input.candidate.version);
    throw Object.assign(Error('untrusted adapter synthetic'),{
      code:'NATIVE_CONNECTION_ROUTE_DRIFT_RECONCILE'
    });
  };
  const j={...f.journal,write:async(stage,data)=>{
    written.push({stage,...data});
    await f.journal.write(stage,data);
  }};
  await assert.rejects(executeNativeTransaction({action:'apply',...f,journal:j}),
    {code:'UNIVERSAL_NATIVE_EFFECT_FAILED_ROLLED_BACK'});
  assert.equal(f.getVersion(),f.input.previous.version);
  assert.ok(written.some(x=>x.stage==='ROLLBACK_VERIFIED'));
});
