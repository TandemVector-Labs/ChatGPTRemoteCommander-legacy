import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createV012HostGlobalOperationLease} from '../src/v012-host-global-operation-lease.mjs';
import {MutationIdempotencyStore} from '../src/mutation-idempotency.mjs';
import {executeV2BoundOperation} from '../src/v2-authorized-operation.mjs';

const LINUX=process.platform==='linux';
const host='qa-owner-host';
const key=(kind='workflow-root',id='project-one')=>JSON.stringify([1,host,kind,id]);
const setup=t=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-native-global-lease-'));
  t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
  return directory;
};

test('exact resource is serialized across independently opened host processes', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const a=createV012HostGlobalOperationLease({directory,hostId:host});
  const b=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>{a.close();b.close();});
  let complete;const hold=new Promise(resolve=>{complete=resolve;});
  const first=a.withLease(key(),async()=>{await hold;return 'first';});
  await assert.rejects(b.withLease(key(),async()=>{throw Error('must not execute');}),
    {code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(await b.withLease(key('browser-target','other-target'),async()=>42),42);
  assert.throws(()=>a.close(),{code:'V012_NATIVE_LEASE_IN_FLIGHT'});
  complete();assert.equal(await first,'first');
  assert.equal(await b.withLease(key(),async()=>99),99);
});

test('callback failure releases only its owned lease, without converting denial to success', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const a=createV012HostGlobalOperationLease({directory,hostId:host});
  const b=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>{a.close();b.close();});
  await assert.rejects(a.withLease(key(),async({markSafePreEffectDenial})=>{
    markSafePreEffectDenial();
    throw Error('verified pre-effect denial');
  }),/verified pre-effect denial/);
  assert.equal(await b.withLease(key(),async()=>true),true);
  let effects=0;
  await assert.rejects(a.withLease(key('browser-target','unknown'),async()=>{
    effects++;throw Error('unclassified outcome');
  }),/unclassified outcome/);
  await assert.rejects(b.withLease(key('browser-target','unknown'),async()=>{effects++;}),
    {code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,1,'unmarked rejection stays quarantined by default');
});

test('uncertain external effect keeps its lease while pre-effect denial releases', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const first=createV012HostGlobalOperationLease({directory,hostId:host});
  const second=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>{first.close();second.close();});
  // Denials before the first external effect are safe to release.
  await assert.rejects(first.withLease(key('desktop-seat','pre-effect'),
    async({markSafePreEffectDenial})=>{
      markSafePreEffectDenial();
      throw Error('pre-effect denial');
    }),/pre-effect denial/);
  assert.equal(await second.withLease(key('desktop-seat','pre-effect'),async()=>1),1);
  // A result may be UNCERTAIN even when the async callback has settled.
  let effects=0;
  await assert.rejects(first.withLease(key(),async({markEffectStarted})=>{
    assert.equal(typeof markEffectStarted,'function');
    markEffectStarted();
    effects++;
    throw Error('outcome unknown after dispatch');
  }),/outcome unknown after dispatch/);
  assert.equal(effects,1);
  await assert.rejects(second.withLease(key(),async()=>{effects++;}),
    {code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,1,'uncertain effect must not start a second writer');
});

test('real durable receipts cannot authorize a second requestId after an unknown effect', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const a=createV012HostGlobalOperationLease({directory,hostId:host});
  const b=createV012HostGlobalOperationLease({directory,hostId:host});
  const receipts=new MutationIdempotencyStore({directory:path.join(directory,'receipts'),scope:'quarantine-qa'});
  t.after(()=>{receipts.close();a.close();b.close();});
  let effects=0;
  const run=(lease,requestId,shouldFail)=>lease.withLease(key(),()=>receipts.execute({
    requestId,tool:'run_project_command',input:{step:requestId}
  },async()=>{
    effects++;
    if(shouldFail)throw Object.assign(Error('effect may still be running'),{code:'OUTCOME_UNCERTAIN'});
    return {ok:true};
  }));
  await assert.rejects(run(a,'first',true),{code:'OUTCOME_UNCERTAIN'});
  assert.deepEqual(receipts.status().states,{UNCERTAIN:1});
  await assert.rejects(run(b,'second',false),{code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,1,'different requestId must not bypass a resource-level quarantine');
  assert.deepEqual(receipts.status().states,{UNCERTAIN:1});
  // A separate resource retains forward progress without releasing unknown work.
  assert.equal(await b.withLease(key('browser-target','separate'),async()=>42),42);
});

test('uncertain receipt and native resource fence both persist across clean service restart', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const first=createV012HostGlobalOperationLease({directory,hostId:host});
  const receiptDir=path.join(directory,'receipts');
  const receipts=new MutationIdempotencyStore({directory:receiptDir,scope:'restart-qa'});
  let effects=0;
  try{
    await assert.rejects(first.withLease(key(),()=>receipts.execute({
      requestId:'before-restart',tool:'run_project_command',input:{step:1}
    },async()=>{
      effects++;
      throw Object.assign(Error('external effect outcome unknown'),{code:'OUTCOME_UNCERTAIN'});
    })),{code:'OUTCOME_UNCERTAIN'});
    assert.deepEqual(receipts.status().states,{UNCERTAIN:1});
  }finally{receipts.close();first.close();}
  // A clean Core restart is not proof that an unknown external effect ceased.
  const second=createV012HostGlobalOperationLease({directory,hostId:host});
  const persisted=new MutationIdempotencyStore({directory:receiptDir,scope:'restart-qa'});
  t.after(()=>{persisted.close();second.close();});
  assert.deepEqual(persisted.status().states,{UNCERTAIN:1});
  await assert.rejects(second.withLease(key(),()=>persisted.execute({
    requestId:'after-restart',tool:'run_project_command',input:{step:2}
  },async()=>{effects++;return {ok:true};})),{code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,1,'restart must not release an uncertain native root for another requestId');
  assert.equal(await second.withLease(key('workflow-root','independent-project'),async()=>42),42);
});

test('unknown outcome from parent blocks a distinct process without dispatch', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const a=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>a.close());
  await assert.rejects(a.withLease(key(),async()=>{
    throw Object.assign(Error('effect started, result unknown'),{code:'OUTCOME_UNCERTAIN'});
  }),{code:'OUTCOME_UNCERTAIN'});
  const module=fileURLToPath(new URL('../src/v012-host-global-operation-lease.mjs',import.meta.url));
  const childCode='import {createV012HostGlobalOperationLease} from '+
    JSON.stringify(pathToFileURL(module).href)+';'+
    'const l=createV012HostGlobalOperationLease({directory:process.argv[1],hostId:process.argv[2]});'+
    'try{await l.withLease(process.argv[3],async()=>{process.exit(29)});process.exit(30)}'+
    'catch(e){if(e.code!=="V012_NATIVE_LEASE_OCCUPIED")process.exit(31);process.exit(28)}';
  const child=spawnSync(process.execPath,
    ['--experimental-sqlite','--input-type=module','-e',childCode,directory,host,key()],
    {encoding:'utf8',timeout:15000});
  assert.equal(child.status,28,child.stderr||child.stdout);
});

test('crashed process holds durable denial until separate native reconciliation', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const module=fileURLToPath(new URL('../src/v012-host-global-operation-lease.mjs',import.meta.url));
  const childCode='import {createV012HostGlobalOperationLease} from '+
    JSON.stringify(pathToFileURL(module).href)+';'+
    'const l=createV012HostGlobalOperationLease({directory:process.argv[1],hostId:process.argv[2]});'+
    'l.withLease(process.argv[3],()=>{process.exit(23)});';
  const child=spawnSync(process.execPath,
    ['--input-type=module','-e',childCode,directory,host,key()],
    {encoding:'utf8',timeout:15000});
  assert.equal(child.status,23,child.stderr);
  const check=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>check.close());
  let effects=0;
  await assert.rejects(check.withLease(key(),async()=>{effects++;}),
    {code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,0);
});

test('rejects foreign host, JSON alias, malformed callback and unauthorized directory', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const l=createV012HostGlobalOperationLease({directory,hostId:host});
  t.after(()=>l.close());
  let effects=0;
  for(const invalid of [JSON.stringify([1,'foreign','workflow-root','project-one']),
    JSON.stringify([1,host,'random','project-one']),JSON.stringify([1,host,'workflow-root','..']),
    ' [1,"qa-owner-host","workflow-root","project-one"]',JSON.stringify([2,host,'workflow-root','project-one'])]){
    await assert.rejects(l.withLease(invalid,async()=>{effects++;}),
      {code:'V012_NATIVE_LEASE_RESOURCE_INVALID'});
  }
  await assert.rejects(l.withLease(key(),null),{code:'V012_NATIVE_LEASE_CALLBACK_REQUIRED'});
  assert.equal(effects,0);
  fs.chmodSync(directory,0o755);
  assert.throws(()=>createV012HostGlobalOperationLease({directory,hostId:host}),
    {code:'V012_NATIVE_LEASE_DIRECTORY_NOT_PRIVATE'});
  fs.chmodSync(directory,0o700);
});

test('private lease directory rejects a replaceable non-sticky writable ancestor', {skip:!LINUX},t=>{
  const root=setup(t);
  const parent=path.join(root,'ancestor');
  const directory=path.join(parent,'lease');
  const db=path.join(directory,'v012-native-operation-leases.sqlite');
  fs.mkdirSync(parent,{mode:0o700});
  fs.mkdirSync(directory,{mode:0o700});
  for(const mode of [0o770,0o777]){
    fs.chmodSync(parent,mode);
    assert.throws(()=>createV012HostGlobalOperationLease({directory,hostId:host}),
      {code:'V012_NATIVE_LEASE_ANCESTOR_UNTRUSTED'});
    assert.equal(fs.existsSync(db),false,'unsafe ancestor must not create storage');
  }
  fs.chmodSync(parent,0o700);
  const lease=createV012HostGlobalOperationLease({directory,hostId:host});
  lease.close();
  assert.equal(fs.statSync(db).mode&0o777,0o600);
  // Sticky shared directories such as /tmp remain supported when the
  // protected child and every ancestor have a trusted owner.
  fs.chmodSync(parent,0o1777);
  const reopened=createV012HostGlobalOperationLease({directory,hostId:host});
  reopened.close();
});

test('new lease database is private even with permissive process umask', {skip:!LINUX},t=>{
  const directory=setup(t);
  const prior=process.umask(0o000);
  try{
    const l=createV012HostGlobalOperationLease({directory,hostId:host});
    l.close();
  }finally{process.umask(prior);}
  const file=path.join(directory,'v012-native-operation-leases.sqlite');
  assert.equal(fs.statSync(file).mode&0o777,0o600);
});

test('rejects aliased SQLite file instead of opening a foreign database', {skip:!LINUX},t=>{
  const directory=setup(t);
  fs.symlinkSync(path.join(directory,'other-file'),path.join(directory,'v012-native-operation-leases.sqlite'));
  assert.throws(()=>createV012HostGlobalOperationLease({directory,hostId:host}),
    {code:'V012_NATIVE_LEASE_DATABASE_UNTRUSTED'});
});

test('real host-global lease releases only a persisted preflight denial; denied replay cannot execute', {skip:!LINUX},async t=>{
  const directory=setup(t);
  const a=createV012HostGlobalOperationLease({directory,hostId:host});
  const b=createV012HostGlobalOperationLease({directory,hostId:host});
  const receipts=new MutationIdempotencyStore({directory:path.join(directory,'receipts'),scope:'native-preeffect'});
  t.after(()=>{receipts.close();a.close();b.close();});
  const caller={hostId:host,principalId:'owner',profileId:'qa',conversationId:'chat-qa'};
  const r={...caller,operationId:'denied-one',target:{kind:'workflow-root',id:'project-one'}};
  let checks=0,effects=0;
  const services=lease=>({
    observedCaller:async()=>caller,
    hasGrant:async()=>++checks!==3,
    withLease:lease.withLease,receiptStore:receipts,
    execute:async()=>{effects++;return {ok:true};}
  });
  await assert.rejects(executeV2BoundOperation(r,services(a),'read_text'),{code:'V2_GRANT_REQUIRED'});
  assert.deepEqual(receipts.status().states,{DENIED:1});
  await assert.rejects(executeV2BoundOperation(r,services(b),'read_text'),
    {mutationIdempotencyCode:'MUTATION_PRE_EFFECT_DENIED'});
  assert.equal(effects,0);
  assert.deepEqual(await executeV2BoundOperation({...r,operationId:'separate-operation'},
    services(b),'read_text'),{ok:true});
  assert.equal(effects,1);
  assert.deepEqual(receipts.status().states,{DENIED:1,SUCCEEDED:1});
  // A thrown denial-looking error AFTER dispatch remains uncertain and
  // a separately opened host-global lease may not admit a new writer.
  const unsafe={...services(a),execute:async()=>{
    effects++;throw Object.assign(Error('unknown after dispatch'),{
      mutationIdempotencyCode:'MUTATION_PRE_EFFECT_DENIED'
    });
  }};
  await assert.rejects(executeV2BoundOperation({...r,operationId:'unknown-operation'},
    unsafe,'read_text'),/unknown after dispatch/);
  assert.equal(receipts.status().states.UNCERTAIN,1);
  await assert.rejects(executeV2BoundOperation({...r,operationId:'must-not-execute'},
    services(b),'read_text'),{code:'V012_NATIVE_LEASE_OCCUPIED'});
  assert.equal(effects,2);
});

test('lease directory selection refuses a symlink ancestor before creating a database', {skip:!LINUX},t=>{
  const root=setup(t);
  const target=path.join(root,'actual');
  const nested=path.join(target,'private');
  fs.mkdirSync(target,{mode:0o700});
  fs.mkdirSync(nested,{mode:0o700});
  const alias=path.join(root,'alias');
  fs.symlinkSync(target,alias,'dir');
  assert.throws(()=>createV012HostGlobalOperationLease({
    directory:path.join(alias,'private'),hostId:host
  }),{code:'V012_NATIVE_LEASE_DIRECTORY_ALIAS_DENIED'});
  assert.equal(fs.existsSync(path.join(nested,'v012-native-operation-leases.sqlite')),false);
  const lease=createV012HostGlobalOperationLease({directory:nested,hostId:host});
  lease.close();
  assert.equal(fs.statSync(path.join(nested,'v012-native-operation-leases.sqlite')).mode&0o777,0o600);
});
