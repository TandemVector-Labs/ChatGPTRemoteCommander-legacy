import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawn} from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {ensureWindowsMonitorDirectories}
  from '../src/browser-companion-windows-private.mjs';
import {resolveWindowsNativeOwnerRoamingDirectory}
  from '../src/native-owner-session-provider-windows.mjs';
import {createV012OwnerGrantAdminWindows,WINDOWS_OWNER_ADMIN_DESCRIPTOR,
  readLiveV012OwnerAdminChannel,
  publishWindowsOwnerAdminDescriptorNoReplace,
  classifyWindowsOwnerChannelProbeError,safeWindowsOwnerAdminFailureCode}
  from '../src/owner-grant-admin-windows.mjs';

const winTest=process.platform==='win32'?test:test.skip;
const owner='a'.repeat(64);
async function privateFixtureRoot(t,prefix){
  if(!/^rc012-owner-admin-(?:fixture|deny|exclusive|unknown-revoke)-$/.test(prefix))
    throw Error('RC012_UNTRUSTED_TEST_FIXTURE_PREFIX');
  const roaming=await resolveWindowsNativeOwnerRoamingDirectory();
  const root=path.join(roaming,prefix+randomBytes(12).toString('hex'));
  const relative=path.win32.relative(roaming,root);
  if(!relative||relative.startsWith('..')||path.win32.isAbsolute(relative))
    throw Error('RC012_UNTRUSTED_TEST_FIXTURE_ROOT');
  t.after(()=>{try{fs.rmSync(root,{recursive:true,force:true});}catch{}});
  return root;
}
function generationFile(root){
  const names=fs.readdirSync(root).filter(name=>
    /^owner-admin-channel-[a-f0-9]{32}\.json$/.test(name));
  assert.equal(names.length,1);
  return path.join(root,names[0]);
}
async function fixture(t,{registration,withoutSigner=false,approval}={}){
  const root=await privateFixtureRoot(t,'rc012-owner-admin-fixture-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const observations={inspect:0,approve:0,revoke:0,register:0};
  const server=createV012OwnerGrantAdminWindows({
    directory:root,profileId:'chatgpt-remote-commander',
    expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
    administration:{
      inspect:async()=>{
        observations.inspect++;
        return {nativeOwnerBound:true,workerActive:false,
          readOnlyCanaryAllowed:false};
      },
      approvePersistentOwnerPair:async()=>{
        observations.approve++;
        return approval?await approval(observations):{approved:true};
      },
      ...(withoutSigner?{}:{
        registerSignedWorker:async()=>{
          observations.register++;
          return registration?await registration(observations):
            {registered:true,expiresAtMs:Date.now()+60000};
        }
      }),
      revokeOperationPolicy:async()=>{
        observations.revoke++;
        return {revoked:true};
      }
    }
  });
  const result=await server.start();
  assert.equal(result.nativeConsentRequired,true);
  t.after(()=>server.close());
  const file=generationFile(root);
  const channel=JSON.parse(fs.readFileSync(file,'utf8'));
  return {root,server,file,channel,observations};
}
function request(channel,action,nonce,secret=channel.secret){
  return new Promise((resolve,reject)=>{
    const client=net.connect(channel.pipe);
    client.setTimeout(8000,()=>client.destroy(Error('FIXTURE_TIMEOUT')));
    let data='';
    client.once('connect',()=>{
      client.write(JSON.stringify({schema:1,action,nonce,secret})+'\n');
    });
    client.on('data',part=>{data+=part.toString('utf8');});
    client.once('end',()=>{
      try{resolve(JSON.parse(data.trim()));}
      catch(e){reject(e);}
    });
    client.once('error',reject);
  });
}
test('owner-admin diagnostics retain only fixed codes and redact sensitive errors',()=>{
  assert.equal(safeWindowsOwnerAdminFailureCode({code:'V2_SESSION_PERSISTENT_GRANT_REVOKED'}),
    'V2_SESSION_PERSISTENT_GRANT_REVOKED');
  assert.equal(safeWindowsOwnerAdminFailureCode(new Error('RC012_WINDOWS_ADMIN_CLOSED')),
    'RC012_WINDOWS_ADMIN_CLOSED');
  assert.equal(safeWindowsOwnerAdminFailureCode({message:'sid=private-secret; token=xyz'}),
    'UNCLASSIFIED');
  assert.equal(safeWindowsOwnerAdminFailureCode({get code(){throw Error('private-key')}}),
    'UNCLASSIFIED');
  assert.equal(safeWindowsOwnerAdminFailureCode({code:'OWNER_DENIED'}),
    'UNCLASSIFIED');
  // Prefix-shaped attacker-controlled strings are not fixed machine codes.
  for(const code of ['V2_PRIVATE_TOKEN_ABC123',
    'RC012_OWNER_SECRET_ABC123','ERR_SQLITE_HOST_IDENTIFIER_ABC123',
    'WORKER_IDENTITY_PRIVATE_ABC123']){
    assert.equal(safeWindowsOwnerAdminFailureCode({code}),'UNCLASSIFIED');
  }
});

test('Windows owner channel uncertain pipe probe codes never become ABSENT',()=>{
  for(const code of ['EACCES','EPERM','EBUSY','ETIMEDOUT','ECONNRESET',undefined]){
    assert.equal(classifyWindowsOwnerChannelProbeError({code}),'UNCERTAIN');
  }
  for(const code of ['ENOENT','ECONNREFUSED']){
    assert.equal(classifyWindowsOwnerChannelProbeError({code}),'ABSENT');
  }
});
winTest('local Windows owner channel requires per-start proof and never auto-approves',async t=>{
  const fx=await fixture(t);
  assert.match(fx.channel.pipe,/^\\\\\.\\pipe\\rc012-owner-[a-f0-9]{32}$/);
  assert.match(fx.channel.secret,/^[a-f0-9]{64}$/);
  assert.equal(fx.observations.approve,0);
  const nonce=randomBytes(16).toString('hex');
  const denied=await request(fx.channel,'approve_persistent_owner_pair',nonce,
    'f'.repeat(64));
  assert.equal(denied.ok,false);
  assert.equal(fx.observations.approve,0);
  const inspected=await request(fx.channel,'inspect',
    randomBytes(16).toString('hex'));
  assert.equal(inspected.nativeOwnerBound,true);
  assert.equal(inspected.workerActive,false);
  assert.equal(fx.observations.inspect,1);
  assert.equal(fx.observations.approve,0);
  const approved=await request(fx.channel,'approve_persistent_owner_pair',nonce);
  assert.equal(approved.approved,true);
  assert.equal(approved.signedWorkerRegistered,true);
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
  const retry=await request(fx.channel,'approve_persistent_owner_pair',nonce);
  assert.deepEqual(retry,approved);
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
  const crossAction=await request(fx.channel,'inspect',nonce);
  assert.equal(crossAction.nativeOwnerBound,true);
  assert.equal(fx.observations.inspect,2);
  const revoked=await request(fx.channel,'revoke_operation_policy',
    randomBytes(16).toString('hex'));
  assert.equal(revoked.revoked,true);
  assert.equal(fx.observations.revoke,1);
  await fx.server.close();
  assert.equal(fs.existsSync(fx.file),false);
});
winTest('malformed token, wrong action or extra caller scope never reaches owner grant',async t=>{
  const fx=await fixture(t);
  for(const [action,nonce] of [
    ['run_shell',randomBytes(16).toString('hex')],
    ['approve_persistent_owner_pair','not-a-nonce']
  ]){
    const denied=await request(fx.channel,action,nonce);
    assert.equal(denied.ok,false);
  }
  assert.equal(fx.observations.approve,0);
});
winTest('owner switch prevents Windows local admin channel startup',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-deny-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const server=createV012OwnerGrantAdminWindows({
    directory:root,profileId:'MMZ',expectedOwnerSidHash:owner,
    resolveOwnerSidHash:async()=> 'b'.repeat(64),
    administration:{
      inspect:async()=>null,approvePersistentOwnerPair:async()=>null,
      revokeOperationPolicy:async()=>null
    }
  });
  await assert.rejects(server.start(),
    /RC012_WINDOWS_ADMIN_OWNER_CHANGED/);
  assert.equal(fs.readdirSync(root).some(name=>
    /^owner-admin-channel-[a-f0-9]{32}\.json$/.test(name)),false);
});
winTest('descriptor publisher rejects untrusted stage and final basenames fail-closed',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-fixture-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const stage=path.join(root,'.owner-admin-channel-stage-'+
    randomBytes(16).toString('hex')+'.tmp');
  const badStage=path.join(root,'untrusted-stage.tmp');
  const dest=path.join(root,'owner-admin-channel-'+
    randomBytes(16).toString('hex')+'.json');
  const badDest=path.join(root,'owner-admin-channel-untrusted.json');
  fs.writeFileSync(stage,'pinned-fixture-payload',{flag:'wx',mode:0o600});
  fs.writeFileSync(badStage,'wrong-name',{flag:'wx',mode:0o600});
  await assert.rejects(publishWindowsOwnerAdminDescriptorNoReplace(stage,badDest),
    {code:'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_SCOPE_INVALID'});
  await assert.rejects(publishWindowsOwnerAdminDescriptorNoReplace(badStage,dest),
    {code:'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_SCOPE_INVALID'});
  assert.equal(fs.readFileSync(stage,'utf8'),'pinned-fixture-payload');
  assert.equal(fs.readFileSync(badStage,'utf8'),'wrong-name');
  assert.equal(fs.existsSync(dest),false);
  assert.equal(fs.existsSync(badDest),false);
});
winTest('atomic owner descriptor publication refuses existing destination without clobber',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-fixture-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const provisional=path.join(root,'.owner-admin-channel-stage-'+
    randomBytes(16).toString('hex')+'.tmp');
  const descriptor=path.join(root,'owner-admin-channel-'+
    randomBytes(16).toString('hex')+'.json');
  fs.writeFileSync(provisional,'new-verified-payload',{flag:'wx',mode:0o600});
  fs.writeFileSync(descriptor,'existing-other-owner-generation',{flag:'wx',mode:0o600});
  await assert.rejects(publishWindowsOwnerAdminDescriptorNoReplace(
    provisional,descriptor),{code:'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED'});
  assert.equal(fs.readFileSync(descriptor,'utf8'),'existing-other-owner-generation');
  assert.equal(fs.readFileSync(provisional,'utf8'),'new-verified-payload');
  assert.equal(fs.statSync(provisional).nlink,1,'failed publication cannot link files');
  fs.unlinkSync(descriptor);
  await publishWindowsOwnerAdminDescriptorNoReplace(provisional,descriptor);
  assert.equal(fs.readFileSync(descriptor,'utf8'),'new-verified-payload');
  assert.equal(fs.statSync(descriptor).nlink,1,
    'successfully published descriptor must have exactly one link');
  assert.equal(fs.existsSync(provisional),false,'private staging name must vanish');
});

winTest('two simultaneous publisher attempts never replace an existing generation',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-fixture-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const a=path.join(root,'.owner-admin-channel-stage-'+randomBytes(16).toString('hex')+'.tmp');
  const b=path.join(root,'.owner-admin-channel-stage-'+randomBytes(16).toString('hex')+'.tmp');
  const dst=path.join(root,'owner-admin-channel-'+randomBytes(16).toString('hex')+'.json');
  fs.writeFileSync(a,'publisher-a',{flag:'wx',mode:0o600});
  fs.writeFileSync(b,'publisher-b',{flag:'wx',mode:0o600});
  const results=await Promise.allSettled([
    publishWindowsOwnerAdminDescriptorNoReplace(a,dst),
    publishWindowsOwnerAdminDescriptorNoReplace(b,dst)
  ]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(results.filter(x=>x.status==='rejected').length,1);
  assert.equal(results.find(x=>x.status==='rejected').reason.code,
    'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED');
  const winner=results[0].status==='fulfilled'?a:b;
  const loser=winner===a?b:a;
  assert.equal(fs.readFileSync(dst,'utf8'),winner===a?'publisher-a':'publisher-b');
  assert.equal(fs.existsSync(winner),false);
  assert.equal(fs.readFileSync(loser,'utf8'),winner===a?'publisher-b':'publisher-a');
  assert.equal(fs.statSync(dst).nlink,1,'no discoverable two-link descriptor');
  assert.equal(fs.statSync(loser).nlink,1,'failed publication cannot make aliases');
});

winTest('a stale legacy descriptor never blocks the new generation and is not overwritten',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-exclusive-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const file=path.join(root,WINDOWS_OWNER_ADMIN_DESCRIPTOR);
  const previous='{"schema":1,"previous":"never-overwrite"}';
  fs.writeFileSync(file,previous,{flag:'wx'});
  const server=createV012OwnerGrantAdminWindows({
    directory:root,profileId:'chatgpt-remote-commander',
    expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
    administration:{inspect:async()=>({
      nativeOwnerBound:true,workerActive:false,readOnlyCanaryAllowed:false}),
      approvePersistentOwnerPair:async()=>null,
      revokeOperationPolicy:async()=>null}
  });
  await server.start();
  t.after(()=>server.close());
  assert.equal(fs.readFileSync(file,'utf8'),previous);
  const live=await readLiveV012OwnerAdminChannel({
    directory:root,profileId:'chatgpt-remote-commander'});
  assert.equal((await request(live,'inspect',randomBytes(16).toString('hex'))).ok,true);
});
winTest('crash-orphaned generation permits next owner Core, without deleting old evidence',async t=>{
  const first=await fixture(t);
  const staleFile=first.file,staleBody=fs.readFileSync(staleFile,'utf8');
  await first.server.close();
  fs.writeFileSync(staleFile,staleBody,{flag:'wx'});
  const second=createV012OwnerGrantAdminWindows({
    directory:first.root,profileId:'chatgpt-remote-commander',
    expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
    administration:{inspect:async()=>({
      nativeOwnerBound:true,workerActive:false,readOnlyCanaryAllowed:false}),
      approvePersistentOwnerPair:async()=>null,
      revokeOperationPolicy:async()=>null}
  });
  await second.start();
  t.after(()=>second.close());
  const live=await readLiveV012OwnerAdminChannel({
    directory:first.root,profileId:'chatgpt-remote-commander'});
  assert.notEqual(live.pipe,JSON.parse(staleBody).pipe);
  assert.equal((await request(live,'inspect',randomBytes(16).toString('hex'))).ok,true);
  assert.equal(fs.readFileSync(staleFile,'utf8'),staleBody);
});
winTest('empty descriptor from interrupted owner pin is inert',async t=>{
  const first=await fixture(t);
  const orphan=path.join(first.root,
    'owner-admin-channel-'+randomBytes(16).toString('hex')+'.json');
  fs.writeFileSync(orphan,'',{flag:'wx'});
  const live=await readLiveV012OwnerAdminChannel({
    directory:first.root,profileId:'chatgpt-remote-commander'});
  assert.equal(live.pipe,first.channel.pipe);
  assert.equal(fs.readFileSync(orphan,'utf8'),'');
});
winTest('two active owner Core generations are refused, not silently chosen',async t=>{
  const first=await fixture(t);
  const second=createV012OwnerGrantAdminWindows({
    directory:first.root,profileId:'chatgpt-remote-commander',
    expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
    administration:{inspect:async()=>({}),approvePersistentOwnerPair:async()=>null,
      revokeOperationPolicy:async()=>null}
  });
  await second.start();
  t.after(()=>second.close());
  await assert.rejects(readLiveV012OwnerAdminChannel({
    directory:first.root,profileId:'chatgpt-remote-commander'}),
    {code:'RC012_WINDOWS_ADMIN_CLIENT_MULTIPLE_LIVE_CHANNELS'});
});

winTest('revocation invalidates stale approval responses without regrant',async t=>{
  const fx=await fixture(t);
  const a=randomBytes(16).toString('hex');
  const b=randomBytes(16).toString('hex');
  const c=randomBytes(16).toString('hex');
  const first=await request(fx.channel,'approve_persistent_owner_pair',a);
  assert.equal(first.approved,true);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',a),first);
  assert.equal(fx.observations.approve,1);
  assert.equal((await request(fx.channel,'revoke_operation_policy',b)).revoked,true);
  assert.equal(fx.observations.revoke,1);
  const stale=await request(fx.channel,'approve_persistent_owner_pair',a);
  assert.deepEqual(stale,{ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.approve,1);
  assert.equal((await request(fx.channel,'approve_persistent_owner_pair',c)).approved,true);
  assert.equal(fx.observations.approve,2);
  assert.deepEqual(await request(fx.channel,'revoke_operation_policy',b),
    {ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.revoke,1);
});
winTest('inspect with reused nonce refreshes after a grant policy transition',async t=>{
  const fx=await fixture(t);
  const a=randomBytes(16).toString('hex');
  const b=randomBytes(16).toString('hex');
  const initial=await request(fx.channel,'inspect',a);
  assert.equal(initial.ok,true);
  assert.equal(fx.observations.inspect,1);
  assert.deepEqual(await request(fx.channel,'inspect',a),initial);
  assert.equal(fx.observations.inspect,1);
  assert.equal((await request(fx.channel,'approve_persistent_owner_pair',b)).approved,true);
  assert.deepEqual(await request(fx.channel,'inspect',a),initial);
  assert.equal(fx.observations.inspect,2,'stale read-only nonce is re-evaluated');
});


winTest('unknown post-effect revoke invalidates prior approval cache',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-unknown-revoke-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  let granted=false,approvals=0,revocations=0;
  const server=createV012OwnerGrantAdminWindows({
    directory:root,profileId:'chatgpt-remote-commander',
    expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
    administration:{
      inspect:async()=>({nativeOwnerBound:true,workerActive:granted}),
      approvePersistentOwnerPair:async()=>{
        approvals++;granted=true;return {approved:true};
      },
      registerSignedWorker:async()=>({registered:true,expiresAtMs:Date.now()+60000}),
      revokeOperationPolicy:async()=>{
        revocations++;granted=false;
        throw Error('SYNTHETIC_REPLY_LOST_AFTER_COMMIT');
      }
    }
  });
  const result=await server.start();
  assert.equal(result.nativeConsentRequired,true);
  t.after(()=>server.close());
  const channel=JSON.parse(fs.readFileSync(
    generationFile(root),'utf8'));
  const a=randomBytes(16).toString('hex');
  const b=randomBytes(16).toString('hex');
  assert.equal((await request(channel,'approve_persistent_owner_pair',a)).approved,true);
  assert.equal(granted,true);
  assert.deepEqual(await request(channel,'revoke_operation_policy',b),
    {ok:false,code:'OWNER_DENIED'});
  assert.equal(granted,false,'backend mutation completed before transport denial');
  assert.deepEqual(await request(channel,'approve_persistent_owner_pair',a),
    {ok:false,code:'STALE_RECEIPT'});
  assert.equal(approvals,1,'must not run old approval again');
  assert.equal(revocations,1);
});


winTest('read-only inspect churn must never evict a mutating nonce receipt',async t=>{
  const fx=await fixture(t);
  const nonce=randomBytes(16).toString('hex');
  const approved=await request(fx.channel,'approve_persistent_owner_pair',nonce);
  assert.equal(approved.approved,true);
  assert.equal(fx.observations.approve,1);
  for(let i=0;i<40;i++){
    const inspected=await request(fx.channel,'inspect',
      randomBytes(16).toString('hex'));
    assert.equal(inspected.ok,true);
  }
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),
    approved);
  assert.equal(fx.observations.approve,1,
    'read-only traffic cannot replay owner consent as a new mutation');
});
winTest('bounded mutation ledger denies new mutations without replaying evicted nonces',async t=>{
  const fx=await fixture(t);
  const initial=randomBytes(16).toString('hex');
  assert.equal((await request(fx.channel,'approve_persistent_owner_pair',initial))
    .approved,true);
  // One of the 32 fixed mutation receipts is reserved for owner revoke.
  for(let i=1;i<31;i++)
    assert.equal((await request(fx.channel,'approve_persistent_owner_pair',
      randomBytes(16).toString('hex'))).approved,true);
  assert.equal(fx.observations.approve,31);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',
    randomBytes(16).toString('hex')),
    {ok:false,code:'REPLAY_LEDGER_FULL'});
  assert.equal(fx.observations.approve,31);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',initial),
    {ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.approve,31);
});


winTest('reserves one final mutation ledger slot for native emergency revoke',async t=>{
  const fx=await fixture(t);
  const old=randomBytes(16).toString('hex');
  assert.equal((await request(fx.channel,'approve_persistent_owner_pair',old))
    .approved,true);
  for(let i=1;i<31;i++)
    assert.equal((await request(fx.channel,'approve_persistent_owner_pair',
      randomBytes(16).toString('hex'))).approved,true);
  assert.equal(fx.observations.approve,31);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',
    randomBytes(16).toString('hex')),
    {ok:false,code:'REPLAY_LEDGER_FULL'},
    'new approval must not consume final emergency revoke slot');
  assert.equal(fx.observations.approve,31);
  const nonce=randomBytes(16).toString('hex');
  const revoked=await request(fx.channel,'revoke_operation_policy',nonce);
  assert.equal(revoked.revoked,true);
  assert.equal(fx.observations.revoke,1);
  assert.deepEqual(await request(fx.channel,'revoke_operation_policy',nonce),
    revoked,'same-nonce revoke retry must be idempotent');
  assert.equal(fx.observations.revoke,1);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',old),
    {ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.approve,31);
  assert.deepEqual(await request(fx.channel,'revoke_operation_policy',
    randomBytes(16).toString('hex')),
    {ok:false,code:'REPLAY_LEDGER_FULL'});
  assert.equal(fx.observations.revoke,1);
});

winTest('forced child Core termination leaves an inert descriptor; new owner channel recovers',async t=>{
  const root=await privateFixtureRoot(t,'rc012-owner-admin-fixture-');
  await ensureWindowsMonitorDirectories([root],{create:true});
  const script=path.join(root,'disposable-child-core.mjs');
  const sourceURL=new URL('../src/owner-grant-admin-windows.mjs',import.meta.url).href;
  const code=[
    'import {createV012OwnerGrantAdminWindows} from '+JSON.stringify(sourceURL)+';',
    'const owner='+JSON.stringify(owner)+';',
    'const server=createV012OwnerGrantAdminWindows({',
    'directory:'+JSON.stringify(root)+',profileId:"chatgpt-remote-commander",',
    'expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,',
    'administration:{inspect:async()=>({nativeOwnerBound:true,workerActive:false}),',
    'approvePersistentOwnerPair:async()=>({approved:true}),',
    'revokeOperationPolicy:async()=>({revoked:true})}});',
    'await server.start();',
    'console.log("RC012_QA_CHILD_OWNER_CHANNEL_READY");'
  ].join('\n');
  fs.writeFileSync(script,code,{mode:0o600});
  const child=spawn(process.execPath,[script],{
    cwd:root,windowsHide:true,stdio:['ignore','pipe','pipe']
  });
  t.after(()=>{try{child.kill('SIGKILL');}catch{}});
  let errorTail='';
  child.stderr.on('data',bytes=>{
    errorTail=(errorTail+bytes.toString('utf8')).slice(-700);
  });
  try{
    await new Promise((resolve,reject)=>{
      let output='',settled=false;
      const timer=setTimeout(()=>finish(Error('CHILD_OWNER_STARTUP_TIMEOUT')),20000);
      function finish(error){
        if(settled)return;
        settled=true;clearTimeout(timer);
        if(error)reject(error);else resolve();
      }
      child.stdout.on('data',bytes=>{
        output+=bytes.toString('utf8');
        if(output.includes('RC012_QA_CHILD_OWNER_CHANNEL_READY'))finish();
        if(output.length>1000)finish(Error('CHILD_OWNER_STARTUP_OUTPUT_UNBOUNDED'));
      });
      child.once('error',finish);
      child.once('exit',()=>finish(Error('CHILD_OWNER_EXITED_BEFORE_READY:'+errorTail)));
    });
    const former=generationFile(root);
    const original=fs.readFileSync(former);
    assert.ok(child.kill('SIGKILL'),'only spawned isolated child is terminated');
    await new Promise(resolve=>child.once('exit',resolve));
    assert.deepEqual(fs.readFileSync(former),original,
      'force-terminated child leaves its descriptor; no clean shutdown');
    const fresh=createV012OwnerGrantAdminWindows({
      directory:root,profileId:'chatgpt-remote-commander',
      expectedOwnerSidHash:owner,resolveOwnerSidHash:async()=>owner,
      administration:{
        inspect:async()=>({nativeOwnerBound:true,workerActive:false}),
        approvePersistentOwnerPair:async()=>({approved:true}),
        revokeOperationPolicy:async()=>({revoked:true})
      }
    });
    try{
      await fresh.start();
      const resolved=await readLiveV012OwnerAdminChannel({
        directory:root,profileId:'chatgpt-remote-commander'
      });
      assert.match(resolved.pipe,/^\\\\\.\\pipe\\rc012-owner-[a-f0-9]{32}$/);
      assert.deepEqual(fs.readFileSync(former),original,
        'stale crash artifact must never be edited');
      const status=await request(resolved,'inspect',randomBytes(16).toString('hex'));
      assert.equal(status.nativeOwnerBound,true);
      assert.equal(status.workerActive,false);
    }finally{await fresh.close();}
  }finally{if(child.exitCode===null){child.kill('SIGKILL');}}
});


winTest('an incomplete private staging file is never discoverable as an owner channel',async t=>{
  const fx=await fixture(t);
  const incomplete=path.join(fx.root,'.owner-admin-channel-stage-'+
    randomBytes(16).toString('hex')+'.tmp');
  fs.writeFileSync(incomplete,'',{flag:'wx'});
  assert.equal(fs.statSync(incomplete).size,0);
  const resolved=await readLiveV012OwnerAdminChannel({
    directory:fx.root,profileId:'chatgpt-remote-commander'
  });
  assert.equal(resolved.pipe,fx.channel.pipe);
  assert.equal(fx.observations.approve,0);
});

winTest('signed registration failure retains an unconfirmed approval receipt and revoke path',async t=>{
  const fx=await fixture(t,{registration:async state=>
    state.register===1?{registered:false}:{registered:true,expiresAtMs:Date.now()+60000}});
  const a=randomBytes(16).toString('hex'),b=randomBytes(16).toString('hex');
  const first=await request(fx.channel,'approve_persistent_owner_pair',a);
  assert.deepEqual(first,{ok:false,code:'POLICY_APPROVED_WORKER_UNCONFIRMED'});
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',a),first);
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
  const fresh=await request(fx.channel,'approve_persistent_owner_pair',b);
  assert.deepEqual(fresh,{ok:true,approved:true,signedWorkerRegistered:true});
  assert.equal(fx.observations.approve,2);
  assert.equal(fx.observations.register,2);
  assert.equal((await request(fx.channel,'revoke_operation_policy',randomBytes(16).toString('hex'))).revoked,true);
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',b),{ok:false,code:'STALE_RECEIPT'});
});
winTest('signed registration authority missing or policy denial never reports readiness',async t=>{
  const missing=await fixture(t,{withoutSigner:true});
  const denied=await request(missing.channel,'approve_persistent_owner_pair',randomBytes(16).toString('hex'));
  assert.deepEqual(denied,{ok:false,code:'OWNER_DENIED'});
  assert.equal(missing.observations.approve,0,'no policy effect without fixed signer');
  assert.equal((await request(missing.channel,'revoke_operation_policy',randomBytes(16).toString('hex'))).revoked,true);
  const policyDenied=await fixture(t,{approval:async()=>({approved:false})});
  assert.deepEqual(await request(policyDenied.channel,'approve_persistent_owner_pair',randomBytes(16).toString('hex')),
    {ok:false,code:'OWNER_DENIED'});
  assert.equal(policyDenied.observations.register,0);
});
winTest('signed registration stale or thrown result is never a successful approval receipt',async t=>{
  const fx=await fixture(t,{registration:async state=>{
    if(state.register===1)return {registered:true,expiresAtMs:Date.now()-1};
    throw Error('SYNTHETIC_SIGNING_FAILURE');
  }});
  for(let i=0;i<2;i++){
    const nonce=randomBytes(16).toString('hex');
    const result=await request(fx.channel,'approve_persistent_owner_pair',nonce);
    assert.deepEqual(result,{ok:false,code:'POLICY_APPROVED_WORKER_UNCONFIRMED'});
    assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),result);
  }
  assert.equal(fx.observations.register,2);
  assert.equal(fx.observations.approve,2);
});

winTest('expired signed registration receipt stays stale without repeating mutation',async t=>{
  let expiresAtMs;
  const fx=await fixture(t,{registration:async()=>{
    expiresAtMs=Date.now()+60000;
    return {registered:true,expiresAtMs};
  }});
  const nonce=randomBytes(16).toString('hex');
  const first=await request(fx.channel,'approve_persistent_owner_pair',nonce);
  assert.deepEqual(first,{ok:true,approved:true,signedWorkerRegistered:true});
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),first);
  const clock=t.mock.method(Date,'now',()=>expiresAtMs);
  try{
    assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),{ok:false,code:'STALE_RECEIPT'});
  }finally{clock.mock.restore();}
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),{ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
  assert.equal((await request(fx.channel,'revoke_operation_policy',randomBytes(16).toString('hex'))).revoked,true);
});
winTest('clock rollback before signed receipt issuance fails closed',async t=>{
  const fx=await fixture(t);
  const nonce=randomBytes(16).toString('hex');
  const before=Date.now();
  assert.equal((await request(fx.channel,'approve_persistent_owner_pair',nonce)).signedWorkerRegistered,true);
  const clock=t.mock.method(Date,'now',()=>before-1);
  try{
    assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),{ok:false,code:'STALE_RECEIPT'});
  }finally{clock.mock.restore();}
  assert.deepEqual(await request(fx.channel,'approve_persistent_owner_pair',nonce),{ok:false,code:'STALE_RECEIPT'});
  assert.equal(fx.observations.approve,1);
  assert.equal(fx.observations.register,1);
});
