import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {createV012OwnerGrantAdminUnix,safeOwnerAdminDenialCode,boundedOwnerAdminInspectDenialLabel}
  from '../src/v012-owner-grant-admin-unix.mjs';

function call(socketPath,text){
  return new Promise((resolve,reject)=>{
    const socket=net.createConnection(socketPath);
    let response='';
    socket.setTimeout(8000,()=>socket.destroy(Error('FIXTURE_TIMEOUT')));
    socket.once('connect',()=>socket.end(text));
    socket.on('data',chunk=>{response+=chunk.toString('utf8');});
    socket.once('error',reject);
    socket.once('close',()=>resolve(response));
  });
}
test('owner-local Unix endpoint sends fixed actions to actual native approval callbacks only',
  {skip:process.platform!=='linux'},async()=>{
  const uid=process.getuid();
  if(!Number.isSafeInteger(uid)||!fs.existsSync('/run/user/'+uid))
    return;
  const dir=fs.mkdtempSync('/run/user/'+uid+'/rc012-owner-unix-fixture-');
  const socketPath=path.join(dir,'admin.sock');
  let prompts=0,controller;
  try{
    controller=createV012OwnerGrantAdminUnix({
      socketPath,
      administration:{
        inspect:async()=>({nativeOwnerBound:true,workerActive:false,
          exactBaseEnabled:false,exactWorkerToolEnabled:false,
          readOnlyCanaryAllowed:false,secret:'MUST_NOT_EXPOSE'}),
        approveWorker:async()=>{prompts++;return {revision:1,workerId:'SECRET_WORKER_ID'};},
        approveReadOnlyCanary:async()=>{prompts++;return {canaryAllowed:true,token:'SECRET'};},
        approveSignedRegistration:async()=>{prompts++;return {registrationAllowed:true};},
        registerSignedWorker:async()=>{prompts++;return {registered:true,privateKey:'NEVER_EXPOSE'};},
        revokeCanaryWorker:async()=>{prompts++;return {revoked:true,secret:'NEVER_EXPOSE'};},
        approveOperationPolicy:async()=>{prompts++;return {policyAllowed:true,secret:'NEVER_EXPOSE'};},
        revokeOperationPolicy:async()=>{prompts++;return {revoked:true,secret:'NEVER_EXPOSE'};}
      }
    });
    const state=await controller.start();
    assert.equal(state.mutationRequiresNativeOwnerConsent,true);
    const st=fs.lstatSync(socketPath);
    assert.ok(st.isSocket());assert.equal(st.mode&0o077,0);
    const request=action=>JSON.stringify({schema:1,action})+'\n';
    const inspect=await call(socketPath,request('inspect'));
    assert.equal(JSON.parse(inspect).readOnlyCanaryAllowed,false);
    assert.equal(inspect.includes('MUST_NOT_EXPOSE'),false);
    assert.deepEqual(JSON.parse(await call(socketPath,request('approve_worker'))),{ok:true,approved:true});
    assert.deepEqual(JSON.parse(await call(socketPath,request('approve_system_status_canary'))),{ok:true,approved:true});
    assert.equal(prompts,2);
    assert.deepEqual(JSON.parse(await call(socketPath,request('approve_worker_registration'))),
      {ok:true,approved:true});
    const enrolled=await call(socketPath,request('register_signed_worker'));
    assert.deepEqual(JSON.parse(enrolled),{ok:true,registered:true});
    assert.equal(enrolled.includes('NEVER_EXPOSE'),false);
    assert.equal(prompts,4);
    const revoked=await call(socketPath,request('revoke_canary_worker'));
    assert.deepEqual(JSON.parse(revoked),{ok:true,revoked:true});
    assert.equal(revoked.includes('NEVER_EXPOSE'),false);
    assert.equal(prompts,5);
    assert.deepEqual(JSON.parse(await call(socketPath,request('approve_operation_policy'))),
      {ok:true,approved:true});
    assert.deepEqual(JSON.parse(await call(socketPath,request('revoke_operation_policy'))),
      {ok:true,revoked:true});
    assert.equal(prompts,7);
    for(const text of [
      '{"schema":1,"action":"approve_worker","tool":"run_shell"}\n',
      '{"schema":1,"action":"approve_worker","action":"approve_system_status_canary"}\n',
      '{"action":"approve_worker","schema":1}\n',
      '{"schema":1,"action":"run_shell"}\n',
      '{"schema":1,"action":"approve_worker","workerId":"fake"}\n'
    ])assert.deepEqual(JSON.parse(await call(socketPath,text)),{ok:false,code:'INVALID'});
    assert.equal(prompts,7);
  }finally{await controller?.close();fs.rmSync(dir,{recursive:true,force:true});}
});
test('existing socket, public runtime directory, alias and absent admin provider deny bind',
  {skip:process.platform!=='linux'},async()=>{
  const uid=process.getuid();
  if(!Number.isSafeInteger(uid)||!fs.existsSync('/run/user/'+uid))return;
  const root=fs.mkdtempSync('/run/user/'+uid+'/rc012-owner-unix-negative-');
  const dir=path.join(root,'private'),alias=path.join(root,'alias');
  const m={inspect:async()=>({}),approveWorker:async()=>({revision:1}),
    approveReadOnlyCanary:async()=>({canaryAllowed:true})};
  try{
    fs.mkdirSync(dir,{mode:0o755});
    // Host umask may turn the requested 0755 into 0700; make the invalid
    // fixture explicit before testing that the socket refuses it.
    fs.chmodSync(dir,0o755);
    let broker=createV012OwnerGrantAdminUnix({socketPath:path.join(dir,'admin.sock'),administration:m});
    await assert.rejects(broker.start(),{code:'RC012_OWNER_ADMIN_SOCKET_DIRECTORY_NOT_PRIVATE'});
    fs.chmodSync(dir,0o700);
    fs.symlinkSync(dir,alias);
    broker=createV012OwnerGrantAdminUnix({socketPath:path.join(alias,'admin.sock'),administration:m});
    await assert.rejects(broker.start(),{code:'RC012_OWNER_ADMIN_SOCKET_DIRECTORY_ALIAS'});
    fs.writeFileSync(path.join(dir,'admin.sock'),'not-a-socket');
    broker=createV012OwnerGrantAdminUnix({socketPath:path.join(dir,'admin.sock'),administration:m});
    await assert.rejects(broker.start(),{code:'RC012_OWNER_ADMIN_SOCKET_ALREADY_EXISTS'});
    assert.throws(()=>createV012OwnerGrantAdminUnix({socketPath:path.join(dir,'admin.sock'),administration:{}}),
      {code:'RC012_OWNER_ADMIN_METHODS_REQUIRED'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('owner-local shutdown closes pending approval socket without waiting for its dialog',
  {skip:process.platform!=='linux'},async()=>{
  const uid=process.getuid();
  if(!Number.isSafeInteger(uid)||!fs.existsSync('/run/user/'+uid))return;
  const dir=fs.mkdtempSync('/run/user/'+uid+'/rc012-owner-unix-shutdown-');
  const socketPath=path.join(dir,'admin.sock');
  let started,complete,server;
  const pending=new Promise(resolve=>complete=resolve);
  const startedPromise=new Promise(resolve=>started=resolve);
  try{
    server=createV012OwnerGrantAdminUnix({socketPath,administration:{
      inspect:async()=>({}),approveWorker:async()=>{
        started();return pending;
      },approveReadOnlyCanary:async()=>({canaryAllowed:false})
    }});
    await server.start();
    const socket=net.createConnection(socketPath);
    socket.once('connect',()=>{
      socket.write(JSON.stringify({schema:1,action:'approve_worker'})+'\n');
    });
    await startedPromise;
    await Promise.race([
      server.close(),
      new Promise((_,reject)=>setTimeout(()=>reject(Error('SHUTDOWN_STUCK')),3000))
    ]);
    complete({revision:1});
    socket.destroy();
    assert.equal(fs.existsSync(socketPath),false);
  }finally{complete?.({revision:1});await server?.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('owner Journal denial categories are bounded and never disclose exception text',()=>{
 assert.equal(safeOwnerAdminDenialCode({code:'WORKER_IDENTITY_SIGNED_NATIVE_SCOPE_MISMATCH'}),
  'WORKER_IDENTITY_SIGNED_NATIVE_SCOPE_MISMATCH');
 assert.equal(safeOwnerAdminDenialCode({code:'RC012_NATIVE_SIGNER_INTENT_IDENTITY_MISMATCH'}),
  'RC012_NATIVE_SIGNER_INTENT_IDENTITY_MISMATCH');
 assert.equal(safeOwnerAdminDenialCode({code:'WORKER_IDENTITY_BOGUS\nSECRET'}),'UNCLASSIFIED');
 assert.equal(safeOwnerAdminDenialCode({code:'V2_WORKER_POLICY_NATIVE_OWNER_REQUIRED'}),'V2_WORKER_POLICY_NATIVE_OWNER_REQUIRED');
 assert.equal(safeOwnerAdminDenialCode({code:'V012_OWNER_OPERATION_POLICY_EMPTY'}),'V012_OWNER_OPERATION_POLICY_EMPTY');
 assert.equal(safeOwnerAdminDenialCode({code:'ERR_SQLITE_ERROR'}),'ERR_SQLITE_ERROR');
 assert.equal(safeOwnerAdminDenialCode({code:'V2_GRANT_REVISION_CONFLICT'}),'V2_GRANT_REVISION_CONFLICT');
 assert.equal(safeOwnerAdminDenialCode({code:'V2_WORKER_POLICY_PARENT_INACTIVE'}),'V2_WORKER_POLICY_PARENT_INACTIVE');
 assert.equal(safeOwnerAdminDenialCode({code:'NATIVE_OWNER_ADMIN_REQUEST_INVALID'}),'NATIVE_OWNER_ADMIN_REQUEST_INVALID');
 assert.equal(safeOwnerAdminDenialCode({code:'V2_WORKER_POLICY_BOGUS\nSECRET'}),'UNCLASSIFIED');
 assert.equal(safeOwnerAdminDenialCode({code:'PRIVATE_SECRET'}),'UNCLASSIFIED');
 assert.equal(safeOwnerAdminDenialCode(new Proxy({},{get(){throw Error('SECRET');}})),'UNCLASSIFIED');
});
test('native inspect denial is opaque to socket client and logs bounded code once per failure streak',
  {skip:process.platform!=='linux'},async()=>{
 const uid=process.getuid();
 if(!fs.existsSync('/run/user/'+uid))return;
 const dir=fs.mkdtempSync('/run/user/'+uid+'/rc012-inspect-denial-');
 const socketPath=path.join(dir,'admin.sock');
 const originalWrite=process.stderr.write;
 let server,attempts=0;
 const journal=[];
 try{
  server=createV012OwnerGrantAdminUnix({socketPath,administration:{
   inspect:async()=>{
    attempts++;
    if(attempts===3)return {nativeOwnerBound:true,workerActive:false,
      exactBaseEnabled:false,exactWorkerToolEnabled:false,readOnlyCanaryAllowed:false};
    const error=Error('PRIVATE_SECRET_OWNERSHIP_DETAILS');
    error.code='V012_OWNER_GRANT_NATIVE_J01_REQUIRED';throw error;
   },
   approveWorker:async()=>({revision:1}),
   approveReadOnlyCanary:async()=>({canaryAllowed:true})
  }});
  process.stderr.write=chunk=>{journal.push(String(chunk));return true;};
  await server.start();
  const msg=JSON.stringify({schema:1,action:'inspect'})+'\n';
  for(let i=0;i<2;i++){
   const denied=JSON.parse(await call(socketPath,msg));
   assert.deepEqual(denied,{ok:false,code:'OWNER_DENIED'});
  }
  assert.deepEqual(journal,['RC012_OWNER_ADMIN_INSPECT_DENIED V012_OWNER_GRANT_NATIVE_J01_REQUIRED\n']);
  const success=JSON.parse(await call(socketPath,msg));
  assert.equal(success.ok,true);
  assert.equal(success.nativeOwnerBound,true);
  assert.deepEqual(JSON.parse(await call(socketPath,msg)),{ok:false,code:'OWNER_DENIED'});
  assert.equal(journal.length,2);
  assert.equal(journal.join('').includes('PRIVATE_SECRET_OWNERSHIP_DETAILS'),false);
 }finally{
  process.stderr.write=originalWrite;
  await server?.close();
  fs.rmSync(dir,{recursive:true,force:true});
 }
});
test('bounded inspect Journal labels never leak unknown errors',()=>{
 assert.equal(boundedOwnerAdminInspectDenialLabel({code:'V012_OWNER_GRANT_NATIVE_J01_REQUIRED'}),
  'RC012_OWNER_ADMIN_INSPECT_DENIED V012_OWNER_GRANT_NATIVE_J01_REQUIRED');
 assert.equal(boundedOwnerAdminInspectDenialLabel({code:'RC012_CANARY_J01_BINDING_CHANGED'}),
  'RC012_OWNER_ADMIN_INSPECT_DENIED RC012_CANARY_J01_BINDING_CHANGED');
 assert.equal(boundedOwnerAdminInspectDenialLabel({code:'RC012_CANARY_J01_BINDING_CHANGED_SECRET_BYTES'}),
  'RC012_OWNER_ADMIN_INSPECT_DENIED UNCLASSIFIED');
 assert.equal(boundedOwnerAdminInspectDenialLabel(Error('SENSITIVE_PATH')),
  'RC012_OWNER_ADMIN_INSPECT_DENIED UNCLASSIFIED');
 assert.equal(boundedOwnerAdminInspectDenialLabel({get code(){throw Error('SECRET')}}),
  'RC012_OWNER_ADMIN_INSPECT_DENIED UNCLASSIFIED');
});

test('native Worker denial remains opaque on local owner Unix socket',
 {skip:process.platform!=='linux'},async()=>{
 const uid=process.getuid();if(!fs.existsSync('/run/user/'+uid))return;
 const dir=fs.mkdtempSync('/run/user/'+uid+'/rc012-native-denial-');let server;
 const socketPath=path.join(dir,'admin.sock');
 try{
  server=createV012OwnerGrantAdminUnix({socketPath,administration:{
   inspect:async()=>({}),approveWorker:async()=>({revision:1}),
   approveReadOnlyCanary:async()=>({canaryAllowed:true}),
   registerSignedWorker:async()=>{const e=Error('PRIVATE');e.code='WORKER_IDENTITY_SIGNED_NATIVE_SCOPE_MISMATCH';throw e;}
  }});
  await server.start();
  const body=await call(socketPath,JSON.stringify({schema:1,action:'register_signed_worker'})+'\n');
  assert.deepEqual(JSON.parse(body),{ok:false,code:'OWNER_DENIED'});
  assert.equal(body.includes('PRIVATE'),false);
 }finally{await server?.close();fs.rmSync(dir,{recursive:true,force:true});}
});
