import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {createV012OwnerGrantAdminUnix}
  from '../src/v012-owner-grant-admin-unix.mjs';
import {runCli} from '../tools/v012-owner-grant-admin-cli-linux.mjs';
function child(profile,mode='--inspect'){
  return new Promise((resolve,reject)=>{
    const proc=spawn(process.execPath,[
      'tools/v012-owner-grant-admin-cli-linux.mjs',mode,'--profile',profile
    ],{cwd:path.resolve(import.meta.dirname,'..'),stdio:['ignore','pipe','pipe']});
    let stdout='',stderr='';
    proc.stdout.on('data',x=>stdout+=x);
    proc.stderr.on('data',x=>stderr+=x);
    proc.once('error',reject);
    proc.once('close',code=>resolve({code,stdout,stderr}));
  });
}
test('real child CLI uses one owner-local broker socket and fixed exact actions only',
  {skip:process.platform!=='linux'},async()=>{
  const uid=process.getuid();
  if(!Number.isSafeInteger(uid)||!fs.existsSync('/run/user/'+uid))return;
  const profile='qa-'+randomBytes(4).toString('hex');
  const dir='/run/user/'+uid+'/rc012-owner-admin-'+profile;
  const socketPath=path.join(dir,'admin.sock');
  fs.mkdirSync(dir,{mode:0o700});
  let controller,prompts=0;
  try{
    controller=createV012OwnerGrantAdminUnix({socketPath,administration:{
      // Genuine owner evidence checks are asynchronous. The CLI must keep
      // its request side open until the server sends the final response.
      inspect:async()=>{
        await new Promise(resolve=>setTimeout(resolve,60));
        return {nativeOwnerBound:true,workerActive:false,
          exactBaseEnabled:false,exactWorkerToolEnabled:false,
          readOnlyCanaryAllowed:false};
      },
      approveWorker:async()=>{await new Promise(resolve=>setTimeout(resolve,60));prompts++;return {revision:1};},
      approveReadOnlyCanary:async()=>{prompts++;return {canaryAllowed:true};},
      approveSignedRegistration:async()=>{prompts++;return {registrationAllowed:true};},
      registerSignedWorker:async()=>{prompts++;return {registered:true};},
      revokeCanaryWorker:async()=>{prompts++;return {revoked:true};},
      approveOperationPolicy:async()=>{prompts++;return {policyAllowed:true};},
      revokeOperationPolicy:async()=>{prompts++;return {revoked:true};}
    }});
    await controller.start();
    const inspected=await child(profile);
    assert.equal(inspected.code,0,inspected.stderr);
    assert.equal(JSON.parse(inspected.stdout).readOnlyCanaryAllowed,false);
    assert.equal(prompts,0);
    const approved=await child(profile,'--approve-worker');
    assert.equal(approved.code,0,approved.stderr);
    assert.equal(JSON.parse(approved.stdout).approved,true);
    assert.equal(prompts,1);
    const approvedRegistration=await child(profile,'--approve-registration');
    assert.equal(approvedRegistration.code,0,approvedRegistration.stderr);
    assert.equal(JSON.parse(approvedRegistration.stdout).approved,true);
    const enrolled=await child(profile,'--register-signed-worker');
    assert.equal(enrolled.code,0,enrolled.stderr);
    assert.equal(JSON.parse(enrolled.stdout).registered,true);
    assert.equal(prompts,3);
    const revoked=await child(profile,'--revoke-canary-worker');
    assert.equal(revoked.code,0,revoked.stderr);
    assert.equal(JSON.parse(revoked.stdout).revoked,true);
    assert.equal(prompts,4);
    const policy=await child(profile,'--approve-operation-policy');
    assert.equal(policy.code,0,policy.stderr);
    assert.equal(JSON.parse(policy.stdout).approved,true);
    const revokePolicy=await child(profile,'--revoke-operation-policy');
    assert.equal(revokePolicy.code,0,revokePolicy.stderr);
    assert.equal(JSON.parse(revokePolicy.stdout).revoked,true);
    assert.equal(prompts,6);
    await assert.rejects(runCli(['--grant-full-access','--profile',profile]),
      {code:'RC012_OWNER_ADMIN_CLI_ARGS_INVALID'});
    await assert.rejects(runCli(['--inspect','--profile','../other']),
      {code:'RC012_OWNER_ADMIN_CLI_ARGS_INVALID'});
    assert.equal(prompts,6);
  }finally{await controller?.close();fs.rmSync(dir,{recursive:true,force:true});}
});
