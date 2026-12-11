#!/usr/bin/env node
// Owner-desktop Windows native request for the ALREADY enrolled private pair.
// A single fixed enable-once action, sent only to the same user's private
// Core channel. This client never grants permissions, elevates, installs, or
// supplies tool/root/Worker identity. The real registry checks native consent.
import net from 'node:net';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {createWindowsNativeOwnerSessionProvider,
  resolveWindowsNativeOwnerRoamingDirectory}
  from '../src/native-owner-session-provider-windows.mjs';
import {readLiveV012OwnerAdminChannel}
  from '../src/owner-grant-admin-windows.mjs';

const fail=code=>{throw Object.assign(new Error(code),{code});};
const ACTIONS=Object.freeze({
  '--status':'inspect',
  '--enable-once':'approve_persistent_owner_pair',
  '--revoke-policy':'revoke_operation_policy'
});
function responseFromPipe(pipe,request){
  return new Promise((resolve,reject)=>{
    let output='',settled=false;
    const finish=(error,result)=>{
      if(settled)return;
      settled=true;
      socket.destroy();
      if(error)reject(error);else resolve(result);
    };
    const socket=net.createConnection(pipe);
    socket.setTimeout(180000,()=>finish(
      Error('RC012_WINDOWS_ADMIN_CLIENT_TIMEOUT')));
    socket.once('error',()=>finish(
      Error('RC012_WINDOWS_ADMIN_CLIENT_UNAVAILABLE')));
    socket.on('data',bytes=>{
      output+=bytes.toString('utf8');
      if(Buffer.byteLength(output)>512){
        finish(Error('RC012_WINDOWS_ADMIN_CLIENT_RESPONSE_BOUNDS'));
        return;
      }
      const n=output.indexOf('\n');
      if(n<0)return;
      if(n!==output.length-1){
        finish(Error('RC012_WINDOWS_ADMIN_CLIENT_RESPONSE_INVALID'));
        return;
      }
      let response;
      try{response=JSON.parse(output.slice(0,-1));}
      catch{
        finish(Error('RC012_WINDOWS_ADMIN_CLIENT_RESPONSE_INVALID'));
        return;
      }
      if(!response||typeof response!=='object'||Array.isArray(response)
        ||response.ok!==true){
        finish(Error(response?.ok===false&&response?.code==='POLICY_APPROVED_WORKER_UNCONFIRMED'
          ?'RC012_WINDOWS_ADMIN_CLI_POLICY_APPROVED_WORKER_UNCONFIRMED'
          :'RC012_WINDOWS_ADMIN_OWNER_DENIED'));
        return;
      }
      finish(null,response);
    });
    socket.once('connect',()=>{
      socket.write(JSON.stringify(request)+'\n');
    });
    socket.once('end',()=>{
      if(!settled)finish(
        Error('RC012_WINDOWS_ADMIN_CLIENT_RESPONSE_INCOMPLETE'));
    });
  });
}
async function main(){
  if(process.platform!=='win32'
    ||process.argv.length!==4||!Object.hasOwn(ACTIONS,process.argv[2]))
    fail('RC012_WINDOWS_ADMIN_CLI_EXPLICIT_ACTION_REQUIRED');
  // Map command-line input to an owned constant. Never construct filesystem
  // paths directly from a tainted argv string, even after regex validation.
  let profile,selected;
  switch(process.argv[3]){
    case 'chatgpt-remote-commander':
      profile='chatgpt-remote-commander';selected='default';break;
    case 'MMZ':profile='MMZ';selected='MMZ';break;
    case 'saeed-emad':profile='saeed-emad';selected='saeed-emad';break;
    default:fail('RC012_WINDOWS_ADMIN_CLI_PROFILE_INVALID');
  }
  const owner=createWindowsNativeOwnerSessionProvider({
    snapshotTimeoutMs:10000
  });
  const first=await owner.getOwnerSessionSnapshot();
  const roaming=await resolveWindowsNativeOwnerRoamingDirectory();
  const dir=path.join(roaming,'ChatGPTRemoteCommander',
    'private-pair',selected,'production-security');
  const channel=await readLiveV012OwnerAdminChannel({
    directory:dir,profileId:profile
  });
  const response=await responseFromPipe(channel.pipe,Object.freeze({
    schema:1,action:ACTIONS[process.argv[2]],
    nonce:randomBytes(16).toString('hex'),secret:channel.secret
  }));
  const second=await owner.getOwnerSessionSnapshot();
  if(first.osSessionId!==second.osSessionId
    ||first.ownerSidHash!==second.ownerSidHash)
    fail('RC012_WINDOWS_ADMIN_CLI_OWNER_CHANGED');
  const action=ACTIONS[process.argv[2]];
  if(action==='inspect'){
    console.log(JSON.stringify({
      result:'RC012_WINDOWS_ADMIN_STATUS_PASS',
      nativeOwnerBound:response.nativeOwnerBound===true,
      workerActive:response.workerActive===true,
      canaryAllowed:response.readOnlyCanaryAllowed===true
    }));
  }else if(action==='approve_persistent_owner_pair'){
    if(response.approved!==true)
      fail('RC012_WINDOWS_ADMIN_CLI_APPROVAL_NOT_CONFIRMED');
    if(response.signedWorkerRegistered!==true)
      fail('RC012_WINDOWS_ADMIN_CLI_WORKER_REGISTRATION_NOT_CONFIRMED');
    console.log('RC012_WINDOWS_ADMIN_ONE_TIME_OWNER_POLICY_APPROVED');
  }else{
    if(response.revoked!==true)
      fail('RC012_WINDOWS_ADMIN_CLI_REVOCATION_NOT_CONFIRMED');
    console.log('RC012_WINDOWS_ADMIN_POLICY_REVOKED');
  }
}
main().catch(error=>{
  const code=error?.code??error?.message;
  console.error(typeof code==='string'
    &&/^(?:RC012_|NATIVE_OWNER_)[A-Z0-9_]{1,90}$/.test(code)
    ?code:'RC012_WINDOWS_ADMIN_CLI_DENIED');
  process.exitCode=2;
});
