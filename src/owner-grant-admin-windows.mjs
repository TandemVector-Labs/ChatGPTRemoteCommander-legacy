// Owner-local Windows admin channel for the already-paired native Core.
// A random per-start channel and a secret stored ONLY below the owner-private
// native-DACL-checked directory are required to request one fixed action.
// The named pipe is not a security principal: Win32 default pipe DACLs can
// allow other principals to READ. Each request uses a fresh secret proof and
// native owner/consent checks remain enforced by the grant registry.
// No TCP, HTTP, MCP grant, silent approval, alternate owner, or admin elevation.
import fs from 'node:fs';
import net from 'node:net';
import {execFile} from 'node:child_process';
import path from 'node:path';
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {ensureWindowsMonitorDirectories}
  from './browser-companion-windows-private.mjs';
import {readPinnedFileSync} from './pinned-file-read-sync.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX64=/^[a-f0-9]{64}$/;
const HEX32=/^[a-f0-9]{32}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
// This is a finite, source-owned set of literal machine codes, not a prefix
// pattern: otherwise an arbitrary V2_/RC012_ string could reach stderr.
const SAFE_OWNER_ADMIN_FAILURE_CODES=new Set([
  'NATIVE_OWNER_LOGIND_RESPONSE_INCOMPLETE',
  'NATIVE_OWNER_LOGIND_RESPONSE_INVALID',
  'NATIVE_OWNER_LOGIND_UNAVAILABLE',
  'RC012_ADMIN_DESCRIPTOR_ATOMIC_MOVED',
  'RC012_WINDOWS_ADMIN_ACTION_DENIED',
  'RC012_WINDOWS_ADMIN_ALREADY_STARTED',
  'RC012_WINDOWS_ADMIN_BOOTSTRAP_INVALID',
  'RC012_WINDOWS_ADMIN_CHANNEL_FILE_UNTRUSTED',
  'RC012_WINDOWS_ADMIN_CHANNEL_OWNERSHIP_UNCERTAIN',
  'RC012_WINDOWS_ADMIN_CLIENT_ARGUMENTS_INVALID',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_ABSENT',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_CHANGED',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNAVAILABLE',
  'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNTRUSTED',
  'RC012_WINDOWS_ADMIN_CLIENT_MULTIPLE_LIVE_CHANNELS',
  'RC012_WINDOWS_ADMIN_CLIENT_TOO_MANY_CHANNELS',
  'RC012_WINDOWS_ADMIN_CLOSED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_CHANGED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_OWNER_UNPROVEN',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_SCOPE_INVALID',
  'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_UNSAFE',
  'RC012_WINDOWS_ADMIN_OWNER_CHANGED',
  'RC012_WINDOWS_ADMIN_REQUEST_INVALID',
  'RC012_WINDOWS_ADMIN_REQUEST_UNAUTHENTICATED',
  'RC012_WINDOWS_ADMIN_SIGNED_REGISTRATION_REQUIRED',
  'V012_OWNER_GRANT_BATCH_UNTRUSTED',
  'V012_OWNER_GRANT_BOOTSTRAP_REQUIRED',
  'V012_OWNER_GRANT_CLOCK_INVALID',
  'V012_OWNER_GRANT_EXACT_CANARY_REQUIRED',
  'V012_OWNER_GRANT_NATIVE_J01_REQUIRED',
  'V012_OWNER_GRANT_NATIVE_ROUTE_CHANGED',
  'V012_OWNER_GRANT_OWNER_CHANGED',
  'V012_OWNER_GRANT_PARENT_APPROVAL_REQUIRED',
  'V012_OWNER_GRANT_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_GRANT_RECORD_INVALID',
  'V012_OWNER_GRANT_REVOKE_NO_CURRENT_WORKER',
  'V012_OWNER_GRANT_REVOKE_POST_CONSENT_UNVERIFIED',
  'V012_OWNER_GRANT_SIGNED_REGISTRATION_AUTHORITY_REQUIRED',
  'V012_OWNER_GRANT_SIGNED_REGISTRATION_INVALID',
  'V012_OWNER_GRANT_WORKER_REGISTER_APPROVAL_REQUIRED',
  'V012_OWNER_OPERATION_POLICY_EMPTY',
  'V012_OWNER_OPERATION_POLICY_NOT_CONFIGURED',
  'V012_OWNER_OPERATION_POLICY_OWNER_CHANGED',
  'V012_OWNER_OPERATION_POLICY_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_OPERATION_POLICY_REVOKE_UNVERIFIED',
  'V012_OWNER_PERSISTENT_PAIR_EMPTY_POLICY',
  'V012_OWNER_PERSISTENT_PAIR_NOT_CONFIGURED',
  'V012_OWNER_PERSISTENT_PAIR_POST_APPROVAL_UNVERIFIED',
  'V012_OWNER_PERSISTENT_PAIR_RESTORE_NOT_CONFIGURED',
  'V012_OWNER_POLICY_SCOPE_PROVIDER_INVALID',
  'V012_OWNER_SIGNED_RENEWAL_BOOTSTRAP_REQUIRED',
  'V012_OWNER_SIGNED_RENEWAL_NOT_CONFIGURED',
  'V2_SESSION_BINDING_CHANGED',
  'V2_SESSION_BINDING_CHANGED_DURING_CONSENT',
  'V2_SESSION_BINDING_EXISTS',
  'V2_SESSION_BINDING_EXPIRED',
  'V2_SESSION_BINDING_REVOKED',
  'V2_SESSION_CAPACITY_REACHED',
  'V2_SESSION_CLOCK_INVALID',
  'V2_SESSION_HANDLE_REQUIRED',
  'V2_SESSION_NATIVE_SEAT_REQUIRED',
  'V2_SESSION_NOT_BOUND',
  'V2_SESSION_OWNER_BOOTSTRAP_REQUIRED',
  'V2_SESSION_OWNER_CHANGED',
  'V2_SESSION_OWNER_CONSENT_REQUIRED',
  'V2_SESSION_OWNER_IDENTITY_REQUIRED',
  'V2_SESSION_PERSISTENT_GRANT_ABSENT',
  'V2_SESSION_PERSISTENT_GRANT_CHANGED',
  'V2_SESSION_PERSISTENT_GRANT_INVALID',
  'V2_SESSION_PERSISTENT_GRANT_REVOKED',
  'V2_SESSION_PERSISTENT_RESOLVER_REQUIRED',
  'V2_SESSION_PERSISTENT_REVOKE_GRANT_REGISTRY_REQUIRED',
  'V2_SESSION_PLATFORM_ATTESTATION_REQUIRED',
  'V2_SESSION_REVOKE_AUTH_REQUIRED',
  'V2_SESSION_TOKEN_BINDING_EXISTS',
  'V2_SESSION_TRUST_LOST',
  'V2_SESSION_TRUST_OBSERVATION_UNAVAILABLE',
]);
// Diagnostic classifier for the SAME native owner Core: only fixed machine
// codes and an enumerated stage may enter stderr. No request/secret/identity.
export function safeWindowsOwnerAdminFailureCode(error){
  try{
    const code=error?.code??error?.message;
    return typeof code==='string'
      &&SAFE_OWNER_ADMIN_FAILURE_CODES.has(code)
      ?code:'UNCLASSIFIED';
  }catch{return 'UNCLASSIFIED';}
}
const OWNER_FAILURE_STAGES=new Set(['OWNER_PRECHECK','ADMIN_INSPECT',
  'ADMIN_APPROVAL','ADMIN_REVOKE','WORKER_REGISTRATION','OWNER_POSTCHECK',
  'RESPONSE_BUILD']);

// The descriptor is created exclusively by this process and remains empty
// while Windows pins its owner SID. An elevated token can otherwise assign
// BUILTIN\Administrators as default owner, failing strict native verification.
// No existing file is rewritten, and no ACL is relaxed.
const FIX_NEW_OWNER_SCRIPT=[
  "$ErrorActionPreference='Stop'",
  "$p=$env:RC012_CREATED_OWNER_DESCRIPTOR",
  "$item=Get-Item -LiteralPath $p -Force -ErrorAction Stop",
  "if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne 0){throw 'NEW_DESCRIPTOR_NOT_EMPTY_OR_UNSAFE'}",
  "$user=[Security.Principal.WindowsIdentity]::GetCurrent().User",
  "$info=[IO.FileInfo]::new($p)",
  "$acl=$info.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')",
  "$owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
  "if($owner -notin @($user.Value,'S-1-5-18','S-1-5-32-544')){throw 'NEW_DESCRIPTOR_WRONG_OWNER'}",
  "$acl.SetOwner($user)",
  "$info.SetAccessControl($acl)",
  "$check=([IO.FileInfo]::new($p)).GetAccessControl([Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value",
  "if($check -ne $user.Value){throw 'NEW_DESCRIPTOR_OWNER_NOT_PINNED'}",
  "[Console]::Out.Write('NEW_DESCRIPTOR_OWNER_PINNED')"
].join('\n');
async function pinNewDescriptorOwner(file,fd){
  const before=fs.fstatSync(fd,{bigint:true});
  if(!before.isFile()||before.nlink!==1n||before.size!==0n)
    fail('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_UNSAFE');
  await new Promise((resolve,reject)=>execFile(
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    ['-NoLogo','-NoProfile','-NonInteractive','-Command',FIX_NEW_OWNER_SCRIPT],
    {windowsHide:true,timeout:15000,maxBuffer:2048,
      env:{...process.env,RC012_CREATED_OWNER_DESCRIPTOR:file}},
    (error,stdout,stderr)=>{
      if(error||stderr.trim()||stdout!=='NEW_DESCRIPTOR_OWNER_PINNED')
        reject(Object.assign(Error('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_OWNER_UNPROVEN'),
          {code:'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_OWNER_UNPROVEN'}));
      else resolve();
    }
  ));
  const after=fs.lstatSync(file,{bigint:true});
  if(!after.isFile()||after.isSymbolicLink()||after.nlink!==1n||after.size!==0n
    ||after.dev!==before.dev||after.ino!==before.ino)
    fail('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_CHANGED');
}

const ACTIONS=new Set(['inspect','approve_persistent_owner_pair',
  'revoke_operation_policy']);
export const WINDOWS_OWNER_ADMIN_DESCRIPTOR='owner-admin-channel.json';
export const WINDOWS_OWNER_ADMIN_DESCRIPTOR_PREFIX='owner-admin-channel-';
const GENERATED_DESCRIPTOR=/^owner-admin-channel-[a-f0-9]{32}\.json$/;
const STAGED_DESCRIPTOR=/^\.owner-admin-channel-stage-[a-f0-9]{32}\.tmp$/;

// Windows File.Move (via the fixed native Windows PowerShell executable) is
// one OS-level rename which refuses a preexisting destination. This replaces
// the two-syscall hard-link/unlink publisher: a process kill cannot strand an
// observable final descriptor with nlink=2 in the interval between calls.
// Source and destination are random names in the already owner-pinned directory.
// The PowerShell source is static: no caller path is embedded in command text.
const PUBLISH_NO_REPLACE_SCRIPT=[
  "$ErrorActionPreference='Stop'",
  "$source=$env:RC012_ADMIN_STAGED_PATH",
  "$destination=$env:RC012_ADMIN_FINAL_PATH",
  "[IO.File]::Move($source,$destination)",
  "[Console]::Out.Write('RC012_ADMIN_DESCRIPTOR_ATOMIC_MOVED')"
].join('\n');

export async function publishWindowsOwnerAdminDescriptorNoReplace(provisional,descriptor){
  if(process.platform!=='win32'||typeof provisional!=='string'
    ||typeof descriptor!=='string'
    ||!path.win32.isAbsolute(provisional)||!path.win32.isAbsolute(descriptor)
    ||path.win32.dirname(provisional)!==path.win32.dirname(descriptor)
    ||!STAGED_DESCRIPTOR.test(path.win32.basename(provisional))
    ||!GENERATED_DESCRIPTOR.test(path.win32.basename(descriptor)))
    fail('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_SCOPE_INVALID');
  const before=fs.lstatSync(provisional,{bigint:true});
  if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n)
    fail('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_UNSAFE');
  await new Promise((resolve,reject)=>execFile(
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    ['-NoLogo','-NoProfile','-NonInteractive','-Command',PUBLISH_NO_REPLACE_SCRIPT],
    {windowsHide:true,timeout:15000,maxBuffer:2048,
      env:{...process.env,RC012_ADMIN_STAGED_PATH:provisional,
        RC012_ADMIN_FINAL_PATH:descriptor}},
    (error,stdout,stderr)=>{
      if(error||stderr.trim()||stdout!=='RC012_ADMIN_DESCRIPTOR_ATOMIC_MOVED')
        reject(Object.assign(Error('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED'),
          {code:'RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_PUBLISH_FAILED'}));
      else resolve();
    }
  ));
  const after=fs.lstatSync(descriptor,{bigint:true});
  if(!after.isFile()||after.isSymbolicLink()||after.nlink!==1n
    ||after.dev!==before.dev||after.ino!==before.ino
    ||fs.existsSync(provisional))
    fail('RC012_WINDOWS_ADMIN_NEW_DESCRIPTOR_CHANGED');
}


function privateFile(file){
  const stat=fs.lstatSync(file,{bigint:true});
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1n
    ||stat.size<50n||stat.size>4096n)
    fail('RC012_WINDOWS_ADMIN_CHANNEL_FILE_UNTRUSTED');
}
// Read-only native owner discovery shared by the Windows CLI and regression
// tests. No caller-chosen grant, Worker ID or tool target reaches this path.
// Legacy fixed-file descriptors remain readable during in-place upgrades.
export function classifyWindowsOwnerChannelProbeError(error){
  if(error?.code==='ENOENT'||error?.code==='ECONNREFUSED')return 'ABSENT';
  return 'UNCERTAIN';
}
function probeLiveChannel(pipe,{timeoutMs=1200}={}){
  return new Promise(resolve=>{
    let done=false;
    const socket=net.createConnection(pipe);
    const finish=value=>{
      if(done)return;
      done=true;socket.destroy();resolve(value);
    };
    socket.once('connect',()=>finish('LIVE'));
    socket.once('error',error=>finish(classifyWindowsOwnerChannelProbeError(error)));
    socket.setTimeout(timeoutMs,()=>finish('UNCERTAIN'));
  });
}
export async function readLiveV012OwnerAdminChannel({directory,profileId}={}){
  if(process.platform!=='win32'||typeof directory!=='string'
    ||!path.win32.isAbsolute(directory)||!ID.test(profileId))
    fail('RC012_WINDOWS_ADMIN_CLIENT_ARGUMENTS_INVALID');
  await ensureWindowsMonitorDirectories([directory],{create:false});
  const candidates=fs.readdirSync(directory,{withFileTypes:true})
    .filter(entry=>entry.name===WINDOWS_OWNER_ADMIN_DESCRIPTOR
      ||GENERATED_DESCRIPTOR.test(entry.name));
  if(candidates.length<1)fail('RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_ABSENT');
  // Normal restarts need no stale-file deletion; leftover descriptors are inert.
  if(candidates.length>256)fail('RC012_WINDOWS_ADMIN_CLIENT_TOO_MANY_CHANNELS');
  const live=[];
  for(const entry of candidates){
    if(!entry.isFile()||entry.isSymbolicLink())
      fail('RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNTRUSTED');
    const file=path.join(directory,entry.name);
    const stat=fs.lstatSync(file,{bigint:true});
    if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1n)
      fail('RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNTRUSTED');
    // A crashed process may have left an empty or incomplete descriptor.
    // It is never executed, repaired or deleted. Only a *complete* verified
    // descriptor is eligible to authenticate a live named pipe.
    if(stat.size<100n||stat.size>4096n)continue;
    let channel;
    try{channel=JSON.parse(readPinnedFileSync(file,4096,stat,
      'RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_CHANGED').toString('utf8'));}
    catch{continue;}
    if(!channel||Object.keys(channel).join(',')!=='schema,profileId,pipe,secret'
      ||channel.schema!==1||channel.profileId!==profileId
      ||typeof channel.pipe!=='string'
      ||!/^\\\\\.\\pipe\\rc012-owner-[a-f0-9]{32}$/.test(channel.pipe)
      ||typeof channel.secret!=='string'||!HEX64.test(channel.secret))
      continue;
    const liveState=await probeLiveChannel(channel.pipe);
    if(liveState==='UNCERTAIN')
      fail('RC012_WINDOWS_ADMIN_CHANNEL_OWNERSHIP_UNCERTAIN');
    if(liveState==='LIVE'){
      // Verify native SID/DACL only for reachable current generations.
      // Aborted startups may leave an empty Administrators-owned file and
      // must not prevent the next legitimate owner session from starting.
      await ensureWindowsMonitorDirectories([directory],{
        create:false,ownerFiles:[file]
      });
      live.push(channel);
    }
    if(live.length>1)fail('RC012_WINDOWS_ADMIN_CLIENT_MULTIPLE_LIVE_CHANNELS');
  }
  if(live.length!==1)fail('RC012_WINDOWS_ADMIN_CLIENT_CHANNEL_UNAVAILABLE');
  return Object.freeze(live[0]);
}

function parseRequest(raw,secret){
  if(typeof raw!=='string'||Buffer.byteLength(raw)<80
    ||Buffer.byteLength(raw)>384)
    fail('RC012_WINDOWS_ADMIN_REQUEST_INVALID');
  let value;
  try{value=JSON.parse(raw);}
  catch{fail('RC012_WINDOWS_ADMIN_REQUEST_INVALID');}
  if(!value||typeof value!=='object'||Array.isArray(value)
    ||Object.keys(value).join(',')!=='schema,action,nonce,secret'
    ||value.schema!==1||!ACTIONS.has(value.action)
    ||typeof value.nonce!=='string'||!HEX32.test(value.nonce)
    ||typeof value.secret!=='string'||!HEX64.test(value.secret)
    ||JSON.stringify(value)!==raw)
    fail('RC012_WINDOWS_ADMIN_REQUEST_INVALID');
  // Constant-time comparison of the exact 256-bit per-start owner proof.
  const offered=Buffer.from(value.secret,'hex');
  if(offered.length!==32||!timingSafeEqual(offered,secret))
    fail('RC012_WINDOWS_ADMIN_REQUEST_UNAUTHENTICATED');
  return Object.freeze({action:value.action,nonce:value.nonce});
}
/**
 * Installed Core-only construction. No caller-supplied tool, policy or Worker
 * identity can reach this interface. The actual administration controller
 * requests current Windows native owner approval before changing the registry.
 */
export function createV012OwnerGrantAdminWindows({
  directory,profileId,expectedOwnerSidHash,resolveOwnerSidHash,
  administration
}={}){
  if(process.platform!=='win32'||typeof directory!=='string'
    ||!path.win32.isAbsolute(directory)
    ||!ID.test(profileId)||profileId==='.'||profileId==='..'
    ||!HEX64.test(expectedOwnerSidHash)
    ||typeof resolveOwnerSidHash!=='function'
    ||typeof administration?.inspect!=='function'
    ||typeof administration?.approvePersistentOwnerPair!=='function'
    ||typeof administration?.revokeOperationPolicy!=='function')
    fail('RC012_WINDOWS_ADMIN_BOOTSTRAP_INVALID');
  // A generation-scoped private descriptor survives crashes without
  // preventing the next legitimate Core from starting. No previous
  // generation is overwritten or unlinked, even if it is still active.
  const descriptor=path.join(directory,WINDOWS_OWNER_ADMIN_DESCRIPTOR_PREFIX+
    randomBytes(16).toString('hex')+'.json');
  const provisional=path.join(directory,'.owner-admin-channel-stage-'+
    randomBytes(16).toString('hex')+'.tmp');
  let server=null,secret=null,started=false,closed=false;
  let active=null,policyEpoch=0;
  // Mutating nonces must never be evicted to make room for read-only traffic.
  const peers=new Set(),recentMutations=new Map(),recentInspects=new Map();
  let diagnosticBudget=12;
  function reportOwnerAdminFailure(stage,error){
    if(process.env.RC012_OWNER_BOOTSTRAP_SCOPE!=='OWNER_PINNED_OPERATIONS_V1'
      ||diagnosticBudget<=0)return;
    diagnosticBudget--;
    const location=OWNER_FAILURE_STAGES.has(stage)?stage:'UNKNOWN_STAGE';
    const reason=safeWindowsOwnerAdminFailureCode(error);
    try{process.stderr.write('RC012_WINDOWS_ADMIN_FAILURE '+
      location+' '+reason+'\n');}catch{}
  }
  async function checkOwner(){
    if(await resolveOwnerSidHash()!==expectedOwnerSidHash)
      fail('RC012_WINDOWS_ADMIN_OWNER_CHANGED');
  }
  async function processRequest(raw,socket){
    let request;
    try{request=parseRequest(raw,secret);}
    catch{socket.end('{"ok":false,"code":"OWNER_DENIED"}\n');return;}
    if(closed||!started){
      socket.end('{"ok":false,"code":"OWNER_DENIED"}\n');
      return;
    }
    // Even a replayed nonce must remain bound to the current native owner.
    try{await checkOwner();}
    catch{socket.end('{"ok":false,"code":"OWNER_DENIED"}\n');return;}
    const cacheKey=request.action+':'+request.nonce;
    const mutating=request.action!=='inspect';
    const cache=mutating?recentMutations:recentInspects;
    const cached=cache.get(cacheKey);
    if(cached){
      if(cached.policyEpoch!==policyEpoch){
        // A replay from a superseded grant epoch is not live consent.
        // Old read-only inspections may be recomputed instead.
        if(request.action!=='inspect'){
          socket.end('{"ok":false,"code":"STALE_RECEIPT"}\n');
          return;
        }
        cache.delete(cacheKey);
      }else{
        // A positive signed registration receipt is time-bounded, not a live grant.
        if(cached.registrationExpiresAtMs!==undefined){
          const now=Date.now();
          if(cached.stale||now<cached.issuedAtMs||now>=cached.registrationExpiresAtMs
            ||performance.now()-cached.issuedMonotonicMs>=cached.registrationExpiresAtMs-cached.issuedAtMs){
            // Preserve the nonce forever within this ledger; a clock correction
            // must not resurrect stale success or repeat an owner mutation.
            cache.set(cacheKey,Object.freeze({...cached,stale:true}));
            socket.end('{"ok":false,"code":"STALE_RECEIPT"}\n');
            return;
          }
        }
        socket.end(cached.response+'\n');
        return;
      }
    }
    if(active){
      socket.end('{"ok":false,"code":"BUSY"}\n');
      return;
    }
    // A fixed-size replay ledger cannot silently discard mutating nonces.
    // Reserve the final entry for one emergency revoke: ordinary approvals
    // must not exhaust the only remaining owner-local revocation route.
    // A full ledger still fails closed until a new owner-local session.
    if(mutating&&(recentMutations.size>=32
      ||(request.action==='approve_persistent_owner_pair'
        &&recentMutations.size>=31))){
      socket.end('{"ok":false,"code":"REPLAY_LEDGER_FULL"}\n');
      return;
    }
    active=(async()=>{
      let policyApproved=false;
      let stage='OWNER_PRECHECK';
      try{
        await checkOwner();
        // Mutations may commit before they throw or lose their reply.
        // Invalidate prior cached receipts *before* entering the backend;
        // fail-closed invalidation is safer than stale approved=true.
        if(request.action!=='inspect')policyEpoch++;
        const approving=request.action==='approve_persistent_owner_pair';
        // Do not commit a new policy when the trusted Core did not supply its
        // existing signed-registration authority. Inspection/revocation remain available.
        if(approving&&typeof administration.registerSignedWorker!=='function')
          fail('RC012_WINDOWS_ADMIN_SIGNED_REGISTRATION_REQUIRED');
        stage=request.action==='inspect'?'ADMIN_INSPECT':
          request.action==='approve_persistent_owner_pair'
            ?'ADMIN_APPROVAL':'ADMIN_REVOKE';
        const result=request.action==='inspect'
          ?await administration.inspect()
          :request.action==='approve_persistent_owner_pair'
            ?await administration.approvePersistentOwnerPair()
            :await administration.revokeOperationPolicy();
        let registration=null;
        if(approving&&result?.approved===true){
          policyApproved=true;
          await checkOwner();
          if(closed)fail('RC012_WINDOWS_ADMIN_CLOSED');
          // This is the existing fixed, owner-approved controller operation.
          // It verifies the current binding, grant and signed enrollment itself;
          // no registration parameters or extra scopes come from the pipe.
          stage='WORKER_REGISTRATION';
          registration=await administration.registerSignedWorker();
        }
        stage='OWNER_POSTCHECK';
        await checkOwner();
        if(closed)fail('RC012_WINDOWS_ADMIN_CLOSED');
        stage='RESPONSE_BUILD';
        const issuedAtMs=Date.now(),issuedMonotonicMs=performance.now();
        const response=request.action==='inspect'
          ?JSON.stringify({ok:true,
              nativeOwnerBound:result?.nativeOwnerBound===true,
              workerActive:result?.workerActive===true,
              readOnlyCanaryAllowed:result?.readOnlyCanaryAllowed===true})
          :request.action==='approve_persistent_owner_pair'
            &&result?.approved===true
            &&registration?.registered===true
            &&Number.isSafeInteger(registration.expiresAtMs)
            &&registration.expiresAtMs>issuedAtMs
            ?'{"ok":true,"approved":true,"signedWorkerRegistered":true}'
            :request.action==='revoke_operation_policy'
              &&result?.revoked===true
              ?'{"ok":true,"revoked":true}'
              :null;
        if(!response)fail('RC012_WINDOWS_ADMIN_ACTION_DENIED');
        cache.set(cacheKey,Object.freeze({response,policyEpoch,
          ...(approving?{registrationExpiresAtMs:registration.expiresAtMs,issuedAtMs,issuedMonotonicMs}:{})}));
        if(!mutating)while(cache.size>8)cache.delete(cache.keys().next().value);
        socket.end(response+'\n');
      }catch(error){
        reportOwnerAdminFailure(stage,error);
        // A committed policy is not a successful Worker registration. Keep
        // the nonce receipt and the existing explicit revocation path.
        const response=policyApproved
          ?'{"ok":false,"code":"POLICY_APPROVED_WORKER_UNCONFIRMED"}'
          :'{"ok":false,"code":"OWNER_DENIED"}';
        cache.set(cacheKey,Object.freeze({response,policyEpoch}));
        if(!mutating)while(cache.size>8)cache.delete(cache.keys().next().value);
        socket.end(response+'\n');
      }
    })();
    try{await active;}finally{active=null;}
  }
  function handle(socket){
    peers.add(socket);
    socket.once('close',()=>peers.delete(socket));
    socket.once('error',()=>{});
    if(closed||!started){socket.destroy();return;}
    socket.setTimeout(180000,()=>socket.destroy());
    let data='';
    socket.on('data',chunk=>{
      if(data===null)return;
      data+=chunk.toString('utf8');
      if(Buffer.byteLength(data)>384){
        data=null;socket.end('{"ok":false,"code":"INVALID"}\n');return;
      }
      const i=data.indexOf('\n');
      if(i<0)return;
      if(i!==data.length-1){
        data=null;socket.end('{"ok":false,"code":"INVALID"}\n');return;
      }
      const request=data.slice(0,-1);
      data=null;
      void processRequest(request,socket);
    });
  }
  return Object.freeze({
    async start(){
      if(started||closed)
        fail('RC012_WINDOWS_ADMIN_ALREADY_STARTED');
      await ensureWindowsMonitorDirectories([directory],{create:false});
      await checkOwner();
      // A fresh generation uses O_EXCL. Stale generations never block
      // restarts; the owner-local CLI probes live pipes and denies
      // ambiguous simultaneous generations before any administration.
      const pipe='\\\\.\\pipe\\rc012-owner-'+randomBytes(16).toString('hex');
      secret=randomBytes(32);
      server=net.createServer({allowHalfOpen:false},handle);
      server.on('error',()=>{
        // A native pipe error disables new administration rather than
        // killing an otherwise healthy protected Core process.
        started=false;
        for(const peer of peers)peer.destroy();
      });
      server.maxConnections=3;
      try{
        await new Promise((resolve,reject)=>{
          server.once('error',reject);
          server.listen(pipe,()=>{
            server.removeListener('error',reject);resolve();
          });
        });
        // The parent directory is owner-private; never publish the per-start
        // secret into logs or an environment variable or an MCP response.
        const descriptorFd=fs.openSync(provisional,
          fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL
          |(fs.constants.O_NOFOLLOW??0),0o600);
        try{
          await pinNewDescriptorOwner(provisional,descriptorFd);
          fs.writeFileSync(descriptorFd,JSON.stringify({
            schema:1,profileId,pipe,secret:secret.toString('hex')
          }),{encoding:'utf8'});
          fs.fsyncSync(descriptorFd);
        }finally{fs.closeSync(descriptorFd);}
        // Never expose an incomplete/Administrators-owned generation to clients.
        // Existing generation names stay immutable even under competing writers.
        privateFile(provisional);
        await ensureWindowsMonitorDirectories([directory],{
          create:false,ownerFiles:[provisional]
        });
        await publishWindowsOwnerAdminDescriptorNoReplace(provisional,descriptor);
        privateFile(descriptor);
        await ensureWindowsMonitorDirectories([directory],{
          create:false,ownerFiles:[descriptor]
        });
        await checkOwner();
        started=true;
        return Object.freeze({listening:true,ownerLocal:true,
          nativeConsentRequired:true});
      }catch(error){
        closed=true;
        try{server.close();}catch{}
        secret?.fill(0);
        // Never unlink a pre-existing, potentially concurrently replaced
        // descriptor on a partial failure; this is a deny, not cleanup proof.
        throw error;
      }
    },
    async close(){
      if(closed)return;
      closed=true;
      const closing=server?.listening
        ?new Promise(resolve=>server.close(resolve))
        :Promise.resolve();
      for(const peer of peers)peer.destroy();
      await closing;
      await active?.catch(()=>{});
      try{
        privateFile(descriptor);
        const current=JSON.parse(fs.readFileSync(descriptor,'utf8'));
        const ours=current?.schema===1
          &&current.secret===secret?.toString('hex');
        if(ours)fs.unlinkSync(descriptor);
      }catch{}
      secret?.fill(0);
    }
  });
}
