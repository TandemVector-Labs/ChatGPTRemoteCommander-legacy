// Read-only native Windows Tunnel observation for the ONE owner-enrolled private pair.
// A transport observation cannot approve J01, issue a Worker grant or open Core ingress.
// Intended for owner-local production bootstrap; never construct from MCP arguments.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {verifyLinuxTunnelHealthPayload} from './native-tunnel-client-observer-linux.mjs';

const HASH=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const digest=value=>createHash('sha256').update(value).digest('hex');
const HERE=path.dirname(fileURLToPath(import.meta.url));
const HELPER=path.join(HERE,'..','tools','inspect-owner-tunnel-process-windows.ps1');
const PWSH='C:\\Program Files\\PowerShell\\7\\pwsh.exe';

function trustedExecutable(file){
  const s=fs.lstatSync(file);
  if(!s.isFile()||s.isSymbolicLink())
    fail('RC012_WINDOWS_NATIVE_OBSERVER_HELPER_UNTRUSTED');
}
export function inspectWindowsOwnerTunnelNativeProcess(profileId,healthPort){
  if(process.platform!=='win32'||typeof profileId!=='string'||!ID.test(profileId)
    ||!Number.isInteger(healthPort)||healthPort<1024||healthPort>65535)
    fail('RC012_WINDOWS_NATIVE_OBSERVER_CONFIGURATION_REQUIRED');
  trustedExecutable(PWSH);trustedExecutable(HELPER);
  try{
    const out=execFileSync(PWSH,[
      '-NoLogo','-NoProfile','-NonInteractive','-File',HELPER,
      '-Profile',profileId,'-HealthPort',String(healthPort)
    ],{encoding:'utf8',timeout:15000,windowsHide:true,maxBuffer:4096});
    return JSON.parse(out);
  }catch{fail('RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_UNAVAILABLE');}
}
async function readJsonBounded(url,fetchImpl){
  const response=await fetchImpl(url,{headers:{Connection:'close'},signal:AbortSignal.timeout(3000)});
  if(response.status!==200)fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_NOT_READY');
  const bytes=Number(response.headers.get('content-length'));
  if(Number.isFinite(bytes)&&bytes>65536)fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_TOO_LARGE');
  const reader=response.body?.getReader();
  if(!reader)fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_INVALID');
  let length=0;const chunks=[];
  try{
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      length+=value.byteLength;
      if(length>65536)fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_TOO_LARGE');
      chunks.push(Buffer.from(value));
    }
  }finally{await reader.cancel().catch(()=>{});}
  try{return JSON.parse(Buffer.concat(chunks,length).toString('utf8'));}
  catch{fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_INVALID');}
}

export function createWindowsNativeOwnerTunnelObserver({
  pin,resolveOwnerSidHash,inspectProcess=inspectWindowsOwnerTunnelNativeProcess,
  fetchImpl=fetch,now=Date.now,hostname=os.hostname
}={}){
  if(process.platform!=='win32'||!pin||typeof pin!=='object'
    ||Array.isArray(pin)||pin.schema!==1||pin.kind!=='windows-owner-private-one-tunnel'
    ||![pin.hostId,pin.profileId].every(v=>typeof v==='string'&&ID.test(v))
    ||![pin.ownerSidHash,pin.expectedExecutableSha256,pin.expectedClientLeafDerSha256]
      .every(v=>typeof v==='string'&&HASH.test(v))
    ||typeof pin.expectedExecutablePath!=='string'
    ||!path.win32.isAbsolute(pin.expectedExecutablePath)
    ||!Number.isSafeInteger(pin.healthPort)||pin.healthPort<1024||pin.healthPort>65535
    ||typeof resolveOwnerSidHash!=='function'
    ||typeof inspectProcess!=='function'||typeof fetchImpl!=='function'
    ||typeof now!=='function'||typeof hostname!=='function')
    fail('RC012_WINDOWS_NATIVE_OBSERVER_CONFIGURATION_REQUIRED');
  const host=hostname();
  if(typeof host!=='string'||host.toLowerCase()!==pin.hostId.toLowerCase())
    fail('RC012_WINDOWS_NATIVE_OBSERVER_HOST_MISMATCH');
  const scope=Object.freeze({
    hostId:pin.hostId,profileId:pin.profileId,ownerSidHash:pin.ownerSidHash,
    expectedExecutablePath:path.win32.normalize(pin.expectedExecutablePath).toLowerCase(),
    expectedExecutableSha256:pin.expectedExecutableSha256,
    expectedClientLeafDerSha256:pin.expectedClientLeafDerSha256,
    healthPort:pin.healthPort
  });
  const consistent=record=>{
    if(!record||typeof record!=='object'||Array.isArray(record)
      ||record.schema!==1||record.source!=='windows-native-owner-cim-tcp'
      ||record.profileId!==scope.profileId||record.healthPort!==scope.healthPort
      ||record.processOwned!==true||record.socketOwned!==true||record.matchCount!==1
      ||!Array.isArray(record.listenerAddresses)||record.listenerAddresses.length!==1
      ||record.listenerAddresses[0]!=='127.0.0.1'
      ||!Number.isSafeInteger(record.pid)||record.pid<1
      ||!Number.isSafeInteger(record.startedAtMs)||record.startedAtMs<1
      ||typeof record.executablePath!=='string'
      ||path.win32.normalize(record.executablePath).toLowerCase()!==scope.expectedExecutablePath
      ||record.executableSha256!==scope.expectedExecutableSha256)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_MISMATCH');
  };
  async function snapshot(){
    const at=now();
    if(!Number.isSafeInteger(at)||at<1)fail('RC012_WINDOWS_NATIVE_OBSERVER_CLOCK_INVALID');
    if(await resolveOwnerSidHash()!==scope.ownerSidHash)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_OWNER_CHANGED');
    const before=await inspectProcess(scope.profileId,scope.healthPort);
    consistent(before);
    const base='http://127.0.0.1:'+scope.healthPort;
    const [healthz,readyz,runtime,control]=await Promise.all([
      fetchImpl(base+'/healthz',{headers:{Connection:'close'},signal:AbortSignal.timeout(3000)}),
      fetchImpl(base+'/readyz',{headers:{Connection:'close'},signal:AbortSignal.timeout(3000)}),
      readJsonBounded(base+'/health?details=true',fetchImpl),
      readJsonBounded(base+'/health/control-plane',fetchImpl)
    ]);
    if(healthz.status!==200||readyz.status!==200)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_HEALTH_NOT_READY');
    await Promise.all([healthz.body?.cancel().catch(()=>{}),readyz.body?.cancel().catch(()=>{})]);
    const verified=verifyLinuxTunnelHealthPayload({
      runtimeHealth:runtime,controlHealth:control,startedAtMs:before.startedAtMs,nowMs:now()
    });
    const after=await inspectProcess(scope.profileId,scope.healthPort);
    consistent(after);
    if(before.pid!==after.pid||before.startedAtMs!==after.startedAtMs)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_CHANGED');
    if(await resolveOwnerSidHash()!==scope.ownerSidHash)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_OWNER_CHANGED');
    const stamp=now();
    if(!Number.isSafeInteger(stamp)||stamp<at||stamp-verified.lastPollAtMs>120000)
      fail('RC012_WINDOWS_NATIVE_OBSERVER_STALE');
    // Persist the enrolled owner+certificate+binary pair identity, not a
    // particular process instance. PID, start time, socket and fresh health
    // remain independently verified above on EVERY observation. Otherwise
    // ordinary restart/reboot would invalidate an owner-approved durable
    // Worker grant even though its authenticated client pair is unchanged.
    const tunnelIdHash=digest(JSON.stringify([
      'rc012.windows.native.owner-pair.v2',scope.hostId,scope.profileId,
      scope.ownerSidHash,scope.expectedClientLeafDerSha256,
      scope.expectedExecutableSha256
    ]));
    return Object.freeze({
      source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
      profileId:scope.profileId,ownerSidHash:scope.ownerSidHash,
      tunnelIdHash,authenticated:true,controlPlanePollOk:true,
      healthzStatus:200,readyzStatus:200,lastPollAtMs:verified.lastPollAtMs,
      expiresAtMs:Math.min(stamp+15000,verified.lastPollAtMs+120000)
    });
  }
  let first;
  return Object.freeze({
    async enrollSnapshot(){
      if(first)fail('RC012_WINDOWS_NATIVE_OBSERVER_ALREADY_INITIALIZED');
      first=await snapshot();
      return first;
    },
    async resolveTransportIdentity(){
      if(!first)fail('RC012_WINDOWS_NATIVE_OBSERVER_NOT_INITIALIZED');
      const current=await snapshot();
      if(current.tunnelIdHash!==first.tunnelIdHash)
        fail('RC012_WINDOWS_NATIVE_OBSERVER_TUNNEL_INSTANCE_CHANGED');
      return current;
    }
  });
}
