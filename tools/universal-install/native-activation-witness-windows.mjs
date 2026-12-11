// Existing-owner Windows native Tunnel Witness observation; READ ONLY.
// Never starts an ingress, changes a Tunnel, retrieves a private key, or
// issues a J01/Worker grant. A Tunnel health proof is not ChatGPT cutover.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash,X509Certificate} from 'node:crypto';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';
import {ensureWindowsMonitorDirectories}
  from '../../src/browser-companion-windows-private.mjs';
import {resolveWindowsNativeOwnerRoamingDirectory,
  createWindowsNativeOwnerSessionProvider}
  from '../../src/native-owner-session-provider-windows.mjs';
import {resolveWindowsEnrolledPairPaths}
  from '../../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';
import {createWindowsNativeOwnerTunnelObserver}
  from '../../src/windows-native-owner-tunnel-observer.mjs';

const HASH=/^[a-f0-9]{64}$/;
const KEYS=['enrolledAtMs','expectedClientLeafDerSha256','expectedExecutablePath',
  'expectedExecutableSha256','healthPort','hostId','kind','ownerSidHash',
  'profileId','schema'];
const fail=code=>{throw Object.assign(Error(code),{code});};
function fileBound(file,max){
  const before=fs.lstatSync(file,{bigint:true});
  if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||
      before.size<1n||before.size>BigInt(max))
    fail('RC012_WINDOWS_ACTIVATION_WITNESS_FILE_UNTRUSTED');
  return readPinnedFileSync(file,max,before,
    'RC012_WINDOWS_ACTIVATION_WITNESS_FILE_CHANGED');
}
function pinnedOwnerRecord(bytes,profile){
  let p;
  try{p=JSON.parse(bytes.toString('utf8'));}
  catch{fail('RC012_WINDOWS_ACTIVATION_WITNESS_PIN_UNTRUSTED');}
  if(!p||typeof p!=='object'||Array.isArray(p)||
     Object.keys(p).sort().join(',')!==KEYS.join(',')||
     p.schema!==1||p.kind!=='windows-owner-private-one-tunnel'||
     p.profileId!==profile||!HASH.test(p.ownerSidHash)||
     !HASH.test(p.expectedClientLeafDerSha256)||
     !HASH.test(p.expectedExecutableSha256)||
     typeof p.expectedExecutablePath!=='string'||
     !path.win32.isAbsolute(p.expectedExecutablePath)||
     !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(p.hostId??'')||
     !Number.isSafeInteger(p.healthPort)||p.healthPort<1024||p.healthPort>65535||
     !Number.isSafeInteger(p.enrolledAtMs)||p.enrolledAtMs<=0||
     p.enrolledAtMs>Date.now()+1000)
    fail('RC012_WINDOWS_ACTIVATION_WITNESS_PIN_UNTRUSTED');
  return Object.freeze({...p});
}
export async function observeWindowsActivationWitness({profile}={}){
  if(process.platform!=='win32')
    fail('RC012_WINDOWS_ACTIVATION_WITNESS_PLATFORM_REQUIRED');
  // No untrusted path is derived from profile. The SAME exact owner Tunnel
  // selectors used by the source-owned Windows bootstrap are authoritative.
  const roaming=await resolveWindowsNativeOwnerRoamingDirectory();
  const {ownerRoot,pairRoot,pairDir}=resolveWindowsEnrolledPairPaths({
    roaming,profile
  });
  const pinFile=path.join(pairDir,'owner-tunnel-trust.json');
  const clientFile=path.join(pairDir,'client.crt');
  const verifyAcl=()=>ensureWindowsMonitorDirectories(
    [ownerRoot,pairRoot,pairDir],{create:false,
      ownerFiles:[pinFile,clientFile]});
  try{
    await verifyAcl();
    const pinBytes=fileBound(pinFile,4096);
    const pin=pinnedOwnerRecord(pinBytes,profile);
    const clientBytes=fileBound(clientFile,65536);
    const cert=new X509Certificate(clientBytes);
    if(Date.parse(cert.validFrom)>Date.now()||
       Date.parse(cert.validTo)<=Date.now()||
       createHash('sha256').update(cert.raw).digest('hex')!==
         pin.expectedClientLeafDerSha256)
      fail('RC012_WINDOWS_ACTIVATION_WITNESS_CLIENT_CERT_UNTRUSTED');
    if(pin.hostId.toLowerCase()!==os.hostname().toLowerCase())
      fail('RC012_WINDOWS_ACTIVATION_WITNESS_HOST_UNTRUSTED');
    const owner=createWindowsNativeOwnerSessionProvider({
      snapshotTimeoutMs:10000
    });
    const ownerHash=await owner.resolveOwnerSidHash();
    if(pin.ownerSidHash!==ownerHash)
      fail('RC012_WINDOWS_ACTIVATION_WITNESS_OWNER_UNTRUSTED');
    const observer=createWindowsNativeOwnerTunnelObserver({
      pin,resolveOwnerSidHash:owner.resolveOwnerSidHash
    });
    const observed=await observer.enrollSnapshot();
    if(observed.authenticated!==true||
       observed.controlPlanePollOk!==true||
       observed.healthzStatus!==200||observed.readyzStatus!==200||
       observed.profileId!==profile||observed.ownerSidHash!==ownerHash)
      fail('RC012_WINDOWS_ACTIVATION_WITNESS_NOT_READY');
    await verifyAcl();
    if(!fileBound(pinFile,4096).equals(pinBytes)||
       !fileBound(clientFile,65536).equals(clientBytes))
      fail('RC012_WINDOWS_ACTIVATION_WITNESS_TRUST_CHANGED');
    return Object.freeze({
      schema:'rc012-native-activation-witness-status-v1',
      platform:'windows',profile,authenticated:true,
      controlPlanePollOk:true,healthzStatus:200,readyzStatus:200,
      ownerConsentGranted:false,workerGrantIssued:false,
      productionServiceEffectAuthorized:false,
      mainMcpCutover:false,changesApplied:false
    });
  }catch(error){
    const code=error?.code;
    if(typeof code==='string'&&
       /^(?:RC012_WINDOWS_ACTIVATION_WITNESS|RC012_WINDOWS_NATIVE_OBSERVER|RC012_WINDOWS_NO_GRANT)_[A-Z0-9_]{1,80}$/.test(code))
      fail(code);
    fail('RC012_WINDOWS_ACTIVATION_WITNESS_NOT_VERIFIED');
  }
}
