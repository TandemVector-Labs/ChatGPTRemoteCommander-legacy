// Explicit owner-local read-only Windows native Worker + Tunnel witness QA.
// No key print/export, admin prompt, OS elevation, Worker grant or mutation.
// Never runs from package build, CI or production startup automatically.
import fs from 'node:fs';
import path from 'node:path';
import {createHash,X509Certificate} from 'node:crypto';
import {createWindowsNativeOwnerSessionProvider,
  resolveWindowsNativeOwnerRoamingDirectory}
  from '../src/native-owner-session-provider-windows.mjs';
import {createWindowsNativeOwnerTunnelObserver}
  from '../src/windows-native-owner-tunnel-observer.mjs';
import {createWindowsOwnerDpapiWorkerReader,
  createWindowsOwnerWorkerKeyEvidence}
  from '../src/owner-worker-key-evidence-windows.mjs';

const fail=code=>{throw Object.assign(new Error(code),{code});};
let phase='INITIAL';
async function main(){
  if(process.platform!=='win32'
    ||process.env.RC012_OWNER_LIVE_QA_SCOPE!=='READ_ONLY_EXISTING_WINDOWS_PAIR'
    ||process.argv.length!==3
    ||process.argv[2]!=='chatgpt-remote-commander')
    fail('RC012_WINDOWS_LIVE_WORKER_QA_EXPLICIT_OWNER_SCOPE_REQUIRED');
  const profile='chatgpt-remote-commander';
  const owner=createWindowsNativeOwnerSessionProvider({snapshotTimeoutMs:10000});
  phase='OWNER_SNAPSHOT';
  const seat=await owner.getOwnerSessionSnapshot();
  phase='ROAMING';
  const appData=await resolveWindowsNativeOwnerRoamingDirectory();
  const pair=path.join(appData,'ChatGPTRemoteCommander',
    'private-pair','default');
  phase='PIN';
  const pin=JSON.parse(fs.readFileSync(
    path.join(pair,'owner-tunnel-trust.json'),'utf8'));
  const leaf=createHash('sha256').update(new X509Certificate(
    fs.readFileSync(path.join(pair,'client.crt'))).raw).digest('hex');
  if(pin.ownerSidHash!==seat.ownerSidHash
    ||pin.expectedClientLeafDerSha256!==leaf)
    fail('RC012_WINDOWS_LIVE_WORKER_OWNER_PIN_CHANGED');
  const observer=createWindowsNativeOwnerTunnelObserver({
    pin,resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  phase='OBSERVER';
  const first=await observer.enrollSnapshot();
  phase='READER_CONSTRUCT';
  const reader=createWindowsOwnerDpapiWorkerReader({
    appData,profileId:profile,hostId:pin.hostId,
    expectedOwnerSidHash:seat.ownerSidHash,
    expectedClientLeafDerSha256:leaf,
    resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  phase='DPAPI_EVIDENCE';
  const result=await createWindowsOwnerWorkerKeyEvidence({
    hostId:pin.hostId,profileId:profile,
    expectedOwnerSidHash:seat.ownerSidHash,
    expectedClientLeafDerSha256:leaf,
    resolveOwnerSidHash:owner.resolveOwnerSidHash,
    resolveTransportIdentity:observer.resolveTransportIdentity,
    resolveNativeWorkerKey:async()=>{
      phase='EVIDENCE_DPAPI_PROOF';
      try{return await reader.resolveNativeWorkerKey();}
      catch(error){
        const code=error?.code??error?.message;
        if(typeof code==='string'&&/^(?:RC012_|NATIVE_OWNER_|NATIVE_WORKER_KEY_)[A-Z0-9_]{1,90}$/.test(code))
          console.error(code);
        throw error;
      }
    }
  }).resolveVerifiedWorkerKey();
  if(!result.verified
    ||result.keyId?.length!==64||result.deviceIdHash?.length!==64
    ||first.tunnelIdHash?.length!==64)
    fail('RC012_WINDOWS_LIVE_WORKER_EVIDENCE_INVALID');
  console.log(JSON.stringify({
    result:'RC012_WINDOWS_LIVE_DPAPI_WORKER_EVIDENCE_PASS',
    verified:true,ownerAndTunnelRechecked:true,
    workerCredentialExisting:true,readOnly:true,grantIssued:false
  }));
}
main().catch(error=>{
  const code=error?.code??error?.message;
  console.error(typeof code==='string'
    &&/^(?:RC012_|NATIVE_OWNER_|NATIVE_WORKER_KEY_)[A-Z0-9_]{1,90}$/.test(code)
    ?code:'RC012_WINDOWS_LIVE_WORKER_STAGE_'+phase);
  process.exitCode=2;
});
