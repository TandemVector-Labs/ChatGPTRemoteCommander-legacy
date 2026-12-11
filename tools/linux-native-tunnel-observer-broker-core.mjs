// Read-only owner-native Unix-socket Tunnel witness for hardened v0.12 Core.
// NOT a Core executor, owner J01 binding, Full Access grant, or Tunnel launcher.
import { readPinnedFileSync } from '../src/pinned-file-read-sync.mjs';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash,X509Certificate} from 'node:crypto';
import {createLinuxNativeOwnerSessionProvider}
  from '../src/native-owner-session-provider-linux.mjs';
import {createPinnedLinuxPrivateTunnelIdentity,readLinuxOwnerTunnelPin,
  resolvePinnedOwnerTunnelDirectory,selectOwnerEnrollmentProfile}
  from '../src/linux-private-tunnel-owner-pin.mjs';
import {resolveLinuxNativeOwnerWitnessPaths}
  from '../src/linux-native-owner-witness-paths.mjs';
import {createLinuxTunnelClientObserver}
  from '../src/native-tunnel-client-observer-linux.mjs';
import {createNativeTunnelAttestor}
  from '../src/native-tunnel-attestor.mjs';
import {createLinuxNativeTunnelClaims,signLinuxNativeTunnelProof}
  from '../src/linux-native-tunnel-broker-proof.mjs';
import {resolveLinuxNativeWitnessEnrollmentMode}
  from '../src/linux-native-witness-enrollment-mode.mjs';
import {createBoundedNativeWitnessQueue}
  from '../src/linux-native-witness-bounded-queue.mjs';
import {createNativeWitnessRotationGuard,isVerifiedPinnedTunnelRotation}
  from '../src/linux-native-witness-rotation-guard.mjs';

const fail=code=>{throw Object.assign(new Error(code),{code});};
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const sha=b=>createHash('sha256').update(b).digest('hex');
function privateFile(file,uid,max=8192){
  const st=fs.lstatSync(file,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink()||st.uid!==BigInt(uid)||st.nlink!==1n
    ||(st.mode&0o077n)!==0n||st.size<1n||st.size>BigInt(max))
    fail('RC012_NATIVE_BROKER_OWNER_FILE_INVALID');
  return readPinnedFileSync(file,max,st,'RC012_NATIVE_BROKER_OWNER_FILE_INVALID');
}
function privateDir(dir,uid){
  // Check all pathname components before reading the owner signing key or
  // starting a Unix socket. lstat(leaf) alone misses symlinked ancestors.
  if(typeof dir!=='string'||!path.isAbsolute(dir)||dir.includes('\0')
    ||path.resolve(dir)!==dir)
    fail('RC012_NATIVE_BROKER_OWNER_DIRECTORY_INVALID');
  // Resolve the complete path once: an aliased parent changes the resolved
  // name even if the selected leaf is an ordinary private directory.
  let canonical;
  try{canonical=fs.realpathSync.native(dir);}
  catch{fail('RC012_NATIVE_BROKER_OWNER_DIRECTORY_INVALID');}
  if(canonical!==dir)fail('RC012_NATIVE_BROKER_OWNER_DIRECTORY_INVALID');
  const st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==uid
    ||(st.mode&0o077)!==0)
    fail('RC012_NATIVE_BROKER_OWNER_DIRECTORY_INVALID');
}
export async function runLinuxNativeTunnelObserverBroker({qa=false,argv=process.argv.slice(2)}={}){
  if(process.platform!=='linux'||![1,4].includes(argv.length)
    ||process.env.RC012_NATIVE_BROKER_SCOPE!=='READ_ONLY_OWNER_WITNESS'
    ||typeof qa!=='boolean')
    fail('RC012_NATIVE_BROKER_SCOPE_REQUIRED');
  const [requestedProfile,legacyPair,legacySocket,legacyKey]=argv;
  if(!ID.test(requestedProfile))fail('RC012_NATIVE_BROKER_ARGS_INVALID');
  const uid=process.getuid(),home=os.userInfo().homedir;
  // A CLI profile is only a comparison selector. Resolve the real owner PIN
  // from the existing Tunnel inventory before constructing any private path.
  const profile=selectOwnerEnrollmentProfile({
    home,requested:requestedProfile,ownerUid:uid
  });
  const pairDir=resolvePinnedOwnerTunnelDirectory({home,profile,ownerUid:uid});
  privateDir(pairDir,uid);
  const pin=readLinuxOwnerTunnelPin({directory:pairDir,ownerUid:uid});
  if(pin.profileId!==profile)fail('RC012_NATIVE_BROKER_PIN_PROFILE_MISMATCH');
  const witness=resolveLinuxNativeOwnerWitnessPaths({
    home,profile:pin.profileId,uid,qa,
    socketPath:process.env.RC012_OWNER_WITNESS_SOCKET_PATH
  });
  privateDir(witness.runtimeDirectory,uid);
  const socketPath=witness.socketPath,keyFile=witness.privateKeyPath;
  if(typeof keyFile!=='string')fail('RC012_NATIVE_BROKER_OWNER_FILE_INVALID');
  privateDir(path.dirname(keyFile),uid);
  // Existing installed user units pass three legacy paths. They are selectors
  // only: require an exact canonical match, then use only owner-derived paths.
  if(legacyPair!==undefined&&([legacyPair,legacySocket,legacyKey].some(value=>typeof value!=='string')
    ||path.resolve(legacyPair)!==path.resolve(pairDir)
    ||path.resolve(legacySocket)!==path.resolve(socketPath)
    ||path.resolve(legacyKey)!==path.resolve(keyFile)))
    fail('RC012_NATIVE_BROKER_LEGACY_PATH_MISMATCH');
  if(fs.existsSync(socketPath))fail('RC012_NATIVE_BROKER_SOCKET_ALREADY_USED');
  const signingKey=privateFile(keyFile,uid,8192).toString('utf8');
  const pinFile=path.join(pairDir,'owner-tunnel-trust.json');
  const firstPinSha=sha(privateFile(pinFile,uid,4096));
  const certSha=sha(new X509Certificate(
    privateFile(path.join(pairDir,'client.crt'),uid,65536)).raw);
  if(certSha!==pin.expectedClientLeafDerSha256)
    fail('RC012_NATIVE_BROKER_CERT_MISMATCH');
  const ownerV1=createLinuxNativeOwnerSessionProvider();
  const ownerV2=createLinuxNativeOwnerSessionProvider({
    ownerIdentityMode:'host-uid-v2'
  });
  // This service is a READ-ONLY, signed tunnel-process witness, never an
  // OS owner consent source. Observing the real local Wayland/X11 seat must
  // not grant owner binding, a Worker action or native elevation.
  const [s1,s2]=await Promise.all([
    ownerV1.getOwnerReadOnlyWitnessSnapshot(),
    ownerV2.getOwnerReadOnlyWitnessSnapshot()
  ]);
  const enrollment=resolveLinuxNativeWitnessEnrollmentMode({
    pinnedOwnerSidHash:pin.ownerSidHash,v1:s1,v2:s2
  });
  // Migration to stable v2 may have been separately approved already.
  // Always verify the enrolled PIN with its exact owner identity. The
  // short-lived signed broker witness itself is host-UID-v2, for parity
  // inside a hardened rootless Core namespace.
  const ownerForPin=enrollment.mode==='host-uid-v2'?ownerV2:ownerV1;
  const pinned=await createPinnedLinuxPrivateTunnelIdentity({
    directory:pairDir,resolveOwnerSidHash:ownerForPin.resolveOwnerSidHash
  });
  const v2Observer=createLinuxTunnelClientObserver({
    profileId:pin.profileId,expectedExecutablePath:pin.expectedExecutablePath,
    expectedExecutableSha256:pin.expectedExecutableSha256,
    healthPort:pin.healthPort,resolveOwnerSidHash:ownerV2.resolveOwnerSidHash
  });
  const v2=createNativeTunnelAttestor({
    hostId:pin.hostId,profileId:pin.profileId,
    expectedExecutablePath:pin.expectedExecutablePath,
    expectedExecutableSha256:pin.expectedExecutableSha256,
    resolveOwnerSidHash:ownerV2.resolveOwnerSidHash,
    ...v2Observer
  });
  const witnessQueue=createBoundedNativeWitnessQueue({maxPending:4});
  const respond=(res,status,obj)=>{
    res.writeHead(status,{'content-type':'application/json',
      'cache-control':'no-store','x-content-type-options':'nosniff'});
    res.end(JSON.stringify(obj));
  };
  const server=http.createServer(async(req,res)=>{
    if(req.method!=='POST'||req.url!=='/attest'
      ||req.headers.origin!==undefined
      ||req.headers['content-type']!=='application/json')
      return respond(res,403,{error:'DENIED'});
    try{return await witnessQueue.run(async()=>{
      // Admission is bounded, not an identity grant. No nonce is signed
      // until this caller reaches the head and passes every native check.
      let data='',bytes=0;
      for await(const chunk of req){
        bytes+=chunk.length;
        if(bytes>512)fail('RC012_NATIVE_BROKER_REQUEST_BOUNDS');
        data+=chunk.toString('utf8');
      }
      let request;try{request=JSON.parse(data);}
      catch{fail('RC012_NATIVE_BROKER_REQUEST_INVALID');}
      if(!request||Object.keys(request).length!==2
        ||typeof request.nonce!=='string'
        ||!/^[a-f0-9]{64}$/.test(request.nonce)
        ||request.profile!==profile)
        fail('RC012_NATIVE_BROKER_REQUEST_INVALID');
      if(sha(privateFile(pinFile,uid,4096))!==firstPinSha)
        fail('RC012_NATIVE_BROKER_PIN_CHANGED');
      const [old,newProof,snapshot]=await Promise.all([
        pinned.resolveTransportIdentity(),v2.resolveTransportIdentity(),
        ownerV2.getOwnerReadOnlyWitnessSnapshot()
      ]);
      if(!old.authenticated||!old.controlPlanePollOk
        ||!newProof.authenticated||!newProof.controlPlanePollOk
        ||snapshot.ownerSidHash!==s2.ownerSidHash
        ||snapshot.osSessionId!==s2.osSessionId
        ||snapshot.leaderPid!==s2.leaderPid)
        fail('RC012_NATIVE_BROKER_OWNER_OR_TUNNEL_CHANGED');
      const proc=await v2Observer.resolveOwnedTunnelProcess();
      const health=await v2Observer.probeTunnelHealth(proc);
      const claims=createLinuxNativeTunnelClaims({
        nonce:request.nonce,hostId:pin.hostId,profileId:pin.profileId,
        ownerSidHash:s2.ownerSidHash,tunnelIdHash:newProof.tunnelIdHash,
        clientLeafDerSha256:certSha,
        executableSha256:pin.expectedExecutableSha256,
        pinSha256:firstPinSha,pid:proc.pid,
        lastPollAtMs:health.lastPollAtMs
      });
      const packet=signLinuxNativeTunnelProof({
        claims,privateKeyPem:signingKey
      });
      return respond(res,200,packet);
    });}catch(error){
      // A full bounded queue is the only retryable refusal. All failed
      // native proofs, signature checks and identities remain hard-denied.
      // One fully verified, different live Tunnel epoch invalidates the
      // in-memory signing session. Deny THIS request, then let systemd
      // restart the Witness and its PartOf-bound Core. No grant is copied.
      if(isVerifiedPinnedTunnelRotation(error))
        res.once('finish',()=>rotation.requestRestart(error));
      const busy=error?.code==='RC012_NATIVE_WITNESS_BUSY';
      return respond(res,busy?429:403,
        {error:busy?'BUSY':'ATTESTATION_REFUSED'});
    }
  });
  server.on('clientError',(_err,socket)=>socket.destroy());
  const stat=()=>{try{return fs.lstatSync(socketPath);}catch{return null;}};
  let closing=false;
  function closeServer(rotated=false){
    if(closing)return;
    closing=true;
    rotation.stop();
    if(rotated){
      // Non-zero exit delegates recovery to Restart=on-failure and makes
      // existing J01/Worker state fail closed in the restarted Core.
      process.exitCode=75;
      console.error('RC012_NATIVE_BROKER_VERIFIED_TUNNEL_ROTATION');
    }
    const before=stat();
    server.close(()=>{
      const after=stat();
      if(before&&after&&before.ino===after.ino&&after.isSocket())
        fs.unlinkSync(socketPath);
    });
    server.closeAllConnections?.();
  }
  const rotation=createNativeWitnessRotationGuard({
    probe:()=>pinned.resolveTransportIdentity(),
    shutdown:()=>closeServer(true)
  });
  process.umask(0o077);
  server.listen(socketPath,()=>{
    fs.chmodSync(socketPath,0o600);
    console.log('RC012_OWNER_NATIVE_WITNESS_LISTENING_READ_ONLY',profile);
    rotation.start();
  });
  process.on('SIGTERM',()=>closeServer(false));
}
