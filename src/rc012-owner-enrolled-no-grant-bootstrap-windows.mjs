// Owner-local Windows private mTLS staging for ONE already native-enrolled
// Tunnel. This NO_GRANT bootstrap only permits the native owner's explicit
// pair-session approval; it cannot enroll Workers, issue action grants,
// authorize Core execution, change a Tunnel or promote Full Access.
// Not a ChatGPT identity proof or a production J01 credential enrollment.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {isProxy} from 'node:util/types';
import {createHash,X509Certificate} from 'node:crypto';
import {readPinnedFileSync} from './pinned-file-read-sync.mjs';
import {createWindowsNativeOwnerSessionProvider,
  resolveWindowsNativeOwnerRoamingDirectory}
  from './native-owner-session-provider-windows.mjs';
import {createWindowsNativeOwnerTunnelObserver}
  from './windows-native-owner-tunnel-observer.mjs';
import {deriveV101PrivatePairSessionHandle}
  from './private-pair-native-owner-stack.mjs';
import {ensureWindowsMonitorDirectories}
  from './browser-companion-windows-private.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[a-f0-9]{64}$/;
const PIN_KEYS=Object.freeze([
  'enrolledAtMs','expectedClientLeafDerSha256','expectedExecutablePath',
  'expectedExecutableSha256','healthPort','hostId','kind','ownerSidHash',
  'profileId','schema'
]);
const fail=code=>{throw Object.assign(new Error(code),{code});};
const deny=async()=>fail('RC012_WINDOWS_NO_GRANT_OPERATION_DENIED');
const sha256=x=>createHash('sha256').update(x).digest('hex');
const name=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const hash=x=>typeof x==='string'&&HEX.test(x);
function canonicalDirectory(dir){
  const stat=fs.lstatSync(dir);
  if(!stat.isDirectory()||stat.isSymbolicLink()||
     path.win32.normalize(fs.realpathSync.native(dir)).toLowerCase()
       !==path.win32.normalize(dir).toLowerCase())
    fail('RC012_WINDOWS_NO_GRANT_DIRECTORY_UNTRUSTED');
}
function pinnedFile(file,max=131072){
  const stat=fs.lstatSync(file,{bigint:true});
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1n||
     stat.size<1n||stat.size>BigInt(max))
    fail('RC012_WINDOWS_NO_GRANT_FILE_UNTRUSTED');
  return readPinnedFileSync(file,max,stat,'RC012_WINDOWS_NO_GRANT_FILE_UNTRUSTED');
}
function parsePinnedJson(bytes){
  let o;
  try{o=JSON.parse(bytes.toString('utf8'));}
  catch{fail('RC012_WINDOWS_NO_GRANT_PIN_INVALID');}
  return o;
}
function port(v){return Number.isSafeInteger(v)&&v>=1024&&v<=65535;}

/**
 * Pure, fail-closed scope validation; exported for negative test fixtures.
 * This is enrollment/transport identity matching, NEVER worker approval.
 */
export function assertWindowsNoGrantOwnerPairScope({
  coreProfileId,tunnelProfileId,configuredHostId,observedHostId,
  pin,ownerSidHash,clientLeafSha256,httpsPort
}={}){
  if(!name(coreProfileId)||!name(tunnelProfileId)
    ||!name(configuredHostId)||!name(observedHostId)
    ||!hash(ownerSidHash)||!hash(clientLeafSha256)||!port(httpsPort)
    ||!pin||typeof pin!=='object'||Array.isArray(pin)||isProxy(pin)
    ||![Object.prototype,null].includes(Object.getPrototypeOf(pin))
    ||Object.keys(pin).sort().join(',')!==PIN_KEYS.join(',')
    ||Object.values(Object.getOwnPropertyDescriptors(pin)).some(d=>
      !Object.hasOwn(d,'value')||d.enumerable!==true))
    fail('RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  const expectedCore=tunnelProfileId==='chatgpt-remote-commander'
    ?'default':tunnelProfileId;
  if(!name(pin.hostId)||!name(pin.profileId)
    ||coreProfileId!==expectedCore
    ||pin.kind!=='windows-owner-private-one-tunnel'||pin.schema!==1
    ||pin.profileId!==tunnelProfileId
    ||pin.hostId.toLowerCase()!==observedHostId.toLowerCase()
    ||configuredHostId.toLowerCase()!==observedHostId.toLowerCase())
    fail('RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  if(!hash(pin.ownerSidHash)||pin.ownerSidHash!==ownerSidHash
    ||!hash(pin.expectedExecutableSha256)
    ||!hash(pin.expectedClientLeafDerSha256)
    ||pin.expectedClientLeafDerSha256!==clientLeafSha256
    ||typeof pin.expectedExecutablePath!=='string'
    ||!path.win32.isAbsolute(pin.expectedExecutablePath)
    ||!Number.isSafeInteger(pin.enrolledAtMs)||pin.enrolledAtMs<=0
    ||!port(pin.healthPort)||pin.healthPort===httpsPort)
    fail('RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  return Object.freeze({
    coreProfileId,tunnelProfileId,
    hostId:observedHostId,
    expectedOwnerSidHash:ownerSidHash,
    expectedClientLeafDerSha256:clientLeafSha256,
    httpsPort
  });
}

/** One shared exact Windows owner pair location for bootstrap and probes.
 * A caller may SELECT only an already accepted literal profile. The native
 * OS owner still proves the root, DACL, PIN and live process separately. */
export function resolveWindowsEnrolledPairPaths({roaming,profile}={}){
  if(typeof roaming!=='string'||!path.win32.isAbsolute(roaming)
    ||!/^[A-Za-z]:[\\/]/.test(roaming)
    ||path.win32.normalize(roaming)!==roaming
    ||roaming.includes('\0')||roaming.length>4096)
    fail('RC012_WINDOWS_NO_GRANT_OWNER_ROOT_REQUIRED');
  const ownerRoot=path.win32.join(roaming,'ChatGPTRemoteCommander');
  const pairRoot=path.win32.join(ownerRoot,'private-pair');
  // Any separately enrolled owner profile is allowed. No account names or
  // customer machines are hard-coded; one canonical historical first-party
  // alias is retained for existing installations only. Profile selection is
  // NOT proof of PIN, SID, DACL, certificate, Worker or current ChatGPT.
  if(typeof profile!=='string'||!ID.test(profile)
    ||profile==='default'||profile==='.'||profile==='..'
    ||profile.includes('..'))
    fail('RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED');
  const leaf=profile==='chatgpt-remote-commander'?'default':profile;
  // Verify the exact OS-owner root before enumerating its enrolled children.
  // Never perform an inode lookup at a path constructed from the untrusted
  // requested profile. The selected path must come from a directory entry
  // observed inside the already canonical owner-pinned namespace.
  try{
    canonicalDirectory(ownerRoot);
    canonicalDirectory(pairRoot);
  }catch(error){
    if(error?.code==='ENOENT')
      fail('RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED');
    throw error;
  }
  let enrolled;
  try{
    enrolled=fs.readdirSync(pairRoot,{withFileTypes:true})
      .find(entry=>entry.name===leaf);
  }catch(error){
    if(error?.code==='ENOENT')
      fail('RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED');
    throw error;
  }
  if(!enrolled||!enrolled.isDirectory()||enrolled.isSymbolicLink())
    fail('RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED');
  const pairDir=path.win32.join(pairRoot,enrolled.name);
  canonicalDirectory(pairDir);
  return Object.freeze({ownerRoot,pairRoot,pairDir});
}

/** All operational callbacks deny, even after pair-session J01 approval. */
export function createWindowsNoGrantSecurity({
  directory,sessionHandle,ownerRoute
}={}){
  if(typeof directory!=='string'||!path.win32.isAbsolute(directory)
    ||typeof sessionHandle!=='string'||!/^pair-[a-f0-9]{32}$/.test(sessionHandle)
    ||!ownerRoute||typeof ownerRoute!=='object'||Array.isArray(ownerRoute)
    ||!Object.isFrozen(ownerRoute)||!Object.isFrozen(ownerRoute.target)
    ||!name(ownerRoute.hostId)||!name(ownerRoute.profileId)
    ||ownerRoute.principalId!=='owner-not-enrolled'
    ||ownerRoute.conversationId!==sessionHandle
    ||ownerRoute.operationId!=='owner-bind'
    ||ownerRoute.target?.kind!=='desktop-seat'
    ||ownerRoute.target?.id!=='current-owner')
    fail('RC012_WINDOWS_NO_GRANT_SECURITY_SCOPE_INVALID');
  return Object.freeze({
    directory,issuer:'commander.local',audience:'remote-commander',
    async resolveOwnerRoute(handle){
      if(handle!==sessionHandle)
        fail('RC012_WINDOWS_NO_GRANT_SESSION_ROUTE_MISMATCH');
      return ownerRoute;
    },
    resolveTrustedToolRoute:deny,resolveCurrentOwnerRoute:deny,
    resolveCurrentWorkerId:deny,withLease:deny,
    workerAuthority:Object.freeze({authorizeWorker:deny}),
    workerRegistry:Object.freeze({get:deny,isRevoked:deny})
  });
}

/**
 * Only an explicit owner-local operator can select this startup module.
 * No MCP, JSON, browser or chat arguments are allowed to supply a privilege,
 * Worker, host, route, new credential or credential-enrollment callback.
 */
// Shared verified evidence for the same pre-enrolled Windows owner/Tunnel.
// A Production-only source module may consume it, but never changes the
// installed NO_GRANT export or accepts an untrusted client-selected scope.
export async function inspectWindowsEnrolledOwnerPair({
  profileId,configSha256,trustedCoreHostId,trustedCoreBindAddress
}={},requiredScope='OWNER_ENROLLED_NO_GRANT'){
  if(!['OWNER_ENROLLED_NO_GRANT','OWNER_PINNED_READ_ONLY_CANARY',
    'OWNER_PINNED_OPERATIONS_V1'].includes(requiredScope))
    fail('RC012_WINDOWS_NO_GRANT_BOOTSTRAP_SCOPE_INVALID');
  if(process.platform!=='win32'
    ||process.env.RC012_OWNER_BOOTSTRAP_SCOPE!==requiredScope
    ||!name(profileId)||!hash(configSha256)
    ||!name(trustedCoreHostId)||trustedCoreBindAddress!=='127.0.0.1')
    fail('RC012_WINDOWS_NO_GRANT_BOOTSTRAP_REQUIRED');
  const requested=process.env.RC012_OWNER_TUNNEL_PROFILE;
  const httpsPort=Number(process.env.RC012_OWNER_PRIVATE_HTTPS_PORT);
  if(!name(requested)||!port(httpsPort))
    fail('RC012_WINDOWS_NO_GRANT_PROFILE_PORT_REQUIRED');
  // The trusted Core already loaded and hash-pinned its own configuration.
  // Use only its immutable native startup arguments for host/profile scope;
  // never select another config file through an untrusted environment path.

  // Windows Known Folder is queried from the current token by the native
  // provider; inherited APPDATA/USERPROFILE environment is not trusted.
  const roaming=await resolveWindowsNativeOwnerRoamingDirectory();
  const {ownerRoot,pairRoot,pairDir}=resolveWindowsEnrolledPairPaths({
    roaming,profile:requested
  });
  for(const d of [ownerRoot,pairRoot,pairDir])canonicalDirectory(d);
  // All ancestor roots and every trust input must have a private native
  // Windows DACL. A private leaf is insufficient when its parent is writable
  // by a different principal: a parent owner could replace the private leaf.
  // The verifier never repairs existing ACLs or creates a new trust file.
  const pinPath=path.join(pairDir,'owner-tunnel-trust.json');
  const serverKeyPath=path.join(pairDir,'server.key');
  const clientCertPath=path.join(pairDir,'client.crt');
  const serverCertPath=path.join(pairDir,'server.crt');
  const clientCaPath=path.join(pairDir,'ca.crt');
  await ensureWindowsMonitorDirectories([ownerRoot,pairRoot,pairDir],{
    create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
  });
  await ensureWindowsMonitorDirectories([pairDir],{
    create:false,ownerFiles:[serverCertPath,clientCaPath]
  });
  const pin=parsePinnedJson(pinnedFile(pinPath,4096));
  const owner=createWindowsNativeOwnerSessionProvider({snapshotTimeoutMs:10000});
  const seat=await owner.getOwnerSessionSnapshot();
  const cert=new X509Certificate(pinnedFile(clientCertPath,65536));
  const clientLeafSha256=sha256(cert.raw);
  if(Date.parse(cert.validFrom)>Date.now()||Date.parse(cert.validTo)<=Date.now())
    fail('RC012_WINDOWS_NO_GRANT_CLIENT_CERT_EXPIRED');
  const scope=assertWindowsNoGrantOwnerPairScope({
    coreProfileId:profileId,tunnelProfileId:requested,
    configuredHostId:trustedCoreHostId,
    observedHostId:os.hostname(),
    pin,ownerSidHash:seat.ownerSidHash,clientLeafSha256,httpsPort
  });
  const observer=createWindowsNativeOwnerTunnelObserver({
    pin,resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  const attested=await observer.enrollSnapshot();
  if(attested.authenticated!==true||attested.controlPlanePollOk!==true
    ||attested.ownerSidHash!==scope.expectedOwnerSidHash
    ||attested.profileId!==scope.tunnelProfileId
    ||!hash(attested.tunnelIdHash))
    fail('RC012_WINDOWS_NO_GRANT_TUNNEL_NOT_ATTESTED');
  const serverCert=pinnedFile(serverCertPath,65536);
  const parsedServerCert=new X509Certificate(serverCert);
  if(Date.parse(parsedServerCert.validFrom)>Date.now()
    ||Date.parse(parsedServerCert.validTo)<=Date.now()
    ||!parsedServerCert.subjectAltName?.includes('IP Address:127.0.0.1'))
    fail('RC012_WINDOWS_NO_GRANT_SERVER_CERT_INVALID');
  const serverKey=pinnedFile(serverKeyPath,65536);
  const clientCa=pinnedFile(clientCaPath,65536);
  const sessionHandle=deriveV101PrivatePairSessionHandle({
    profileId:scope.tunnelProfileId,
    expectedTunnelIdHash:attested.tunnelIdHash,
    expectedOwnerSidHash:scope.expectedOwnerSidHash
  });
  const ownerRoute=Object.freeze({
    hostId:scope.hostId,profileId:scope.tunnelProfileId,
    principalId:'owner-not-enrolled',conversationId:sessionHandle,
    operationId:'owner-bind',
    target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  // Recheck the existing private trust roots and all five individual file
  // DACLs after asynchronous native/process proof, before exposing TLS data.
  // This is a bounded fail-closed drift check, not a claim that a privileged
  // owner cannot deliberately change security descriptors between checks.
  await ensureWindowsMonitorDirectories([ownerRoot,pairRoot,pairDir],{
    create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
  });
  await ensureWindowsMonitorDirectories([pairDir],{
    create:false,ownerFiles:[serverCertPath,clientCaPath]
  });
  // No new files or consent in this read-only owner evidence inspection.
  return Object.freeze({
    port:httpsPort,
    identity:Object.freeze({
      hostId:scope.hostId,profileId:scope.tunnelProfileId,
      principalId:'owner-not-enrolled',
      expectedTunnelIdHash:attested.tunnelIdHash,
      expectedOwnerSidHash:scope.expectedOwnerSidHash,
      // OS-verified at native bootstrap; only an unexpired, mTLS-pinned
      // read-only discovery lease may reuse it. Never authorize host effects.
      startupOwnerTransportProof:attested,
      resolveTransportIdentity:observer.resolveTransportIdentity
    }),
    tls:Object.freeze({
      certificatePem:serverCert.toString('utf8'),
      privateKeyPem:serverKey.toString('utf8'),
      clientCaPem:clientCa.toString('utf8'),
      expectedClientLeafDerSha256:scope.expectedClientLeafDerSha256
    }),
    native:Object.freeze({
      roaming,pairDir,ownerRoot,pairRoot,pin:Object.freeze(pin),
      owner,sessionHandle,ownerRoute:Object.freeze(ownerRoute)
    })
  });
}

// The original installed NO_GRANT behavior remains non-operational after
// an owner pair consent. Only production uses the separately pinned mode.
export async function createWindowsNonoperationalPrivatePairBootstrap(
  options={},requiredScope='OWNER_ENROLLED_NO_GRANT'){
  // Two explicit owner-installed source entries share ONE no-tool authority.
  // Never reuse this function for production or implicit Worker enrollment.
  if(!['OWNER_ENROLLED_NO_GRANT','OWNER_PINNED_READ_ONLY_CANARY']
    .includes(requiredScope))
    fail('RC012_WINDOWS_NO_GRANT_BOOTSTRAP_SCOPE_INVALID');
  const inspected=await inspectWindowsEnrolledOwnerPair(options,requiredScope);
  const stateDir=path.join(inspected.native.pairDir,'no-grant-security');
  // Native ACL creation is permitted ONLY for the fixed local staging state.
  await ensureWindowsMonitorDirectories([stateDir],{create:true});
  canonicalDirectory(stateDir);
  return Object.freeze({
    port:inspected.port,identity:inspected.identity,tls:inspected.tls,
    security:createWindowsNoGrantSecurity({
      directory:stateDir,sessionHandle:inspected.native.sessionHandle,
      ownerRoute:inspected.native.ownerRoute
    })
  });
}
export async function createOwnerPrivatePairBootstrap(options={}){
  return createWindowsNonoperationalPrivatePairBootstrap(
    options,'OWNER_ENROLLED_NO_GRANT');
}