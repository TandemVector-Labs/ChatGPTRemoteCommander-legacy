// Owner-local staged HTTPS/mTLS bootstrap for the existing Linux account+tunnel.
// NO_GRANT mode: proves owner-enrolled transport and permits only the actual
// OS-owner's explicit, revocable J01 pair-session approval. It can NEVER
// enroll signed Workers, issue exact action grants or execute Core effects.
// A pair scope does NOT independently authenticate any individual ChatGPT chat.
// Do not use this staging bootstrap as the final Full Access promotion.
import { readPinnedFileSync } from './pinned-file-read-sync.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,X509Certificate} from 'node:crypto';
import {createLinuxNativeOwnerSessionProvider}
  from './native-owner-session-provider-linux.mjs';
import {readLinuxOwnerTunnelPin,resolvePinnedOwnerTunnelDirectory,
  selectOwnerEnrollmentProfile}
  from './linux-private-tunnel-owner-pin.mjs';
import {createLinuxSignedBrokerTransport}
  from './linux-native-tunnel-broker-client.mjs';
import {resolveLinuxNativeOwnerWitnessPaths}
  from './linux-native-owner-witness-paths.mjs';
import {deriveV101PrivatePairSessionHandle}
  from './private-pair-native-owner-stack.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function privateDirectory(dir,uid){
  const deny=()=>fail('RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE');
  if(typeof dir!=='string'||!path.isAbsolute(dir)||dir!==path.resolve(dir)
    ||dir.length>4096||!Number.isSafeInteger(uid)||uid<1)deny();
  // A private leaf is insufficient if an ancestor can be replaced by a
  // foreign account. Accept only the standard root-owned sticky temp roots.
  const parsed=path.parse(dir);
  let cursor=parsed.root;
  const components=dir.slice(parsed.root.length).split(path.sep).filter(Boolean);
  for(const component of [null,...components]){
    if(component!==null)cursor=path.join(cursor,component);
    const st=fs.lstatSync(cursor);
    const trustedSticky=st.uid===0&&(cursor==='/tmp'||cursor==='/var/tmp')
      &&(st.mode&0o1000)!==0;
    if(!st.isDirectory()||st.isSymbolicLink()
      ||(st.uid!==uid&&st.uid!==0)
      ||((st.mode&0o022)!==0&&!trustedSticky))deny();
  }
  const s=fs.lstatSync(dir);
  if(s.uid!==uid||(s.mode&0o077)!==0||fs.realpathSync.native(dir)!==dir)
    deny();
}
function privateFile(p,uid,maxBytes=65536){
  const s=fs.lstatSync(p,{bigint:true});
  if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1n
    ||s.uid!==BigInt(uid)||(s.mode&0o077n)!==0n||s.size<1n||s.size>BigInt(maxBytes))
    fail('RC012_OWNER_BOOTSTRAP_FILE_NOT_PRIVATE');
  return readPinnedFileSync(p,maxBytes,s,'RC012_OWNER_BOOTSTRAP_FILE_NOT_PRIVATE').toString('utf8');
}
// Turn a caller-selected profile ID into a directory entry discovered inside
// the independently owner-private Core profile namespace. Never interpolate
// the untrusted ID into a filesystem lookup: the final pathname is composed
// only from an on-disk entry that passed owner-private root admission.
export function resolveOwnerPrivateCoreConfigDirectory({home,profileId,uid}={}){
  if(process.platform!=='linux'||typeof home!=='string'||!path.isAbsolute(home)
    ||typeof profileId!=='string'||!ID.test(profileId)
    ||!Number.isSafeInteger(uid)||uid<0)
    fail('RC012_OWNER_BOOTSTRAP_SCOPE_REQUIRED');
  const profilesRoot=path.join(home,'.local','state',
    'chatgpt-remote-commander','profiles');
  privateDirectory(profilesRoot,uid);
  const candidates=fs.readdirSync(profilesRoot,{withFileTypes:true})
    .filter(entry=>entry.isDirectory()&&!entry.isSymbolicLink()
      &&entry.name===profileId);
  if(candidates.length!==1)
    fail('RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE');
  const dir=path.join(profilesRoot,candidates[0].name);
  if(path.dirname(dir)!==profilesRoot)
    fail('RC012_OWNER_BOOTSTRAP_DIRECTORY_NOT_PRIVATE');
  privateDirectory(dir,uid);
  return dir;
}

const denied=async()=>fail('RC012_OWNER_BOOTSTRAP_NO_GRANT');

/**
 * The existing exact owner-pinned Tunnel and current OS-owner hash determine
 * ONE stable, independently derived pair handle. An incoming MCP _meta value
 * cannot change host/profile/seat; every nonmatching session is rejected.
 * This is a native J01 binding route, NEVER a tool execution route/grant.
 */
export function createV012OwnerPairBindingRoute({
  hostId,profileId,ownerSidHash,tunnelIdHash
}={}){
  if(typeof hostId!=='string'||!ID.test(hostId)
    ||typeof profileId!=='string'||!ID.test(profileId)
    ||typeof ownerSidHash!=='string'||!/^[a-f0-9]{64}$/.test(ownerSidHash)
    ||typeof tunnelIdHash!=='string'||!/^[a-f0-9]{64}$/.test(tunnelIdHash))
    fail('RC012_OWNER_PAIR_BINDING_SCOPE_INVALID');
  const sessionHandle=deriveV101PrivatePairSessionHandle({
    profileId,expectedTunnelIdHash:tunnelIdHash,
    expectedOwnerSidHash:ownerSidHash
  });
  const route=Object.freeze({
    hostId,profileId,principalId:'owner-not-enrolled',
    conversationId:sessionHandle,operationId:'owner-bind',
    target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  return Object.freeze({
    sessionHandle,
    async resolveOwnerRoute(handle){
      if(handle!==sessionHandle)fail('RC012_OWNER_PAIR_BINDING_ROUTE_MISMATCH');
      return route;
    }
  });
}

// Owner config and enrolled private Tunnel are independent authorities.
// Never substitute a device name for an enrolled host, or treat a pair
// directory alias as proof of host identity.
export function assertOwnerPairEnrollmentScope({
  selectedProfile,configuredHostId,enrolledProfile,enrolledHostId
}={}){
  if(typeof selectedProfile!=='string'||!ID.test(selectedProfile)
    ||typeof configuredHostId!=='string'||!ID.test(configuredHostId)
    ||typeof enrolledProfile!=='string'||typeof enrolledHostId!=='string')
    fail('RC012_OWNER_BOOTSTRAP_SCOPE_REQUIRED');
  if(enrolledProfile!==selectedProfile)
    fail('RC012_OWNER_BOOTSTRAP_TUNNEL_PROFILE_MISMATCH');
  if(enrolledHostId!==configuredHostId)
    fail('RC012_OWNER_BOOTSTRAP_TUNNEL_HOST_MISMATCH');
}

export async function createOwnerPrivatePairBootstrap({profileId,configSha256}={}){
  if(process.platform!=='linux'
    ||process.env.RC012_OWNER_BOOTSTRAP_SCOPE!=='OWNER_ENROLLED_NO_GRANT'
    ||typeof profileId!=='string'||!ID.test(profileId)
    ||typeof configSha256!=='string'||!/^[a-f0-9]{64}$/.test(configSha256))
    fail('RC012_OWNER_BOOTSTRAP_SCOPE_REQUIRED');
  const requested=process.env.RC012_OWNER_TUNNEL_PROFILE;
  const port=Number(process.env.RC012_OWNER_PRIVATE_HTTPS_PORT);
  if(typeof requested!=='string'||!ID.test(requested)
    ||!Number.isSafeInteger(port)||port<1024||port>65535)
    fail('RC012_OWNER_BOOTSTRAP_PROFILE_PORT_REQUIRED');
  const uid=process.getuid(),home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.isAbsolute(home)||home==='/'
    ||path.relative(home,os.homedir())!=='')
    fail('RC012_OWNER_BOOTSTRAP_HOME_UNTRUSTED');
  const selected=selectOwnerEnrollmentProfile({home,requested,ownerUid:uid});
  const configDir=resolveOwnerPrivateCoreConfigDirectory({home,profileId,uid});
  // The environment only confirms the exact trusted owner file; never
  // pass it as the actual file path to open.
  const configPath=path.join(configDir,'config.json');
  if(process.env.REMOTE_COMMANDER_CONFIG!==configPath)
    fail('RC012_OWNER_BOOTSTRAP_CONFIG_NOT_PINNED');
  const raw=privateFile(configPath,uid,131072);
  if(createHash('sha256').update(raw).digest('hex')!==configSha256)
    fail('RC012_OWNER_BOOTSTRAP_CONFIG_CHANGED');
  const config=JSON.parse(raw);
  if(config.instance?.profile!==profileId||config.host!=='127.0.0.1')
    fail('RC012_OWNER_BOOTSTRAP_CORE_PROFILE_MISMATCH');
  const pairDir=resolvePinnedOwnerTunnelDirectory({
    home,profile:selected,ownerUid:uid
  });
  privateDirectory(pairDir,uid);
  const enrolled=readLinuxOwnerTunnelPin({directory:pairDir});
  assertOwnerPairEnrollmentScope({
    selectedProfile:selected,configuredHostId:config.deviceName,
    enrolledProfile:enrolled.profileId,enrolledHostId:enrolled.hostId
  });
  const cert=privateFile(path.join(pairDir,'client.crt'),uid);
  const clientSha=createHash('sha256')
    .update(new X509Certificate(cert).raw).digest('hex');
  if(clientSha!==enrolled.expectedClientLeafDerSha256)
    fail('RC012_OWNER_BOOTSTRAP_CLIENT_CERT_CHANGED');
  const qaScope=process.env.RC012_CORE_BROKER_QA_SCOPE;
  if(qaScope!==undefined&&qaScope!=='NO_EFFECTS')
    fail('RC012_OWNER_BOOTSTRAP_QA_SCOPE_INVALID');
  const witness=resolveLinuxNativeOwnerWitnessPaths({
    home,profile:enrolled.profileId,uid,qa:qaScope==='NO_EFFECTS',
    socketPath:process.env.RC012_OWNER_WITNESS_SOCKET_PATH
  });
  privateDirectory(witness.runtimeDirectory,uid);
  const owner=createLinuxNativeOwnerSessionProvider({ownerIdentityMode:'host-uid-v2'});
  const ownerV2Hash=await owner.resolveOwnerSidHash();
  // The live v1 Tunnel enrollment remains owner-approved. Its real process
  // must be witnessed by the unsandboxed owner-native broker and its signed
  // v2 host-UID claim validated inside the protected Core namespace.
  const signedBroker=await createLinuxSignedBrokerTransport({
    hostId:enrolled.hostId,profileId:enrolled.profileId,
    expectedOwnerSidHash:ownerV2Hash,
    expectedClientLeafDerSha256:clientSha,
    expectedExecutableSha256:enrolled.expectedExecutableSha256,
    pinFile:path.join(pairDir,'owner-tunnel-trust.json'),
    socketPath:witness.socketPath,
    publicKeyPath:witness.publicKeyPath,
    resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  const pairBinding=createV012OwnerPairBindingRoute({
    hostId:enrolled.hostId,profileId:enrolled.profileId,
    ownerSidHash:ownerV2Hash,
    tunnelIdHash:signedBroker.expectedTunnelIdHash
  });
  const securityParent=path.join(home,'.local','state','chatgpt-remote-commander');
  privateDirectory(securityParent,uid);
  const securityDir=path.join(securityParent,'private-pair-security-'+selected);
  fs.mkdirSync(securityDir,{recursive:true,mode:0o700});
  privateDirectory(securityDir,uid);
  return {
    port,
    identity:{
      hostId:enrolled.hostId,profileId:enrolled.profileId,
      principalId:'owner-not-enrolled',
      expectedTunnelIdHash:signedBroker.expectedTunnelIdHash,
      expectedOwnerSidHash:ownerV2Hash,
      resolveTransportIdentity:signedBroker.resolveTransportIdentity
    },
    tls:{
      certificatePem:privateFile(path.join(pairDir,'server.crt'),uid),
      privateKeyPem:privateFile(path.join(pairDir,'server.key'),uid),
      clientCaPem:privateFile(path.join(pairDir,'ca.crt'),uid),
      expectedClientLeafDerSha256:clientSha
    },
    security:{
      directory:securityDir,
      ownerSessionOptions:{ownerIdentityMode:'host-uid-v2'},
      issuer:'commander.local',audience:'remote-commander',
      resolveOwnerRoute:pairBinding.resolveOwnerRoute,
      resolveTrustedToolRoute:denied,
      resolveCurrentOwnerRoute:denied,resolveCurrentWorkerId:denied,
      workerAuthority:{authorizeWorker:denied},
      workerRegistry:{get:denied,isRevoked:denied},withLease:denied
    }
  };
}
