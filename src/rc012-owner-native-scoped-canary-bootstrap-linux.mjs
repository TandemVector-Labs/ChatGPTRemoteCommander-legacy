// Explicit opt-in owner-local read-only Core canary. Uses the SAME enrolled
// account+host Tunnel and real J01/Worker grant registry as v0.12. This is
// NOT a public enrollment endpoint or Full Access. NO_GRANT staging mode is
// deliberately unchanged. No automatic consent, grants, install or cutover.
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
import {deriveWorkerId} from './worker-identity-authority.mjs';
import {normalizeV2Route} from './v2-routing-contract.mjs';
import {createV012NativeOwnerWorkerSecurityFactory}
  from './native-owner-worker-security-factory.mjs';
import {createV012OwnerGrantAdministration}
  from './owner-grant-administration.mjs';
import {createLinuxOwnerWorkerKeyEvidence}
  from './owner-worker-key-evidence-linux.mjs';
import {createOwnerNativeSignedWorkerClient}
  from './owner-worker-signer-client-linux.mjs';
import {createV012OwnerProductionOperationRoute,
  createV012OwnerProductionRouteVerifier,v012ProductionTargetForTool}
  from './production-operation-route.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
// Only explicitly read-only installed tools bypass operation retry identity.
// Unknown/missing annotations fail conservatively; the installed catalog
// separately denies tools absent from its allowlist.
export function isLinuxOwnerProductionMutation(catalog,tool){
  if(!Array.isArray(catalog)||typeof tool!=='string')return true;
  return catalog.find(item=>item?.name===tool)
    ?.annotations?.readOnlyHint!==true;
}
const ident=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const sha=x=>typeof x==='string'&&HEX.test(x);
function privateDir(dir,uid){
  const s=fs.lstatSync(dir);
  if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==uid
    ||(s.mode&0o077)!==0||fs.realpathSync.native(dir)!==dir)
    fail('RC012_CANARY_OWNER_DIRECTORY_UNTRUSTED');
}
function privateFile(p,uid,max=131072){
  const s=fs.lstatSync(p,{bigint:true});
  if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1n
    ||s.uid!==BigInt(uid)||(s.mode&0o077n)!==0n||s.size<12n||s.size>BigInt(max))
    fail('RC012_CANARY_OWNER_FILE_UNTRUSTED');
  return readPinnedFileSync(p,max,s,'RC012_CANARY_OWNER_FILE_UNTRUSTED').toString('utf8');
}
const none=async()=>fail('RC012_CANARY_UNTRUSTED_ACTION_DENIED');
const CANARY_OP='system-status-canary';
const CANARY_TARGET=Object.freeze({kind:'host-shell',id:'system-status'});
const REGISTER_ARGS=['workerId','keyId','deviceProvider','deviceIdHash',
  'tunnelProvider','tunnelIdHash','capabilityPolicyDigest','grantRevision'];

function acceptArguments(tool,args){
  if(!args||typeof args!=='object'||Array.isArray(args)
    ||Object.getPrototypeOf(args)!==Object.prototype
      &&Object.getPrototypeOf(args)!==null)return false;
  const keys=Reflect.ownKeys(args);
  if(tool==='system_status')return keys.length===0;
  if(tool!=='worker.register'||keys.length!==REGISTER_ARGS.length)return false;
  for(const name of REGISTER_ARGS){
    const d=Object.getOwnPropertyDescriptor(args,name);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return false;
  }
  return typeof args.workerId==='string'&&/^cw_[a-f0-9]{64}$/.test(args.workerId)
    &&['keyId','deviceIdHash','tunnelIdHash','capabilityPolicyDigest']
      .every(k=>sha(args[k]))
    &&args.deviceProvider==='native-key-store'
    &&args.tunnelProvider==='openai-secure-mcp-tunnel'
    &&Number.isSafeInteger(args.grantRevision)&&args.grantRevision>=1;
}
// Shared pinned bootstrap internals; the production module MUST opt in
// explicitly and remain distinct from the installed read-only Canary.
export async function createPinnedOwnerPrivatePairBootstrap({
  profileId,configSha256,ownerWorkerRegistry,coreToolCatalog,trustedOwnerRoots
}={},production=false){
  const requestedScope=production
    ?'OWNER_PINNED_OPERATIONS_V1':'OWNER_PINNED_READ_ONLY_CANARY';
  if(process.platform!=='linux'||process.getuid?.()<1
    ||process.env.RC012_OWNER_BOOTSTRAP_SCOPE!==requestedScope
    ||!ident(profileId)||!sha(configSha256)
    ||!ownerWorkerRegistry
    ||['get','register','revoke','isRevoked']
      .some(k=>typeof ownerWorkerRegistry[k]!=='function'))
    fail('RC012_CANARY_OWNER_BOOTSTRAP_REQUIRED');
  const requested=process.env.RC012_OWNER_TUNNEL_PROFILE;
  const port=Number(process.env.RC012_OWNER_PRIVATE_HTTPS_PORT);
  if(!ident(requested)||!Number.isSafeInteger(port)
    ||port<1024||port>65535)
    fail('RC012_CANARY_PAIR_PORT_REQUIRED');
  const uid=process.getuid(),home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.isAbsolute(home)||home==='/'
    ||path.relative(home,os.homedir())!=='')
    fail('RC012_CANARY_OWNER_HOME_UNTRUSTED');
  const selected=selectOwnerEnrollmentProfile({home,requested,ownerUid:uid});
  const configDir=path.join(home,'.local/state/chatgpt-remote-commander/profiles',profileId);
  privateDir(configDir,uid);
  const expectedConfig=path.join(configDir,'config.json');
  if(process.env.REMOTE_COMMANDER_CONFIG!==expectedConfig)
    fail('RC012_CANARY_CONFIG_NOT_PINNED');
  const raw=privateFile(expectedConfig,uid);
  if(createHash('sha256').update(raw).digest('hex')!==configSha256)
    fail('RC012_CANARY_CONFIG_CHANGED');
  const config=JSON.parse(raw);
  const principalId=config.capabilityProfile?.id;
  if(config.instance?.profile!==profileId||config.host!=='127.0.0.1'
    ||!ident(config.deviceName)||!ident(principalId)
    ||principalId==='owner-not-enrolled'
    ||config.durableWorkflows?.enabled!==true)
    fail('RC012_CANARY_PROFILE_CONFIGURATION_INVALID');
  if(production&&(config.capabilityProfile?.explicitlyAuthorized!==true
    ||!['FULL_POWER','FULL_ACCESS'].includes(config.capabilityProfile?.tier)
    ||config.powerMode?.enabled!==true
    ||config.powerMode?.allowShell!==true
    ||config.powerMode?.fullFilesystem!==true
    ||!Array.isArray(coreToolCatalog)
    ||coreToolCatalog.length<1||coreToolCatalog.length>512
    ||!Array.isArray(trustedOwnerRoots)||trustedOwnerRoots.length<1))
    fail('RC012_PRODUCTION_FULL_POWER_OWNER_REQUIRED');
  const productionCatalog=production?coreToolCatalog.filter(item=>
    typeof item?.name==='string'
    &&item.name!=='worker.register'
    &&/^[a-z][a-z0-9_]{0,79}$/.test(item.name)):[];
  if(production&&productionCatalog.length!==coreToolCatalog.length)
    fail('RC012_PRODUCTION_OWNER_CATALOG_INVALID');
  const isMutation=tool=>isLinuxOwnerProductionMutation(productionCatalog,tool);
  const plan=production?createV012OwnerProductionOperationRoute({
    catalog:productionCatalog,isMutation
  }):null;
  const verify=production?createV012OwnerProductionRouteVerifier({
    catalog:productionCatalog,isMutation
  }):null;
  const policyScopes=production?Object.freeze(
    productionCatalog.flatMap(item=>{
      const target=v012ProductionTargetForTool(item.name);
      return target?[Object.freeze({tool:item.name,target})]:[];
    })):null;
  if(production&&(!policyScopes?.length||policyScopes.length>128))
    fail('RC012_PRODUCTION_OWNER_SCOPE_CATALOG_INVALID');
  const trustedWorkflowRoot=production?trustedOwnerRoots[0]:null;
  if(production){
    if(typeof trustedWorkflowRoot!=='string'
      ||!path.isAbsolute(trustedWorkflowRoot)
      ||fs.realpathSync.native(trustedWorkflowRoot)!==trustedWorkflowRoot
      ||!fs.statSync(trustedWorkflowRoot).isDirectory())
      fail('RC012_PRODUCTION_OWNER_WORKFLOW_ROOT_INVALID');
  }
  async function resolveProductionWorkflowRoot(route){
    if(!production||route?.target?.kind!=='workflow-root'
      ||route?.target?.id!=='owner-configured-workflow-roots')
      fail('RC012_PRODUCTION_WORKFLOW_ROUTE_UNTRUSTED');
    return trustedWorkflowRoot;
  }
  const globalLease=config.durableWorkflows.rootLeaseDirectory;
  const commonLease=path.join(home,'.local/state/chatgpt-remote-commander/shared/root-leases');
  if(globalLease!==commonLease)
    fail('RC012_CANARY_GLOBAL_LEASE_NOT_PINNED');
  privateDir(commonLease,uid);
  const pairDir=resolvePinnedOwnerTunnelDirectory({home,profile:selected,ownerUid:uid});
  privateDir(pairDir,uid);
  const enrolled=readLinuxOwnerTunnelPin({directory:pairDir,ownerUid:uid});
  if(enrolled.hostId!==config.deviceName||enrolled.profileId!==selected)
    fail('RC012_CANARY_TUNNEL_PROFILE_HOST_MISMATCH');
  const cert=privateFile(path.join(pairDir,'client.crt'),uid);
  const clientSha=createHash('sha256').update(new X509Certificate(cert).raw).digest('hex');
  if(clientSha!==enrolled.expectedClientLeafDerSha256)
    fail('RC012_CANARY_CLIENT_CERT_CHANGED');
  const qaScope=process.env.RC012_CORE_BROKER_QA_SCOPE;
  if(qaScope!==undefined&&qaScope!=='NO_EFFECTS')
    fail('RC012_CANARY_QA_SCOPE_INVALID');
  const witness=resolveLinuxNativeOwnerWitnessPaths({
    home,profile:enrolled.profileId,uid,qa:qaScope==='NO_EFFECTS',
    socketPath:process.env.RC012_OWNER_WITNESS_SOCKET_PATH
  });
  privateDir(witness.runtimeDirectory,uid);
  const owner=createLinuxNativeOwnerSessionProvider({ownerIdentityMode:'host-uid-v2'});
  const osOwner=await owner.resolveOwnerSidHash();
  const signedBroker=await createLinuxSignedBrokerTransport({
    hostId:enrolled.hostId,profileId:enrolled.profileId,
    expectedOwnerSidHash:osOwner,
    expectedClientLeafDerSha256:clientSha,
    expectedExecutableSha256:enrolled.expectedExecutableSha256,
    pinFile:path.join(pairDir,'owner-tunnel-trust.json'),
    socketPath:witness.socketPath,
    publicKeyPath:witness.publicKeyPath,
    resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  // This is a feasibility check, never owner consent or a Worker grant.
  const currentTransport=await signedBroker.resolveTransportIdentity();
  if(currentTransport.authenticated!==true||currentTransport.controlPlanePollOk!==true)
    fail('RC012_CANARY_TUNNEL_NOT_READY');
  const pairHandle=deriveV101PrivatePairSessionHandle({
    profileId:selected,expectedTunnelIdHash:signedBroker.expectedTunnelIdHash,
    expectedOwnerSidHash:osOwner
  });
  const ownerRoute=Object.freeze({
    hostId:enrolled.hostId,profileId:selected,principalId,
    conversationId:pairHandle,operationId:'owner-bind',
    target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  const canaryRoute=normalizeV2Route({
    hostId:enrolled.hostId,profileId:selected,principalId,
    conversationId:pairHandle,operationId:CANARY_OP,
    target:CANARY_TARGET
  });
  const keyAttestor=createLinuxOwnerWorkerKeyEvidence({
    home,profile:enrolled.profileId,hostId:enrolled.hostId,
    resolveOwnerSidHash:owner.resolveOwnerSidHash,
    resolveTransportIdentity:signedBroker.resolveTransportIdentity,
    ...(production?{approvedOperationScopes:policyScopes}:{})
  });
  const keyProof=await keyAttestor.resolveVerifiedWorkerKey();
  const signer=createOwnerNativeSignedWorkerClient({
    home,profile:enrolled.profileId
  });
  const securityDir=path.join(home,'.local/state/chatgpt-remote-commander/private-pair-security-'+selected);
  privateDir(securityDir,uid);
  const socketDir='/run/user/'+uid+'/rc012-owner-admin-'+selected;
  privateDir(socketDir,uid); // systemd RuntimeDirectory must be owner-provisioned.
  const socketPath=path.join(socketDir,'admin.sock');
  if(Buffer.byteLength(socketPath)>96)
    fail('RC012_CANARY_OWNER_SOCKET_TOO_LONG');
  let stackRef=null;
  async function currentOwnerContext(){
    if(!stackRef)fail('RC012_CANARY_OWNER_STACK_NOT_READY');
    const before=await owner.resolveOwnerSidHash();
    if(before!==osOwner)fail('RC012_CANARY_OWNER_CHANGED');
    const context=await stackRef.nativeSessionBindings.resolveNativeOwnerContext(pairHandle);
    const route=normalizeV2Route(await stackRef.nativeSessionBindings.resolveNativeRoute(pairHandle));
    const after=await owner.resolveOwnerSidHash();
    if(before!==after||context.hostId!==enrolled.hostId||context.profileId!==selected
      ||context.principalId!==principalId||context.conversationId!==pairHandle
      ||route.target.kind!=='desktop-seat'||route.target.id!=='current-owner'
      ||route.operationId!=='owner-bind')
      fail('RC012_CANARY_J01_BINDING_CHANGED');
    return context;
  }
  async function trustedRoute({ownerContext,tool,arguments:args}={}){
    const context=await currentOwnerContext();
    if(!context||context.bindingId!==ownerContext?.bindingId
      ||context.ownerSidHash!==ownerContext.ownerSidHash)
      fail('RC012_CANARY_TOOL_ROUTE_DENIED');
    if(production&&tool!=='worker.register'){
      return plan(Object.freeze({
        nativeRoute:ownerRoute,ownerContext:context,tool,arguments:args
      }));
    }
    if(!acceptArguments(tool,args))
      fail('RC012_CANARY_TOOL_ROUTE_DENIED');
    return canaryRoute;
  }
  async function verifyOperationRoute({route,ownerContext,tool,arguments:args}={}){
    if(!production||tool==='worker.register')return false;
    const current=await currentOwnerContext();
    if(current.bindingId!==ownerContext?.bindingId
      ||current.ownerSidHash!==ownerContext?.ownerSidHash)return false;
    return verify(Object.freeze({
      route,nativeRoute:ownerRoute,ownerContext:current,
      tool,arguments:args
    }))===true;
  }
  const securityFactory=createV012NativeOwnerWorkerSecurityFactory({
    issuer:'commander.local',audience:'remote-commander',
    workerRegistry:ownerWorkerRegistry,
    resolveDeviceIdentity:async()=>{
      const k=await keyAttestor.resolveVerifiedWorkerKey();
      return Object.freeze({source:'native-device-attestor',
        provider:k.deviceProvider,deviceIdHash:k.deviceIdHash,
        ownerSidHash:k.ownerSidHash,verified:true,
        attestedAtMs:k.attestedAtMs,expiresAtMs:k.expiresAtMs});
    },
    resolveCapabilityPolicyDigest:async()=>{
      return (await keyAttestor.resolveVerifiedWorkerKey()).capabilityPolicyDigest;
    },
    resolveTrustedToolRoute:trustedRoute,
    ...(production?{verifyTrustedOperationRoute:verifyOperationRoute}:{}),
    authorizeExactArguments:async({route,tool,arguments:args,ownerContext})=>{
      try{
        if(production&&tool!=='worker.register')
          return await verifyOperationRoute({
            route,ownerContext,tool,arguments:args
          });
        const expected=await trustedRoute({ownerContext,tool,arguments:args});
        return route.hostId===expected.hostId
          &&route.profileId===expected.profileId
          &&route.principalId===expected.principalId
          &&route.conversationId===expected.conversationId
          &&route.operationId===expected.operationId
          &&route.target.kind===expected.target.kind
          &&route.target.id===expected.target.id;
      }catch{return false;}
    },
    resolveCurrentOwnerRoute:async(ownerContext,scope)=>{
      if(production&&scope){
        if(await verifyOperationRoute({
          route:scope.route,ownerContext,tool:scope.tool,
          arguments:scope.arguments
        })!==true)fail('RC012_PRODUCTION_CURRENT_ROUTE_DENIED');
        return scope.route;
      }
      // Native worker enrollment still uses the original fixed control
      // route. Preserve existing canary identity re-checks unchanged.
      if(!production)return trustedRoute({
        ownerContext,tool:'system_status',arguments:{}
      });
      const current=await currentOwnerContext();
      if(current.bindingId!==ownerContext?.bindingId
        ||current.ownerSidHash!==ownerContext?.ownerSidHash)
        fail('RC012_PRODUCTION_CONTROL_ROUTE_OWNER_CHANGED');
      return canaryRoute;
    },
    resolveCurrentWorkerId:async ownerContext=>{
      const c=await currentOwnerContext();
      if(c.bindingId!==ownerContext?.bindingId)
        fail('RC012_CANARY_WORKER_OWNER_CHANGED');
      const k=await keyAttestor.resolveVerifiedWorkerKey();
      return deriveWorkerId({
        hostId:c.hostId,profileId:c.profileId,ownerSidHash:c.ownerSidHash,
        deviceProvider:k.deviceProvider,deviceIdHash:k.deviceIdHash,keyId:k.keyId
      });
    },
    // The production runtime MUST supply the validated host-global lease;
    // a factory without it has no fallback.
    withLease:none
  });
  return Object.freeze({
    port,identity:Object.freeze({
      hostId:enrolled.hostId,profileId:selected,principalId,
      expectedTunnelIdHash:signedBroker.expectedTunnelIdHash,
      expectedOwnerSidHash:osOwner,
      resolveTransportIdentity:signedBroker.resolveTransportIdentity
    }),
    tls:Object.freeze({
      certificatePem:privateFile(path.join(pairDir,'server.crt'),uid),
      privateKeyPem:privateFile(path.join(pairDir,'server.key'),uid),
      clientCaPem:privateFile(path.join(pairDir,'ca.crt'),uid),
      expectedClientLeafDerSha256:clientSha
    }),
    security:Object.freeze({
      productionOperationIdentity:production,
      nativeBindingTtlMs:production?3600000:300000,
      directory:securityDir,
      ownerSessionOptions:Object.freeze({ownerIdentityMode:'host-uid-v2'}),
      issuer:'commander.local',audience:'remote-commander',
      nativeHostLeaseDirectory:commonLease,
      resolveTrustedWorkflowRoot:production?resolveProductionWorkflowRoot:none,
      resolveOwnerRoute:async handle=>{
        if(handle!==pairHandle)fail('RC012_CANARY_PAIR_ROUTE_MISMATCH');
        return ownerRoute;
      },
      bindWorkerToNativeOwner:scope=>{
        stackRef=scope.ownerStack;
        return securityFactory(scope);
      },
      ownerAdminSocketPath:socketPath,
      // Opt-in source only: after the original one-time owner enrollment,
      // restore the SAME SQLite grant after an OS/Core reboot, with NO new
      // desktop/phone prompt. Both real signed Tunnel and real local
      // OS Worker key evidence are refreshed on EVERY restoration/read.
      ...(production?{resolvePersistedOwnerPair:async({
        route:currentRoute,ownerSidHash,sessionHandle
      })=>{
        if(!stackRef||sessionHandle!==pairHandle
          ||currentRoute?.hostId!==enrolled.hostId
          ||currentRoute.profileId!==selected
          ||currentRoute.principalId!==principalId
          ||currentRoute.conversationId!==pairHandle
          ||ownerSidHash!==osOwner)return null;
        const observed=await signedBroker.resolveTransportIdentity();
        if(observed?.authenticated!==true
          ||observed.controlPlanePollOk!==true)return null;
        const proof=await keyAttestor.resolveVerifiedWorkerKey();
        if(proof?.verified!==true||proof.hostId!==enrolled.hostId
          ||proof.profileId!==selected||proof.ownerSidHash!==ownerSidHash
          ||proof.deviceProvider!=='native-key-store')return null;
        const workerId=deriveWorkerId({
          hostId:enrolled.hostId,profileId:selected,
          ownerSidHash,deviceProvider:proof.deviceProvider,
          deviceIdHash:proof.deviceIdHash,keyId:proof.keyId
        });
        return stackRef.grantRegistry.readPersistedOwnerPair({
          hostId:enrolled.hostId,profileId:selected,
          principalId,conversationId:pairHandle,
          workerId,keyId:proof.keyId,ownerSidHash,
          deviceProvider:proof.deviceProvider,
          deviceIdHash:proof.deviceIdHash,
          tunnelProvider:'openai-secure-mcp-tunnel',
          tunnelIdHash:signedBroker.expectedTunnelIdHash,
          capabilityPolicyDigest:proof.capabilityPolicyDigest
        });
      }}:{}),
      createOwnerGrantAdministration:({ownerStack,identity,worker})=>
        createV012OwnerGrantAdministration({
          ownerStack,identity,workerAuthority:worker.workerAuthority,
          ...(production?{workerRegistry:ownerWorkerRegistry,
            signedAutoRenew:true,renewIntervalMs:15000}:{}),
          resolveVerifiedWorkerKey:keyAttestor.resolveVerifiedWorkerKey,
          resolvePinnedCanaryRoute:async({tool,arguments:args,ownerContext})=>{
            // Keep the signed worker.register and native J01 enrollment
            // route tied to the original fixed control-plane canary.
            if(production&&tool==='system_status')return canaryRoute;
            return trustedRoute({ownerContext,tool,arguments:args});
          },
          ...(production?{resolveTrustedOperationScopes:async()=>policyScopes,
            maxOwnerGrantMs:3600000}:{}),
          resolveSignedWorkerEnvelope:({workerContext,grantRevision,expiresAtMs})=>
            signer.sign(Object.freeze({
              hostId:workerContext.hostId,profileId:workerContext.profileId,
              principalId:workerContext.principalId,
              conversationId:workerContext.conversationId,
              bindingId:workerContext.bindingId,
              ownerSidHash:workerContext.ownerSidHash,
              deviceIdHash:workerContext.deviceIdHash,
              tunnelIdHash:workerContext.tunnelIdHash,
              capabilityPolicyDigest:workerContext.capabilityPolicyDigest,
              grantRevision,expiresAtMs
            }))
        })
    })
  });
}

// Existing installed Canary keeps its original strict mode and has no
// broad policy callback. Only the explicit production bootstrap module uses
// createPinnedOwnerPrivatePairBootstrap(...,true).
export function createOwnerPrivatePairBootstrap(args){
 return createPinnedOwnerPrivatePairBootstrap(args,false);
}
