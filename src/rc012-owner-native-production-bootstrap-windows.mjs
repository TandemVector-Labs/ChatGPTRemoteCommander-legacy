// Explicit owner-local Windows production bootstrap for one pre-enrolled
// native Windows user, pinned mTLS Tunnel, existing DPAPI Worker key and the
// installed Core's own grant registry. No install, new key, consent, elevation,
// port switch or public Worker endpoint is performed by this module.
// The legacy NO_GRANT bootstrap remains a separate, unchanged export.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {readBoundHostConfiguration} from './file-write-guard.mjs';
import {ensureWindowsMonitorDirectories}
  from './browser-companion-windows-private.mjs';
import {inspectWindowsEnrolledOwnerPair}
  from './rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';
import {deriveWorkerId} from './worker-identity-authority.mjs';
import {normalizeV2Route} from './v2-routing-contract.mjs';
import {createV012NativeOwnerWorkerSecurityFactory}
  from './native-owner-worker-security-factory.mjs';
import {createV012OwnerGrantAdministration}
  from './owner-grant-administration.mjs';
import {createWindowsOwnerWorkerKeyEvidence,createWindowsOwnerDpapiWorkerReader}
  from './owner-worker-key-evidence-windows.mjs';
import {createWindowsPersistedOwnerPairResolver}
  from './owner-persistent-pair-windows.mjs';
import {createV012OwnerProductionOperationRoute,
  createV012OwnerProductionRouteVerifier,v012ProductionTargetForTool}
  from './production-operation-route.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ident=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const hash=x=>typeof x==='string'&&HEX.test(x);
const none=async()=>fail('RC012_WINDOWS_PRODUCTION_OWNER_OPERATION_DENIED');
const CANARY_OP='system-status-canary';
const CANARY_TARGET=Object.freeze({kind:'host-shell',id:'system-status'});
const REGISTER_ARGS=['workerId','keyId','deviceProvider','deviceIdHash',
  'tunnelProvider','tunnelIdHash','capabilityPolicyDigest','grantRevision'];

function acceptRegistrationArguments(tool,args){
  if(tool!=='worker.register'||!args||typeof args!=='object'
    ||Array.isArray(args)||![Object.prototype,null]
      .includes(Object.getPrototypeOf(args))
    ||Reflect.ownKeys(args).length!==REGISTER_ARGS.length)
    return false;
  for(const field of REGISTER_ARGS){
    const d=Object.getOwnPropertyDescriptor(args,field);
    if(!d||!d.enumerable||!Object.hasOwn(d,'value'))return false;
  }
  return typeof args.workerId==='string'
    &&/^cw_[a-f0-9]{64}$/.test(args.workerId)
    &&['keyId','deviceIdHash','tunnelIdHash','capabilityPolicyDigest']
      .every(k=>hash(args[k]))
    &&args.deviceProvider==='native-key-store'
    &&args.tunnelProvider==='openai-secure-mcp-tunnel'
    &&Number.isSafeInteger(args.grantRevision)&&args.grantRevision>=1;
}
function fixedDirectory(dir){
  if(typeof dir!=='string'||!path.isAbsolute(dir)
    ||path.win32.normalize(fs.realpathSync.native(dir)).toLowerCase()
      !==path.win32.normalize(dir).toLowerCase()
    ||!fs.lstatSync(dir).isDirectory()
    ||fs.lstatSync(dir).isSymbolicLink())
    fail('RC012_WINDOWS_PRODUCTION_ROOT_UNTRUSTED');
}

/** Pure check: the installed Core's exact config, not an MCP field, grants
 * only the previously selected FULL_POWER owner profile. */
export function assertWindowsOwnerProductionConfig({
  config,profileId,hostId,coreToolCatalog,trustedOwnerRoots
}={}){
  if(!config||typeof config!=='object'||Array.isArray(config)
    ||!ident(profileId)||!ident(hostId)
    ||config.instance?.profile!==profileId
    ||config.deviceName?.toLowerCase()!==hostId.toLowerCase()
    ||config.host!=='127.0.0.1'
    ||!ident(config.capabilityProfile?.id)
    ||config.capabilityProfile?.id==='owner-not-enrolled'
    ||config.capabilityProfile?.explicitlyAuthorized!==true
    ||!['FULL_POWER','FULL_ACCESS'].includes(config.capabilityProfile?.tier)
    ||config.powerMode?.enabled!==true
    ||config.powerMode?.allowShell!==true
    ||config.powerMode?.fullFilesystem!==true
    ||config.durableWorkflows?.enabled!==true
    ||typeof config.durableWorkflows.rootLeaseDirectory!=='string'
    ||!path.win32.isAbsolute(config.durableWorkflows.rootLeaseDirectory)
    ||!Array.isArray(trustedOwnerRoots)||trustedOwnerRoots.length<1
    ||!Array.isArray(coreToolCatalog)
    ||coreToolCatalog.length<1||coreToolCatalog.length>512)
    fail('RC012_WINDOWS_PRODUCTION_FULL_POWER_OWNER_REQUIRED');
  const catalog=coreToolCatalog.filter(item=>
    item&&typeof item.name==='string'
    &&item.name!=='worker.register'
    &&/^[a-z][a-z0-9_]{0,79}$/.test(item.name));
  if(catalog.length!==coreToolCatalog.length)
    fail('RC012_WINDOWS_PRODUCTION_CATALOG_INVALID');
  const names=new Set(catalog.map(x=>x.name));
  if(!catalog.length||catalog.length!==names.size)
    fail('RC012_WINDOWS_PRODUCTION_CATALOG_INVALID');
  const scopes=catalog.flatMap(item=>{
    const target=v012ProductionTargetForTool(item.name);
    return target?[Object.freeze({tool:item.name,target})]:[];
  });
  if(!scopes.length||scopes.length>128)
    fail('RC012_WINDOWS_PRODUCTION_SCOPE_CATALOG_INVALID');
  return Object.freeze({
    principalId:config.capabilityProfile.id,
    catalog:Object.freeze(catalog),
    scopes:Object.freeze(scopes),
    rootLeaseDirectory:config.durableWorkflows.rootLeaseDirectory
  });
}

// Only explicit trusted installed read-only annotations bypass request IDs.
// Missing annotations fail conservatively; the installed catalog still denies
// tools absent from its allowlist.
export function isWindowsOwnerProductionMutation(catalog,tool){
  if(!Array.isArray(catalog)||typeof tool!=='string')return true;
  return catalog.find(item=>item?.name===tool)
    ?.annotations?.readOnlyHint!==true;
}

export async function createOwnerPrivatePairBootstrap({
  profileId,configSha256,projectDir,trustedCoreHostId,
  trustedCoreBindAddress,ownerWorkerRegistry,
  coreToolCatalog,trustedOwnerRoots
}={}){
  if(process.platform!=='win32'
    ||process.env.RC012_OWNER_BOOTSTRAP_SCOPE!=='OWNER_PINNED_OPERATIONS_V1'
    ||!ident(profileId)||!hash(configSha256)
    ||!ident(trustedCoreHostId)||trustedCoreBindAddress!=='127.0.0.1'
    ||typeof projectDir!=='string'||!path.isAbsolute(projectDir)
    ||!ownerWorkerRegistry
    ||['get','register','revoke','isRevoked'].some(k=>
      typeof ownerWorkerRegistry[k]!=='function'))
    fail('RC012_WINDOWS_PRODUCTION_BOOTSTRAP_REQUIRED');

  // Shared read-only native baseline enforces exactly the same owner PIN,
  // X.509, private ACL, current WTS seat, executable, listener and heartbeat
  // as the tested NO_GRANT path, without inheriting its no-tool identity.
  const pinned=await inspectWindowsEnrolledOwnerPair({
    profileId,configSha256,trustedCoreHostId,trustedCoreBindAddress
  },'OWNER_PINNED_OPERATIONS_V1');
  const {configRaw}=await readBoundHostConfiguration({
    explicitConfigPath:process.env.REMOTE_COMMANDER_CONFIG,
    defaultConfigPath:path.join(projectDir,'config.json'),
    localConfigPath:path.join(projectDir,'config.local.json')
  });
  if(createHash('sha256').update(configRaw).digest('hex')!==configSha256)
    fail('RC012_WINDOWS_PRODUCTION_CONFIG_CHANGED');
  let config;
  try{config=JSON.parse(configRaw);}catch{
    fail('RC012_WINDOWS_PRODUCTION_CONFIG_INVALID');
  }
  const policy=assertWindowsOwnerProductionConfig({
    config,profileId,hostId:pinned.identity.hostId,
    coreToolCatalog,trustedOwnerRoots
  });
  const principalId=policy.principalId;
  const {owner,sessionHandle,pairDir,roaming,ownerRoot,pairRoot}
    =pinned.native;
  const {hostId,profileId:tunnelProfileId,expectedOwnerSidHash,
    expectedTunnelIdHash,resolveTransportIdentity}=pinned.identity;
  const ownerRoute=Object.freeze({
    hostId,profileId:tunnelProfileId,principalId,
    conversationId:sessionHandle,operationId:'owner-bind',
    target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  const canaryRoute=normalizeV2Route({
    hostId,profileId:tunnelProfileId,principalId,
    conversationId:sessionHandle,operationId:CANARY_OP,
    target:CANARY_TARGET
  });
  const root=trustedOwnerRoots[0];
  fixedDirectory(root);
  async function resolveProductionWorkflowRoot(route){
    if(route?.target?.kind!=='workflow-root'
      ||route.target.id!=='owner-configured-workflow-roots')
      fail('RC012_WINDOWS_PRODUCTION_WORKFLOW_ROUTE_UNTRUSTED');
    fixedDirectory(root);
    return root;
  }
  // Existing shared host lease cannot be replaced by a per-profile lock.
  const lease=policy.rootLeaseDirectory;
  await ensureWindowsMonitorDirectories([lease],{create:false});
  const securityDir=path.join(pairDir,'production-security');
  await ensureWindowsMonitorDirectories([
    ownerRoot,pairRoot,pairDir
  ],{create:false});
  await ensureWindowsMonitorDirectories([securityDir],{create:true});
  fixedDirectory(securityDir);

  const reader=createWindowsOwnerDpapiWorkerReader({
    appData:roaming,profileId:tunnelProfileId,hostId,
    expectedOwnerSidHash,
    expectedClientLeafDerSha256:pinned.tls.expectedClientLeafDerSha256,
    resolveOwnerSidHash:owner.resolveOwnerSidHash
  });
  const evidence=createWindowsOwnerWorkerKeyEvidence({
    hostId,profileId:tunnelProfileId,expectedOwnerSidHash,
    expectedClientLeafDerSha256:pinned.tls.expectedClientLeafDerSha256,
    resolveOwnerSidHash:owner.resolveOwnerSidHash,
    resolveTransportIdentity,resolveNativeWorkerKey:reader.resolveNativeWorkerKey,
    approvedOperationScopes:policy.scopes
  });
  // Source-only native feasibility, not a Worker grant or consent.
  const proof=await evidence.resolveVerifiedWorkerKey();
  if(proof.verified!==true||proof.hostId!==hostId)
    fail('RC012_WINDOWS_PRODUCTION_WORKER_UNVERIFIED');

  const isMutation=tool=>
    isWindowsOwnerProductionMutation(policy.catalog,tool);
  const plan=createV012OwnerProductionOperationRoute({
    catalog:policy.catalog,isMutation
  });
  const verify=createV012OwnerProductionRouteVerifier({
    catalog:policy.catalog,isMutation
  });
  let stackRef=null,resolvePersisted=null;

  async function currentOwnerContext(){
    if(!stackRef)fail('RC012_WINDOWS_PRODUCTION_OWNER_STACK_NOT_READY');
    const before=await owner.resolveOwnerSidHash();
    if(before!==expectedOwnerSidHash)
      fail('RC012_WINDOWS_PRODUCTION_OWNER_CHANGED');
    const context=await stackRef.nativeSessionBindings
      .resolveNativeOwnerContext(sessionHandle);
    const route=normalizeV2Route(await stackRef.nativeSessionBindings
      .resolveNativeRoute(sessionHandle));
    const after=await owner.resolveOwnerSidHash();
    if(after!==before||context.hostId!==hostId
      ||context.profileId!==tunnelProfileId
      ||context.principalId!==principalId
      ||context.conversationId!==sessionHandle
      ||route.operationId!=='owner-bind'
      ||route.target.kind!=='desktop-seat'
      ||route.target.id!=='current-owner')
      fail('RC012_WINDOWS_PRODUCTION_OWNER_BINDING_CHANGED');
    return context;
  }
  async function trustedRoute({ownerContext,tool,arguments:args}={}){
    const context=await currentOwnerContext();
    if(context.bindingId!==ownerContext?.bindingId
      ||context.ownerSidHash!==ownerContext?.ownerSidHash)
      fail('RC012_WINDOWS_PRODUCTION_TOOL_ROUTE_DENIED');
    if(tool==='worker.register'){
      if(!acceptRegistrationArguments(tool,args))
        fail('RC012_WINDOWS_PRODUCTION_REGISTER_ARGUMENTS_INVALID');
      return canaryRoute;
    }
    return plan(Object.freeze({
      nativeRoute:ownerRoute,ownerContext:context,tool,arguments:args
    }));
  }
  async function verifyOperationRoute({route,ownerContext,tool,arguments:args}={}){
    if(tool==='worker.register')return false;
    const context=await currentOwnerContext();
    if(context.bindingId!==ownerContext?.bindingId
      ||context.ownerSidHash!==ownerContext?.ownerSidHash)
      return false;
    return verify(Object.freeze({
      route,nativeRoute:ownerRoute,ownerContext:context,
      tool,arguments:args
    }))===true;
  }
  const securityFactory=createV012NativeOwnerWorkerSecurityFactory({
    issuer:'commander.local',audience:'remote-commander',
    workerRegistry:ownerWorkerRegistry,
    resolveDeviceIdentity:async()=>{
      const k=await evidence.resolveVerifiedWorkerKey();
      return Object.freeze({
        source:'native-device-attestor',
        provider:k.deviceProvider,deviceIdHash:k.deviceIdHash,
        ownerSidHash:k.ownerSidHash,verified:true,
        attestedAtMs:k.attestedAtMs,expiresAtMs:k.expiresAtMs
      });
    },
    resolveCapabilityPolicyDigest:async()=>
      (await evidence.resolveVerifiedWorkerKey()).capabilityPolicyDigest,
    resolveTrustedToolRoute:trustedRoute,
    verifyTrustedOperationRoute:verifyOperationRoute,
    authorizeExactArguments:async({route,tool,arguments:args,ownerContext})=>{
      try{
        if(tool!=='worker.register')
          return await verifyOperationRoute({
            route,tool,arguments:args,ownerContext
          });
        const expected=await trustedRoute({tool,arguments:args,ownerContext});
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
      if(scope){
        if(await verifyOperationRoute({
          route:scope.route,ownerContext,tool:scope.tool,
          arguments:scope.arguments
        })!==true)
          fail('RC012_WINDOWS_PRODUCTION_CURRENT_ROUTE_DENIED');
        return scope.route;
      }
      const current=await currentOwnerContext();
      if(current.bindingId!==ownerContext?.bindingId
        ||current.ownerSidHash!==ownerContext?.ownerSidHash)
        fail('RC012_WINDOWS_PRODUCTION_CONTROL_OWNER_CHANGED');
      return canaryRoute;
    },
    resolveCurrentWorkerId:async ownerContext=>{
      const c=await currentOwnerContext();
      if(c.bindingId!==ownerContext?.bindingId)
        fail('RC012_WINDOWS_PRODUCTION_WORKER_OWNER_CHANGED');
      const k=await evidence.resolveVerifiedWorkerKey();
      return deriveWorkerId({
        hostId:c.hostId,profileId:c.profileId,
        ownerSidHash:c.ownerSidHash,deviceProvider:k.deviceProvider,
        deviceIdHash:k.deviceIdHash,keyId:k.keyId
      });
    },
    withLease:none
  });

  return Object.freeze({
    port:pinned.port,
    identity:Object.freeze({
      hostId,profileId:tunnelProfileId,principalId,
      expectedTunnelIdHash,expectedOwnerSidHash,resolveTransportIdentity,
      // A verified bootstrap proof is metadata-only and expires promptly.
      startupOwnerTransportProof:pinned.identity.startupOwnerTransportProof
    }),
    tls:pinned.tls,
    security:Object.freeze({
      productionOperationIdentity:true,
      // Only this installed, owner-pinned Production path may request Hello.
      // Native J01 and Signed Worker remain separate independent checks.
      ownerSessionOptions:Object.freeze({nativeHelloApproval:'OWNER_PINNED_OPERATIONS_V1'}),
      nativeBindingTtlMs:3600000,directory:securityDir,
      issuer:'commander.local',audience:'remote-commander',
      nativeHostLeaseDirectory:lease,
      ownerAdminWindowsDirectory:securityDir,
      resolveTrustedWorkflowRoot:resolveProductionWorkflowRoot,
      resolveOwnerRoute:async handle=>{
        if(handle!==sessionHandle)
          fail('RC012_WINDOWS_PRODUCTION_PAIR_ROUTE_MISMATCH');
        return ownerRoute;
      },
      bindWorkerToNativeOwner:scope=>{
        stackRef=scope.ownerStack;
        resolvePersisted=createWindowsPersistedOwnerPairResolver({
          hostId,profileId:tunnelProfileId,principalId,
          sessionHandle,expectedOwnerSidHash,expectedTunnelIdHash,
          resolveOwnerSidHash:owner.resolveOwnerSidHash,
          resolveTransportIdentity,
          resolveVerifiedWorkerKey:evidence.resolveVerifiedWorkerKey,
          grantRegistry:scope.ownerStack.grantRegistry
        });
        return securityFactory(scope);
      },
      resolvePersistedOwnerPair:async request=>{
        if(!resolvePersisted)
          fail('RC012_WINDOWS_PRODUCTION_PERSISTED_RESOLVER_NOT_READY');
        return resolvePersisted(request);
      },
      createOwnerGrantAdministration:({ownerStack,identity,worker})=>
        createV012OwnerGrantAdministration({
          ownerStack,identity,workerAuthority:worker.workerAuthority,
          workerRegistry:ownerWorkerRegistry,
          signedAutoRenew:true,renewIntervalMs:15000,
          maxOwnerGrantMs:3600000,
          resolveTrustedOperationScopes:async()=>policy.scopes,
          resolveVerifiedWorkerKey:evidence.resolveVerifiedWorkerKey,
          resolvePinnedCanaryRoute:async({
            tool,arguments:args,ownerContext
          })=>tool==='system_status'?canaryRoute
            :trustedRoute({tool,arguments:args,ownerContext}),
          resolveSignedWorkerEnvelope:({workerContext,grantRevision,expiresAtMs})=>
            reader.signTrustedIntent(Object.freeze({
              hostId:workerContext.hostId,profileId:workerContext.profileId,
              principalId:workerContext.principalId,
              conversationId:workerContext.conversationId,
              bindingId:workerContext.bindingId,
              ownerSidHash:workerContext.ownerSidHash,
              deviceIdHash:workerContext.deviceIdHash,
              tunnelIdHash:workerContext.tunnelIdHash,
              capabilityPolicyDigest:workerContext.capabilityPolicyDigest,
              grantRevision,expiresAtMs
            }),evidence.resolveVerifiedWorkerKey)
        })
    })
  });
}
