import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {MutationIdempotencyStore} from '../src/mutation-idempotency.mjs';
import {readText} from '../src/tools-v0.3.mjs';
import {canonicalizeRoots} from '../src/security-v0.3.mjs';
import {createV2PrivatePairOperationGate} from '../src/v2-private-pair-operation-gate.mjs';
import {createV2PrivateSignedWorkerGrantAdapter} from '../src/v2-private-signed-worker-grant-adapter.mjs';
import {V2GrantRegistry} from '../src/v2-grant-registry.mjs';
import {WorkflowStore} from '../src/workflow-store.mjs';
import {createWorkflowStoreWorkerIdentityRegistry}
  from '../src/worker-identity-store.mjs';
import {deriveWorkerId,createWorkerIdentityAuthority}
  from '../src/worker-identity-authority.mjs';
import {createV012PrivateNativeWorkerGrantAdapter}
  from '../src/v012-private-native-worker-adapter.mjs';
import {deriveV101PrivatePairSessionHandle}
  from '../src/v101-private-pair-native-owner-stack.mjs';
import {createV012NativeOwnerWorkerSecurityFactory}
  from '../src/v012-native-owner-worker-security-factory.mjs';
import {createV012OwnerProductionOperationRoute,createV012OwnerProductionRouteVerifier}
  from '../src/v012-production-operation-route.mjs';

const OWNER='a'.repeat(64),TUNNEL='b'.repeat(64);
const DEVICE='c'.repeat(64),POLICY='d'.repeat(64);
const sha=data=>createHash('sha256').update(data).digest('hex');

function fixture({dynamic=false}={}){
  // ALL consent and device/tunnel attestation fixtures below are synthetic.
  // Never claim this test enrolls the live ChatGPT account or OS key.
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-native-worker-'));
  const state={now:Date.now(),ownerSidHash:OWNER,bound:true,
    bindingId:'e'.repeat(64),allow:true,routeVersion:1};
  const identity={
    hostId:'qa-host',profileId:'qa-profile',principalId:'qa-account',
    expectedTunnelIdHash:TUNNEL,expectedOwnerSidHash:OWNER
  };
  const pair=deriveV101PrivatePairSessionHandle({
    profileId:identity.profileId,expectedTunnelIdHash:TUNNEL,
    expectedOwnerSidHash:OWNER
  });
  const owner=()=>({
    source:'native-owner-attested',hostId:identity.hostId,
    profileId:identity.profileId,principalId:identity.principalId,
    conversationId:pair,bindingId:state.bindingId,
    ownerSidHash:OWNER,expiresAtMs:state.now+120000
  });
  const nativeRoute=()=>({
    hostId:identity.hostId,profileId:identity.profileId,
    principalId:identity.principalId,conversationId:pair,
    operationId:'owner-bind',
    target:{kind:'desktop-seat',id:'current-owner'}
  });
  const route=()=>({...nativeRoute(),operationId:'qa-operation',
    target:{kind:'workflow-root',id:'qa-disposable-fixture'}});
  const grants=new V2GrantRegistry({
    directory:path.join(root,'grants'),now:()=>state.now,
    authorizeAdministration:async()=>true
  });
  const workflow=new WorkflowStore({
    directory:path.join(root,'workflow'),
    rootLeaseDirectory:path.join(root,'global-root-leases'),
    allowedRoots:[root],device:'qa-owned-fixture',
    configSha256:'1'.repeat(64),authority:{profileId:'qa-profile'}
  });
  const workerRegistry=createWorkflowStoreWorkerIdentityRegistry(workflow);
  const readBound=async()=>{
    if(!state.bound)throw Error('NATIVE_J01_NOT_BOUND');
    return owner();
  };
  const stack={
    nativeSessionBindings:{
      resolveNativeOwnerContext:readBound,
      resolveNativeRoute:async()=>{await readBound();return nativeRoute();}
    },
    resolveOwnerContext:async()=>({...await readBound(),tunnelIdHash:TUNNEL}),
    readCurrentOwnerSidHash:async()=>state.ownerSidHash,
    grantRegistry:grants
  };
  const routeCatalog=[{name:'read_text'}];
  const productionPlan=createV012OwnerProductionOperationRoute({
    catalog:routeCatalog,isMutation:()=>false
  });
  const productionVerify=createV012OwnerProductionRouteVerifier({
    catalog:routeCatalog,isMutation:()=>false
  });
  const adapter=createV012PrivateNativeWorkerGrantAdapter({
    ownerStack:stack,identity,now:()=>state.now,
    resolveTrustedToolRoute:async({nativeRoute:r,ownerContext,tool,arguments:args})=>
      dynamic&&tool==='read_text'
        ?productionPlan({nativeRoute:r,ownerContext,tool,arguments:args})
        :({
          ...r,operationId:state.routeVersion===1?'qa-operation':'changed-operation',
          target:{kind:'workflow-root',id:'qa-disposable-fixture'}
        }),
    ...(dynamic?{verifyTrustedOperationRoute:productionVerify}:{}),
    authorizeExactArguments:async({tool,arguments:args})=>
      state.allow&&['worker.register','worker.revoke','read_text'].includes(tool)
      &&(tool!=='read_text'||args.path==='qa-fixture.txt')
  });
  const keys=generateKeyPairSync('ed25519');
  const publicDer=keys.publicKey.export({type:'spki',format:'der'});
  const keyId=sha(publicDer);
  const workerId=deriveWorkerId({
    hostId:identity.hostId,profileId:identity.profileId,
    ownerSidHash:OWNER,deviceProvider:'native-key-store',
    deviceIdHash:DEVICE,keyId
  });
  const workerContext={
    hostId:identity.hostId,profileId:identity.profileId,
    principalId:identity.principalId,conversationId:pair,
    bindingId:state.bindingId,workerId,keyId,ownerSidHash:OWNER,
    deviceProvider:'native-key-store',deviceIdHash:DEVICE,
    tunnelProvider:'openai-secure-mcp-tunnel',tunnelIdHash:TUNNEL,
    capabilityPolicyDigest:POLICY
  };
  const authority=createWorkerIdentityAuthority({
    hostId:identity.hostId,profileId:identity.profileId,
    issuer:'commander.local',audience:'remote-commander',
    resolveOwnerContext:adapter.resolveOwnerContext,
    resolveOwnerGrant:adapter.resolveOwnerGrant,
    authorizeExactInvocation:adapter.authorizeExactInvocation,
    resolveCapabilityPolicyDigest:async()=>POLICY,
    resolveDeviceIdentity:async()=>({
      source:'native-device-attestor',provider:'native-key-store',
      deviceIdHash:DEVICE,ownerSidHash:OWNER,verified:true,
      attestedAtMs:state.now-1000,expiresAtMs:state.now+100000
    }),
    resolveTransportIdentity:async()=>({
      source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
      profileId:identity.profileId,tunnelIdHash:TUNNEL,ownerSidHash:OWNER,
      authenticated:true,controlPlanePollOk:true,healthzStatus:200,
      readyzStatus:200,lastPollAtMs:state.now-1000,
      expiresAtMs:state.now+100000
    }),
    registry:workerRegistry,now:()=>state.now
  });
  async function enable(){
    await grants.changeWorkerGrant({
      workerContext,status:'ACTIVE',expectedRevision:0,actor:identity.principalId,
      reason:'synthetic owner QA consent only',expiresAtMs:state.now+110000
    });
    for(const tool of ['worker.register','read_text','worker.revoke']){
      await grants.change({route:route(),tool,status:'ENABLED',
        expectedRevision:0,actor:identity.principalId,
        reason:'synthetic QA exact scope only'});
      await grants.changeWorkerToolGrant({
        route:route(),workerContext,tool,status:'ENABLED',
        expectedRevision:0,actor:identity.principalId,
        reason:'synthetic QA worker exact tool only',
        expiresAtMs:state.now+110000
      });
    }
  }
  const close=()=>{
    workflow.close();grants.close();
    fs.rmSync(root,{recursive:true,force:true});
  };
  return {root,state,identity,stack,adapter,grants,workflow,workerRegistry,authority,
    keys,workerId,workerContext,pair,route,enable,close,
    productionPlan,productionVerify,nativeRoute,owner};
}

test('one-Tunnel private pair registers a real Ed25519 worker in durable registry after exact native owner grants, then revokes',async()=>{
  const f=fixture();
  try{
    assert.match(f.pair,/^pair-[a-f0-9]{32}$/);
    assert.equal(f.adapter.pairSessionHandle,f.pair);
    await assert.rejects(f.authority.registerWorker({privateKey:f.keys.privateKey}));
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,0);
    await f.enable();
    const enrolled=await f.authority.registerWorker({privateKey:f.keys.privateKey});
    assert.equal(enrolled.claims.workerId,f.workerId);
    assert.equal(enrolled.claims.conversationId,f.pair);
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,1);
    const action={workerId:f.workerId,
      invocation:{tool:'read_text',arguments:{path:'qa-fixture.txt'}}};
    const authorized=await f.authority.authorizeWorker(action);
    assert.equal(authorized.authorized,true);
    assert.equal(authorized.grantRevision,1);
    const revoked=await f.authority.revokeWorker({
      workerId:f.workerId,reasonCode:'qa-owner-revoke'
    });
    assert.equal(revoked.revoked,true);
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,2);
    await assert.rejects(f.authority.authorizeWorker(action),
      {code:'WORKER_IDENTITY_REVOKED'});
  }finally{f.close();}
});

test('pair J01 owner epoch, exact tool policy, pair source and operation target are mandatory on every action',async()=>{
  for(const kind of ['no-j01','owner-changed','wrong-tool-args',
    'policy-denied','operation-changed','binding-rotated']){
    const f=fixture();
    try{
      await f.enable();
      const registration=await f.authority.registerWorker({
        privateKey:f.keys.privateKey
      });
      assert.equal(registration.claims.bindingId,f.state.bindingId);
      if(kind==='no-j01')f.state.bound=false;
      if(kind==='owner-changed')f.state.ownerSidHash='f'.repeat(64);
      if(kind==='policy-denied')f.state.allow=false;
      if(kind==='operation-changed')f.state.routeVersion=2;
      if(kind==='binding-rotated')f.state.bindingId='f'.repeat(64);
      const action={workerId:f.workerId,invocation:{
        tool:'read_text',arguments:{
          path:kind==='wrong-tool-args'?'ungranted.txt':'qa-fixture.txt'
        }
      }};
      await assert.rejects(f.authority.authorizeWorker(action),
        /WORKER_IDENTITY_|V012_NATIVE_WORKER_/);
    }finally{f.close();}
  }
});


test('owner-context refusals identify fixed read stage but never expose native or caller values',async()=>{
 const f=fixture();
 const prior=process.stderr.write;
 const observed=[];
 try{
  process.stderr.write=function(chunk){observed.push(String(chunk));return true;};
  f.state.bound=false;
  for(let n=0;n<3;n++)await assert.rejects(f.adapter.resolveOwnerContext(),
   {code:'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED'});
  assert.deepEqual(observed,['RC012_NATIVE_WORKER_OWNER_DENIAL BINDING_READ\n']);
  f.state.bound=true;
  const orig=f.stack.resolveOwnerContext;
  f.stack.resolveOwnerContext=async()=>({...await orig(),tunnelIdHash:'0'.repeat(64)});
  await assert.rejects(f.adapter.resolveOwnerContext(),
   {code:'V012_NATIVE_WORKER_OWNER_CONTEXT_REQUIRED'});
  assert.deepEqual(observed,[
   'RC012_NATIVE_WORKER_OWNER_DENIAL BINDING_READ\n',
   'RC012_NATIVE_WORKER_OWNER_DENIAL PAIR_CONTEXT\n'
  ]);
  assert.ok(observed.every(line=>!line.includes(OWNER)&&!line.includes(TUNNEL)));
 }finally{process.stderr.write=prior;f.close();}
});

test('production binding composes real signed Worker, durable grants and receipt store through exact operation gate',async()=>{
  const f=fixture();
  let receipts;
  try{
    receipts=new MutationIdempotencyStore({
      directory:path.join(f.root,'receipts'),scope:'native-worker-integration-fixture'
    });
    // Only disposable test resources; no production owner, tunnel, key or lease.

    fs.writeFileSync(path.join(f.root,'qa-fixture.txt'),'native-worker-exact-read-fixture');
    // Windows CI temporary directories may be junction/alias paths.
    // Resolve the test root without relaxing the real Core containment check.
    const canonicalRoots=await canonicalizeRoots([f.root]);
    const factory=createV012NativeOwnerWorkerSecurityFactory({
      issuer:'commander.local',audience:'remote-commander',
      workerRegistry:f.workerRegistry,
      resolveDeviceIdentity:async()=>({
        source:'native-device-attestor',provider:'native-key-store',
        deviceIdHash:DEVICE,ownerSidHash:OWNER,verified:true,
        attestedAtMs:f.state.now-1000,expiresAtMs:f.state.now+100000
      }),
      resolveCapabilityPolicyDigest:async()=>POLICY,
      resolveTrustedToolRoute:async({nativeRoute:r})=>({
        ...r,operationId:f.state.routeVersion===1
          ?'qa-operation':'changed-operation',
        target:{kind:'workflow-root',id:'qa-disposable-fixture'}
      }),
      authorizeExactArguments:async({tool,arguments:args})=>
        f.state.allow&&['worker.register','worker.revoke','read_text'].includes(tool)
        &&(tool!=='read_text'||args.path==='qa-fixture.txt'),
      resolveCurrentOwnerRoute:async()=>f.route(),
      resolveCurrentWorkerId:async()=>f.workerId,
      // Single-process test fixture ONLY. Production must supply a machine-global lease.
      withLease:async(_resource,work)=>work(),
      now:()=>f.state.now
    });
    const identity={...f.identity,resolveTransportIdentity:async()=>({
      source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
      profileId:f.identity.profileId,tunnelIdHash:TUNNEL,ownerSidHash:OWNER,
      authenticated:true,controlPlanePollOk:true,healthzStatus:200,
      readyzStatus:200,lastPollAtMs:f.state.now-1000,
      expiresAtMs:f.state.now+100000
    })};
    assert.throws(()=>factory({ownerStack:f.stack,identity}),
      {code:'V012_NATIVE_WORKER_CURRENT_OWNER_REQUIRED'});
    assert.throws(()=>factory({
      ownerStack:f.stack,identity:f.identity,receiptStore:receipts
    }),{code:'V012_NATIVE_WORKER_CURRENT_OWNER_REQUIRED'});
    const bound=factory({ownerStack:f.stack,identity,receiptStore:receipts});
    const verifyExactNativeGrant=createV2PrivateSignedWorkerGrantAdapter({
      ...f.identity,issuer:'commander.local',audience:'remote-commander',
      workerRegistry:bound.workerRegistry,workerAuthority:bound.workerAuthority,
      resolveCurrentOwnerRoute:bound.resolveCurrentOwnerRoute,
      resolveCurrentWorkerId:bound.resolveCurrentWorkerId,now:()=>f.state.now
    });
    let effects=0;
    const gate=createV2PrivatePairOperationGate({
      ...f.identity,now:()=>f.state.now,
      attestTransport:async()=>({authenticated:true,
        peerType:'owner-pinned-private-tunnel-mtls',
        sessionSource:'native-owner-private-pair'}),
      resolveOwnerContext:()=>f.stack.resolveOwnerContext(),
      readCurrentOwnerSidHash:f.stack.readCurrentOwnerSidHash,
      verifyExactNativeGrant,withLease:bound.withLease,receiptStore:receipts,
      execute:async(_route,args,tool)=>{
        assert.equal(tool,'read_text');
        effects++;
        return readText({roots:canonicalRoots,auditLog:path.join(f.root,'audit.jsonl'),
          config:{allowedRoots:canonicalRoots,maxReadBytes:524288,
            powerMode:{enabled:false,fullFilesystem:false}}},args);
      }
    });
    const invoke=(filename='qa-fixture.txt')=>gate.execute({
      request:{},route:f.route(),tool:'read_text',arguments:{path:filename}
    });
    await assert.rejects(invoke(),{code:'V2_GRANT_REQUIRED'});
    assert.equal(effects,0);
    assert.equal(bound.receiptStore,receipts);
    assert.equal(bound.workerRegistry,f.workerRegistry);
    assert.equal(bound.resolveCurrentWorkerId instanceof Function,true);
    await assert.rejects(bound.workerAuthority.registerWorker({
      privateKey:f.keys.privateKey
    }),/WORKER_IDENTITY_/);
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,0);
    await f.enable();
    const registered=await bound.workerAuthority.registerWorker({
      privateKey:f.keys.privateKey
    });
    assert.equal(registered.claims.workerId,f.workerId);
    const action={workerId:f.workerId,invocation:{
      tool:'read_text',arguments:{path:'qa-fixture.txt'}
    }};
    assert.equal((await bound.workerAuthority.authorizeWorker(action)).authorized,true);
    await assert.rejects(invoke('not-granted.txt'),{code:'V2_GRANT_REQUIRED'});
    assert.equal(effects,0);
    assert.equal((await invoke()).text,'native-worker-exact-read-fixture');
    assert.equal((await invoke()).text,'native-worker-exact-read-fixture');
    assert.equal(effects,1,'durable receipt must prevent duplicate effect');
    await bound.workerAuthority.revokeWorker({
      workerId:f.workerId,reasonCode:'native-qa-owner-revocation'
    });
    await assert.rejects(bound.workerAuthority.authorizeWorker(action),
      {code:'WORKER_IDENTITY_REVOKED'});
    await assert.rejects(invoke(),{code:'V2_GRANT_REQUIRED'});
    assert.equal(effects,1);
  }finally{try{receipts?.close();}finally{f.close();}}
});

test('production Worker factory refuses incomplete native authority before any grant',()=>{
  const defaults={
    issuer:'commander.local',audience:'remote-commander',
    workerRegistry:{get:async()=>null,register:async()=>null,
      revoke:async()=>null,isRevoked:async()=>false},
    resolveDeviceIdentity:async()=>null,
    resolveCapabilityPolicyDigest:async()=>null,
    resolveTrustedToolRoute:async()=>null,
    authorizeExactArguments:async()=>false,
    resolveCurrentOwnerRoute:async()=>null,
    resolveCurrentWorkerId:async()=>null,
    withLease:async()=>null
  };
  for(const bad of [
    {workerRegistry:{get:async()=>null}},
    {resolveDeviceIdentity:null},
    {resolveTrustedToolRoute:null},
    {withLease:null}
  ])assert.throws(()=>createV012NativeOwnerWorkerSecurityFactory({
    ...defaults,...bad
  }),{code:'V012_NATIVE_WORKER_SECURITY_FACTORY_REQUIRED'});
});

test('durable native Worker revocation during final route lookup fails closed',async()=>{
  const f=fixture();
  try{
    await f.enable();
    await f.authority.registerWorker({privateKey:f.keys.privateKey});
    let routeChecks=0;
    const check=createV2PrivateSignedWorkerGrantAdapter({
      ...f.identity,
      issuer:'commander.local',audience:'remote-commander',
      workerAuthority:f.authority,workerRegistry:f.workerRegistry,
      resolveCurrentWorkerId:async()=>f.workerId,
      resolveCurrentOwnerRoute:async()=>{
        // Revoke in the real journal after WorkerIdentityAuthority has
        // already returned "authorized", but before final signed readback.
        if(++routeChecks===2){
          const receipt=await f.authority.revokeWorker({
            workerId:f.workerId,reasonCode:'race-final-route'
          });
          assert.equal(receipt.revoked,true);
        }
        return f.route();
      },
      now:()=>f.state.now
    });
    assert.equal(await check({
      route:f.route(),tool:'read_text',arguments:{path:'qa-fixture.txt'},
      ownerContext:await f.stack.resolveOwnerContext(f.pair)
    }),false);
    assert.equal(routeChecks,2);
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,2,
      'real durable journal must record registration plus revocation');
  }finally{f.close();}
});

test('durable WorkerIdentityAuthority cannot authorize after revocation at final get',async()=>{
  const f=fixture();
  try{
    await f.enable();
    const registration=await f.authority.registerWorker({
      privateKey:f.keys.privateKey
    });
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,1);
    let reads=0;
    const registry={
      ...f.workerRegistry,
      get:async workerId=>{
        const envelope=await f.workerRegistry.get(workerId);
        if(++reads===2){
          const revoked=await f.authority.revokeWorker({
            workerId:f.workerId,reasonCode:'during-authority-final-read'
          });
          assert.equal(revoked.revoked,true);
        }
        return envelope;
      }
    };
    const authority=createWorkerIdentityAuthority({
      hostId:f.identity.hostId,profileId:f.identity.profileId,
      issuer:'commander.local',audience:'remote-commander',
      resolveOwnerContext:f.adapter.resolveOwnerContext,
      resolveOwnerGrant:f.adapter.resolveOwnerGrant,
      authorizeExactInvocation:f.adapter.authorizeExactInvocation,
      resolveCapabilityPolicyDigest:async()=>POLICY,
      resolveDeviceIdentity:async()=>({
        source:'native-device-attestor',provider:'native-key-store',
        deviceIdHash:DEVICE,ownerSidHash:OWNER,verified:true,
        attestedAtMs:f.state.now-1000,expiresAtMs:f.state.now+100000
      }),
      resolveTransportIdentity:async()=>({
        source:'native-tunnel-attestor',provider:'openai-secure-mcp-tunnel',
        profileId:f.identity.profileId,tunnelIdHash:TUNNEL,
        ownerSidHash:OWNER,authenticated:true,
        controlPlanePollOk:true,healthzStatus:200,readyzStatus:200,
        lastPollAtMs:f.state.now-1000,expiresAtMs:f.state.now+100000
      }),
      registry,now:()=>f.state.now
    });
    await assert.rejects(authority.authorizeWorker({
      workerId:f.workerId,invocation:{
        tool:'read_text',arguments:{path:'qa-fixture.txt'}
      }
    }),{code:'WORKER_IDENTITY_REVOKED'});
    assert.equal(reads,2);
    assert.equal(registration.claims.workerId,f.workerId);
    assert.equal(f.workflow.workerIdentityJournalStatus().eventCount,2);
  }finally{f.close();}
});

test('dynamic production route propagates across Ed25519 authority and private adapter with one policy scope',async()=>{
 const f=fixture({dynamic:true});
 try{
  await f.enable();
  await f.authority.registerWorker({privateKey:f.keys.privateKey});
  await f.grants.changeWorkerOperationPolicy({
   workerContext:f.workerContext,scopes:[
    {tool:'read_text',target:{kind:'host-shell',id:'core-direct'}}
   ],status:'ENABLED',actor:f.identity.principalId,
   reason:'Synthetic native policy only',expiresAtMs:f.state.now+40000
  });
  const args={path:'qa-fixture.txt'};
  const route=f.productionPlan({nativeRoute:f.nativeRoute(),
   ownerContext:f.owner(),tool:'read_text',arguments:args});
  const authorized=await f.authority.authorizeWorker({
   workerId:f.workerId,operationRoute:route,
   invocation:{tool:'read_text',arguments:args}
  });
  assert.equal(authorized.authorized,true);
  const signedGrant=createV2PrivateSignedWorkerGrantAdapter({
   ...f.identity,issuer:'commander.local',audience:'remote-commander',
   workerAuthority:f.authority,workerRegistry:f.workerRegistry,
   resolveCurrentWorkerId:async()=>f.workerId,
   resolveCurrentOwnerRoute:async(owner,scope)=>{
    if(!f.productionVerify({
      nativeRoute:f.nativeRoute(),ownerContext:f.owner(),
      route:scope.route,tool:scope.tool,arguments:scope.arguments
    }))throw Error('PRODUCTION_ROUTE_CHANGED');
    return scope.route;
   },
   now:()=>f.state.now
  });
  assert.equal(await signedGrant({
   route,tool:'read_text',arguments:args,
   ownerContext:await f.stack.resolveOwnerContext(f.pair)
  }),true);
  assert.equal(await signedGrant({
   route:{...route,operationId:'caller-forged'},
   tool:'read_text',arguments:args,
   ownerContext:await f.stack.resolveOwnerContext(f.pair)
  }),false);
  await f.grants.changeWorkerOperationPolicy({
   workerContext:f.workerContext,scopes:[
    {tool:'read_text',target:{kind:'host-shell',id:'core-direct'}}
   ],status:'REVOKED',actor:f.identity.principalId,
   reason:'Synthetic owner policy revocation',expiresAtMs:null
  });
  assert.equal(await signedGrant({
   route,tool:'read_text',arguments:args,
   ownerContext:await f.stack.resolveOwnerContext(f.pair)
  }),false);
 }finally{f.close();}
});
