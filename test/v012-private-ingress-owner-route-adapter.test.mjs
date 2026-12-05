import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createV2PrivatePairMcpIngress} from '../src/v2-private-pair-mcp-http-ingress.mjs';
import {createV012PrivateIngressOwnerRouteAdapter} from '../src/v012-private-ingress-owner-route-adapter.mjs';
const owner=Object.freeze({source:'native-owner-attested',hostId:'pc1',profileId:'owner',principalId:'account',conversationId:'pair-a',bindingId:'ab'.repeat(16),ownerSidHash:'a'.repeat(64),tunnelIdHash:'b'.repeat(64),expiresAtMs:9999999999999});
const binding=Object.freeze({hostId:'pc1',profileId:'owner',principalId:'account',conversationId:'pair-a',operationId:'owner-bind',target:{kind:'desktop-seat',id:'current-owner'}});
const canary=Object.freeze({...binding,operationId:'system-status-canary',target:{kind:'host-shell',id:'system-status'}});
function send(ingress,params){
 const body=Buffer.from(JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'system_status',arguments:{},...params}}));
 let pushed=false;
 const req=new Readable({read(){if(!pushed){pushed=true;this.push(body);this.push(null);}}});
 req.socket={encrypted:true,authorized:true};req.url='/mcp';req.method='POST';req.rawHeaders=['Content-Type','application/json'];
 const res={status:null,body:''};res.writeHead=status=>{res.status=status};res.end=data=>{res.body=String(data??'')};
 return ingress.handle(req,res).then(()=>res);
}
function gateway({adapter,resolveOwnerContext=async()=>owner}={}){
 const state={nativeOwnerReads:0,admitted:0};
 const ownerStack={
  requestOwnerBinding:async()=>({}),
  resolveOwnerContext:async h=>{state.nativeOwnerReads++;return resolveOwnerContext(h)},
  nativeSessionBindings:{resolveNativeRoute:async()=>binding}
 };
 const trustedRoute=async({ownerContext,tool,arguments:args})=>{
  if(ownerContext?.bindingId!==owner.bindingId||ownerContext?.ownerSidHash!==owner.ownerSidHash
    ||tool!=='system_status'||Object.keys(args).length!==0)
   throw Object.assign(Error('must not leak private data'),{code:'RC012_CANARY_TOOL_ROUTE_DENIED'});
  return canary;
 };
 const routeResolver=adapter
   ?createV012PrivateIngressOwnerRouteAdapter({
      resolveOwnerContext:h=>ownerStack.resolveOwnerContext(h),
      resolveTrustedToolRoute:trustedRoute
    })
   :trustedRoute;
 const ingress=createV2PrivatePairMcpIngress({
  attestTransport:async()=>({authenticated:true,peerType:'owner-pinned-private-tunnel-mtls',sessionSource:'native-owner-private-pair'}),
  resolveTrustedConversation:async()=>({source:'native-owner-pair-attested',sessionHandle:'pair-a'}),
  ownerStack,
  operationGate:{execute:async({route,tool})=>{state.admitted++; assert.equal(route.hostId,canary.hostId);assert.equal(route.conversationId,canary.conversationId);assert.equal(route.operationId,canary.operationId);assert.equal(route.target.kind,canary.target.kind);assert.equal(route.target.id,canary.target.id);assert.equal(tool,'system_status');return {version:'0.12.0-test'}}},
  trustedToolCatalog:[{name:'system_status',description:'Read status',inputSchema:{type:'object',additionalProperties:false,properties:{}}}],
  validateToolInput:async()=>true,
  resolveTrustedToolRoute:routeResolver
 });
 return {ingress,state};
}
test('baseline canary drops ownerContext before route callback and fails closed',async()=>{
 const f=gateway({adapter:false});
 const r=await send(f.ingress);
 assert.equal(r.status,503);
 assert.deepEqual(JSON.parse(r.body),{error:'private_owner_admission_unavailable'});
 assert.equal(f.state.admitted,0);
});
test('native ingress adapter resolves verified ownerContext and admits exact system_status',async()=>{
 const f=gateway({adapter:true});
 const r=await send(f.ingress);
 assert.equal(r.status,200,JSON.stringify({body:r.body,state:f.state}));
 assert.equal(f.state.nativeOwnerReads,1);
 assert.equal(f.state.admitted,1);
 assert.doesNotMatch(r.body,/bindingId|ownerSidHash|must not leak/i);
});
test('native ingress adapter rejects mismatched owner context without tool or credential leakage',async()=>{
 const f=gateway({adapter:true,resolveOwnerContext:async()=>({...owner,conversationId:'attacker-other-pair'})});
 const r=await send(f.ingress);
 assert.equal(r.status,503);
 assert.equal(f.state.admitted,0);
 assert.deepEqual(JSON.parse(r.body),{error:'private_owner_admission_unavailable'});
});

test('network-supplied ownerContext cannot replace missing current native owner context',async()=>{
 const f=gateway({adapter:true,resolveOwnerContext:async()=>({...owner,source:'untrusted'})});
 const r=await send(f.ingress,{ownerContext:owner});
 assert.equal(r.status,503);
 assert.equal(f.state.nativeOwnerReads,1);
 assert.equal(f.state.admitted,0);
 assert.deepEqual(JSON.parse(r.body),{error:'private_owner_admission_unavailable'});
 assert.doesNotMatch(r.body,/ownerSidHash|bindingId|keyId|secret/i);
});
