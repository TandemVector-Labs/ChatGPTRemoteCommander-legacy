import test from 'node:test';
import assert from 'node:assert/strict';
import {createV012OwnerProductionOperationRoute,createV012OwnerProductionRouteVerifier} from '../src/v012-production-operation-route.mjs';
const native=Object.freeze({
 hostId:'host1',profileId:'owner',principalId:'principal',conversationId:'pair-a',
 operationId:'owner-bind',target:{kind:'desktop-seat',id:'current-owner'}
});
const owner=Object.freeze({
 source:'native-owner-attested',hostId:'host1',profileId:'owner',
 principalId:'principal',conversationId:'pair-a',
 bindingId:'a'.repeat(32),expiresAtMs:Date.now()+300000
});
const catalog=['system_status','run_shell','gui_status','browser_status','workflow_status']
 .map(name=>({name}));
const route=createV012OwnerProductionOperationRoute({
 catalog,isMutation:name=>name==='run_shell',
 entropy:()=>Buffer.alloc(16,11)
});
test('exact trusted mutation identity stable for retransmission, unique across request IDs',()=>{
 const a=route({nativeRoute:native,ownerContext:owner,tool:'run_shell',
  arguments:{requestId:'operation-0001',command:'echo ok'}});
 const b=route({nativeRoute:native,ownerContext:owner,tool:'run_shell',
  arguments:{requestId:'operation-0001',command:'echo ok'}});
 const c=route({nativeRoute:native,ownerContext:owner,tool:'run_shell',
  arguments:{requestId:'operation-0002',command:'echo ok'}});
 assert.deepEqual(a,b);assert.notEqual(a.operationId,c.operationId);
 assert.equal(a.target.kind,'host-shell');
});
test('read-only, GUI and browser route targets are selected by trusted tool catalog',()=>{
 for(const [tool,kind] of [['system_status','host-shell'],
  ['gui_status','desktop-seat'],['browser_status','browser-target']]){
  const r=route({nativeRoute:native,ownerContext:owner,tool,arguments:{}});
  assert.equal(r.target.kind,kind);
  assert.match(r.operationId,/^op-[a-f0-9]+$/);
 }
});
test('native host/session/profile mismatch cannot construct any operation',()=>{
 for(const key of ['hostId','profileId','principalId','conversationId']){
  assert.throws(()=>route({
   nativeRoute:native,ownerContext:{...owner,[key]:'other'},
   tool:'system_status',arguments:{}
  }),{code:'RC012_PRODUCTION_ROUTE_NATIVE_OWNER_REQUIRED'});
 }
});
test('workflow routes are fixed by owner-bootstrap root label, not caller-selected paths',()=>{
 const r=route({
  nativeRoute:native,ownerContext:owner,tool:'workflow_status',arguments:{}
 });
 assert.deepEqual(r.target,{
   kind:'workflow-root',id:'owner-configured-workflow-roots'
 });
 assert.equal(createV012OwnerProductionRouteVerifier({
  catalog,isMutation:()=>false
 })({route:{...r,target:{kind:'workflow-root',id:'untrusted-root'}},
   nativeRoute:native,ownerContext:owner,
   tool:'workflow_status',arguments:{}}),false);
});
test('mutations require durable IDs, unknown tools reject',()=>{
 assert.throws(()=>route({
  nativeRoute:native,ownerContext:owner,tool:'run_shell',arguments:{command:'pwd'}
 }),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'});
 assert.throws(()=>route({
  nativeRoute:native,ownerContext:owner,tool:'arbitrary_unknown',arguments:{}
 }),{code:'RC012_PRODUCTION_ROUTE_TOOL_NOT_INSTALLED'});
});
test('invalid entropy and tool catalog fail closed',()=>{
 assert.throws(()=>createV012OwnerProductionOperationRoute({
  catalog:[{name:'run_shell'},{name:'run_shell'}],isMutation:()=>true
 }),{code:'RC012_PRODUCTION_ROUTE_CATALOG_INVALID'});
 const bad=createV012OwnerProductionOperationRoute({
  catalog,isMutation:()=>false,entropy:()=>Buffer.alloc(3)
 });
 assert.throws(()=>bad({nativeRoute:native,ownerContext:owner,
  tool:'system_status',arguments:{}}),{code:'RC012_PRODUCTION_ENTROPY_REQUIRED'});
});

test('trusted production route verifier binds mutations and opaque read IDs',async()=>{
 const {createV012OwnerProductionRouteVerifier}=await import(
  '../src/v012-production-operation-route.mjs');
 const verify=createV012OwnerProductionRouteVerifier({
  catalog,isMutation:tool=>tool==='run_shell'
 });
 const mutation={requestId:'once-unique-1',command:'pwd'};
 const m=route({nativeRoute:native,ownerContext:owner,
  tool:'run_shell',arguments:mutation});
 assert.equal(verify({route:m,nativeRoute:native,ownerContext:owner,
  tool:'run_shell',arguments:mutation}),true);
 assert.equal(verify({route:m,nativeRoute:native,ownerContext:owner,
  tool:'run_shell',arguments:{...mutation,requestId:'other'}}),false);
 const r=route({nativeRoute:native,ownerContext:owner,
  tool:'system_status',arguments:{}});
 assert.equal(verify({route:r,nativeRoute:native,ownerContext:owner,
  tool:'system_status',arguments:{}}),true);
 assert.equal(verify({route:{...r,operationId:'untrusted'},nativeRoute:native,
  ownerContext:owner,tool:'system_status',arguments:{}}),false);
 assert.equal(verify({route:{...r,target:{kind:'browser-target',id:'owner-browser'}},
  nativeRoute:native,ownerContext:owner,tool:'system_status',arguments:{}}),false);
});

test('trusted operation verifier rejects absent or invalid owner binding',()=>{
 const verify=createV012OwnerProductionRouteVerifier({
  catalog,isMutation:()=>false
 });
 const good=route({nativeRoute:native,ownerContext:owner,
  tool:'system_status',arguments:{}});
 for(const bindingId of [undefined,'bad','z'.repeat(32),'a'.repeat(31)]){
  assert.equal(verify({nativeRoute:native,
   ownerContext:{...owner,bindingId},route:good,
   tool:'system_status',arguments:{}}),false);
 }
});
