import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {isLinuxOwnerProductionMutation as mut} from '../src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs';
import {createV012OwnerProductionOperationRoute,createV012OwnerProductionRouteVerifier} from '../src/production-operation-route.mjs';
const catalog=[{name:'system_status',annotations:{readOnlyHint:true}},{name:'workflow_status',annotations:{readOnlyHint:true}},{name:'operation_start',annotations:{readOnlyHint:false}},{name:'delivery_claim',annotations:{readOnlyHint:false}},{name:'workflow_note',annotations:{readOnlyHint:false}},{name:'workflow_run_start',annotations:{readOnlyHint:false}},{name:'run_shell',annotations:{readOnlyHint:false}},{name:'unannotated'}];
const isMutation=tool=>mut(catalog,tool);
const native={hostId:'host1',profileId:'owner',principalId:'principal',conversationId:'pair-a',operationId:'owner-bind',target:{kind:'desktop-seat',id:'current-owner'}};
const owner={source:'native-owner-attested',hostId:'host1',profileId:'owner',principalId:'principal',conversationId:'pair-a',bindingId:'a'.repeat(32),expiresAtMs:Date.now()+300000};
const plan=createV012OwnerProductionOperationRoute({catalog,isMutation,entropy:()=>Buffer.alloc(16,7)});
const verify=createV012OwnerProductionRouteVerifier({catalog,isMutation});
const route=(tool,args)=>plan({nativeRoute:native,ownerContext:owner,tool,arguments:args});
test('both production route consumers bind to installed classifier',()=>{
 const s=fs.readFileSync(new URL('../src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs',import.meta.url),'utf8');
 assert.match(s,/const isMutation=tool=>\s*isLinuxOwnerProductionMutation\(productionCatalog,tool\)/);
 assert.match(s,/const plan=production\?createV012OwnerProductionOperationRoute\(\{\s*catalog:productionCatalog,isMutation/);
 assert.match(s,/const verify=production\?createV012OwnerProductionRouteVerifier\(\{\s*catalog:productionCatalog,isMutation/);
});
test('only explicitly read-only tools bypass mutation identity',()=>{
 for(const t of ['operation_start','delivery_claim','workflow_note','run_shell','unannotated','not_installed']) assert.equal(isMutation(t),true,t);
 for(const t of ['system_status','workflow_status']) assert.equal(isMutation(t),false,t);
 assert.equal(mut(null,'system_status'),true);
 assert.equal(mut(catalog,null),true);
});
test('production Gateway preserves schema-native retry identity without modifying Core arguments',()=>{
 for(const tool of ['operation_start','run_shell','unannotated']){
  assert.throws(()=>route(tool,{}),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'});
  const args={requestId:'same-req'};
  const a=route(tool,args);
  assert.equal(a.operationId,route(tool,args).operationId);
  assert.notEqual(a.operationId,route(tool,{requestId:'different-req'}).operationId);
 }
 for(const [tool,args] of [
  ['workflow_note',{id:'demo',expectedRevision:2,kind:'fact',text:'safe'}],
  ['delivery_claim',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'corr',attemptId:'try1'}],
  ['workflow_run_start',{id:'demo',expectedRevision:2,runId:'run_1',checks:[{name:'pass'}]}]
 ]){
  assert.equal(Object.hasOwn(args,'requestId'),false);
  const a=route(tool,args);
  assert.equal(a.operationId,route(tool,
    Object.fromEntries(Object.entries(args).reverse())).operationId);
  assert.equal(verify({route:a,nativeRoute:native,ownerContext:owner,
    tool,arguments:args}),true);
  assert.equal(verify({route:a,nativeRoute:native,ownerContext:owner,
    tool,arguments:{...args,changed:true}}),false);
  assert.throws(()=>route(tool,{...args,requestId:'not-in-Core-schema'}),
    {code:'RC012_PRODUCTION_MUTATION_NATIVE_KEY_REQUIRED'});
 }
 assert.throws(()=>route('not_installed',{}),{code:'RC012_PRODUCTION_ROUTE_TOOL_NOT_INSTALLED'});
 for(const tool of ['system_status','workflow_status']){
  const a=route(tool,{});
  assert.equal(verify({route:a,nativeRoute:native,ownerContext:owner,tool,arguments:{}}),true);
 }
});
