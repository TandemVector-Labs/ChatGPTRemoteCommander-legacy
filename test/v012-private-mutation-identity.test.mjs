import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveV012PrivateMutationArguments} from '../src/v012-private-mutation-identity.mjs';
import {createV012OwnerProductionOperationRoute} from '../src/v012-production-operation-route.mjs';
const native={hostId:'h',profileId:'p',principalId:'i',conversationId:'pair',
 operationId:'owner-bind',target:{kind:'desktop-seat',id:'current-owner'}};
const owner={source:'native-owner-attested',hostId:'h',profileId:'p',
 principalId:'i',conversationId:'pair',bindingId:'a'.repeat(32),
 expiresAtMs:Date.now()+120000};
const tool='run_shell',isMutation=name=>name===tool;
const prodRoute=createV012OwnerProductionOperationRoute({
 catalog:[{name:tool},{name:'system_status'}],isMutation
});
const context=args=>({tool,args,isMutation,
 route:prodRoute({nativeRoute:native,ownerContext:owner,
 tool,arguments:args}),productionOperationIdentity:true});
test('native operation identity replaces only downstream Core requestId',()=>{
 const args={command:'printf ok',requestId:'user-request-1'};
 const request=context(args);
 const runtime=resolveV012PrivateMutationArguments(request);
 assert.equal(runtime.requestId,request.route.operationId);
 assert.notEqual(runtime.requestId,args.requestId);
 assert.deepEqual(args,{command:'printf ok',requestId:'user-request-1'});
 assert.deepEqual(runtime,resolveV012PrivateMutationArguments(request));
 const later=context({...args,requestId:'user-request-2'});
 assert.notEqual(resolveV012PrivateMutationArguments(later).requestId,runtime.requestId);
});
test('legacy canary route identity cannot be changed implicitly',()=>{
 const r={...native,operationId:'system-status-canary',
  target:{kind:'host-shell',id:'system-status'}};
 assert.equal(resolveV012PrivateMutationArguments({
  tool,args:{},route:r,isMutation,productionOperationIdentity:false
 }).requestId,'system-status-canary');
 assert.throws(()=>resolveV012PrivateMutationArguments({
  tool,args:{requestId:'other'},route:r,isMutation
 }),{code:'V012_PRIVATE_OPERATION_ID_MISMATCH'});
 assert.throws(()=>resolveV012PrivateMutationArguments({
  tool,args:{requestId:'other'},route:r,isMutation,productionOperationIdentity:true
 }),{code:'V012_PRIVATE_PRODUCTION_MUTATION_ID_INVALID'});
});
test('production mutations cannot omit unique requestId and nonmutations remain unchanged',()=>{
 const route={...native,operationId:'op-'+'1'.repeat(48),
  target:{kind:'host-shell',id:'core-direct'}};
 assert.throws(()=>resolveV012PrivateMutationArguments({
  tool,args:{command:'echo'},route,isMutation,productionOperationIdentity:true
 }),{code:'V012_PRIVATE_PRODUCTION_MUTATION_ID_INVALID'});
 const args=Object.freeze({});
 assert.strictEqual(resolveV012PrivateMutationArguments({
  tool:'system_status',args,route,isMutation,productionOperationIdentity:true
 }),args);
});
