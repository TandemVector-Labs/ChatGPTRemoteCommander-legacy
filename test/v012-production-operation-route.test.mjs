import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeV2Route,assertV2CallerBinding} from '../src/v2-routing-contract.mjs';
import {createV012OwnerProductionOperationRoute,createV012OwnerProductionRouteVerifier} from '../src/production-operation-route.mjs';
import {WORKFLOW_TOOL_DEFINITIONS,PROJECT_ENGINE_TOOL_DEFINITIONS} from '../src/workflow-tools.mjs';
import {powerToolDefinitions} from '../src/power-tools-v0.3.mjs';

test('native Core Power Mode mutation schemas advertise exact optional owner replay identity',()=>{
  const writable=powerToolDefinitions.filter(entry=>
    entry.annotations?.readOnlyHint!==true);
  assert.ok(writable.length>=12,'must cover all Power mutations');
  const expected={type:'string',minLength:1,maxLength:128,
    pattern:'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'};
  const names=new Set(writable.map(x=>x.name));
  for(const name of ['run_shell','write_file','create_directory',
    'copy_path','move_path','delete_path','start_terminal','send_terminal']){
    assert.ok(names.has(name),'missing writable Power tool '+name);
  }
  for(const definition of powerToolDefinitions){
    assert.equal(definition.inputSchema.additionalProperties,false);
    if(definition.annotations?.readOnlyHint===true){
      assert.equal(definition.inputSchema.properties.requestId,undefined,
        'read-only schema must remain unchanged: '+definition.name);
      continue;
    }
    assert.deepEqual(definition.inputSchema.properties.requestId,expected,
      'Native route identity must be schema-advertised: '+definition.name);
    assert.equal(definition.inputSchema.required?.includes('requestId')??false,false,
      'legacy local callers must not gain a mandatory new field');
  }
  const routePower=createV012OwnerProductionOperationRoute({
    catalog:powerToolDefinitions,isMutation:name=>names.has(name)
  });
  const verifier=createV012OwnerProductionRouteVerifier({
    catalog:powerToolDefinitions,isMutation:name=>names.has(name)
  });
  for(const [tool,args] of [
    ['run_shell',{command:'echo safe'}],
    ['write_file',{path:'C:\\\\QA\\\\synthetic.txt',content:'synthetic'}],
    ['create_directory',{path:'C:\\\\QA\\\\synthetic'}]
  ]){
    const original={...args,requestId:'owner-retry-001'};
    const a=routePower({nativeRoute:native,ownerContext:owner,
      tool,arguments:original});
    const b=routePower({nativeRoute:native,ownerContext:owner,
      tool,arguments:{...original}});
    assert.equal(a.operationId,b.operationId,tool+' replay must be stable');
    assert.equal(verifier({route:a,nativeRoute:native,ownerContext:owner,
      tool,arguments:original}),true);
    assert.equal(verifier({route:a,nativeRoute:native,ownerContext:owner,
      tool,arguments:{...original,requestId:'owner-retry-002'}}),false);
    assert.throws(()=>routePower({nativeRoute:native,ownerContext:owner,
      tool,arguments:args}),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'});
  }
});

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
  '../src/production-operation-route.mjs');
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

test('Core-native CAS and delivery payloads are canonical, scope-bound and fail closed',()=>{
 const tools=[
  ['workflow_note',{id:'demo',expectedRevision:5,kind:'fact',text:'evidence'}],
  ['workflow_run_start',{id:'demo',expectedRevision:5,runId:'run_1',checks:[{name:'pass',ok:true}]}],
  ['workflow_plan_edit',{id:'demo',expectedRevision:5,stepId:'next',title:'new title'}],
  ['delivery_claim',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'cor1',attemptId:'try1',leaseMs:8000}],
  ['delivery_ack',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'cor1',attemptId:'try1'}],
  ['operation_cancel',{operationId:'11111111-2222-3333-4444-555555555555'}],
  ['workflow_create',{id:'demo',goal:'one target'}]
 ];
 const all=[...catalog,...tools.map(([name])=>({name}))];
 const isMutation=name=>name==='run_shell'||tools.some(([n])=>n===name);
 const make=createV012OwnerProductionOperationRoute({catalog:all,isMutation});
 const verify=createV012OwnerProductionRouteVerifier({catalog:all,isMutation});
 for(const [tool,args] of tools){
  const before=JSON.stringify(args);
  const a=make({nativeRoute:native,ownerContext:owner,tool,arguments:args});
  assert.equal(a.operationId,make({nativeRoute:native,ownerContext:owner,tool,
    arguments:Object.fromEntries(Object.entries(args).reverse())}).operationId);
  assert.equal(JSON.stringify(args),before,'Core arguments must be untouched');
  assert.equal(verify({route:a,nativeRoute:native,ownerContext:owner,
    tool,arguments:args}),true);
  assert.equal(verify({route:a,nativeRoute:native,ownerContext:owner,
    tool,arguments:{...args,changed:'different'}}),false);
  assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool,
    arguments:{...args,requestId:'unadvertised'}}),
    {code:'RC012_PRODUCTION_MUTATION_NATIVE_KEY_REQUIRED'});
 }
});
test('missing CAS and unsafe or changed payloads cannot masquerade as exact replay',()=>{
 const all=[...catalog,{name:'workflow_note'},{name:'workflow_run_tick'},
  {name:'delivery_claim'},{name:'operation_cancel'}];
 const make=createV012OwnerProductionOperationRoute({catalog:all,isMutation:t=>t!=='system_status'});
 const call=(tool,args,ctx=owner)=>make({nativeRoute:native,ownerContext:ctx,tool,arguments:args});
 for(const [tool,args] of [
  ['workflow_note',{id:'demo',kind:'fact',text:'no revision'}],
  ['delivery_claim',{deliveryId:'invalid',correlationId:'corr',attemptId:'try1'}],
  ['operation_cancel',{}],['workflow_run_tick',{id:'demo',runId:'run_1'}]
 ])assert.throws(()=>call(tool,args),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'});
 const note={id:'demo',expectedRevision:3,kind:'fact',text:'one'};
 const a=call('workflow_note',note);
 assert.notEqual(a.operationId,call('workflow_note',{...note,text:'two'}).operationId);
 assert.notEqual(a.operationId,call('workflow_note',note,{...owner,bindingId:'b'.repeat(32)}).operationId);
 const cyclic={...note,metadata:{}};
 cyclic.metadata.self=cyclic.metadata;
 assert.throws(()=>call('workflow_note',cyclic),
   {code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'});
 const getter={...note};
 Object.defineProperty(getter,'text',{enumerable:true,get(){throw Error('MUST_NOT_RUN')}});
 assert.throws(()=>call('workflow_note',getter),
   {code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'});
});


test('requestId reuse with changed exact operation arguments cannot reuse owner route',()=>{
 const make=createV012OwnerProductionOperationRoute({
  catalog,isMutation:name=>name==='run_shell'
 });
 const check=createV012OwnerProductionRouteVerifier({
  catalog,isMutation:name=>name==='run_shell'
 });
 const original={requestId:'operation-exact',command:'echo allowed',timeoutMs:1000};
 const changed={requestId:'operation-exact',command:'echo different',timeoutMs:1000};
 const a=make({nativeRoute:native,ownerContext:owner,tool:'run_shell',arguments:original});
 const stable=make({nativeRoute:native,ownerContext:owner,tool:'run_shell',
  arguments:{timeoutMs:1000,command:'echo allowed',requestId:'operation-exact'}});
 const other=make({nativeRoute:native,ownerContext:owner,tool:'run_shell',arguments:changed});
 assert.equal(a.operationId,stable.operationId,'identical effect must preserve idempotency');
 assert.notEqual(a.operationId,other.operationId,'changed effect cannot share signed owner route');
 assert.equal(check({route:a,nativeRoute:native,ownerContext:owner,
  tool:'run_shell',arguments:original}),true);
 assert.equal(check({route:a,nativeRoute:native,ownerContext:owner,
  tool:'run_shell',arguments:changed}),false);
 const getter={requestId:'operation-exact'};
 Object.defineProperty(getter,'command',{enumerable:true,get(){throw Error('MUST_NOT_ACCESS')}});
 assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool:'run_shell',
  arguments:getter}),{code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'});
});


test('schema-native mutation identity rejects accessors before executing them',()=>{
 const tools=[
  ['workflow_note',{id:'demo',expectedRevision:2,kind:'fact',text:'safe'},'id'],
  ['workflow_note',{id:'demo',expectedRevision:2,kind:'fact',text:'safe'},'expectedRevision'],
  ['delivery_claim',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'corr',attemptId:'try1'},'deliveryId'],
  ['delivery_claim',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'corr',attemptId:'try1'},'correlationId'],
  ['delivery_claim',{deliveryId:'11111111-2222-3333-4444-555555555555',correlationId:'corr',attemptId:'try1'},'attemptId'],
  ['operation_cancel',{operationId:'11111111-2222-3333-4444-555555555555'},'operationId'],
  ['workflow_create',{id:'demo',goal:'safe'},'id']
 ];
 const all=[...catalog,
  ...[...new Set(tools.map(([name])=>name))].map(name=>({name}))];
 const make=createV012OwnerProductionOperationRoute({catalog:all,isMutation:()=>true});
 for(const [tool,values,field] of tools){
  const args={...values},safe=values[field];let calls=0;
  Object.defineProperty(args,field,{enumerable:true,get(){calls++;return safe;}});
  assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool,arguments:args}),
    {code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'},tool+':'+field);
  assert.equal(calls,0,tool+':'+field+' executed an untrusted getter');
 }
});
test('mutation argument Proxies are denied without invoking JavaScript traps',()=>{
 let trapCalls=0;
 const nested=new Proxy({value:123},{
  ownKeys(x){trapCalls++;return Reflect.ownKeys(x);},
  getPrototypeOf(x){trapCalls++;return Reflect.getPrototypeOf(x);}
 });
 const make=createV012OwnerProductionOperationRoute({
  catalog,isMutation:tool=>tool==='run_shell'
 });
 const args={requestId:'same',metadata:nested};
 assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool:'run_shell',arguments:args}),
  {code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'});
 assert.equal(trapCalls,0,'nested Proxy traps executed');
 const root=new Proxy({requestId:'same',command:'safe'},{
  ownKeys(x){trapCalls++;return Reflect.ownKeys(x);},
  getOwnPropertyDescriptor(x,k){trapCalls++;return Reflect.getOwnPropertyDescriptor(x,k);}
 });
 assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool:'run_shell',arguments:root}),
  {code:'RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED'});
 assert.equal(trapCalls,0,'root Proxy traps executed');
});

test('native retry fields never read inherited getter identities',()=>{
 const uuid='11111111-2222-3333-4444-555555555555';
 const checks=[
  ['delivery_claim',{correlationId:'corr',attemptId:'try1'},'deliveryId',uuid],
  ['delivery_claim',{deliveryId:uuid,attemptId:'try1'},'correlationId','corr'],
  ['delivery_claim',{deliveryId:uuid,correlationId:'corr'},'attemptId','try1'],
  ['operation_cancel',{},'operationId',uuid],
  ['workflow_create',{goal:'safe'},'id','demo'],
  ['workflow_note',{expectedRevision:2,kind:'fact',text:'safe'},'id','demo']
 ];
 const all=[...catalog,
  ...[...new Set(checks.map(([name])=>name))].map(name=>({name}))];
 const make=createV012OwnerProductionOperationRoute({catalog:all,isMutation:()=>true});
 for(const [tool,args,field,safe] of checks){
  assert.equal(Object.getOwnPropertyDescriptor(Object.prototype,field),undefined);
  let getterCalls=0;
  Object.defineProperty(Object.prototype,field,{
   configurable:true,get(){getterCalls++;return safe;}
  });
  try{
   assert.throws(()=>make({nativeRoute:native,ownerContext:owner,
     tool,arguments:args}),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'},
    tool+':'+field);
   assert.equal(getterCalls,0,tool+':'+field+' inherited getter executed');
  }finally{delete Object.prototype[field];}
 }
});


test('native owner expiry rejects NaN and Infinity for read and mutation plans',()=>{
 for(const bad of [NaN,Infinity,-Infinity]){
  for(const [tool,args] of [
   ['system_status',{}],
   ['run_shell',{requestId:'expiry-1',command:'echo safe'}]
  ]){
   assert.throws(()=>route({nativeRoute:native,
    ownerContext:{...owner,expiresAtMs:bad},tool,arguments:args}),
    {code:'RC012_PRODUCTION_ROUTE_NATIVE_OWNER_REQUIRED'},tool+':'+String(bad));
  }
 }
});
test('verifier refuses absent, coerced or non-finite owner expiry without changing valid replay',()=>{
 const verify=createV012OwnerProductionRouteVerifier({
  catalog,isMutation:tool=>tool==='run_shell'
 });
 const pairs=[
  ['system_status',{}],
  ['run_shell',{requestId:'expiry-2',command:'echo safe'}]
 ];
 for(const [tool,args] of pairs){
  const valid=route({nativeRoute:native,ownerContext:owner,tool,arguments:args});
  assert.equal(verify({route:valid,nativeRoute:native,ownerContext:owner,tool,arguments:args}),true);
  for(const bad of [undefined,null,NaN,Infinity,-Infinity,'never',true]){
   assert.equal(verify({route:valid,nativeRoute:native,
    ownerContext:{...owner,expiresAtMs:bad},tool,arguments:args}),false,
   tool+':'+String(bad));
  }
 }
});


const v2Base={
 hostId:'host1',principalId:'principal',profileId:'owner',conversationId:'pair-a',
 operationId:'op-11111111111111111111111111111111',
 target:{kind:'desktop-seat',id:'current-owner'}
};
const v2Observed={hostId:'host1',principalId:'principal',profileId:'owner',conversationId:'pair-a'};
test('V2 route record rejects root own accessor without invoking getter',()=>{
 const route={...v2Base};let calls=0;
 Object.defineProperty(route,'hostId',{enumerable:true,get(){calls++;return 'host1';}});
 assert.throws(()=>normalizeV2Route(route),{code:'V2_ROUTE_RECORD_REQUIRED'});
 assert.equal(calls,0,'root getter executed');
});
test('V2 route record rejects nested target getter without invocation',()=>{
 const route={...v2Base,target:{...v2Base.target}};let calls=0;
 Object.defineProperty(route.target,'kind',{enumerable:true,get(){calls++;return 'desktop-seat';}});
 assert.throws(()=>normalizeV2Route(route),{code:'V2_ROUTE_RECORD_REQUIRED'});
 assert.equal(calls,0,'target getter executed');
});
test('V2 route record rejects root and nested proxies without triggering traps',()=>{
 let trapCalls=0;
 const tracked=(o)=>new Proxy(o,{
  get(t,k,r){trapCalls++;return Reflect.get(t,k,r);},
  ownKeys(t){trapCalls++;return Reflect.ownKeys(t);},
  getPrototypeOf(t){trapCalls++;return Reflect.getPrototypeOf(t);}
 });
 assert.throws(()=>normalizeV2Route(tracked({...v2Base})),{code:'V2_ROUTE_RECORD_REQUIRED'});
 assert.equal(trapCalls,0,'root Proxy traps executed');
 assert.throws(()=>normalizeV2Route({...v2Base,target:tracked({...v2Base.target})}),
  {code:'V2_ROUTE_RECORD_REQUIRED'});
 assert.equal(trapCalls,0,'nested Proxy traps executed');
});
test('V2 observed caller record rejects getter without side effects',()=>{
 const obs={...v2Observed};let calls=0;
 Object.defineProperty(obs,'principalId',{enumerable:true,get(){calls++;return 'principal';}});
 assert.throws(()=>assertV2CallerBinding(v2Base,obs),{code:'V2_ROUTE_RECORD_REQUIRED'});
 assert.equal(calls,0,'observed getter executed');
});
test('V2 route still accepts plain, frozen and null-prototype own-data records',()=>{
 assert.equal(normalizeV2Route(v2Base).hostId,'host1');
 assert.equal(assertV2CallerBinding(v2Base,v2Observed).target.id,'current-owner');
 const root=Object.assign(Object.create(null),v2Base);
 root.target=Object.assign(Object.create(null),v2Base.target);
 assert.equal(normalizeV2Route(root).operationId,v2Base.operationId);
 assert.equal(normalizeV2Route(Object.freeze({...v2Base})).hostId,'host1');
});

test('manual workflow ticks expose schema-compatible scoped retry identities',()=>{
 const named=[...WORKFLOW_TOOL_DEFINITIONS,...PROJECT_ENGINE_TOOL_DEFINITIONS];
 const tickTools=['workflow_scheduler_tick','workflow_run_tick'];
 const catalog=tickTools.map(name=>({name}));
 const isMutation=name=>tickTools.includes(name);
 const make=createV012OwnerProductionOperationRoute({catalog,isMutation});
 const verify=createV012OwnerProductionRouteVerifier({catalog,isMutation});
 for(const tool of tickTools){
  const def=named.find(entry=>entry.name===tool);
  assert.ok(def,tool+' must be advertised');
  assert.equal(def.inputSchema.additionalProperties,false);
  assert.deepEqual(def.inputSchema.properties.requestId,
   {type:'string',minLength:1,maxLength:128,pattern:'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'},
   tool+' must admit the same retry key as protected routing');
  assert.equal(def.inputSchema.required.includes('requestId'),false,
   'legacy non-production callers keep their existing local API');
  const args=tool==='workflow_run_tick'
   ?{runId:'run-one',requestId:'tick-unique-a'}
   :{requestId:'tick-unique-a'};
  const before=JSON.stringify(args);
  const first=make({nativeRoute:native,ownerContext:owner,tool,arguments:args});
  const replay=make({nativeRoute:native,ownerContext:owner,tool,
   arguments:{...args}});
  assert.equal(first.operationId,replay.operationId);
  assert.equal(verify({route:first,nativeRoute:native,ownerContext:owner,
   tool,arguments:args}),true);
  assert.equal(verify({route:first,nativeRoute:native,ownerContext:owner,
   tool,arguments:{...args,requestId:'tick-unique-b'}}),false);
  assert.notEqual(make({nativeRoute:native,ownerContext:owner,tool,
   arguments:{...args,requestId:'tick-unique-b'}}).operationId,first.operationId);
  assert.throws(()=>make({nativeRoute:native,ownerContext:owner,tool,
   arguments:tool==='workflow_run_tick'?{runId:'run-one'}:{}}),
   {code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'});
  assert.equal(JSON.stringify(args),before,'no Core-argument mutation');
 }
});

test('native opaque IDs require strings without implicit coercion',()=>{
 const uuid='11111111-2222-3333-4444-555555555555';
 const names=['delivery_claim','delivery_ack','operation_cancel'];
 const catalog=names.map(name=>({name}));
 const make=createV012OwnerProductionOperationRoute({catalog,isMutation:()=>true});
 const verify=createV012OwnerProductionRouteVerifier({catalog,isMutation:()=>true});
 for(const tool of names){
  const field=tool==='operation_cancel'?'operationId':'deliveryId';
  const base=tool==='operation_cancel'?{}:{correlationId:'corr',attemptId:'try1'};
  const input={nativeRoute:native,ownerContext:owner,tool,arguments:{...base,[field]:uuid}};
  const good=make(input);
  assert.equal(verify({...input,route:good}),true);
  for(const bad of [[uuid],{toString:uuid},Object.assign(Object.create(null),{value:uuid}),null,42]){
   const malformed={...input,arguments:{...base,[field]:bad}};
   assert.throws(()=>make(malformed),{code:'RC012_PRODUCTION_MUTATION_ID_REQUIRED'},tool+' rejects non-string IDs');
   assert.equal(verify({...malformed,route:good}),false);
  }
 }
});
