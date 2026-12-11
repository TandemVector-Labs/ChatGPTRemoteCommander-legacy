import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertWindowsOwnerProductionConfig,createOwnerPrivatePairBootstrap
} from '../src/rc012-owner-native-production-bootstrap-windows.mjs';
import {createWindowsNoGrantSecurity}
  from '../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';

const config=Object.freeze({
  instance:{profile:'default'},deviceName:'rc012-win-qa',
  host:'127.0.0.1',capabilityProfile:{
    id:'owner',tier:'FULL_POWER',explicitlyAuthorized:true
  },powerMode:{enabled:true,allowShell:true,fullFilesystem:true},
  durableWorkflows:{
    enabled:true,rootLeaseDirectory:'C:\\Owners\\Commander\\root-leases'
  }
});
const tools=Object.freeze([
  Object.freeze({name:'system_status',annotations:{readOnlyHint:true}}),
  Object.freeze({name:'run_shell',annotations:{readOnlyHint:false}}),
  Object.freeze({name:'gui_status',annotations:{readOnlyHint:true}})
]);
const input=Object.freeze({
  config,profileId:'default',hostId:'rc012-win-qa',
  coreToolCatalog:tools,trustedOwnerRoots:['C:\\Owner\\Project']
});
test('Windows production policy derives only the authorized installed Core tool list',()=>{
  const result=assertWindowsOwnerProductionConfig(input);
  assert.equal(result.principalId,'owner');
  assert.equal(result.catalog.length,3);
  assert.deepEqual(result.scopes.map(item=>[item.tool,item.target.kind]),[
    ['system_status','host-shell'],
    ['run_shell','host-shell'],
    ['gui_status','desktop-seat']
  ]);
  assert.equal(Object.isFrozen(result),true);
  assert.equal(Object.isFrozen(result.scopes),true);
});
test('Windows production denies missing explicit owner authorization or full power',()=>{
  const edits=[
    {capabilityProfile:{...config.capabilityProfile,explicitlyAuthorized:false}},
    {capabilityProfile:{...config.capabilityProfile,id:'owner-not-enrolled'}},
    {capabilityProfile:{...config.capabilityProfile,tier:'STANDARD'}},
    {powerMode:{...config.powerMode,fullFilesystem:false}},
    {powerMode:{...config.powerMode,allowShell:false}},
    {durableWorkflows:{...config.durableWorkflows,enabled:false}},
    {host:'0.0.0.0'},
    {deviceName:'different-host'},
    {instance:{profile:'other'}}
  ];
  for(const changed of edits)
    assert.throws(()=>assertWindowsOwnerProductionConfig({
      ...input,config:{...config,...changed}
    }),/RC012_WINDOWS_PRODUCTION_FULL_POWER_OWNER_REQUIRED/);
});
test('policy denies duplicate tools, overbroad catalog and altered root selection',()=>{
  assert.throws(()=>assertWindowsOwnerProductionConfig({
    ...input,coreToolCatalog:[...tools,tools[0]]
  }),/RC012_WINDOWS_PRODUCTION_CATALOG_INVALID/);
  assert.throws(()=>assertWindowsOwnerProductionConfig({
    ...input,coreToolCatalog:Array.from({length:129},(_,i)=>({
      name:'tool_'+i
    }))
  }),/RC012_WINDOWS_PRODUCTION_SCOPE_CATALOG_INVALID/);
  for(const roots of [[],null])
    assert.throws(()=>assertWindowsOwnerProductionConfig({
      ...input,trustedOwnerRoots:roots
    }),/RC012_WINDOWS_PRODUCTION_FULL_POWER_OWNER_REQUIRED/);
});
test('wrong bootstrap scope is denied before reading owner keys or creating any files',async()=>{
  await assert.rejects(createOwnerPrivatePairBootstrap({
    profileId:'default',configSha256:'a'.repeat(64),
    projectDir:'C:\\Owner\\Project',trustedCoreHostId:'rc012-win-qa',
    trustedCoreBindAddress:'127.0.0.1'
  }),/RC012_WINDOWS_PRODUCTION_BOOTSTRAP_REQUIRED/);
});
test('no-grant security factory still does not expose a production grant',async()=>{
  const ownerRoute=Object.freeze({
    hostId:'rc012-win-qa',profileId:'default',
    principalId:'owner-not-enrolled',conversationId:'pair-'+'a'.repeat(32),
    operationId:'owner-bind',
    target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  const result=createWindowsNoGrantSecurity({
    directory:'C:\\Owner\\Security',sessionHandle:ownerRoute.conversationId,
    ownerRoute
  });
  await assert.rejects(result.resolveCurrentWorkerId(),
    /RC012_WINDOWS_NO_GRANT_OPERATION_DENIED/);
  assert.equal(Object.hasOwn(result,'resolvePersistedOwnerPair'),false);
});

test('Windows production rejects all silently dropped Core catalog entries',()=>{
  const wrong=[
    null,{}, {name:'worker.register'}, {name:'invalid/tool'},
    {name:''}, {name:'x'.repeat(81)}
  ];
  for(const invalid of wrong)
    assert.throws(()=>assertWindowsOwnerProductionConfig({
      ...input,coreToolCatalog:[...tools,invalid]
    }),{code:'RC012_WINDOWS_PRODUCTION_CATALOG_INVALID'});
  const cap=Array.from({length:128},(_,i)=>({name:'tool_'+i}));
  assert.equal(assertWindowsOwnerProductionConfig({
    ...input,coreToolCatalog:cap
  }).scopes.length,128);
  assert.throws(()=>assertWindowsOwnerProductionConfig({
    ...input,coreToolCatalog:[...cap,{name:'invalid/tool'}]
  }),{code:'RC012_WINDOWS_PRODUCTION_CATALOG_INVALID'});
});
