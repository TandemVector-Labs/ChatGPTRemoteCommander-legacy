import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {allowlistedNativeOwnerSessionOptions} from '../src/private-core-runtime.mjs';

const HELLO='OWNER_PINNED_OPERATIONS_V1';
const production=()=>({
  productionOperationIdentity:true,
  ownerSessionOptions:Object.freeze({nativeHelloApproval:HELLO})
});
const decide=(platform,security,ownerBootstrapScope=HELLO)=>
  allowlistedNativeOwnerSessionOptions({platform,security,ownerBootstrapScope});

test('native Core accepts source-owned Hello only for explicit Windows production owner bootstrap',()=>{
  const selected=decide('win32',production());
  assert.deepEqual(selected,{nativeHelloApproval:HELLO});
  assert.equal(Object.isFrozen(selected),true);
  assert.notStrictEqual(selected,production().ownerSessionOptions);
});
test('native Core never copies spoofed Windows consent callbacks, paths, or Linux host modes',()=>{
  const altered={...production(),ownerSessionOptions:{
    nativeHelloApproval:HELLO,execFileImpl:()=>true
  }};
  assert.deepEqual(decide('win32',altered),{});
  assert.deepEqual(decide('win32',{...production(),ownerSessionOptions:{
    nativeHelloApproval:HELLO,helperPath:'C:\\bad.exe'
  }}),{});
  assert.deepEqual(decide('win32',{...production(),ownerSessionOptions:{
    ownerIdentityMode:'host-uid-v2'
  }}),{});
  assert.deepEqual(decide('win32',{...production(),
    productionOperationIdentity:false}),{});
});
test('Windows native Hello stays denied for unpinned scope, arbitrary flag or undeclared platform',()=>{
  assert.deepEqual(decide('win32',production(),''),{});
  assert.deepEqual(decide('win32',production(),'OWNER_BYPASS'),{});
  assert.deepEqual(decide('win32',{productionOperationIdentity:true,
    ownerSessionOptions:{nativeHelloApproval:'UI_CLICK_APPROVED'}}),{});
  assert.deepEqual(decide('darwin',production()),{});
  assert.deepEqual(decide('win32',undefined),{});
  assert.deepEqual(decide('win32',{ownerSessionOptions:{
    nativeHelloApproval:HELLO}}),{});
});
test('existing Linux owner UID mode is preserved without Windows Hello',()=>{
  const linux={ownerSessionOptions:{ownerIdentityMode:'host-uid-v2'}};
  assert.deepEqual(decide('linux',linux),{ownerIdentityMode:'host-uid-v2'});
  assert.deepEqual(decide('linux',production()),{});
  assert.equal(Object.isFrozen(decide('linux',linux)),true);
});
test('installed Core server actually consumes the allowlisted native owner mode',()=>{
  const server=fs.readFileSync(path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),'../src/server-v0.3.mjs'),'utf8');
  assert.match(server,/ownerSessionOptions:allowlistedNativeOwnerSessionOptions\(\{/);
  assert.match(server,/ownerBootstrapScope:process\.env\.RC012_OWNER_BOOTSTRAP_SCOPE/);
  assert.doesNotMatch(server,/ownerSessionOptions:process\.platform==='linux'/);
});