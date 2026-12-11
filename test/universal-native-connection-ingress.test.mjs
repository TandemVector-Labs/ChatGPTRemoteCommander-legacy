import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {verifyReadOnlyPrivateStatusResponse,inspectConnectionIngress}
  from '../tools/universal-install/native-connection-ingress.mjs';

const BODY=Object.freeze({
  status:'AUTHENTICATED_PRIVATE_PAIR',
  scope:'READ_ONLY_CONNECTION_DIAGNOSTIC',
  transport:'owner-pinned-private-tunnel-mtls',
  ownerSessionRequiredForHostActions:true,
  phoneRequired:false,bluetoothRequired:false,
  ownerActionAuthorized:false,workerGrantIssued:false,
  fullAccessConfirmed:false,hostToolExecuted:false
});
function reply(details=BODY){
  return {httpStatus:200,body:Buffer.from(JSON.stringify({
    jsonrpc:'2.0',id:93114,result:{
      resultType:'complete',isError:false,
      content:[{type:'text',text:JSON.stringify(details)}]
    }
  }))};
}
test('exact protected private-pair diagnostic is read-only and never grants J01',()=>{
  const parsed=verifyReadOnlyPrivateStatusResponse(reply());
  assert.deepEqual(parsed,{authenticatedOwnerPair:true,
    readOnlyPrivateStatusVerified:true,workerGrantIssued:false,
    ownerActionAuthorized:false});
  assert.equal(Object.isFrozen(parsed),true);
});
test('transport is NOT authenticated by HTTP success or an unrelated server',()=>{
  for(const sample of [
    {...reply(),httpStatus:401},
    {...reply(),httpStatus:403},
    {...reply(),httpStatus:404},
    {...reply(),httpStatus:405},
    {...reply(),body:Buffer.from('<html>ok</html>')},
    {...reply(),body:Buffer.alloc(5000,0x78)},
    {...reply(),body:Buffer.from(JSON.stringify({
      jsonrpc:'2.0',id:93115,result:{isError:false,content:[{
        type:'text',text:JSON.stringify(BODY)}]}
    }))}
  ])assert.throws(()=>verifyReadOnlyPrivateStatusResponse(sample),
    {code:'CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED'});
});
test('cannot forge owner status, permissions, session or tool execution',()=>{
  for(const field of Object.keys(BODY)){
    const wrong={...BODY,[field]:typeof BODY[field]==='boolean'?!BODY[field]:'forged'};
    assert.throws(()=>verifyReadOnlyPrivateStatusResponse(reply(wrong)),
      {code:'CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED'},field);
  }
  for(const details of [null,{},[],{...BODY,extra:'secret'}]){
    assert.throws(()=>verifyReadOnlyPrivateStatusResponse(reply(details)),
      {code:'CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED'});
  }
});
test('native private-pair probe denies wrong platform or unscoped profile before IO',async()=>{
  for(const query of [
    {profile:'../other',protectedPort:53202},
    {profile:'..',protectedPort:53202},
    {profile:'chatgpt-remote-commander',protectedPort:0},
    {profile:'chatgpt-remote-commander',protectedPort:65536},
    {profile:'chatgpt-remote-commander',protectedPort:NaN},
    {profile:'chatgpt-remote-commander',protectedPort:53202,
      platform:'darwin'}
  ])await assert.rejects(inspectConnectionIngress(query),
    {code:'CONNECTION_INGRESS_INPUT_INVALID'});
});
test('CLI rejects injection, effect flags and malformed arguments before native probe',()=>{
  const script=path.join(path.dirname(fileURLToPath(import.meta.url)),
    '..','tools','universal-install','native-cli.mjs');
  for(const args of [
    ['--connection-ingress'],
    ['--connection-ingress','../other','53202'],
    ['--connection-ingress','chatgpt-remote-commander','0'],
    ['--connection-ingress','chatgpt-remote-commander','65536'],
    ['--connection-ingress','chatgpt-remote-commander','53202','--apply'],
    ['--connection-ingress','chatgpt-remote-commander','53202','--gui-approval']
  ]){
    const r=spawnSync(process.execPath,[script,...args],{
      encoding:'utf8',timeout:6000,maxBuffer:16384});
    assert.equal(r.status,2,[args,r.stdout,r.stderr].join(' '));
    assert.match((r.stdout||'')+(r.stderr||''),
      /UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID/);
  }
});
