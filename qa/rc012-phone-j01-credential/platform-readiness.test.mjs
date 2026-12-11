import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {classifyPlatformAuthenticatorReadiness as classify}
  from './platform-readiness.mjs';

const schema='rc012-native-platform-readiness-v1';
const record=(status,available,hresult)=>({schema,status,available,hresult});
const denied=r=>{
  assert.equal(r.ownerEnrolled,false);
  assert.equal(r.ownerAuthenticated,false);
  assert.equal(r.trustedOperationDisplayed,false);
  assert.equal(r.grantIssued,false);
  assert.equal(r.privilegedGuiAdmitted,false);
  assert.equal(r.requiresBluetoothForProbe,false);
  assert.equal(r.requiresTailscaleForProbe,false);
};

test('a native platform WebAuthn availability hint is NEVER an owner/J01 grant',()=>{
  const r=classify(record('AVAILABLE',true,0));
  assert.equal(r.status,'AVAILABLE');
  assert.equal(r.platformAuthenticatorAvailable,true);
  assert.ok(Object.isFrozen(r));
  denied(r);
});
test('unavailable authenticator and missing API remain separate, fail closed',()=>{
  for(const [status,available,hr] of [
    ['UNAVAILABLE',false,0],['API_ERROR',false,-2147024891],
    ['API_ERROR',false,null],['UNSUPPORTED_OS',false,null]
  ]){
    const r=classify(record(status,available,hr));
    assert.equal(r.status,status);
    assert.equal(r.platformAuthenticatorAvailable,false);
    denied(r);
  }
});
test('conflicting native API status, fake approvals and invalid HRESULT fail closed',()=>{
  for(const data of [
    record('AVAILABLE',false,0),record('AVAILABLE',true,-1),
    record('UNAVAILABLE',true,0),record('API_ERROR',true,null),
    record('UNSUPPORTED_OS',false,0),
    record('AVAILABLE',true,1.5),
    {...record('AVAILABLE',true,0),grantIssued:true},
    {...record('AVAILABLE',true,0),trustedOperationDisplayed:true},
    new Proxy(record('AVAILABLE',true,0),{}),
    Object.defineProperty(record('AVAILABLE',true,0),'status',{get(){throw Error('UNTRUSTED')}})
  ]){
    const r=classify(data);
    assert.equal(r.status,'PROBE_INVALID');
    denied(r);
  }
});
test('Win32 WebAuthN OS probe (when on Windows) never issues an approval',()=>{
  if(process.platform!=='win32'){
    denied(classify(record('UNSUPPORTED_OS',false,null)));
    return;
  }
  const file=fileURLToPath(new URL('./platform-readiness-windows.ps1',import.meta.url));
  const result=spawnSync('pwsh',['-NoProfile','-NonInteractive','-File',file],{
    encoding:'utf8',timeout:15000,windowsHide:true,maxBuffer:16384
  });
  assert.equal(result.error,undefined,result.error?.message);
  assert.equal(result.status,0,result.stderr);
  const output=JSON.parse(result.stdout.trim());
  const r=classify(output);
  assert.notEqual(r.status,'PROBE_INVALID',result.stdout);
  assert.ok(['AVAILABLE','UNAVAILABLE','API_ERROR'].includes(r.status));
  denied(r);
});
