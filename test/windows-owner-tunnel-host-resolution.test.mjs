import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {resolveWindowsOwnerEnrollmentArgs,writeWindowsOwnerTunnelPin} from
  '../tools/enroll-owner-private-tunnel-windows.mjs';

test('read-only Windows owner Tunnel preflight derives exact native hostname, never COMPUTERNAME alias',()=>{
 const host='Emad-PC-Ultimate';
 assert.deepEqual(resolveWindowsOwnerEnrollmentArgs(
   ['chatgpt-remote-commander','--preflight'],host),{
   profile:'chatgpt-remote-commander',host,mode:'--preflight'
 });
 assert.deepEqual(resolveWindowsOwnerEnrollmentArgs(
   ['MMZ',host,'--preflight'],host),{profile:'MMZ',host,mode:'--preflight'});
 assert.throws(()=>resolveWindowsOwnerEnrollmentArgs(
   ['MMZ','EMAD-PC-ULTIMAT','--preflight'],host),
   {code:'RC012_WINDOWS_OWNER_TUNNEL_HOST_MISMATCH'});
});
test('native enrollment is never implicit and identity mismatch is rejected',()=>{
 const host='Emad-PC-Ultimate';
 assert.deepEqual(resolveWindowsOwnerEnrollmentArgs(
   ['saeed-emad',host],host),{profile:'saeed-emad',host,mode:null});
 for(const bad of [
   ['saeed-emad'],['saeed-emad','--preflight','--preflight'],
   ['..','--preflight'],['saeed-emad','other-host'],
   ['saeed-emad',host,'--approve-without-consent'],[]
 ]){
   assert.throws(()=>resolveWindowsOwnerEnrollmentArgs(bad,host));
 }
 assert.throws(()=>resolveWindowsOwnerEnrollmentArgs(
   ['saeed-emad','--preflight'],'bad host'));
});

test('Windows owner pin creation requires consent and reuses a matching published pin',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-owner-pin-fixture-'));
 try{
   const record={schema:1,profileId:'test-owner',enrolledAtMs:123};
   assert.throws(()=>writeWindowsOwnerTunnelPin(dir,record),
     {code:'RC012_WINDOWS_TUNNEL_NATIVE_OWNER_CONSENT_REQUIRED'});
   assert.deepEqual(fs.readdirSync(dir),[]);
   assert.deepEqual(writeWindowsOwnerTunnelPin(dir,record,{creationApproved:true}),
     {reused:false,record});
   assert.deepEqual(writeWindowsOwnerTunnelPin(dir,{...record,enrolledAtMs:456}),
     {reused:true,record});
   assert.throws(()=>writeWindowsOwnerTunnelPin(dir,{...record,profileId:'other-owner'},
     {creationApproved:true}),{code:'RC012_WINDOWS_TUNNEL_OWNER_PIN_DRIFT'});
   assert.deepEqual(fs.readdirSync(dir),['owner-tunnel-trust.json']);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
