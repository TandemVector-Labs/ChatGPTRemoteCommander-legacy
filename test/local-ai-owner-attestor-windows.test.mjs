import test from 'node:test';
import assert from 'node:assert/strict';
import {createWindowsOllamaOwnerAttestor} from '../src/local-ai-owner-attestor-windows.mjs';
const endpoint='http://127.0.0.1:11434';
const authorization={hostId:'emad-win',ownerOsPrincipalId:'EMAD-PC-ULTIMAT\\Aa.Emad'};
const files={lstatSync:()=>({isFile:()=>true,isSymbolicLink:()=>false})};
const valid={verified:true,scope:'OWNER_PROVIDER',endpoint,
 osPrincipalId:authorization.ownerOsPrincipalId,pid:47520,observedAtMs:1800000000000};
const fakeSpawn=(file,args,opts)=>{
 assert.equal(file,'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
 assert.deepEqual(args.slice(0,3),['-NoProfile','-NonInteractive','-File']);
 assert.deepEqual(args.slice(-4),['-Port','11434','-ExpectedOwner',authorization.ownerOsPrincipalId]);
 assert.equal(opts.shell,false);assert.equal(opts.windowsHide,true);
 assert.ok(opts.timeout<=12000);
 return {status:0,stdout:JSON.stringify(valid)};
};
function factory(options={}){
 return createWindowsOllamaOwnerAttestor({
  platform:'win32',filesystem:files,spawn:fakeSpawn,
  clock:()=>1800000000000,...options
 });
}
test('fixed native script and binary return only bounded OS-owned PID and exact owner scope',async()=>{
 const actual=await factory()({endpoint,authorization});
 assert.deepEqual(actual,{...valid,hostId:'emad-win'});
});
test('OS proof mismatch, expired PID and invalid output deny with no caller assertions',async()=>{
 for(const payload of [
  {...valid,verified:false},{...valid,endpoint:'http://127.0.0.1:12345'},
  {...valid,osPrincipalId:'OTHER\\Owner'},{...valid,pid:0},
  {...valid,observedAtMs:1800000000000-30000},
  {...valid,scope:'OTHER'},{...valid,observedAtMs:1800000000000+30000}
 ]){
  const attestor=factory({spawn:()=>({status:0,stdout:JSON.stringify(payload)})});
  assert.deepEqual(await attestor({endpoint,authorization}),{verified:false,reason:'OWNER_PROCESS_NOT_ATTESTED'});
 }
});
test('unavailable binary or blocked PowerShell fails closed',async()=>{
 assert.equal((await factory({filesystem:{lstatSync:()=>{throw Error('ENOENT');}}})({endpoint,authorization})).verified,false);
 assert.equal((await factory({spawn:()=>({status:1,stdout:'',stderr:'policy blocked'})})({endpoint,authorization})).verified,false);
});
test('unsupported Windows proof never pretends Linux has been checked',async()=>{
 const a=createWindowsOllamaOwnerAttestor({platform:'linux',spawn:()=>{throw Error('should not run')}});
 assert.equal((await a({endpoint,authorization})).verified,false);
});
test('untrusted owner string and non-loopback never spawn',async()=>{
 let calls=0;
 const a=factory({spawn:()=>{calls++;return {status:0,stdout:JSON.stringify(valid)};}});
 assert.equal((await a({endpoint,authorization:{...authorization,ownerOsPrincipalId:'bad;whoami'}})).verified,false);
 assert.equal((await a({endpoint:'http://192.168.1.10:11434',authorization})).verified,false);
 assert.equal(calls,0);
});
