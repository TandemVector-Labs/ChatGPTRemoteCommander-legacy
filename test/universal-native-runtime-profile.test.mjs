import test from 'node:test';
import assert from 'node:assert/strict';
import {linuxNativeRuntimeFingerprint} from '../tools/universal-install/native-os-adapters.mjs';

const native='chatgpt-remote-commander@default-v012.service';
const tunnel='chatgpt-remote-commander-tunnel@default-v012.service';
const legacy='chatgpt-remote-commander.service';
const row=(unit,state='active')=>unit+' loaded '+state+' '+(state==='active'?'running':'dead')+' Native owner service';
function makeRunner({corePid=300,tunnelOn=true,invocation='a'.repeat(32),legacyPid=111,
  list=[row(native),row(tunnel)]}={}){
 return (cmd,args)=>{
   assert.equal(cmd,'systemctl');
   assert.equal(args[0],'--user');
   if(args[1]==='list-units'){
     assert.ok(args.includes('--all')&&args.includes('--no-pager')&&args.includes('--no-legend'));
     return {code:0,stdout:list.join('\n'),stderr:''};
   }
   assert.equal(args[1],'show');
   const name=args[2];
   const active=name===legacy?legacyPid!==0
     :name===native?corePid!==0
     :name===tunnel?tunnelOn
     :false;
   const pid=!active?0:name===legacy?legacyPid:name===native?corePid:555;
   return {code:0,stdout:'ActiveState='+(active?'active':'inactive')
     +'\nMainPID='+pid+'\nExecStart='+(active?'/usr/bin/node':'')
     +'\nInvocationID='+(active?invocation:'')
     +'\nActiveEnterTimestampMonotonic='+(active?pid:0),stderr:''};
 };
}
test('native Core restart and tunnel stop alter runtime fingerprint even if legacy unchanged',()=>{
 const original=linuxNativeRuntimeFingerprint(makeRunner());
 assert.notEqual(original,linuxNativeRuntimeFingerprint(makeRunner({corePid:301})));
 assert.notEqual(original,linuxNativeRuntimeFingerprint(makeRunner({tunnelOn:false,
   list:[row(native),row(tunnel,'inactive')]})));
 assert.notEqual(original,linuxNativeRuntimeFingerprint(makeRunner({invocation:'b'.repeat(32)})));
 assert.equal(original,linuxNativeRuntimeFingerprint(makeRunner()));
 assert.match(original,/^[a-f0-9]{64}$/);
});
test('unrelated user services are not tracked and inactive untemplated units normalize',()=>{
 const run=makeRunner({legacyPid:0,corePid:0,tunnelOn:false,
    list:[row(native,'inactive'),row(tunnel,'inactive')]});
 assert.equal(linuxNativeRuntimeFingerprint(run,{requireInactiveForFresh:true}),
   linuxNativeRuntimeFingerprint(run));
 const empty=makeRunner({legacyPid:0,corePid:0,tunnelOn:false,list:[]});
 assert.equal(linuxNativeRuntimeFingerprint(run),linuxNativeRuntimeFingerprint(empty));
 assert.throws(()=>linuxNativeRuntimeFingerprint(makeRunner(),{requireInactiveForFresh:true}),
   {code:'UNIVERSAL_NATIVE_FRESH_ACTIVE_LEGACY_CORE'});
});
test('untrusted profile names, duplicate units, contradictory state and unreadable unit fail closed',()=>{
 for(const bad of [
   [row(native),row(native)],
   ['chatgpt-remote-commander@../../escape.service loaded active running Invalid'],
   ['unrelated.service loaded active running Unrelated'],
   ['chatgpt-remote-commander@.service loaded active running Invalid'],
   ['chatgpt-remote-commander@default-v012.service masked active running Invalid']
 ]){
   assert.throws(()=>linuxNativeRuntimeFingerprint(makeRunner({list:bad})),
     {code:'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE'});
 }
 assert.throws(()=>linuxNativeRuntimeFingerprint((cmd,args)=>{
   if(args[1]==='list-units')return {code:0,stdout:row(native),stderr:''};
   return {code:1,stdout:'',stderr:'no bus'};
 }),{code:'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE'});
 assert.throws(()=>linuxNativeRuntimeFingerprint((cmd,args)=>{
   if(args[1]==='list-units')return {code:0,stdout:row(native),stderr:''};
   return {code:0,stdout:'MainPID=1\nActiveState=active\nExecStart=/bin/test',stderr:''};
 }),{code:'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE'});
});

test('fresh hosted Linux legacy unit has no ExecStart property and still normalizes to no active Core',()=>{
 const run=(cmd,args)=>{
   assert.equal(cmd,'systemctl');
   if(args[1]==='list-units')return {code:0,stdout:'',stderr:''};
   assert.equal(args[2],'chatgpt-remote-commander.service');
   return {code:0,stdout:'ActiveState=inactive\nMainPID=0\nInvocationID=\nActiveEnterTimestampMonotonic=0',stderr:''};
 };
 const fingerprint=linuxNativeRuntimeFingerprint(run,{requireInactiveForFresh:true});
 assert.match(fingerprint,/^[a-f0-9]{64}$/);
 assert.equal(fingerprint,linuxNativeRuntimeFingerprint(run));
});
