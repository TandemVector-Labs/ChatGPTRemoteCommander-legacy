import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {createLinuxNativeOwnerSessionProvider}
  from '../src/native-owner-session-provider-linux.mjs';
import {resolveLinuxNativeWitnessEnrollmentMode}
  from '../src/linux-native-witness-enrollment-mode.mjs';

const H='a'.repeat(64);
const logind=(opts={})=>Object.entries({
  Id:'4',User:'1000',Seat:'seat0',Active:'yes',Remote:'no',
  Type:'wayland',Class:'user',Display:'',Leader:'3519',State:'active',...opts
}).map(([k,v])=>k+'='+v).join('\n')+'\n';
const ownerEnv=(direct=true)=>({
  HOME:'/home/owner',USER:'owner',LOGNAME:'owner',LANG:'C',
  XDG_RUNTIME_DIR:'/run/user/1000',
  DBUS_SESSION_BUS_ADDRESS:'unix:path=/run/user/1000/bus',
  ...(direct?{XDG_SESSION_ID:'4',XDG_SESSION_TYPE:'wayland',
    WAYLAND_DISPLAY:'wayland-7'}:{})
});
function provider({direct=true,mod={},environment=ownerEnv(direct)}={}){
  const invocations=[];
  const observed=createLinuxNativeOwnerSessionProvider({
    platform:'linux',env:environment,getuid:()=>1000,
    verifyExecutable:file=>assert.equal(file,'/usr/bin/loginctl'),
    readFileImpl:()=>mod.cgroup??'0::/user.slice/user-1000.slice/user@1000.service/app.slice/rc012-readonly.service',
    readlinkImpl:()=> 'user:[4026531837]',
    execFileImpl:(file,args,opts,done)=>{
      invocations.push({file,args});
      assert.equal(file,'/usr/bin/loginctl',
        'only logind observations are allowed; never launch GUI or a grant');
      done(null,logind(mod.logind??{}),'');
    }
  });
  return {observed,invocations};
}
for(const direct of [true,false]){
  test(`native Wayland ${direct?'direct':'systemd-user'} seat has a read-only witness, but no consent`,async()=>{
    const f=provider({direct});
    const snapshot=await f.observed.getOwnerReadOnlyWitnessSnapshot();
    assert.equal(snapshot.source,'native-linux-owner-readonly-witness');
    assert.equal(snapshot.seatId,'seat0');
    assert.equal(snapshot.sessionType,'wayland');
    assert.equal(snapshot.displayId,'WAYLAND_NATIVE_READ_ONLY_NO_GUI');
    assert.equal(snapshot.osSessionId,'linux-logind-4');
    assert.equal(snapshot.leaderPid,3519);
    assert.ok(Object.isFrozen(snapshot));
    await assert.rejects(f.observed.getOwnerSessionSnapshot(),
      {code:'NATIVE_OWNER_WAYLAND_APPROVAL_CHANNEL_UNTRUSTED'});
    const permitted=await f.observed.requestConsent({
      title:'Cannot permit on Wayland',
      message:'The native user observed for mTLS has NOT approved a grant',
      expectedOwnerSidHash:snapshot.ownerSidHash,
      expectedOsSessionId:snapshot.osSessionId
    });
    assert.equal(permitted,false);
    assert.equal(f.invocations.length,3);
    assert.ok(f.invocations.every(e=>e.file==='/usr/bin/loginctl'));
    assert.equal(f.invocations[0].args[1],direct?'4':'auto');
  });
}
test('Wayland display hints cannot change signer-pinned owner/native witness identity',async()=>{
  const a=provider({environment:ownerEnv(true)});
  const different={...ownerEnv(true),WAYLAND_DISPLAY:'wayland-attacker'};
  const b=provider({environment:different});
  const first=await a.observed.getOwnerReadOnlyWitnessSnapshot();
  const second=await b.observed.getOwnerReadOnlyWitnessSnapshot();
  assert.deepEqual(first,second);
  assert.equal(first.displayId,'WAYLAND_NATIVE_READ_ONLY_NO_GUI');
});
test('read-only observation still rejects foreign owner, remote, inactive or non-user logind session',async()=>{
  for(const [key,value] of [
    ['User','1001'],['Remote','yes'],['Active','no'],
    ['State','closing'],['Class','greeter'],['Seat','???'],
    ['Leader','0'],['Type','tty'],['Id','5']
  ]){
    const f=provider({mod:{logind:{[key]:value}}});
    await assert.rejects(f.observed.getOwnerReadOnlyWitnessSnapshot(),undefined,key);
  }
  for(const [key,value] of [
    ['XDG_RUNTIME_DIR','/run/user/1001'],
    ['DBUS_SESSION_BUS_ADDRESS','unix:path=/run/user/1001/bus'],
    ['XDG_SESSION_ID','bogus']
  ]){
    const e=ownerEnv(false);e[key]=value;
    const f=provider({direct:false,environment:e});
    await assert.rejects(f.observed.getOwnerReadOnlyWitnessSnapshot());
    assert.equal(f.invocations.length,0,key);
  }
});
test('read-only Wayland snapshots remain compatible with fixed v1/v2 enrollment matching',async()=>{
  const f=provider();
  const v1=await f.observed.getOwnerReadOnlyWitnessSnapshot();
  const v2={...v1,ownerSidHash:'b'.repeat(64)};
  const identity=resolveLinuxNativeWitnessEnrollmentMode({
    pinnedOwnerSidHash:v1.ownerSidHash,v1,v2
  });
  assert.equal(identity.mode,'namespace-v1');
  assert.equal(identity.signedOwnerSidHash,v2.ownerSidHash);
});
test('native read-only broker never substitutes its observation for owner consent/Worker grant',()=>{
  const dir=path.dirname(fileURLToPath(import.meta.url));
  const source=fs.readFileSync(path.join(dir,'..','tools',
    'linux-native-tunnel-observer-broker-core.mjs'),'utf8');
  assert.match(source,/ownerV1\.getOwnerReadOnlyWitnessSnapshot\(\)/);
  assert.match(source,/ownerV2\.getOwnerReadOnlyWitnessSnapshot\(\)/);
  assert.doesNotMatch(source,/ownerV[12]\.getOwnerSessionSnapshot\(\)/);
  assert.doesNotMatch(source,/\.requestConsent\(/);
  const client=fs.readFileSync(path.join(dir,'..','tools',
    'linux-native-tunnel-observer-client-canary.mjs'),'utf8');
  assert.match(client,/owner\.getOwnerReadOnlyWitnessSnapshot\(\)/);
  assert.doesNotMatch(client,/owner\.getOwnerSessionSnapshot\(\)/);
  assert.doesNotMatch(client,/owner\.requestConsent\(/);
});
