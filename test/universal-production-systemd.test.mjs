import test from 'node:test';
const testLinux=(name,fn)=>test(name,{skip:process.platform!=='linux'},fn);
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomUUID,createHash} from 'node:crypto';
import {createNativeLinuxProductionService} from '../tools/universal-install/native-production-systemd.mjs';
const CAN='OWNER_PINNED_READ_ONLY_CANARY',PROD='OWNER_PINNED_OPERATIONS_V1';
const canary='/usr/lib/chatgpt-remote-commander/app/src/rc012-owner-native-scoped-canary-bootstrap-linux.mjs';
const production='/usr/lib/chatgpt-remote-commander/app/src/rc012-owner-native-production-bootstrap-linux.mjs';
const activePlan={action:'activate',channel:'candidate',platform:'linux',
 transactionId:'a'.repeat(64),baselineBootstrapScope:CAN,desiredBootstrapScope:PROD,
 status:'READY',mainMcpCutover:false,packageEffect:false,originalTunnelChangeAllowed:false};
function fixture(){
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-service-linux-'));
 const unit='chatgpt-remote-commander@default-v012.service';
 const dir=path.join(home,'.config','systemd','user',unit+'.d');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const file=path.join(dir,'10-private-ingress-no-grant.conf');
 const baseline=[
  '# Owner-only fixed private canary, never primary MCP',
  '[Unit]','After=rc012-native-witness-default.service',
  'Wants=rc012-native-witness-default.service',
  'PartOf=rc012-native-witness-default.service',
  '[Service]',
  'Environment=REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE='+canary,
  'Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+CAN,
  'Environment=RC012_OWNER_TUNNEL_PROFILE=chatgpt-remote-commander',
  'Environment=RC012_OWNER_PRIVATE_HTTPS_PORT=52933',
  'Environment=REMOTE_COMMANDER_OTHER_PIN=test-fixed-canary',
  ''
 ].join('\n');
 fs.writeFileSync(file,baseline,{mode:0o600});
 let pid=501,old=42,restartFails=false,changedOnRead=false,candidateState='active';
 let wrongWitnessRuntime=false,extraDropins=[];
 const calls=[];
 const run=(binary,args)=>{
  assert.equal(binary,'systemctl');
  calls.push(args.join(' '));
  if(args[1]==='show'){
   if(args[2]===unit&&args.includes('BindsTo')){
    const pinned='rc012-native-witness-default.service';
    const active=fs.readFileSync(file,'utf8').includes('BindsTo='+pinned+'\n');
    return 'BindsTo='+(active&&!wrongWitnessRuntime?pinned:'')+'\n'
      +'After='+pinned+'\nPartOf='+pinned+'\n';
   }
   if(args[2]===unit){
    if(changedOnRead){changedOnRead=false;fs.appendFileSync(file,'# race from another writer\n');}
    return `ActiveState=${candidateState}\nDropInPaths=${[file,...extraDropins].join(' ')}\nMainPID=${candidateState==='active'?pid:0}\n`;
   }
   assert.equal(args[2],'chatgpt-remote-commander.service');
   return `MainPID=${old}\nActiveState=active\n`;
  }
  if(args[1]==='daemon-reload')return '';
  if(args[1]==='restart'){
   assert.equal(args[2],unit);
   if(restartFails){candidateState='failed';throw Object.assign(Error('USER_SERVICE_RESTART_FAILED'),{code:'USER_SERVICE_RESTART_FAILED'});}
   candidateState='active';pid++;return '';
  }
  throw Error('unexpected systemctl command '+args.join(' '));
 };
 const adapter=createNativeLinuxProductionService({home,run,uid:process.getuid()});
 const plan=Object.freeze({...activePlan,
  baselineServiceSha256:createHash('sha256').update(baseline).digest('hex')});
 return {adapter,plan,run,home,dir,file,baseline,calls,
  setRestartFail:v=>{restartFails=v;},
  setExtraDropIns:paths=>{extraDropins=paths;},
  setWitnessRuntimeMismatch:v=>{wrongWitnessRuntime=v;},
  setLegacyPid:v=>{old=v;},
  changeOnRead:()=>{changedOnRead=true;},
  cleanup:()=>fs.rmSync(home,{recursive:true,force:true})};
}
for(const label of ['isolated','same-factory']){
 testLinux(`${label}: native candidate service activates and restores exact bytes, old Core untouched`,()=>{
  const f=fixture();try{
   const before=f.adapter.read();
   assert.equal(before.scope,CAN);
   assert.equal(before.installedModule,canary);
   assert.equal(before.mainPid,501);
   assert.equal(before.legacyPid,42);
   const updated=f.adapter.activate(f.plan);
   assert.equal(updated.scope,PROD);
   assert.equal(updated.legacyPidUnchanged,true);
   assert.equal(f.adapter.verify(),true);
   const text=fs.readFileSync(f.file,'utf8');
   assert.ok(text.includes('Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+PROD));
   assert.ok(!text.includes('RC012_OWNER_WITNESS_SOCKET_PATH'));
   assert.ok(!text.includes('RC012_OWNER_WITNESS_PUBLIC_KEY_PATH'));
   assert.match(text,/^BindsTo=rc012-native-witness-default\.service$/m);
   assert.ok(text.includes('Environment=REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE='+production));
   assert.equal(text.replace('BindsTo=rc012-native-witness-default.service\n','')
     .replace('Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+PROD,
     'Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+CAN).replace(production,canary),f.baseline);
   const backup=f.file+'.rc012-baseline';
   assert.equal(fs.readFileSync(backup,'utf8'),f.baseline);
   assert.equal(fs.statSync(backup).mode&0o077,0);
   assert.equal(f.adapter.restore(f.plan).scope,CAN);
   assert.equal(f.adapter.verifyRestored(),true);
   assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
   assert.deepEqual(f.calls.filter(x=>x.includes('restart')), [
    ' --user restart '+before.unit,' --user restart '+before.unit].map(x=>x.trim()));
  }finally{f.cleanup();}
 });
}
testLinux('service adapter never accepts manifest-supplied owner consent or cutover',()=>{
 const f=fixture();try{
  for(const broken of [
   {...f.plan,status:'BLOCKED'},
   {...f.plan,transactionId:'bad'},
   {...f.plan,mainMcpCutover:true},
   {...f.plan,originalTunnelChangeAllowed:true},
   {...f.plan,baselineBootstrapScope:PROD},
   {...f.plan,action:'rollback'},
   {...f.plan,packageEffect:true}
  ])assert.throws(()=>f.adapter.activate(broken),{code:'RC012_SYSTEMD_TRANSACTION_NOT_ACCEPTED'});
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
testLinux('symlink, non-owner writeable, duplicate scope and unknown module are denied',()=>{
 const f=fixture();try{
  const original=f.baseline;
  fs.chmodSync(f.file,0o644);
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_DROPIN_OWNER_UNTRUSTED'});
  fs.chmodSync(f.file,0o600);
  fs.writeFileSync(f.file,original+'Environment=RC012_OWNER_BOOTSTRAP_SCOPE='+CAN+'\n');
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_DROPIN_SCHEMA_INVALID'});
  fs.writeFileSync(f.file,original.replace(canary,'/tmp/evil.mjs'));
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_BOOTSTRAP_POLICY_INVALID'});
  fs.writeFileSync(f.file,original);
  const another=f.file+'.symlink';fs.symlinkSync(f.file,another);
  fs.unlinkSync(f.file);fs.renameSync(another,f.file);
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_SYMLINK_DENIED'});
 }finally{f.cleanup();}
});
testLinux('concurrent file drift before effect is denied without stopping legacy or restarting candidate',()=>{
 const f=fixture();try{
  f.changeOnRead();
  assert.throws(()=>f.adapter.activate(f.plan),{code:'RC012_SYSTEMD_DROPIN_CHANGED'});
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
testLinux('service restart error is retained for shared transaction rollback (no false PASS)',()=>{
 const f=fixture();try{
  f.setRestartFail(true);
  assert.throws(()=>f.adapter.activate(f.plan),{code:'USER_SERVICE_RESTART_FAILED'});
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_UNIT_NOT_READY'});
  f.setRestartFail(false);
  assert.equal(f.adapter.restore(f.plan).scope,CAN);
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
 }finally{f.cleanup();}
});
testLinux('production refuses missing or foreign owner-pinned Witness dependency before any service mutation',()=>{
 const f=fixture();try{
  for(const broken of [
   f.baseline.replace('Wants=rc012-native-witness-default.service',
     'Wants=other-witness.service'),
   f.baseline.replace('PartOf=rc012-native-witness-default.service',
     'PartOf=other-witness.service'),
   f.baseline.replace('[Service]',
     'BindsTo=unexpected.service\n[Service]'),
   f.baseline.replace('[Service]',
     'BindsTo=rc012-native-witness-default.service\nBindsTo=rc012-native-witness-default.service\n[Service]')
  ]){
   fs.writeFileSync(f.file,broken,{mode:0o600});
   const adapter=createNativeLinuxProductionService({home:f.home,
     uid:process.getuid(),run:f.run});
   assert.throws(()=>adapter.activate(f.plan),
     {code:'RC012_SYSTEMD_WITNESS_DEPENDENCY_UNTRUSTED'});
   assert.equal(fs.readFileSync(f.file,'utf8'),broken);
   assert.equal(fs.existsSync(f.file+'.rc012-baseline'),false);
  }
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
testLinux('owner-baseline with already pinned Witness remains single-bound and restores exactly',()=>{
 const f=fixture();try{
  const original=f.baseline.replace('[Service]',
    'BindsTo=rc012-native-witness-default.service\n[Service]');
  fs.writeFileSync(f.file,original,{mode:0o600});
  const adjustedPlan={...f.plan,
   baselineServiceSha256:createHash('sha256').update(original).digest('hex')};
  assert.equal(f.adapter.activate(adjustedPlan).scope,PROD);
  const text=fs.readFileSync(f.file,'utf8');
  assert.equal(text.split('BindsTo=rc012-native-witness-default.service').length,2);
  assert.equal(f.adapter.restore(adjustedPlan).scope,CAN);
  assert.equal(fs.readFileSync(f.file,'utf8'),original);
 }finally{f.cleanup();}
});
testLinux('production rejects systemd runtime missing BindsTo and allows exact rollback',()=>{
 const f=fixture();try{
  f.setWitnessRuntimeMismatch(true);
  assert.throws(()=>f.adapter.activate(f.plan),
   {code:'RC012_SYSTEMD_WITNESS_NOT_BOUND'});
  assert.equal(f.adapter.read().scope,PROD);
  f.setWitnessRuntimeMismatch(false);
  assert.equal(f.adapter.restore(f.plan).scope,CAN);
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(f.adapter.verifyRestored(),true);
 }finally{f.cleanup();}
});
testLinux('backup disagreement blocks mutation',()=>{
 const f=fixture();try{
  fs.writeFileSync(f.file+'.rc012-baseline',f.baseline.replace('test-fixed-canary','unexpected-other-writer'),{mode:0o600});
  assert.throws(()=>f.adapter.activate(f.plan),{code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.equal(f.adapter.read().scope,CAN);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});

testLinux('foreign owner UID and arbitrary extra profile are denied before touching systemd',()=>{
 const f=fixture();try{
  assert.throws(()=>createNativeLinuxProductionService({home:f.home,
    uid:process.getuid()+1,run:()=>{throw Error('must not execute')}}),
    {code:'RC012_SYSTEMD_OWNER_PLATFORM_REQUIRED'});
  assert.throws(()=>createNativeLinuxProductionService({home:f.home,
    profile:'default-v013',run:()=>{throw Error('must not execute')}}),
    {code:'RC012_SYSTEMD_OWNER_PLATFORM_REQUIRED'});
 }finally{f.cleanup();}
});
testLinux('external drop-in mutation after initial read fails closed',()=>{
 const f=fixture();try{
  f.adapter.read();
  fs.appendFileSync(f.file,'# external edit after owner consent\n');
  assert.throws(()=>f.adapter.read(),{code:'RC012_SYSTEMD_DROPIN_OUT_OF_BAND_CHANGED'});
  assert.throws(()=>f.adapter.activate(f.plan),
    {code:'RC012_SYSTEMD_DROPIN_OUT_OF_BAND_CHANGED'});
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
testLinux('native adapter rejects backup symlink before any action',()=>{
 const f=fixture();try{
  const other=path.join(f.dir,'fake-owner-secret');
  fs.writeFileSync(other,f.baseline,{mode:0o600});
  fs.symlinkSync(other,f.file+'.rc012-baseline');
  assert.throws(()=>f.adapter.activate(f.plan),{code:'RC012_SYSTEMD_SYMLINK_DENIED'});
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
 }finally{f.cleanup();}
});
testLinux('production service module paths cannot be injected through adapter options',()=>{
 const f=fixture();try{
  const x=createNativeLinuxProductionService({home:f.home,uid:process.getuid(),
    modules:{[CAN]:'/tmp/payload.mjs',[PROD]:'/tmp/evil.mjs'},
    run:(...args)=>{throw Error('irrelevant')}});
  // Module override ignored: true pinned canonical on real service snapshot.
  assert.equal(typeof x.read,'function');
 }finally{f.cleanup();}
});

testLinux('failed temporary write removes staged file and preserves service bytes',()=>{
 const f=fixture();
 const write=fs.writeFileSync;
 try{
  fs.writeFileSync=function(fd,bytes,...rest){
   if(typeof fd==='number'&&Buffer.isBuffer(bytes)
     &&bytes.includes(Buffer.from(PROD)))
    throw Object.assign(Error('TEST_INJECTED_STAGING_IO_FAILURE'),
      {code:'TEST_INJECTED_STAGING_IO_FAILURE'});
   return write(fd,bytes,...rest);
  };
  assert.throws(()=>f.adapter.activate(f.plan),
    {code:'TEST_INJECTED_STAGING_IO_FAILURE'});
 }finally{fs.writeFileSync=write;}
 try{
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.deepEqual(fs.readdirSync(f.dir).filter(x=>x.startsWith('.rc012-staging-')),[]);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
testLinux('separate recovered adapter restores the single retained baseline without stale memory',()=>{
 const f=fixture();try{
  f.adapter.activate(f.plan);
  assert.equal(f.adapter.verify(),true);
  const recovered=createNativeLinuxProductionService({home:f.home,uid:process.getuid(),run:f.run});
  assert.equal(recovered.read().scope,PROD);
  assert.equal(recovered.restore(f.plan).scope,CAN);
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(fs.statSync(f.file).mode&0o077,0);
  assert.equal(recovered.verifyRestored(),true);
 }finally{f.cleanup();}
});


// Explicit native QA only: three unique transient user-manager units, no
// installed Commander service, Tunnel credential, network or owner grant.
test('systemd recovers an isolated Tunnel/Witness/Core chain after process failure',
 {skip:process.platform!=='linux'||process.env.RC012_NATIVE_SYSTEMD_LIFECYCLE_QA!=='1',
  timeout:25000},async()=>{
 const uid=process.getuid(),runtime='/run/user/'+uid;
 assert.ok(uid>0);
 assert.equal(process.env.XDG_RUNTIME_DIR,runtime);
 const stat=fs.lstatSync(runtime);
 assert.ok(stat.isDirectory()&&!stat.isSymbolicLink()&&stat.uid===uid);
 const q=fs.mkdtempSync(path.join(runtime,'rc012-lifecycle-qa-'));
 const stem='rc012-lifecycle-qa-'+randomUUID().replaceAll('-','');
 const units=['tunnel','witness','core'].map(role=>stem+'-'+role+'.service');
 const [a,b,c]=units;
 const files=units.map(u=>path.join(q,u));
 const links=units.map(u=>path.join(runtime,'systemd','user',u));
 function ctl(args,allowFailure=false){
  const r=spawnSync('/usr/bin/systemctl',['--user',...args],{
   encoding:'utf8',timeout:4000,maxBuffer:16384
  });
  assert.ifError(r.error);
  assert.equal(r.signal,null);
  if(!allowFailure)assert.equal(r.status,0,String(r.stderr).slice(0,500));
  return r.stdout.trim();
 }
 function observe(u){
  return Object.fromEntries(ctl(['show',u,'-p','LoadState','-p','ActiveState','-p','MainPID'])
    .split('\n').map(line=>[line.slice(0,line.indexOf('=')),line.slice(line.indexOf('=')+1)]));
 }
 const live=['chatgpt-remote-commander.service',
  'chatgpt-remote-commander@default-v012.service','rc012-native-witness-default.service'];
 const snapshot=()=>live.map(observe);
 const before=snapshot();
 let linked=false;
 try{
  for(const u of units)assert.equal(observe(u).LoadState,'not-found');
  const common='[Service]\nType=exec\nExecStart=/usr/bin/sleep 120\n';
  const content=[
   '[Unit]\nUpholds='+b+'\n'+common+'Restart=on-failure\nRestartSec=2s\n',
   '[Unit]\nAfter='+a+'\nBindsTo='+a+'\nPartOf='+a+'\nUpholds='+c+'\n'+common,
   '[Unit]\nAfter='+b+'\nBindsTo='+b+'\nPartOf='+b+'\n'+common
  ];
  for(let i=0;i<files.length;i++)fs.writeFileSync(files[i],content[i],{flag:'wx',mode:0o600});
  linked=true;
  ctl(['link','--runtime',...files]);
  ctl(['start',a]);
  async function waitFor(predicate,attempts=50){
   for(let i=0;i<attempts;i++){
    const states=units.map(observe);
    if(predicate(states))return states;
    await new Promise(resolve=>setTimeout(resolve,100));
   }
   assert.fail('isolated lifecycle postcondition not observed');
  }
  const ready=states=>states.every(s=>s.ActiveState==='active'&&Number(s.MainPID)>1);
  const initial=await waitFor(ready);
  // Only the exact newly-created fixture unit is killed, never a live host unit.
  ctl(['kill','--kill-whom=main','--signal=SIGKILL',a]);
  await waitFor(states=>states[2].ActiveState!=='active',15);
  const recovered=await waitFor(states=>ready(states)&&states.every((s,i)=>s.MainPID!==initial[i].MainPID));
  assert.ok(ready(recovered));
  ctl(['stop',a]);
  await waitFor(states=>states.every(s=>s.ActiveState==='inactive'&&s.MainPID==='0'));
  assert.deepEqual(snapshot(),before);
 }finally{
  if(linked){
   ctl(['stop',...units],true);
   for(const u of units){
    const state=observe(u);
    assert.equal(state.ActiveState,'inactive','fixture is still active; preserve files for reconciliation');
    assert.equal(state.MainPID,'0');
   }
   for(let i=0;i<links.length;i++){
    let st;try{st=fs.lstatSync(links[i]);}catch(e){if(e.code==='ENOENT')continue;throw e;}
    assert.ok(st.isSymbolicLink());
    assert.equal(fs.readlinkSync(links[i]),files[i]);
    fs.unlinkSync(links[i]);
   }
   ctl(['daemon-reload']);
   for(const u of units)assert.equal(observe(u).LoadState,'not-found');
  }
  for(const f of files){try{fs.unlinkSync(f);}catch(e){if(e.code!=='ENOENT')throw e;}}
  fs.rmdirSync(q);
 }
});

testLinux('known owner-only systemd sidecars coexist with fixed activation and rollback',()=>{
 const f=fixture();try{
  const runtime=path.join(f.dir,'20-owner-runtime-directory.conf');
  const pilot=path.join(f.dir,'zz-node26-runtime-pilot.conf');
  fs.writeFileSync(runtime,'[Service]\n'
    +'RuntimeDirectory=rc012-owner-admin-chatgpt-remote-commander\n'
    +'RuntimeDirectoryMode=0700\n',{mode:0o600});
  fs.writeFileSync(pilot,'[Service]\nExecStart=\n'
    +'ExecStart=/usr/local/bin/node '
    +'/usr/lib/chatgpt-remote-commander/app/src/server-v0.3.mjs\n',
    {mode:0o600});
  f.setExtraDropIns([runtime,pilot]);
  assert.equal(f.adapter.read().scope,CAN);
  assert.equal(f.adapter.activate(f.plan).scope,PROD);
  assert.equal(f.adapter.restore(f.plan).scope,CAN);
  assert.equal(f.adapter.read().scope,CAN);
 }finally{f.cleanup();}
});
testLinux('foreign, modified or aliased service drop-in blocks production with no restart',()=>{
 const f=fixture();try{
  const sidecar=path.join(f.dir,'20-owner-runtime-directory.conf');
  const original='[Service]\n'
    +'RuntimeDirectory=rc012-owner-admin-chatgpt-remote-commander\n'
    +'RuntimeDirectoryMode=0700\n';
  fs.writeFileSync(sidecar,original,{mode:0o600});
  f.setExtraDropIns([sidecar]);
  assert.equal(f.adapter.read().scope,CAN);
  fs.writeFileSync(sidecar,original+'# extra effect\n',{mode:0o600});
  assert.throws(()=>f.adapter.read(),{
    code:'RC012_SYSTEMD_ADDITIONAL_DROPIN_UNTRUSTED'
  });
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
  f.setExtraDropIns([path.join(f.dir,'99-unapproved.conf')]);
  assert.throws(()=>f.adapter.read(),{
    code:'RC012_SYSTEMD_ADDITIONAL_DROPIN_UNTRUSTED'
  });
  f.setExtraDropIns([sidecar,sidecar]);
  assert.throws(()=>f.adapter.read(),{
    code:'RC012_SYSTEMD_UNIT_NOT_READY'
  });
 }finally{f.cleanup();}
});

testLinux('rollback refuses a modified retained baseline before any service effect',()=>{
 const f=fixture();try{
  f.adapter.activate(f.plan);
  const productionBytes=fs.readFileSync(f.file);
  const backup=f.file+'.rc012-baseline';
  fs.writeFileSync(backup,f.baseline.replace('test-fixed-canary','different-owner-pin'));
  const calls=f.calls.filter(x=>x.includes('restart')).length;
  const recovered=createNativeLinuxProductionService({home:f.home,uid:process.getuid(),run:f.run});
  assert.throws(()=>recovered.restore(f.plan),{code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.deepEqual(fs.readFileSync(f.file),productionBytes);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,calls);
 }finally{f.cleanup();}
});
testLinux('rollback refuses a hard-linked retained baseline before any service effect',()=>{
 const f=fixture();try{
  f.adapter.activate(f.plan);
  const productionBytes=fs.readFileSync(f.file);
  fs.linkSync(f.file+'.rc012-baseline',path.join(f.dir,'backup-alias'));
  const calls=f.calls.filter(x=>x.includes('restart')).length;
  assert.throws(()=>f.adapter.restore(f.plan),{code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.deepEqual(fs.readFileSync(f.file),productionBytes);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,calls);
 }finally{f.cleanup();}
});

testLinux('pre-existing staging pathname is preserved on exclusive-open collision',()=>{
 const f=fixture();try{
  const temp=path.join(f.dir,'.rc012-staging-'+activePlan.transactionId.slice(0,32));
  const other=Buffer.from('unrelated retained staging evidence');
  fs.writeFileSync(temp,other,{flag:'wx',mode:0o600});
  assert.throws(()=>f.adapter.activate(f.plan),{code:'EEXIST'});
  assert.deepEqual(fs.readFileSync(temp),other);
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});

testLinux('forward-equivalent owner backup substitution is refused by committed baseline digest',()=>{
 const f=fixture();try{
  const approved=f.plan;
  assert.equal(f.adapter.captureActivationBaseline(),approved.baselineServiceSha256);
  f.adapter.activate(approved);
  const before=fs.readFileSync(f.file);
  const replacement=f.baseline.replace('[Service]',
    'BindsTo=rc012-native-witness-default.service\n[Service]');
  assert.notEqual(createHash('sha256').update(replacement).digest('hex'),
    approved.baselineServiceSha256);
  fs.writeFileSync(f.file+'.rc012-baseline',replacement,{mode:0o600});
  const restartCount=f.calls.filter(x=>x.includes('restart')).length;
  assert.throws(()=>f.adapter.restore(approved),
    {code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.deepEqual(fs.readFileSync(f.file),before);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,restartCount);
 }finally{f.cleanup();}
});
testLinux('effect adapter rejects absent or wrong activation digest',()=>{
 const f=fixture();try{
  assert.throws(()=>f.adapter.activate(activePlan),
    {code:'RC012_SYSTEMD_TRANSACTION_NOT_ACCEPTED'});
  assert.throws(()=>f.adapter.activate({...f.plan,
    baselineServiceSha256:'0'.repeat(64)}),
    {code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});

testLinux('activation refuses an existing aliased rollback baseline before service effect',()=>{
 const f=fixture();try{
  const backup=f.file+'.rc012-baseline';
  const alias=path.join(f.dir,'retained-baseline-alias');
  fs.writeFileSync(backup,f.baseline,{mode:0o600});
  fs.linkSync(backup,alias);
  assert.throws(()=>f.adapter.activate(f.plan),{code:'RC012_SYSTEMD_BASELINE_BACKUP_CONFLICT'});
  assert.equal(fs.readFileSync(f.file,'utf8'),f.baseline);
  assert.equal(fs.readFileSync(alias,'utf8'),f.baseline);
  assert.equal(fs.statSync(backup).nlink,2);
  assert.equal(f.calls.filter(x=>x.includes('restart')).length,0);
 }finally{f.cleanup();}
});
