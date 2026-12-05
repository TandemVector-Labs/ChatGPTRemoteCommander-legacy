import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {activeHealthPort} from '../tools/enroll-owner-private-tunnel-linux.mjs';
import {
  normalizeLinuxOwnerTunnelPin,readLinuxOwnerTunnelPin,resolvePinnedOwnerTunnelDirectory,
  enrollLinuxOwnerTunnelPin,createPinnedLinuxPrivateTunnelIdentity
} from '../src/linux-private-tunnel-owner-pin.mjs';

const now=Date.now();
test('existing v1/v2 Linux owner PIN is selected by native attested seat, never overwritten',()=>{
 const source=fs.readFileSync(new URL('../tools/enroll-owner-private-tunnel-linux.mjs',import.meta.url),'utf8');
 assert.match(source,/resolveLinuxNativeWitnessEnrollmentMode/);
 assert.match(source,/pinnedOwnerSidHash:enrolledPin\.ownerSidHash/);
 assert.match(source,/v1:await v1Owner\.getOwnerSessionSnapshot\(\)/);
 assert.match(source,/v2:await v2Owner\.getOwnerSessionSnapshot\(\)/);
 assert.match(source,/selection\.mode==='host-uid-v2'\?v2Owner:v1Owner/);
 assert.match(source,/if\(enrolledPin\)\{\s*const enrolled=enrolledPin/);
});

const base=()=>({
  schema:1,kind:'linux-owner-private-one-tunnel',
  hostId:'emad-linux',profileId:'Emad',
  ownerSidHash:'a'.repeat(64),
  expectedExecutablePath:'/home/owner/bin/tunnel-client',
  expectedExecutableSha256:'b'.repeat(64),
  healthPort:47832,expectedClientLeafDerSha256:'c'.repeat(64),
  enrolledAtMs:now
});

test('historical default pair is selected only when its owner PIN binds the requested profile',{
  skip:process.platform!=='linux'
},async()=>{
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pinned-default-pair-'));
  const uid=process.getuid(),root=path.join(home,'.config','chatgpt-remote-commander','private-pair');
  const directory=path.join(root,'default');
  try{
    fs.mkdirSync(directory,{recursive:true,mode:0o700});
    for(const dir of [home,path.join(home,'.config'),path.join(home,'.config','chatgpt-remote-commander'),root,directory])
      fs.chmodSync(dir,0o700);
    const record={...base(),profileId:'chatgpt-remote-commander'};
    await enrollLinuxOwnerTunnelPin({directory,record,authorizeOwner:async()=>true,verifyCurrent:async()=>true});
    assert.equal(resolvePinnedOwnerTunnelDirectory({home,profile:record.profileId,ownerUid:uid}),directory);
    assert.throws(()=>resolvePinnedOwnerTunnelDirectory({home,profile:'other-profile',ownerUid:uid}),
      {code:'RC012_WORKER_KEY_PINNED_TUNNEL_REQUIRED'});
  }finally{fs.rmSync(home,{recursive:true,force:true});}
});

test('Linux one-Tunnel owner record contains only bounded, exact non-secret pins',()=>{
  const record=base();
  assert.deepEqual({...normalizeLinuxOwnerTunnelPin(record,{nowMs:now})},record);
  for(const patch of [
    {schema:2},{kind:'shared-tunnel'},{profileId:'../Emad'},
    {hostId:'host with spaces'},{ownerSidHash:'x'},
    {expectedExecutablePath:'relative/tunnel-client'},
    {expectedExecutableSha256:'not-hash'},
    {expectedClientLeafDerSha256:'short'},
    {healthPort:0},{healthPort:65536},{enrolledAtMs:now+100_000},
    {enrolledAtMs:1}
  ])assert.throws(()=>normalizeLinuxOwnerTunnelPin({...record,...patch},{nowMs:now}),
    {code:'RC012_LINUX_OWNER_TRUST_RECORD_INVALID'});
  assert.throws(()=>normalizeLinuxOwnerTunnelPin({...record,apiKey:'secret'},{nowMs:now}),
    {code:'RC012_LINUX_OWNER_TRUST_RECORD_INVALID'});
  const trap={};
  for(const key of Object.keys(record))Object.defineProperty(trap,key,{
    enumerable:true,get(){throw Error('SHOULD_NOT_RUN');}
  });
  assert.throws(()=>normalizeLinuxOwnerTunnelPin(trap,{nowMs:now}),
    {code:'RC012_LINUX_OWNER_TRUST_RECORD_INVALID'});
  assert.throws(()=>normalizeLinuxOwnerTunnelPin(new Proxy(record,{}),{nowMs:now}),
    {code:'RC012_LINUX_OWNER_TRUST_RECORD_INVALID'});
});

test('Linux one-Tunnel owner enrollment requires explicit approval, stable process and exact readback',{
  skip:process.platform!=='linux'
},async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-native-owner-tunnel-pin-'));
  const uid=process.getuid(),record=base();
  let approved=0,checked=0;
  try{
    fs.chmodSync(root,0o700);
    const denied=await enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>{approved++;return false;},
      verifyCurrent:async()=>{checked++;return true;}
    }).catch(error=>error);
    assert.equal(denied.code,'RC012_LINUX_OWNER_TRUST_CONSENT_REQUIRED');
    assert.equal(approved,1);
    assert.equal(checked,0);
    assert.equal(fs.existsSync(path.join(root,'owner-tunnel-trust.json')),false);
    const changed=await enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>{approved++;return true;},
      verifyCurrent:async()=>{checked++;return false;}
    }).catch(error=>error);
    assert.equal(changed.code,'RC012_LINUX_OWNER_TRUST_CHANGED_DURING_CONSENT');
    assert.equal(checked,1);
    assert.equal(fs.existsSync(path.join(root,'owner-tunnel-trust.json')),false);
    const a=await enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>{approved++;return true;},
      verifyCurrent:async()=>{checked++;return true;}
    });
    assert.equal(a.reused,false);
    assert.equal(a.ownerConsentRequested,true);
    assert.equal(approved,3);
    assert.equal(checked,2);
    const filename=path.join(root,'owner-tunnel-trust.json');
    assert.deepEqual({...readLinuxOwnerTunnelPin({directory:root})},record);
    const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
    try{
      const stat=fs.fstatSync(fd);
      assert.equal(stat.mode&0o777,0o600);
      assert.equal(stat.uid,uid);
      assert.doesNotMatch(fs.readFileSync(fd,'utf8'),/apiKey|tunnel_id|private_key/);
    }finally{fs.closeSync(fd);}
    const repeated=await enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>{throw Error('SPURIOUS_CONSENT');},
      verifyCurrent:async()=>{throw Error('SPURIOUS_RECHECK');}
    });
    assert.equal(repeated.reused,true);
    const drift=await enrollLinuxOwnerTunnelPin({
      directory:root,record:{...record,expectedExecutableSha256:'d'.repeat(64)},
      authorizeOwner:async()=>true,verifyCurrent:async()=>true
    }).catch(error=>error);
    assert.equal(drift.code,'RC012_LINUX_OWNER_TRUST_ALREADY_ENROLLED');
    fs.chmodSync(filename,0o644);
    assert.throws(()=>readLinuxOwnerTunnelPin({directory:root}),
      {code:'RC012_LINUX_OWNER_TRUST_FILE_UNSAFE'});
    fs.chmodSync(filename,0o600);
    fs.unlinkSync(filename);
    fs.symlinkSync(path.join(root,'valid-data'),filename);
    assert.throws(()=>readLinuxOwnerTunnelPin({directory:root}),
      {code:'RC012_LINUX_OWNER_TRUST_FILE_UNSAFE'});
    fs.unlinkSync(filename);
    fs.chmodSync(root,0o755);
    await assert.rejects(enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>true,
      verifyCurrent:async()=>true
    }),{code:'RC012_LINUX_OWNER_TRUST_DIRECTORY_UNSAFE'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('Linux owner enrollment cannot publish into a substituted directory after consent checks',{
  skip:process.platform!=='linux'
},async()=>{
  const fixture=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-pin-write-race-'));
  const root=path.join(fixture,'owner'),original=path.join(fixture,'original');
  const foreign=path.join(fixture,'foreign');
  const leaf='owner-tunnel-trust.json';
  const realOpen=fs.openSync;
  let swapped=false;
  try{
    fs.mkdirSync(root,{mode:0o700});
    fs.mkdirSync(foreign,{mode:0o700});
    fs.openSync=function(file,flags,...rest){
      if(!swapped&&typeof file==='string'&&path.basename(file)===leaf
        &&typeof flags==='number'&&(flags&fs.constants.O_CREAT)!==0){
        swapped=true;
        fs.renameSync(root,original);
        fs.symlinkSync(foreign,root,'dir');
      }
      return realOpen.call(this,file,flags,...rest);
    };
    await assert.rejects(enrollLinuxOwnerTunnelPin({
      directory:root,record:base(),authorizeOwner:async()=>true,
      verifyCurrent:async()=>true
    }),error=>['RC012_LINUX_OWNER_TRUST_DIRECTORY_UNSAFE',
      'RC012_LINUX_OWNER_TRUST_DIRECTORY_CHANGED'].includes(error.code));
    assert.equal(swapped,true,'synthetic post-validation directory swap executed');
    assert.equal(fs.existsSync(path.join(foreign,leaf)),false,
      'enrollment must never create a pin in a substituted directory');
    assert.equal(fs.existsSync(path.join(original,leaf)),false,
      'failed enrollment must remove only its own newly created pin');
  }finally{
    fs.openSync=realOpen;
    fs.rmSync(fixture,{recursive:true,force:true});
  }
});

test('approved Linux pin cannot bootstrap another native OS owner',{
  skip:process.platform!=='linux'
},async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-pin-bootstrap-'));
  const record=base();
  try{
    fs.chmodSync(root,0o700);
    await enrollLinuxOwnerTunnelPin({
      directory:root,record,authorizeOwner:async()=>true,
      verifyCurrent:async()=>true
    });
    await assert.rejects(createPinnedLinuxPrivateTunnelIdentity({
      directory:root,resolveOwnerSidHash:async()=>('d'.repeat(64))
    }),{code:'RC012_LINUX_OWNER_TRUST_CURRENT_OWNER_MISMATCH'});
    await assert.rejects(createPinnedLinuxPrivateTunnelIdentity({
      directory:root,resolveOwnerSidHash:null
    }),{code:'RC012_LINUX_OWNER_TRUST_BOOTSTRAP_REQUIRED'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('selected YAML in a multi-profile directory is never borrowed from another owner profile',{
  skip:process.platform!=='linux'
},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-profile-selection-'));
  try{
    fs.chmodSync(root,0o700);
    const file=(name,port)=>{
      fs.writeFileSync(path.join(root,name+'.yaml'),
        'control_plane:\n  api_key: env:SYNTHETIC_TEST_ONLY\n'
        +'health:\n  listen_addr: "127.0.0.1:'+port+'"\n'
        +'mcp:\n  target_url: "http://127.0.0.1:49999"\n',
        {mode:0o600});
    };
    file('emad-mmz',47834);
    file('mmz-linux',47832);
    file('saeid-mmz',47833);
    const uid=process.getuid();
    assert.equal(activeHealthPort('mmz-linux',uid,root).port,47832);
    assert.equal(activeHealthPort('saeid-mmz',uid,root).port,47833);
    assert.equal(activeHealthPort('emad-mmz',uid,root).port,47834);
    assert.throws(()=>activeHealthPort('../emad-mmz',uid,root),
      {code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'});
    assert.throws(()=>activeHealthPort('unknown',uid,root),
      {code:'RC012_SELECTED_OWNER_TUNNEL_PROFILE_REQUIRED'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('explicit packaged executable migration only permits the same enrolled binary identity',async()=>{
 const {planLinuxPackagedTunnelPinMigration}=await import('../src/linux-private-tunnel-owner-pin.mjs');
 const old=base(),target='/usr/lib/chatgpt-remote-commander/tunnel/tunnel-client';
 const next={...old,expectedExecutablePath:target,enrolledAtMs:now+1};
 const plan=planLinuxPackagedTunnelPinMigration({old,observed:next,nowMs:now+1});
 assert.deepEqual(plan,{...old,expectedExecutablePath:target,enrolledAtMs:now+1});
 for(const change of [{hostId:'other-host'},{profileId:'other-profile'},
 {ownerSidHash:'d'.repeat(64)},{expectedExecutableSha256:'d'.repeat(64)},
 {expectedClientLeafDerSha256:'d'.repeat(64)},{healthPort:47834},
 {expectedExecutablePath:'/tmp/tunnel-client'}]){
  assert.throws(()=>planLinuxPackagedTunnelPinMigration({old,observed:{...next,...change},nowMs:now+1}),
    {code:'RC012_LINUX_PACKAGED_TUNNEL_PIN_MIGRATION_SCOPE'});
 }
 assert.throws(()=>planLinuxPackagedTunnelPinMigration({old:next,observed:next,nowMs:now+1}),
  {code:'RC012_LINUX_PACKAGED_TUNNEL_PIN_MIGRATION_SCOPE'});
});

test('explicit packaged PIN relocation requires approval and fresh proof, preserves exact old backup and rolls back failed postcheck',{
 skip:process.platform!=='linux'
},async()=>{
 const {migrateLinuxPackagedTunnelPin}=await import('../src/linux-private-tunnel-owner-pin.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-packaged-pin-'));
 try{
  fs.chmodSync(root,0o700);
  const old=base(),record={...old,expectedExecutablePath:'/usr/lib/chatgpt-remote-commander/tunnel/tunnel-client',enrolledAtMs:now+1};
  const p=path.join(root,'owner-tunnel-trust.json'),backup=path.join(root,'owner-tunnel-trust.before-packaged-executable.json');
  const bytes=Buffer.from(JSON.stringify(old,null,2)+'\n');
  fs.writeFileSync(p,bytes,{mode:0o600});
  let checks=0;
  const args={directory:root,record,nowMs:now+1,authorizeOwner:async()=>true,verifyCurrent:async()=>{checks++;return true;}};
  await assert.rejects(migrateLinuxPackagedTunnelPin({...args,authorizeOwner:async()=>false}),
   {code:'RC012_LINUX_OWNER_TRUST_CONSENT_REQUIRED'});
  assert.equal(checks,0); assert.equal(fs.existsSync(backup),false);assert.deepEqual(fs.readFileSync(p),bytes);
  await assert.rejects(migrateLinuxPackagedTunnelPin({...args,verifyCurrent:async()=>false}),
   {code:'RC012_LINUX_OWNER_TRUST_CHANGED_DURING_CONSENT'});
  assert.equal(fs.existsSync(backup),false);assert.deepEqual(fs.readFileSync(p),bytes);
  let calls=0;
  await assert.rejects(migrateLinuxPackagedTunnelPin({...args,verifyCurrent:async()=>++calls===1}),
   {code:'RC012_LINUX_OWNER_TRUST_CHANGED_DURING_CONSENT'});
  assert.equal(calls,2);assert.deepEqual(fs.readFileSync(p),bytes);assert.deepEqual(fs.readFileSync(backup),bytes);
  const result=await migrateLinuxPackagedTunnelPin(args);
  assert.deepEqual(result.record,record);assert.equal(checks,2);
  assert.equal(result.ownerConsentRequested,true);
  assert.deepEqual(readLinuxOwnerTunnelPin({directory:root,nowMs:now+1}),record);
  assert.deepEqual(fs.readFileSync(backup),bytes);
  assert.equal(fs.statSync(p).mode&0o777,0o600);
  assert.equal(fs.statSync(backup).mode&0o777,0o600);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('official native CLI relocation is opt-in and keeps the existing enrollment drift guard',()=>{
 const source=fs.readFileSync(new URL('../tools/enroll-owner-private-tunnel-linux.mjs',import.meta.url),'utf8');
  assert.match(source,/const ENROLL_OPERATIONS=Object\.freeze\(\{/);
  assert.match(source,/['"]--migrate-packaged-executable['"]\s*:\s*['"]migrate-packaged['"]/);
  assert.match(source,/const operation=Object\.hasOwn\(ENROLL_OPERATIONS,args\[0\]\)/);
  assert.match(source,/if\(operation==='migrate-packaged'\)args\.shift\(\)/);
  assert.match(source,/if\(operation==='migrate-packaged'\)\{\s*if\(!enrolledPin\)/);
 assert.match(source,/verifyPackagedRelocationFiles\(enrolledPin,proposed,uid\)/);
 assert.match(source,/authorizeOwner:async\(\)=>owner\.requestConsent\(/);
 assert.match(source,/live\.tunnelIdHash===transport\.tunnelIdHash/);
 assert.match(source,/live\.authenticated===true&&live\.controlPlanePollOk===true/);
 assert.match(source,/sameSeat\(seat,await owner\.getOwnerSessionSnapshot\(\)\)/);
 assert.match(source,/else if\(enrolledPin\)\{\s*const enrolled=enrolledPin/);
 assert.match(source,/RC012_OWNER_TUNNEL_ENROLLED_PIN_DRIFT/);
});

test('migration refuses a changed original PIN after consent and a conflicting backup',{
 skip:process.platform!=='linux'
},async()=>{
 const {migrateLinuxPackagedTunnelPin}=await import('../src/linux-private-tunnel-owner-pin.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-packaged-pin-cas-'));
 try{
  fs.chmodSync(root,0o700);
  const old=base(),record={...old,expectedExecutablePath:'/usr/lib/chatgpt-remote-commander/tunnel/tunnel-client',enrolledAtMs:now+1};
  const p=path.join(root,'owner-tunnel-trust.json'),backup=path.join(root,'owner-tunnel-trust.before-packaged-executable.json');
  const bytes=Buffer.from(JSON.stringify(old)+'\n');
  fs.writeFileSync(p,bytes,{mode:0o600});
  const args={directory:root,record,nowMs:now+1,authorizeOwner:async()=>true,verifyCurrent:async()=>true};
  const changed=Buffer.from(JSON.stringify({...old,hostId:'different-host'})+'\n');
  await assert.rejects(migrateLinuxPackagedTunnelPin({...args,authorizeOwner:async()=>{fs.writeFileSync(p,changed);return true;}}),
    {code:'RC012_LINUX_OWNER_TRUST_CHANGED_DURING_CONSENT'});
  assert.deepEqual(fs.readFileSync(p),changed);
  assert.equal(fs.readdirSync(root).includes(path.basename(backup)),false);
  fs.writeFileSync(p,bytes);
  fs.writeFileSync(backup,'conflicting backup',{mode:0o600,flag:'wx'});
  await assert.rejects(migrateLinuxPackagedTunnelPin(args),
    {code:'RC012_LINUX_PACKAGED_TUNNEL_PIN_BACKUP_CONFLICT'});
  assert.deepEqual(fs.readFileSync(p),bytes);
  assert.equal(fs.readFileSync(backup,'utf8'),'conflicting backup');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner PIN refuses a symlink ancestor even when the final directory is private',{
 skip:process.platform!=='linux'
},()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pin-parent-'));
 try{
  const parent=path.join(root,'parent'),pair=path.join(parent,'pair'),alias=path.join(root,'alias');
  fs.mkdirSync(parent,{mode:0o700});fs.mkdirSync(pair,{mode:0o700});
  fs.writeFileSync(path.join(pair,'owner-tunnel-trust.json'),JSON.stringify(base()),{mode:0o600});
  fs.symlinkSync(parent,alias,'dir');
  assert.deepEqual(readLinuxOwnerTunnelPin({directory:pair}),base());
  assert.throws(()=>readLinuxOwnerTunnelPin({directory:path.join(alias,'pair')}),
   {code:'RC012_LINUX_OWNER_TRUST_DIRECTORY_UNSAFE'});
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('same-byte directory substitution during native consent cannot redirect PIN migration',{
 skip:process.platform!=='linux'
},async()=>{
 const {migrateLinuxPackagedTunnelPin}=await import('../src/linux-private-tunnel-owner-pin.mjs');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pin-directory-cas-'));
 try{
  const pair=path.join(root,'pair'),original=path.join(root,'original');
  const pin='owner-tunnel-trust.json',backup='owner-tunnel-trust.before-packaged-executable.json';
  const record=base(),raw=JSON.stringify(record)+'\n';
  fs.mkdirSync(pair,{mode:0o700});fs.writeFileSync(path.join(pair,pin),raw,{mode:0o600});
  await assert.rejects(migrateLinuxPackagedTunnelPin({
   directory:pair,record:{...record,expectedExecutablePath:'/usr/lib/chatgpt-remote-commander/tunnel/tunnel-client',enrolledAtMs:now+1},nowMs:now+1,
   authorizeOwner:async()=>{fs.renameSync(pair,original);fs.mkdirSync(pair,{mode:0o700});fs.writeFileSync(path.join(pair,pin),raw,{mode:0o600});return true;},
   verifyCurrent:async()=>true
  }),{code:'RC012_LINUX_OWNER_TRUST_DIRECTORY_CHANGED'});
  assert.equal(fs.readFileSync(path.join(pair,pin),'utf8'),raw);
  assert.equal(fs.readFileSync(path.join(original,pin),'utf8'),raw);
  assert.equal(fs.existsSync(path.join(pair,backup)),false);
  assert.equal(fs.existsSync(path.join(original,backup)),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('initial enrollment cannot write into a replacement directory after consent',{
 skip:process.platform!=='linux'
},async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-enroll-directory-cas-'));
 try{
  const pair=path.join(root,'pair'),original=path.join(root,'original');
  fs.mkdirSync(pair,{mode:0o700});
  await assert.rejects(enrollLinuxOwnerTunnelPin({
   directory:pair,record:base(),authorizeOwner:async()=>{fs.renameSync(pair,original);fs.mkdirSync(pair,{mode:0o700});return true;},
   verifyCurrent:async()=>true
  }),{code:'RC012_LINUX_OWNER_TRUST_DIRECTORY_CHANGED'});
  for(const d of [pair,original])assert.equal(fs.existsSync(path.join(d,'owner-tunnel-trust.json')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native attestor bootstrap rejects a pair directory substituted during owner resolution',{
 skip:process.platform!=='linux'
},async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-bootstrap-directory-cas-'));
 try{
  const pair=path.join(root,'pair'),original=path.join(root,'original');
  const name='owner-tunnel-trust.json',record=base(),raw=JSON.stringify(record)+'\n';
  fs.mkdirSync(pair,{mode:0o700});fs.writeFileSync(path.join(pair,name),raw,{mode:0o600});
  await assert.rejects(createPinnedLinuxPrivateTunnelIdentity({
   directory:pair,
   resolveOwnerSidHash:async()=>{
    fs.renameSync(pair,original);fs.mkdirSync(pair,{mode:0o700});
    fs.writeFileSync(path.join(pair,name),raw,{mode:0o600});
    return record.ownerSidHash;
   }
  }),{code:'RC012_LINUX_OWNER_TRUST_DIRECTORY_CHANGED'});
  assert.equal(fs.readFileSync(path.join(pair,name),'utf8'),raw);
  assert.equal(fs.readFileSync(path.join(original,name),'utf8'),raw);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
