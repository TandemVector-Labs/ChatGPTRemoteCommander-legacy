import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {
  keyIdForSeed,inspectOwnerWorkerKeyCapsule,
  rebindOwnerWorkerKeyCapsule,resolvePinnedOwnerTunnelDirectory,
  selectOwnerProvisionedProfile
} from '../tools/provision-owner-worker-key-linux.mjs';

const dir=path.dirname(fileURLToPath(import.meta.url));
const script=path.resolve(dir,'../tools/provision-owner-worker-key-linux.mjs');
const hash=buffer=>createHash('sha256').update(buffer).digest('hex');
const OWNER='a'.repeat(64),TUNNEL='b'.repeat(64);
const id={
  hostId:'synthetic-host',profileId:'synthetic-profile',
  expectedOwnerSidHash:OWNER,expectedTunnelIdHash:TUNNEL
};
const make=()=>fs.mkdtempSync(path.join(os.tmpdir(),'rc012-sealed-worker-'));
function capsule(root){
  const security=path.join(root,'.local','state','chatgpt-remote-commander',
    'private-pair-security-'+id.profileId);
  fs.mkdirSync(security,{recursive:true,mode:0o700});fs.chmodSync(security,0o700);
  const folder=path.join(security,'worker-identity');
  fs.mkdirSync(folder,{mode:0o700});
  const seed=randomBytes(32);
  const cipher=Buffer.from('SYNTHETIC_NOT_REAL_ENCRYPTED_WORKER_SEED_FOR_QA');
  const keyId=keyIdForSeed(seed);
  fs.writeFileSync(path.join(folder,'worker-ed25519-seed.cred'),cipher,{mode:0o600});
  const manifest={schema:1,hostId:id.hostId,profileId:id.profileId,
    ownerSidHash:OWNER,tunnelIdHash:TUNNEL,keyId,cipherSha256:hash(cipher)};
  fs.writeFileSync(path.join(folder,'worker-key-id.json'),
    JSON.stringify(manifest)+'\n',{mode:0o600});
  function inspect(patch={}) {
    return inspectOwnerWorkerKeyCapsule({
      home:root,directory:folder,profile:id.profileId,
      identity:{...id,...patch},ownerUid:process.getuid?.(),
      // Never a production decryption. The synthetic fixture verifies only
      // manifest/ACL checks, Ed25519 key derivation and replay rejection.
      unseal:()=>Buffer.from(seed)
    });
  }
  return {home:root,folder,seed,cipher,manifest,keyId,inspect};
}

test('generic owner pair resolver accepts only the pinned historical default alias, without re-enrollment',{
  skip:process.platform!=='linux'
},()=>{
  const root=make(),uid=process.getuid(),pair=path.join(root,'.config',
    'chatgpt-remote-commander','private-pair');
  try{
    fs.mkdirSync(pair,{recursive:true,mode:0o700});
    const defaultDir=path.join(pair,'default');
    fs.mkdirSync(defaultDir,{mode:0o700});
    const pinned={schema:1,kind:'linux-owner-private-one-tunnel',
      hostId:'synthetic-host',profileId:'Emad',ownerSidHash:'a'.repeat(64),
      expectedExecutablePath:'/usr/bin/node',
      expectedExecutableSha256:'b'.repeat(64),healthPort:43281,
      expectedClientLeafDerSha256:'c'.repeat(64),enrolledAtMs:Date.now()};
    const trust=path.join(defaultDir,'owner-tunnel-trust.json');
    fs.writeFileSync(trust,JSON.stringify(pinned)+'\n',{mode:0o600});
    const resolve=profile=>resolvePinnedOwnerTunnelDirectory({home:root,profile,ownerUid:uid});
    assert.equal(resolve('Emad'),defaultDir,'exact profile in trusted default pair');
    assert.equal(resolve('chatgpt-remote-commander'),defaultDir);
    assert.throws(()=>resolve('another-account'),
      {code:'RC012_WORKER_KEY_PINNED_TUNNEL_REQUIRED'});
    const explicit=path.join(pair,'Emad');
    fs.mkdirSync(explicit,{mode:0o700});
    assert.equal(resolve('Emad'),explicit,'explicit directory takes precedence');
    fs.rmdirSync(explicit);
    fs.symlinkSync('/nonexistent/owner-pair',explicit);
    assert.equal(resolve('Emad'),explicit,'dangling alias cannot trigger fallback');
    assert.throws(()=>resolve('../Emad'),
      {code:'RC012_WORKER_KEY_OWNER_ARGS_REQUIRED'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('worker CLI selects an existing private owner security subtree, never an argv-chosen path', {
  skip:process.platform!=='linux'
},()=>{
  const base=make(),uid=process.getuid();
  try{
    fs.chmodSync(base,0o700);
    for(const name of ['Emad','MMZ'])
      fs.mkdirSync(path.join(base,'private-pair-security-'+name),{mode:0o700});
    assert.equal(selectOwnerProvisionedProfile({base,requested:'Emad',ownerUid:uid}),'Emad');
    assert.equal(selectOwnerProvisionedProfile({base,requested:'MMZ',ownerUid:uid}),'MMZ');
    assert.throws(()=>selectOwnerProvisionedProfile({base,requested:'unprovisioned',ownerUid:uid}),
      {code:'RC012_WORKER_KEY_PINNED_SECURITY_REQUIRED'});
    assert.throws(()=>selectOwnerProvisionedProfile({base,requested:'../Emad',ownerUid:uid}),
      {code:'RC012_WORKER_KEY_OWNER_ARGS_REQUIRED'});
    fs.symlinkSync(path.join(base,'private-pair-security-Emad'),
      path.join(base,'private-pair-security-aliased'));
    assert.throws(()=>selectOwnerProvisionedProfile({base,requested:'aliased',ownerUid:uid}),
      {code:'RC012_WORKER_KEY_PINNED_SECURITY_REQUIRED'});
    fs.chmodSync(base,0o755);
    assert.throws(()=>selectOwnerProvisionedProfile({base,requested:'Emad',ownerUid:uid}),
      {code:'RC012_WORKER_KEY_DIRECTORY_NOT_PRIVATE'});
  }finally{fs.rmSync(base,{recursive:true,force:true});}
});

test('one owner/pair sealed Worker capsule validates exact hash, Ed25519 key and strict file owner ACL without showing seed',{
  skip:process.platform!=='linux'
},()=>{
  const root=make();
  try{
    const f=capsule(root);
    const proof=f.inspect();
    assert.equal(proof.verified,true);
    assert.equal(proof.keyId,f.keyId);
    assert.equal(proof.profileId,id.profileId);
    assert.equal(fs.readdirSync(f.folder).length,2);
    assert.deepEqual(fs.readFileSync(path.join(f.folder,'worker-key-id.json'),'utf8'),
      JSON.stringify(f.manifest)+'\n');
    assert.throws(()=>f.inspect({expectedTunnelIdHash:'c'.repeat(64)}),
      {code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    assert.throws(()=>f.inspect({expectedOwnerSidHash:'c'.repeat(64)}),
      {code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    const pathCred=path.join(f.folder,'worker-ed25519-seed.cred');
    fs.chmodSync(pathCred,0o644);
    assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_FILE_NOT_PRIVATE'});
    fs.chmodSync(pathCred,0o600);
    fs.appendFileSync(pathCred,'tampered');
    assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    assert.notEqual(f.keyId,'0'.repeat(64));
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('sealed Worker capsule refuses unexpected files, aliases and an unrelated key even when ciphertext matches',{
  skip:process.platform!=='linux'
},()=>{
  const root=make();
  try{
    const f=capsule(root);
    const extra=path.join(f.folder,'extra.json');
    fs.writeFileSync(extra,'synthetic',{mode:0o600});
    assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_CAPSULE_UNEXPECTED_FILES'});
    fs.unlinkSync(extra);
    const keyfile=path.join(f.folder,'worker-ed25519-seed.cred');
    const other=path.join(root,'copied.cred');
    fs.copyFileSync(keyfile,other);
    fs.unlinkSync(keyfile);fs.symlinkSync(other,keyfile);
    assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_FILE_NOT_PRIVATE'});
    fs.unlinkSync(keyfile);fs.copyFileSync(other,keyfile);fs.chmodSync(keyfile,0o600);
    const manifest=path.join(f.folder,'worker-key-id.json');
    const changed={...f.manifest,keyId:'f'.repeat(64)};
    fs.writeFileSync(manifest,JSON.stringify(changed)+'\n',{mode:0o600});
    assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_IDENTITY_MISMATCH'});
    assert.throws(()=>keyIdForSeed(Buffer.alloc(31)),
      {code:'RC012_WORKER_KEY_SEED_INVALID'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner capsule denies leaf symlink swap between stat and read without disclosing material',{
  skip:process.platform!=='linux'
},()=>{
  const root=make();
  try{
    const f=capsule(root);
    const manifest=path.join(f.folder,'worker-key-id.json');
    const external=path.join(root,'outside-owner-data.json');
    const externalData=Buffer.from('SYNTHETIC_OWNER_PRIVATE_DATA');
    fs.writeFileSync(external,externalData,{mode:0o600});
    const original=fs.openSync;
    let swapped=false;
    try{
      fs.openSync=function(file,flags,...extra){
        if(!swapped&&file===manifest){
          swapped=true;
          fs.unlinkSync(manifest);
          fs.symlinkSync(external,manifest);
        }
        return original.call(fs,file,flags,...extra);
      };
      assert.throws(()=>f.inspect(),{code:'RC012_WORKER_KEY_FILE_NOT_PRIVATE'});
    }finally{fs.openSync=original;}
    assert.equal(swapped,true);
    assert.deepEqual(fs.readFileSync(external),externalData);
    assert.equal(fs.lstatSync(manifest).isSymbolicLink(),true);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner-native worker key CLI cannot be used to stage with invalid modes or profile traversal',()=>{
  for(const args of [
    [],['--enroll'],['--stage','synthetic-profile'],
    ['--enroll','../another-owner'],['--preflight','../another-owner'],
    ['--enroll','a/b'],['--rebind','../another-owner']
  ]){
    const result=spawnSync(process.execPath,[script,...args],{
      encoding:'utf8',timeout:4500,maxBuffer:2048
    });
    assert.equal(result.status,2,JSON.stringify(args));
    assert.equal(result.stdout.trim(),'');
    assert.match(result.stderr,/RC012_WORKER_KEY_OWNER_ARGS_REQUIRED/);
  }
  const source=fs.readFileSync(script,'utf8');
  for(const token of [
    'createPinnedLinuxPrivateTunnelIdentity',
    'createLinuxNativeOwnerSessionProvider',
    "ownerIdentityMode:'host-uid-v2'",
    'native.requestConsent',
    'systemd-creds','--with-key=host','--refuse-null',
    'O_EXCL','O_NOFOLLOW','privateDir','fs.renameSync(stage,directory)',
    'workerGrantIssued:false','fullAccessActive:false'
  ])assert.ok(source.includes(token),'missing fail-closed native owner gate: '+token);
});


const CERT='d'.repeat(64);
const nextIdentity={...id,
  expectedTunnelIdHash:'c'.repeat(64),
  expectedClientLeafDerSha256:CERT
};
test('realistic Tunnel restart leaves old signed worker receipt invalid until native owner approves one-time stable rebind',{skip:process.platform!=='linux'},async()=>{
  const root=make();
  try{
    const f=capsule(root), oldFile=path.join(f.folder,'worker-key-id.json');
    const cipherFile=path.join(f.folder,'worker-ed25519-seed.cred');
    const oldBytes=fs.readFileSync(oldFile),oldCipher=fs.readFileSync(cipherFile);
    const oldHash=hash(oldBytes);
    const args={home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed)};
    assert.throws(()=>inspectOwnerWorkerKeyCapsule(args),
      {code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      ...args,authorizeOwner:async()=>false,verifyCurrent:async()=>true
    }),{code:'RC012_WORKER_KEY_REBIND_OWNER_CONSENT_REQUIRED'});
    assert.deepEqual(fs.readFileSync(oldFile),oldBytes);
    assert.deepEqual(fs.readFileSync(cipherFile),oldCipher);
    const ready=await rebindOwnerWorkerKeyCapsule({
      ...args,authorizeOwner:async()=>true,verifyCurrent:async()=>true
    });
    assert.deepEqual(ready,{rebound:true,receiptSchema:2});
    const actual=inspectOwnerWorkerKeyCapsule(args);
    assert.equal(actual.receiptSchema,2);
    assert.equal(actual.keyId,f.keyId);
    const record=JSON.parse(fs.readFileSync(oldFile,'utf8'));
    assert.equal(record.schema,2);
    assert.equal(record.clientLeafDerSha256,CERT);
    assert.equal(Object.hasOwn(record,'tunnelIdHash'),false);
    assert.deepEqual(fs.readFileSync(cipherFile),oldCipher);
    const preserved=path.join(path.dirname(f.folder),'worker-identity-receipt-history',
      'v1-'+oldHash+'.json');
    assert.deepEqual(fs.readFileSync(preserved),oldBytes);
    const anotherLive={...nextIdentity,expectedTunnelIdHash:'e'.repeat(64)};
    assert.equal(inspectOwnerWorkerKeyCapsule({...args,identity:anotherLive}).verified,true);
    let asked=false;
    assert.deepEqual(await rebindOwnerWorkerKeyCapsule({
      ...args,identity:anotherLive,
      authorizeOwner:async()=>{asked=true;return true;},
      verifyCurrent:async()=>true
    }),{rebound:false,receiptSchema:2});
    assert.equal(asked,false);
    assert.equal(fs.existsSync(path.join(path.dirname(f.folder),'.worker-key-rebind.lock')),false);
    assert.throws(()=>inspectOwnerWorkerKeyCapsule({
      ...args,identity:{...anotherLive,expectedClientLeafDerSha256:'a'.repeat(64)}
    }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    assert.throws(()=>inspectOwnerWorkerKeyCapsule({
      ...args,identity:{...anotherLive,expectedOwnerSidHash:'f'.repeat(64)}
    }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('worker rebind refuses archive publication after private history directory swap',{
  skip:process.platform!=='linux'
},async()=>{
 const root=make(),f=capsule(root),history=path.join(path.dirname(f.folder),'worker-identity-receipt-history');
 const moved=path.join(root,'owner-history-moved'),outside=path.join(root,'outside');
 fs.mkdirSync(outside,{mode:0o700});
 const initial=fs.readFileSync(path.join(f.folder,'worker-key-id.json'));
 const archiveName='v1-'+hash(initial)+'.json';
 const original=fs.openSync;
 let injected=false;
 try{
  fs.openSync=function(file,flags,...rest){
   if(!injected&&typeof file==='string'&&path.basename(file)===archiveName
      &&typeof flags==='number'&&(flags&fs.constants.O_CREAT)!==0){
    injected=true;
    fs.renameSync(history,moved);
    fs.symlinkSync(outside,history,'dir');
   }
   return original.call(this,file,flags,...rest);
  };
  const error=await rebindOwnerWorkerKeyCapsule({
   home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
   ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed),
   authorizeOwner:async()=>true,verifyCurrent:async()=>true
  }).then(()=>null,e=>e);
  assert.equal(injected,true,'synthetic archive-parent replacement executed');
  assert.equal(fs.existsSync(path.join(outside,archiveName)),false,
   'rebind must never write an owner receipt into substituted archive parent');
  assert.ok(error,'replaced public history path must be rejected');
  assert.deepEqual(fs.readFileSync(path.join(f.folder,'worker-key-id.json')),initial,
   'a failed rebind may not commit a new owner binding');
 }finally{
  fs.openSync=original;
  fs.rmSync(root,{recursive:true,force:true});
 }
});

test('owner rebind accepts identical archive created concurrently but rejects conflicting archive',{
  skip:process.platform!=='linux'
},async()=>{
 for(const conflict of [false,true]){
  const root=make(),f=capsule(root);
  const receipt=path.join(f.folder,'worker-key-id.json');
  const previous=fs.readFileSync(receipt);
  const expected='v1-'+hash(previous)+'.json';
  const original=fs.openSync;
  let injected=false;
  const conflictData=Buffer.from('SYNTHETIC_CONFLICTING_ARCHIVE');
  try{
   fs.openSync=function(file,flags,...rest){
    if(!injected&&typeof file==='string'&&path.basename(file)===expected
      &&typeof flags==='number'&&(flags&fs.constants.O_EXCL)!==0
      &&(flags&fs.constants.O_CREAT)!==0){
     injected=true;
     // Synthetic same-owner winner publishes the archive first, between
     // preflight and atomic exclusive creation by this rebind operation.
     fs.writeFileSync(file,conflict?conflictData:previous,{mode:0o600,flag:'wx'});
    }
    return original.call(this,file,flags,...rest);
   };
   const args={
    home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
    ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed),
    authorizeOwner:async()=>true,verifyCurrent:async()=>true
   };
   const result=await rebindOwnerWorkerKeyCapsule(args).then(
    value=>({ok:true,value}),error=>({ok:false,code:error?.code||error?.message})
   );
   assert.equal(injected,true,'exclusive archive publication was contested');
   const archive=path.join(path.dirname(f.folder),'worker-identity-receipt-history',expected);
   assert.deepEqual(fs.readFileSync(archive),conflict?conflictData:previous);
   if(conflict){
    assert.deepEqual(result,{ok:false,code:'RC012_WORKER_KEY_REBIND_ARCHIVE_CONFLICT'});
    assert.deepEqual(fs.readFileSync(receipt),previous);
   }else{
    assert.deepEqual(result,{ok:true,value:{rebound:true,receiptSchema:2}});
    assert.equal(inspectOwnerWorkerKeyCapsule({
     home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
     ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed)
    }).receiptSchema,2);
   }
  }finally{
   fs.openSync=original;
   fs.rmSync(root,{recursive:true,force:true});
  }
 }
});

test('worker rebind rejects stale owner, corrupted ciphertext and mid-approval Tunnel replacement',{skip:process.platform!=='linux'},async()=>{
  const root=make();
  try{
    const f=capsule(root), meta=path.join(f.folder,'worker-key-id.json');
    const baseline=fs.readFileSync(meta);
    const args={home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed)};
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      ...args,authorizeOwner:async()=>true,verifyCurrent:async()=>false
    }),{code:'RC012_WORKER_KEY_REBIND_TUNNEL_CHANGED'});
    assert.deepEqual(fs.readFileSync(meta),baseline);
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      ...args,identity:{...nextIdentity,expectedOwnerSidHash:'f'.repeat(64)},
      authorizeOwner:async()=>true,verifyCurrent:async()=>true
    }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    assert.deepEqual(fs.readFileSync(meta),baseline);
    const bad=path.join(f.folder,'worker-ed25519-seed.cred');
    fs.appendFileSync(bad,Buffer.from('BAD'));
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      ...args,authorizeOwner:async()=>true,verifyCurrent:async()=>true
    }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
    assert.deepEqual(fs.readFileSync(meta),baseline);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner rebind refuses a Tunnel change between consent and atomic commit',{skip:process.platform!=='linux'},async()=>{
  const root=make();
  try{
    const f=capsule(root),meta=path.join(f.folder,'worker-key-id.json');
    const previous=fs.readFileSync(meta);
    let checks=0;
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed),
      authorizeOwner:async()=>true,
      verifyCurrent:async()=>{checks++;return checks===1;}
    }),{code:'RC012_WORKER_KEY_REBIND_TUNNEL_CHANGED'});
    assert.equal(checks,2);
    assert.deepEqual(fs.readFileSync(meta),previous);
    assert.equal(fs.existsSync(path.join(path.dirname(f.folder),'.worker-key-rebind.lock')),false);
    assert.throws(()=>inspectOwnerWorkerKeyCapsule({
      home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed)
    }),{code:'RC012_WORKER_KEY_RECEIPT_INVALID'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('owner rebind refuses to unlink another transaction lock after pathname replacement',{
  skip:process.platform!=='linux'
},async()=>{
  const root=make();
  try{
    const f=capsule(root);
    const lock=path.join(path.dirname(f.folder),'.worker-key-rebind.lock');
    const oldLock=path.join(root,'old-worker-rebind-lock');
    const foreign='SYNTHETIC_FOREIGN_WORKER_LOCK\n';
    let checks=0;
    await assert.rejects(rebindOwnerWorkerKeyCapsule({
      home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed),
      authorizeOwner:async()=>true,
      verifyCurrent:async()=>{
        checks++;
        if(checks===2){
          fs.renameSync(lock,oldLock);
          fs.writeFileSync(lock,foreign,{mode:0o600});
          return false;
        }
        return true;
      }
    }),{code:'RC012_WORKER_KEY_LOCK_OWNER_DRIFT'});
    assert.equal(checks,2);
    assert.equal(fs.readFileSync(lock,'utf8'),foreign);
    assert.equal(fs.readFileSync(oldLock,'utf8'),'RC012_OWNER_KEY_REBIND\n');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('audit postverify history swap must reject rebind commit', {skip:process.platform!=='linux'}, async()=>{
  const root=make(),f=capsule(root);
  const history=path.join(path.dirname(f.folder),'worker-identity-receipt-history');
  const moved=path.join(root,'swapped-history-original');
  const foreign=path.join(root,'swapped-history-foreign');
  fs.mkdirSync(foreign,{mode:0o700});
  const receiptPath=path.join(f.folder,'worker-key-id.json');
  const original=fs.readFileSync(receiptPath);
  let verifies=0;
  try {
    const outcome=await rebindOwnerWorkerKeyCapsule({
      home:f.home,directory:f.folder,profile:id.profileId,identity:nextIdentity,
      ownerUid:process.getuid(),unseal:()=>Buffer.from(f.seed),
      authorizeOwner:async()=>true,
      verifyCurrent:async()=>{
        verifies+=1;
        if(verifies===2){
          fs.renameSync(history,moved);
          fs.symlinkSync(foreign,history,'dir');
        }
        return true;
      }
    }).then(value=>({accepted:true,value}),error=>({accepted:false,code:error?.code||error?.message}));
    assert.equal(verifies,2,'synthetic swap must occur during second verifyCurrent');
    assert.equal(outcome.accepted,false,
      'new receipt must be denied when rollback history path swaps during verifyCurrent');
    assert.deepEqual(fs.readFileSync(receiptPath),original,
      'failed rebind must preserve previous owner receipt');
  } finally {
    fs.rmSync(root,{recursive:true,force:true});
  }
});
