import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {createLinuxSignedBrokerTransport,isTransientNativeWitnessFailure,
  readLinuxNativeOwnerPrivateFile}
  from '../src/linux-native-tunnel-broker-client.mjs';
import {createLinuxNativeTunnelClaims,signLinuxNativeTunnelProof}
  from '../src/linux-native-tunnel-broker-proof.mjs';
import {resolveLinuxNativeOwnerWitnessPaths}
 from '../src/linux-native-owner-witness-paths.mjs';
import {selectOwnerEnrollmentProfile}
  from '../src/linux-private-tunnel-owner-pin.mjs';

const uid=process.getuid?.()??1000;
const home='/home/owner';
const profile='sample-pair';
const publicKeyPath=path.join(home,'.local/state/chatgpt-remote-commander',
  'private-pair-security-'+profile,'native-witness','public.pem');
const good=()=>({home,uid,profile});

test('private native witness file rejects a same-owner replacement after its path check',
 {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-witness-inode-swap-'));
  const selected=path.join(root,'selected.pem');
  const alternate=path.join(root,'alternate.pem');
  const original=path.join(root,'original.pem');
  fs.writeFileSync(selected,'trusted-initial-content',{mode:0o600});
  fs.writeFileSync(alternate,'substituted-untrusted-content',{mode:0o600});
  assert.equal(readLinuxNativeOwnerPrivateFile(selected,uid,128).toString('utf8'),
    'trusted-initial-content');
  const originalLstat=fs.lstatSync;
  let swapped=false;
  try{
    fs.lstatSync=function(candidate,...args){
      const stat=originalLstat(candidate,...args);
      if(!swapped&&candidate===selected){
        swapped=true;
        fs.renameSync(selected,original);
        fs.renameSync(alternate,selected);
      }
      return stat;
    };
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(selected,uid,128),
      /RC012_NATIVE_WITNESS_PATH_(?:UNSAFE|CHANGED)/,
      'a file checked before replacement must never return replacement bytes');
    assert.equal(swapped,true);
  }finally{
    fs.lstatSync=originalLstat;
    fs.rmSync(root,{recursive:true,force:true});
  }
});

test('production Witness broker ignores HOME overrides and rejects invalid profile selectors',
 {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-broker-home-'));
  try{
    const ordinary=path.join(root,'ordinary'),alias=path.join(root,'alias');
    fs.mkdirSync(ordinary,{mode:0o700});fs.symlinkSync(ordinary,alias,'dir');
    const broker=path.join(path.resolve(import.meta.dirname,'..'),
      'tools','linux-native-tunnel-observer-broker.mjs');
    const env={...process.env,HOME:alias,
      RC012_NATIVE_BROKER_SCOPE:'READ_ONLY_OWNER_WITNESS'};
    const denied=spawnSync(process.execPath,[broker,'../other'],{
      encoding:'utf8',timeout:15000,env
    });
    assert.equal(denied.status,2,denied.stderr);
    assert.match(denied.stderr,/RC012_NATIVE_BROKER_ARGS_INVALID/);
    assert.equal(fs.existsSync(path.join(alias,'proof.sock')),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('production Witness broker accepts legacy service paths only when they match the enrolled owner paths',
 {skip:process.platform!=='linux'},t=>{
  const home=os.userInfo().homedir,profile='chatgpt-remote-commander',ownerUid=process.getuid();
  try{selectOwnerEnrollmentProfile({home,requested:profile,ownerUid});}
  catch{t.skip('this Linux host has no matching owner-enrolled profile');return;}
  const paths=resolveLinuxNativeOwnerWitnessPaths({home,profile,uid:ownerUid});
  for(const directory of [paths.runtimeDirectory,path.dirname(paths.privateKeyPath)]){
    let st;try{st=fs.lstatSync(directory);}catch{t.skip('owner Witness runtime is not provisioned on this Linux host');return;}
    if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==ownerUid||(st.mode&0o077)!==0){
      t.skip('owner Witness runtime is not private on this Linux host');return;
    }
  }
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-broker-legacy-path-'));
  try{
    const alias=path.join(root,'alias');fs.mkdirSync(alias,{mode:0o700});
    const broker=path.join(path.resolve(import.meta.dirname,'..'),
      'tools','linux-native-tunnel-observer-broker.mjs');
    const env={...process.env,HOME:alias,
      RC012_NATIVE_BROKER_SCOPE:'READ_ONLY_OWNER_WITNESS'};
    const supplied=spawnSync(process.execPath,[broker,profile,alias,
      path.join(alias,'proof.sock'),path.join(alias,'private.pem')],{
      encoding:'utf8',timeout:15000,env
    });
    assert.equal(supplied.status,2,supplied.stderr);
    assert.match(supplied.stderr,/RC012_NATIVE_BROKER_LEGACY_PATH_MISMATCH/);
    assert.equal(fs.existsSync(path.join(alias,'proof.sock')),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('only BUSY or TIMEOUT may be retried; pin and identity denial remain final',()=>{
 for(const c of ['RC012_NATIVE_WITNESS_BUSY','RC012_NATIVE_WITNESS_TIMEOUT',
  'RC012_BROKER_NATIVE_PROOF_INVALID'])
   assert.equal(isTransientNativeWitnessFailure(new Error(c)),true);
 for(const c of ['RC012_NATIVE_WITNESS_DENIED','RC012_NATIVE_WITNESS_PIN_CHANGED',
   'RC012_NATIVE_WITNESS_OWNER_CHANGED','RC012_NATIVE_WITNESS_TUNNEL_INSTANCE_CHANGED',
   'RC012_NATIVE_WITNESS_RESPONSE_INVALID','ECONNRESET'])
   assert.equal(isTransientNativeWitnessFailure(new Error(c)),false);
 assert.equal(isTransientNativeWitnessFailure({get code(){throw Error('secret')}}),false);
});

test('native signer derives fixed per-user Witness paths without caller overrides',
 {skip:process.platform!=='linux'},()=>{
  const a=resolveLinuxNativeOwnerWitnessPaths(good());
  assert.equal(a.runtimeDirectory,'/run/user/'+uid+'/rc012-default-witness');
  assert.equal(a.socketPath,'/run/user/'+uid+'/rc012-default-witness/proof.sock');
  assert.equal(a.publicKeyPath,publicKeyPath);
  assert.equal(a.privateKeyPath,path.join(home,'.local','state','chatgpt-remote-commander',
    'private-pair-security-'+profile,'native-witness','private.pem'));
  assert.equal(Object.isFrozen(a),true);
  const b=resolveLinuxNativeOwnerWitnessPaths({...good(),profile:'other-account'});
  assert.equal(b.socketPath,a.socketPath);
  assert.equal(b.publicKeyPath,publicKeyPath.replace('sample-pair','other-account'));
  const qa=resolveLinuxNativeOwnerWitnessPaths({...good(),qa:true});
  assert.equal(qa.runtimeDirectory,'/run/user/'+uid+'/rc012-core-qa');
  assert.equal(qa.socketPath,qa.runtimeDirectory+'/proof.sock');
  assert.equal(qa.publicKeyPath,qa.runtimeDirectory+'/public.pem');
  assert.equal(qa.privateKeyPath,qa.runtimeDirectory+'/private.pem');
});
test('owner-installed multi-profile Witness sockets remain UID-bound', {skip:process.platform!=='linux'},()=>{
  const selected='/run/user/'+uid+'/rc012-mmz-witness/proof.sock';
  const mapped=resolveLinuxNativeOwnerWitnessPaths({...good(),socketPath:selected});
  assert.equal(mapped.socketPath,selected);
  assert.equal(mapped.publicKeyPath,publicKeyPath,'the selected profile retains its own pinned key');
  for(const candidate of [
    '/run/user/'+(uid+1)+'/rc012-mmz-witness/proof.sock',
    '/run/user/'+uid+'/../../tmp/rc012-mmz-witness/proof.sock',
    '/run/user/'+uid+'/rc012-mmz-witness/other.sock',
    '/run/user/'+uid+'/rc012-..-witness/proof.sock',
  ])assert.throws(()=>resolveLinuxNativeOwnerWitnessPaths({...good(),socketPath:candidate}),
    /RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID/);
  assert.throws(()=>resolveLinuxNativeOwnerWitnessPaths({...good(),qa:true,socketPath:selected}),
    /RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID/);
});

test('native signer rejects invalid identity and any caller-supplied path override',
 {skip:process.platform!=='linux'},()=>{
  const cases=[
    {...good(),uid:uid+1},
    {...good(),home:'/tmp/../home/owner'},
    {...good(),profile:'../other'},
    {...good(),profile:'..'},
    {...good(),qa:'true'},
    {...good(),socketPath:'/tmp/untrusted.sock'},
    {...good(),publicKeyPath:'/tmp/untrusted.pem'},
    {...good(),runtimeDirectory:'/tmp/untrusted'}
  ];
  for(const entry of cases)
    assert.throws(()=>resolveLinuxNativeOwnerWitnessPaths(entry));
});

test('pinned native Witness serializes independent fresh challenges and fails closed',
 {skip:process.platform!=='linux'},async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'w-'));
  const hostId='qa-host',profileId='qa-profile';
  const ownerSidHash='b'.repeat(64);let tunnelIdHash='c'.repeat(64);
  const leafSha='d'.repeat(64),executableSha='e'.repeat(64);
  const pair=generateKeyPairSync('ed25519');
  const privateKeyPem=pair.privateKey.export({format:'pem',type:'pkcs8'});
  const publicKeyPath=path.join(root,'public.pem');
  const pinFile=path.join(root,'pin.json');
  const socketPath=path.join(root,'proof.sock');
  assert.ok(Buffer.byteLength(socketPath)<=107,
    'Linux AF_UNIX test socket path exceeds the pathname capacity');
  fs.writeFileSync(publicKeyPath,
    pair.publicKey.export({format:'pem',type:'spki'}),{mode:0o600});
  fs.writeFileSync(pinFile,'{"test":"fixed-owner-pin"}',{mode:0o600});
  const pinSha256=createHash('sha256').update(fs.readFileSync(pinFile))
    .digest('hex');
  let busy=false,denied=false,collisions=0,successes=0,
    oneTimeBusy=false,oneTimeExpired=false,oneTimeBadSignature=false,
    rotateSignerDuringProof=false,nonces=[];
  const server=http.createServer(async(req,res)=>{
    if(req.method!=='POST'||req.url!=='/attest'){
      res.writeHead(403);res.end();return;
    }
    if(busy){
      collisions++;res.writeHead(429);res.end();return;
    }
    busy=true;
    try{
      let data='';
      for await(const chunk of req)data+=chunk.toString('utf8');
      const {nonce,profile}=JSON.parse(data);
      nonces.push(nonce);
      if(oneTimeBusy){
        oneTimeBusy=false;
        res.writeHead(429);res.end();return;
      }
      await new Promise(resolve=>setTimeout(resolve,25));
      if(denied||profile!==profileId){
        res.writeHead(403);res.end();return;
      }
      const now=Date.now();
      const claims=createLinuxNativeTunnelClaims({
        nonce,hostId,profileId,ownerSidHash,tunnelIdHash,
        clientLeafDerSha256:leafSha,executableSha256:executableSha,
        pinSha256,pid:2345,lastPollAtMs:now-100,now
      });
      let proof=signLinuxNativeTunnelProof({claims,privateKeyPem,now});
      if(oneTimeExpired){
        oneTimeExpired=false;
        const stale={...claims,observedAtMs:now-7000,
          expiresAtMs:now-3000,lastPollAtMs:now-7200};
        proof={claims:stale,
          signature:sign(null,Buffer.from(JSON.stringify(stale)),
            pair.privateKey).toString('base64')};
      }else if(oneTimeBadSignature){
        oneTimeBadSignature=false;
        proof={...proof,signature:Buffer.alloc(64,99).toString('base64')};
      }
      successes++;
      if(rotateSignerDuringProof){
        rotateSignerDuringProof=false;
        fs.writeFileSync(publicKeyPath,
          generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'}),
          {mode:0o600});
      }
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify(proof));
    }catch{
      res.writeHead(403);res.end();
    }finally{busy=false;}
  });
  t.after(async()=>{
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    fs.rmSync(root,{recursive:true,force:true});
  });
  await new Promise(resolve=>server.listen(socketPath,resolve));
  fs.chmodSync(socketPath,0o600);
  let owner=ownerSidHash;
  const client=await createLinuxSignedBrokerTransport({
    hostId,profileId,expectedOwnerSidHash:ownerSidHash,
    expectedClientLeafDerSha256:leafSha,
    expectedExecutableSha256:executableSha,
    pinFile,socketPath,publicKeyPath,
    resolveOwnerSidHash:async()=>owner
  });
  const current=await Promise.all(
    Array.from({length:3},()=>client.resolveTransportIdentity()));
  assert.equal(current.length,3);
  assert.equal(collisions,0,'native Broker must avoid 429 concurrent denial');
  assert.equal(successes,4,'bootstrap plus three fresh independently signed nonces');
  assert.match(client.expectedTunnelIdHash,/^[a-f0-9]{64}$/);
  assert.notEqual(client.expectedTunnelIdHash,tunnelIdHash,
    'an ephemeral signed process hash cannot itself be a durable pair key');
  for(const item of current){
    assert.equal(item.authenticated,true);
    assert.equal(item.tunnelIdHash,client.expectedTunnelIdHash);
  }
  oneTimeBusy=true;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  assert.notEqual(nonces.at(-1),nonces.at(-2),
    'retry must obtain a new signed challenge');
  oneTimeExpired=true;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  assert.notEqual(nonces.at(-1),nonces.at(-2),
    'fresh signed nonce is mandatory after a stale native proof');
  oneTimeBadSignature=true;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_BROKER_SIGNATURE_INVALID/,
    'bad signature may never pass or receive a transient retry');
  denied=true;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_DENIED/);
  denied=false;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true,
    'failed evidence must not poison next fresh witness');
  // A freshly signed native witness from a restarted Tunnel has a new
  // process-instance hash, but the same pinned owner/certificate/profile.
  // Restoring an owner-approved pair must not require another GUI consent.
  const stable=client.expectedTunnelIdHash;
  tunnelIdHash='9'.repeat(64);
  assert.equal((await client.resolveTransportIdentity()).tunnelIdHash,stable,
    'live PID/instance rotation must not change the durable paired owner label');
  const restarted=await createLinuxSignedBrokerTransport({
    hostId,profileId,expectedOwnerSidHash:ownerSidHash,
    expectedClientLeafDerSha256:leafSha,expectedExecutableSha256:executableSha,
    pinFile,socketPath,publicKeyPath,resolveOwnerSidHash:async()=>owner
  });
  assert.equal(restarted.expectedTunnelIdHash,stable);
  // A preexisting Broker must not keep accepting its cached signer after
  // an owner-local trust-key rotation without a coordinated restart.
  const originalSigner=fs.readFileSync(publicKeyPath);
  const rotatedSigner=generateKeyPairSync('ed25519').publicKey
    .export({format:'pem',type:'spki'});
  fs.writeFileSync(publicKeyPath,rotatedSigner,{mode:0o600});
  const proofCount=nonces.length;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_SIGNER_CHANGED/);
  assert.equal(nonces.length,proofCount,
    'rotated trust root must be rejected before issuing another proof');
  fs.writeFileSync(publicKeyPath,originalSigner,{mode:0o600});
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  // A signer rotation *during* proof must be caught after signature
  // verification; bootstrap-only checks would accept the old signer.
  rotateSignerDuringProof=true;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_SIGNER_CHANGED/);
  fs.writeFileSync(publicKeyPath,originalSigner,{mode:0o600});
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  owner='f'.repeat(64);
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_OWNER_CHANGED/);
  owner=ownerSidHash;
  fs.writeFileSync(pinFile,'{"test":"rotated"}');
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_PIN_CHANGED/);
});
