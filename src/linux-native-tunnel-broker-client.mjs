// Read-only signed Unix-socket transport witness for hardened Linux Core.
// The witness is NOT a ChatGPT conversation binding, worker grant or tool token.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {verifyLinuxNativeTunnelProof}
  from './linux-native-tunnel-broker-proof.mjs';
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HASH=/^[a-f0-9]{64}$/;
const digest=b=>createHash('sha256').update(b).digest('hex');
// Transient contention is never accepted as identity. Every retry obtains
// an independent nonce and rechecks the exact pin, native owner and signature.
const NATIVE_WITNESS_ATTEMPTS=3;
export function isTransientNativeWitnessFailure(error){
 try{return ['RC012_NATIVE_WITNESS_BUSY','RC012_NATIVE_WITNESS_TIMEOUT',
   // An expired/temporally invalid proof is never trusted. Retry with a new
   // nonce and verify ALL claims anew; mismatched identity/signature NEVER retry.
   'RC012_BROKER_NATIVE_PROOF_INVALID']
   .includes(error?.code??error?.message);}
 catch{return false;}
}

function privateOwnerPath(file,uid,kind,max=8192){
  if(typeof file!=='string'||!path.isAbsolute(file)||file.includes('\0')
    ||path.resolve(file)!==file)
    fail('RC012_NATIVE_WITNESS_PATH_INVALID');
  const dir=path.dirname(file);
  // The leaf may appear ordinary even through a symlinked ancestor. Require
  // the exact selected parent to be canonical before any socket/key access.
  try{
    if(fs.realpathSync.native(dir)!==dir)
      fail('RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
  }catch{fail('RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');}
  // Resolve the leaf through the opened directory and compare both identities
  // with their current links before returning any bytes.
  let dirFd,fileFd,data;
  try{
    try{
      dirFd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY
        |fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    }catch(error){
      if(error?.code==='ELOOP'||error?.code==='ENOTDIR')
        fail('RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
      throw error;
    }
    const pinnedDir=fs.fstatSync(dirFd,{bigint:true});
    // Bind the opened directory itself to the canonical path. A rename or
    // symlink switch between preflight and open must not redirect key reads.
    if(fs.realpathSync.native('/proc/self/fd/'+dirFd)!==dir)
      fail('RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
    const folder=fs.lstatSync(dir,{bigint:true});
    if(!folder.isDirectory()||folder.isSymbolicLink()||!pinnedDir.isDirectory()
      ||pinnedDir.dev!==folder.dev||pinnedDir.ino!==folder.ino
      ||pinnedDir.uid!==BigInt(uid)||(pinnedDir.mode&0o077n)!==0n)
      fail('RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE');
    const stat=fs.lstatSync(file);
    if(stat.isSymbolicLink()||stat.uid!==uid||(stat.mode&0o077)!==0
      ||(kind==='socket'&&!stat.isSocket())
      ||(kind==='file'&&(!stat.isFile()||stat.nlink!==1
        ||stat.size<1||stat.size>max)))
      fail('RC012_NATIVE_WITNESS_PATH_UNSAFE');
    if(kind==='socket')return true;
    fileFd=fs.openSync('/proc/self/fd/'+dirFd+'/'+path.basename(file),
      fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    const opened=fs.fstatSync(fileFd);
    if(!opened.isFile()||opened.nlink!==1||opened.uid!==uid
      ||(opened.mode&0o077)!==0||opened.size<1||opened.size>max
      ||opened.dev!==stat.dev||opened.ino!==stat.ino
      ||opened.size!==stat.size)
      fail('RC012_NATIVE_WITNESS_PATH_UNSAFE');
    data=Buffer.alloc(opened.size);
    let read=0;
    while(read<data.length){
      const size=fs.readSync(fileFd,data,read,data.length-read,read);
      if(size<=0)fail('RC012_NATIVE_WITNESS_PATH_CHANGED');
      read+=size;
    }
    const after=fs.fstatSync(fileFd),leafNow=fs.lstatSync(file);
    const dirNow=fs.lstatSync(dir,{bigint:true});
    if(fs.realpathSync.native('/proc/self/fd/'+dirFd)!==dir)
      fail('RC012_NATIVE_WITNESS_PATH_CHANGED');
    if(!leafNow.isFile()||leafNow.isSymbolicLink()||leafNow.nlink!==1
      ||leafNow.dev!==opened.dev||leafNow.ino!==opened.ino
      ||after.dev!==opened.dev||after.ino!==opened.ino
      ||after.size!==opened.size||after.mtimeMs!==opened.mtimeMs
      ||after.ctimeMs!==opened.ctimeMs
      ||!dirNow.isDirectory()||dirNow.isSymbolicLink()
      ||dirNow.dev!==pinnedDir.dev||dirNow.ino!==pinnedDir.ino)
      fail('RC012_NATIVE_WITNESS_PATH_CHANGED');
    return data;
  }catch(error){data?.fill(0);throw error;}
  finally{
    if(fileFd!==undefined)fs.closeSync(fileFd);
    if(dirFd!==undefined)fs.closeSync(dirFd);
  }
}
// Read-only bounded witness fixture and the same production file admission path.
export function readLinuxNativeOwnerPrivateFile(file,uid,max=8192){
  return privateOwnerPath(file,uid,'file',max);
}
function proofRequest(socketPath,nonce,profileId){
  return new Promise((resolve,reject)=>{
    let length=0,body='',done=false;
    const req=http.request({
      socketPath,path:'/attest',method:'POST',timeout:5500,
      headers:{'content-type':'application/json','accept':'application/json'}
    },res=>{
      if(res.statusCode!==200){
        // 429 means the single-owner witness was legitimately occupied.
        // Do NOT retry 403 or any other authentication failure.
        res.resume();return reject(Error(res.statusCode===429
          ?'RC012_NATIVE_WITNESS_BUSY':'RC012_NATIVE_WITNESS_DENIED'));
      }
      res.on('data',chunk=>{
        length+=chunk.length;
        if(length>4096){
          done=true;req.destroy(Error('RC012_NATIVE_WITNESS_RESPONSE_TOO_LARGE'));
        }else body+=chunk.toString('utf8');
      });
      res.on('end',()=>{
        if(done)return;
        try{resolve(JSON.parse(body));}
        catch{reject(Error('RC012_NATIVE_WITNESS_RESPONSE_INVALID'));}
      });
      res.on('error',reject);
    });
    req.on('timeout',()=>req.destroy(Error('RC012_NATIVE_WITNESS_TIMEOUT')));
    req.on('error',reject);
    req.end(JSON.stringify({nonce,profile:profileId}));
  });
}
export async function createLinuxSignedBrokerTransport({
  hostId,profileId,expectedOwnerSidHash,expectedClientLeafDerSha256,
  expectedExecutableSha256,pinFile,socketPath,publicKeyPath,
  resolveOwnerSidHash,now=Date.now
}={}){
  if(process.platform!=='linux'||![hostId,profileId].every(
    x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..')
    ||![expectedOwnerSidHash,expectedClientLeafDerSha256,
      expectedExecutableSha256].every(x=>typeof x==='string'&&HASH.test(x))
    ||typeof resolveOwnerSidHash!=='function'||typeof now!=='function')
    fail('RC012_NATIVE_WITNESS_CONFIG_INVALID');
  const uid=process.getuid();
  const trustedKeyBytes=privateOwnerPath(publicKeyPath,uid,'file',8192);
  const trustedKey=trustedKeyBytes.toString('utf8');
  const trustedSignerSha=digest(trustedKeyBytes);
  const trustedPin=digest(privateOwnerPath(pinFile,uid,'file',4096));
  const expected=Object.freeze({
    hostId,profileId,ownerSidHash:expectedOwnerSidHash,
    clientLeafDerSha256:expectedClientLeafDerSha256,
    executableSha256:expectedExecutableSha256,pinSha256:trustedPin
  });
  async function fetchWitness(){
    privateOwnerPath(socketPath,uid,'socket');
    // An in-process cached PEM is not durable signer authority. Owner-local
    // signer rotation or trust replacement must invalidate every old client.
    if(digest(privateOwnerPath(publicKeyPath,uid,'file',8192))!==trustedSignerSha)
      fail('RC012_NATIVE_WITNESS_SIGNER_CHANGED');
    if(digest(privateOwnerPath(pinFile,uid,'file',4096))!==trustedPin)
      fail('RC012_NATIVE_WITNESS_PIN_CHANGED');
    const ownerBefore=await resolveOwnerSidHash();
    if(ownerBefore!==expectedOwnerSidHash)
      fail('RC012_NATIVE_WITNESS_OWNER_CHANGED');
    for(let attempt=1;attempt<=NATIVE_WITNESS_ATTEMPTS;attempt++){
      // The nonce is generated anew, even after timeout where the Broker
      // might have completed a previous proof that we must never reuse.
      const nonce=randomBytes(32).toString('hex');
      try{
        const packet=await proofRequest(socketPath,nonce,profileId);
        const claims=verifyLinuxNativeTunnelProof({
          packet,publicKeyPem:trustedKey,
          expected:{nonce,...expected},now:now()
        });
        if(await resolveOwnerSidHash()!==ownerBefore)
          fail('RC012_NATIVE_WITNESS_OWNER_CHANGED');
        // Catch rotation while the asynchronous nonce-bound proof was
        // in flight, not merely before the request.
        if(digest(privateOwnerPath(publicKeyPath,uid,'file',8192))!==trustedSignerSha)
          fail('RC012_NATIVE_WITNESS_SIGNER_CHANGED');
        return claims;
      }catch(error){
        if(!isTransientNativeWitnessFailure(error)
          ||attempt===NATIVE_WITNESS_ATTEMPTS)throw error;
        // Verify that every prerequisite is still pinned before another
        // attempt. A changed owner or enrollment never receives a retry.
        if(digest(privateOwnerPath(pinFile,uid,'file',4096))!==trustedPin)
          fail('RC012_NATIVE_WITNESS_PIN_CHANGED');
        if(await resolveOwnerSidHash()!==ownerBefore)
          fail('RC012_NATIVE_WITNESS_OWNER_CHANGED');
        await new Promise(resolve=>setTimeout(resolve,125));
      }
    }
    fail('RC012_NATIVE_WITNESS_TIMEOUT');
  }
  // The signed witness's tunnelIdHash intentionally identifies a PROCESS
  // INSTANCE (PID/start/client instance), not an enrolled owner pair. It
  // changes on ordinary Tunnel restart and must never be used as the durable
  // SQLite Worker/owner policy key. Derive a separate non-bearer pair label
  // from the exact pinned local owner, client certificate and signer source.
  const expectedTunnelIdHash=digest(JSON.stringify([
    'commander.linux-owner-pair.tunnel.v2',hostId,profileId,
    expectedOwnerSidHash,expectedClientLeafDerSha256,
    expectedExecutableSha256,trustedPin,trustedSignerSha
  ]));
  await fetchWitness(); // require a live signed native process at bootstrap
  // The owner Witness admits one challenge at a time. Preserve a separate
  // fresh signed nonce and full proof verification for EVERY invocation.
  let witnessTail=Promise.resolve();
  const nextWitness=()=>{
    const job=witnessTail.then(fetchWitness);
    witnessTail=job.then(()=>{},()=>{});
    return job;
  };
  async function resolveTransportIdentity(){
    const current=await nextWitness();
    // Every request still verifies a fresh nonce, signature, PID-bound
    // process/health and exact owner/cert/pin. The transient signed instance
    // hash may change AFTER a legitimate restart without changing this
    // persistent owner-approved pair identity.
    if(typeof current.tunnelIdHash!=='string'||!HASH.test(current.tunnelIdHash))
      fail('RC012_NATIVE_WITNESS_TUNNEL_INSTANCE_CHANGED');
    return Object.freeze({
      source:'native-tunnel-attestor',
      provider:'openai-secure-mcp-tunnel',
      profileId,ownerSidHash:expectedOwnerSidHash,
      tunnelIdHash:expectedTunnelIdHash,
      authenticated:true,controlPlanePollOk:true,
      healthzStatus:200,readyzStatus:200,
      lastPollAtMs:current.lastPollAtMs,expiresAtMs:current.expiresAtMs
    });
  }
  return Object.freeze({expectedTunnelIdHash,resolveTransportIdentity});
}
