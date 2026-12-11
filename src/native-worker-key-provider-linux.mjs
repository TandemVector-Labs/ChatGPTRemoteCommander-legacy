// V1-07 Linux Ed25519 key adapter for a trusted systemd LoadCredentialEncrypted host bootstrap.
// systemd decrypts/authenticates the credential before exposing its read-only file.
// This adapter only converts a provisioned 32-byte Ed25519 seed into a KeyObject;
// it never generates, persists, exports, logs, or enrolls a production key.
import { createHash, createPrivateKey, createPublicKey, KeyObject } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { open } from 'node:fs/promises';
import path from 'node:path';

const PROFILE=/^[A-Za-z0-9_-]{1,64}$/;
const HASH=/^[a-f0-9]{64}$/;
const PKCS8_ED25519_SEED_PREFIX=Buffer.from('302e020100300506032b657004220420','hex');
const fail=code=>{throw Object.assign(new Error(code),{code});};

const CREDENTIAL_NAME=/^[A-Za-z0-9_.-]{1,80}$/;
const DIRECTORY_FLAGS=fsConstants.O_RDONLY|fsConstants.O_DIRECTORY|fsConstants.O_NOFOLLOW;
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.mode===b.mode&&a.uid===b.uid
  &&a.gid===b.gid&&a.nlink===b.nlink&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;

// Walk only direct child directories of an already pinned Linux directory.
// Opening a leaf with O_NOFOLLOW alone does not protect its ancestors.
// No path supplied by a caller can become a new absolute trust root.
export async function openPinnedSystemdCredentialSubdirectory(rootHandle,components){
  const uid=process.geteuid();
  if(!Array.isArray(components)||components.length===0||components.length>64)
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
  let current=rootHandle,owned=false;
  try{
    for(const component of components){
      if(typeof component!=='string'||component.length===0||component.length>255
        ||component==='.'||component==='..'||component.includes('\0')
        ||path.basename(component)!==component)
        fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
      const parent=await current.stat();
      if(!parent.isDirectory()||(parent.uid!==0&&parent.uid!==uid)||(parent.mode&0o022)!==0)
        fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
      const next=await open('/proc/self/fd/'+current.fd+'/'+component,DIRECTORY_FLAGS);
      if(owned)await current.close();
      current=next;owned=true;
    }
    const result=current;
    owned=false;
    return result;
  }finally{if(owned)await current.close();}
}

/** Descriptor-bound primitive: accepts an already-open directory FD,
 * never an arbitrary filesystem path or a substitute trust root. The production
 * wrapper separately enforces a genuine systemd credential runtime path.
 */
export async function readPinnedSystemdCredentialFromDirectoryHandle(dirHandle,{
  credentialName='worker-ed25519-seed'
}={}){
  if(process.platform!=='linux'||typeof process.geteuid!=='function'
    ||!CREDENTIAL_NAME.test(credentialName)||credentialName==='.'||credentialName==='..')
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_CONFIGURATION_REQUIRED');
  const uid=process.geteuid();
  const fileFlags=fsConstants.O_RDONLY|fsConstants.O_NOFOLLOW|fsConstants.O_NONBLOCK;
  let fileHandle,data;
  try{
    if(!dirHandle||!Number.isSafeInteger(dirHandle.fd)||typeof dirHandle.stat!=='function')
      fail('NATIVE_WORKER_KEY_CREDENTIAL_DIRECTORY_UNTRUSTED');
    const directoryStat=await dirHandle.stat();
    if(!directoryStat.isDirectory()||directoryStat.uid!==uid
      ||(directoryStat.mode&0o077)!==0||(directoryStat.mode&0o222)!==0
      ||(directoryStat.mode&0o500)!==0o500)
      fail('NATIVE_WORKER_KEY_CREDENTIAL_DIRECTORY_UNTRUSTED');
    fileHandle=await open('/proc/self/fd/'+dirHandle.fd+'/'+credentialName,fileFlags);
    const before=await fileHandle.stat({bigint:true});
    if(!before.isFile()||before.uid!==BigInt(uid)||before.nlink!==1n||before.size!==32n
      ||(before.mode&0o077n)!==0n||(before.mode&0o222n)!==0n
      ||(before.mode&0o400n)===0n)
      fail('NATIVE_WORKER_KEY_CREDENTIAL_INVALID');
    // Read a fixed bound even if a credential races to a larger object.
    // The nonblocking open also refuses a FIFO without waiting for a writer.
    data=Buffer.alloc(33);
    let offset=0;
    while(offset<data.length){
      const {bytesRead}=await fileHandle.read(data,offset,data.length-offset,offset);
      if(bytesRead===0)break;
      offset+=bytesRead;
    }
    const after=await fileHandle.stat({bigint:true});
    if(offset!==32||!same(before,after))
      fail('NATIVE_WORKER_KEY_CREDENTIAL_CHANGED');
    const result=Buffer.from(data.subarray(0,32));
    data.fill(0);data=null;
    return result;
  }catch(error){
    data?.fill(0);
    if(error?.code?.startsWith?.('NATIVE_WORKER_KEY_'))throw error;
    fail('NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE');
  }finally{await fileHandle?.close().catch(()=>{});}
}

export function createSystemdCredentialDirectoryLoader({
  credentialsDirectory=process.env.CREDENTIALS_DIRECTORY,
  credentialName='worker-ed25519-seed'
}={}){
  if(process.platform!=='linux'||typeof process.geteuid!=='function'
    ||typeof credentialsDirectory!=='string'
    ||!CREDENTIAL_NAME.test(credentialName)||credentialName==='.'||credentialName==='..')
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_CONFIGURATION_REQUIRED');
  const uid=process.geteuid();
  const directory=credentialsDirectory;
  if(directory.length>4096||directory.includes('\0')||!path.isAbsolute(directory)
    ||path.normalize(directory)!==directory||directory.endsWith('/'))
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
  // systemd --user puts LoadCredential* files under its private user runtime.
  // Match a single service unit leaf; never trust a caller-chosen subdirectory.
  const userCredentialRoot='/run/user/'+uid+'/credentials/';
  const userServiceLeaf=directory.startsWith(userCredentialRoot)
    ?directory.slice(userCredentialRoot.length):null;
  const trustedUserServiceCredentialDirectory=typeof userServiceLeaf==='string'
    &&/^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,192}[.]service$/.test(userServiceLeaf);
  const legacyUserRoot='/run/user/'+uid+'/systemd/units/';
  const systemCredentialRoot='/run/credentials/';
  if(!trustedUserServiceCredentialDirectory
    &&!directory.startsWith(legacyUserRoot)
    &&!directory.startsWith(systemCredentialRoot))
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
  const components=directory.slice('/run/'.length).split('/');
  if(components.length>64)
    fail('NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED');
  return async function loadSystemdCredential(profileId){
    if(typeof profileId!=='string'||!PROFILE.test(profileId))
      fail('NATIVE_WORKER_KEY_CREDENTIAL_INVALID');
    let rootHandle,dirHandle;
    try{
      rootHandle=await open('/run',DIRECTORY_FLAGS);
      dirHandle=await openPinnedSystemdCredentialSubdirectory(rootHandle,components);
      return await readPinnedSystemdCredentialFromDirectoryHandle(dirHandle,{credentialName});
    }catch(error){
      if(error?.code?.startsWith?.('NATIVE_WORKER_KEY_'))throw error;
      fail('NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE');
    }finally{
      await dirHandle?.close().catch(()=>{});
      await rootHandle?.close().catch(()=>{});
    }
  };
}

export function createSystemdWorkerKeyProvider({
  profileId,expectedKeyId,loadCredential,credentialsDirectory
}={}){
  if(typeof profileId!=='string'||!PROFILE.test(profileId)
    ||typeof expectedKeyId!=='string'||!HASH.test(expectedKeyId)
    ||(typeof loadCredential!=='function'
      &&typeof (credentialsDirectory??process.env.CREDENTIALS_DIRECTORY)!=='string'))
    fail('NATIVE_WORKER_KEY_PROVIDER_CONFIGURATION_REQUIRED');
  const readCredential=typeof loadCredential==='function'
    ?loadCredential
    :createSystemdCredentialDirectoryLoader({credentialsDirectory});

  async function loadPrivateKey(){
    let supplied;
    try{supplied=await readCredential(profileId);}
    catch(error){
      if(error?.code?.startsWith?.('NATIVE_WORKER_KEY_'))throw error;
      fail('NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE');
    }
    if(!Buffer.isBuffer(supplied)){
      fail('NATIVE_WORKER_KEY_CREDENTIAL_INVALID');
    }
    let seed,der;
    try{
      if(supplied.length!==32)fail('NATIVE_WORKER_KEY_CREDENTIAL_INVALID');
      // The loader transfers ownership of the plaintext credential buffer.
      // Zero both the supplied buffer and this local copy on every exit path.
      seed=Buffer.from(supplied);
      der=Buffer.concat([PKCS8_ED25519_SEED_PREFIX,seed]);
      const privateKey=createPrivateKey({key:der,format:'der',type:'pkcs8'});
      if(!(privateKey instanceof KeyObject)||privateKey.type!=='private'
        ||privateKey.asymmetricKeyType!=='ed25519')
        fail('NATIVE_WORKER_KEY_ED25519_REQUIRED');
      const publicKey=createPublicKey(privateKey);
      const publicDer=publicKey.export({type:'spki',format:'der'});
      const keyId=createHash('sha256').update(publicDer).digest('hex');
      if(keyId!==expectedKeyId)fail('NATIVE_WORKER_KEY_ID_MISMATCH');
      return privateKey;
    }catch(error){
      if(error?.code?.startsWith?.('NATIVE_WORKER_KEY_'))throw error;
      fail('NATIVE_WORKER_KEY_MATERIAL_INVALID');
    }finally{
      supplied.fill(0);
      seed?.fill(0);
      der?.fill(0);
    }
  }

  return Object.freeze({
    source:'systemd-load-credential-encrypted',
    profileId,
    keyId:expectedKeyId,
    loadPrivateKey
  });
}
