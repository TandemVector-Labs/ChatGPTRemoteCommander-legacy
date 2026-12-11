import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,generateKeyPairSync,createPublicKey,sign,verify
} from 'node:crypto';
import {mkdtemp,writeFile,chmod,symlink,rm,open,mkdir} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {constants as fsConstants} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createSystemdWorkerKeyProvider,readPinnedSystemdCredentialFromDirectoryHandle,
  createSystemdCredentialDirectoryLoader,openPinnedSystemdCredentialSubdirectory}
  from '../src/native-worker-key-provider-linux.mjs';

const linuxTest = process.platform === 'linux' ? test : test.skip;

async function withCredentialDirectory(fn){
  const directory=await mkdtemp(join(tmpdir(),'rc-v107-systemd-credential-'));
  try{return await fn(directory);}
  finally{
    await chmod(directory,0o700).catch(()=>{});
    await rm(directory,{recursive:true,force:true});
  }
}
async function fixtureCredentialReader(directory){
  const handle=await open(directory,fsConstants.O_RDONLY|fsConstants.O_DIRECTORY|fsConstants.O_NOFOLLOW);
  try{return await readPinnedSystemdCredentialFromDirectoryHandle(handle);}
  finally{await handle.close();}
}
function keyFixture(){
  const pair=generateKeyPairSync('ed25519');
  const pkcs8=pair.privateKey.export({type:'pkcs8',format:'der'});
  const seed=Buffer.from(pkcs8.subarray(-32));
  const publicDer=createPublicKey(pair.privateKey).export({type:'spki',format:'der'});
  const keyId=createHash('sha256').update(publicDer).digest('hex');
  return {seed,keyId,publicKey:pair.publicKey};
}

test('loads the pinned Ed25519 key from the trusted systemd credential callback',async()=>{
  const f=keyFixture(),originalSeed=Buffer.from(f.seed),supplied=Buffer.from(f.seed);
  let requestedProfile=null;
  const provider=createSystemdWorkerKeyProvider({
    profileId:'emad',expectedKeyId:f.keyId,
    loadCredential:async profile=>{requestedProfile=profile;return supplied;}
  });
  const privateKey=await provider.loadPrivateKey();
  const message=Buffer.from('commander-worker-key-provider-qa');
  const signature=sign(null,message,privateKey);
  assert.equal(verify(null,message,f.publicKey,signature),true);
  assert.equal(privateKey.type,'private');
  assert.equal(privateKey.asymmetricKeyType,'ed25519');
  assert.equal(provider.source,'systemd-load-credential-encrypted');
  assert.equal(provider.keyId,f.keyId);
  assert.equal(requestedProfile,'emad');
  assert.equal(supplied.every(byte=>byte===0),true);
  assert.deepEqual(f.seed,originalSeed);
  originalSeed.fill(0);
});


linuxTest('loads the pinned Ed25519 seed directly from a read-only systemd credential directory',async()=>{
  const f=keyFixture();
  await withCredentialDirectory(async directory=>{
    const credential=join(directory,'worker-ed25519-seed');
    await writeFile(credential,f.seed,{mode:0o400});
    await chmod(credential,0o400);
    await chmod(directory,0o500);
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:f.keyId,loadCredential:()=>fixtureCredentialReader(directory)
    });
    const privateKey=await provider.loadPrivateKey();
    const message=Buffer.from('systemd-credential-directory-qa');
    assert.equal(verify(null,message,f.publicKey,sign(null,message,privateKey)),true);
  });
});


linuxTest('systemd CREDENTIALS_DIRECTORY environment refuses arbitrary owner temp roots',async()=>{
  const f=keyFixture(),previous=process.env.CREDENTIALS_DIRECTORY;
  await withCredentialDirectory(async directory=>{
    process.env.CREDENTIALS_DIRECTORY=directory;
    try{
      assert.throws(()=>createSystemdWorkerKeyProvider({
        profileId:'emad',expectedKeyId:f.keyId
      }),/NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED/);
    }finally{
      if(previous===undefined)delete process.env.CREDENTIALS_DIRECTORY;
      else process.env.CREDENTIALS_DIRECTORY=previous;
    }
  });
});


linuxTest('rejects writable systemd credential directories and non-private credential files',async()=>{
  const f=keyFixture();
  await withCredentialDirectory(async directory=>{
    const credential=join(directory,'worker-ed25519-seed');
    await writeFile(credential,f.seed,{mode:0o400});
    await chmod(credential,0o400);
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:f.keyId,loadCredential:()=>fixtureCredentialReader(directory)
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_DIRECTORY_UNTRUSTED/);
  });
  await withCredentialDirectory(async directory=>{
    const credential=join(directory,'worker-ed25519-seed');
    await writeFile(credential,f.seed,{mode:0o440});
    await chmod(credential,0o440);
    await chmod(directory,0o500);
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:f.keyId,loadCredential:()=>fixtureCredentialReader(directory)
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_INVALID/);
  });
});

linuxTest('rejects a symlinked credential file and a symlinked credential directory',async()=>{
  const f=keyFixture();
  await withCredentialDirectory(async directory=>{
    const target=join(directory,'target');
    const link=join(directory,'worker-ed25519-seed');
    await writeFile(target,f.seed,{mode:0o400});
    await chmod(target,0o400);
    await symlink(target,link);
    await chmod(directory,0o500);
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:f.keyId,loadCredential:()=>fixtureCredentialReader(directory)
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE/);
  });
  await withCredentialDirectory(async directory=>{
    const credential=join(directory,'worker-ed25519-seed');
    await writeFile(credential,f.seed,{mode:0o400});
    await chmod(credential,0o400);
    await chmod(directory,0o500);
    // Put the deliberately invalid alias inside a separate private fixture,
    // rather than claiming a predictable leaf in the shared temporary root.
    await withCredentialDirectory(async parent=>{
      const alias=join(parent,'credentials');
      await symlink(directory,alias);
      const provider=createSystemdWorkerKeyProvider({
        profileId:'emad',expectedKeyId:f.keyId,loadCredential:()=>fixtureCredentialReader(alias)
      });
      await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE/);
    });
  });
});

linuxTest('credential directory walk is descriptor-bound and denies aliases and writable ancestors',async()=>{
  await withCredentialDirectory(async root=>{
    const real=join(root,'real'),leaf=join(real,'leaf'),alias=join(root,'alias');
    await mkdir(real,{mode:0o700});
    await mkdir(leaf,{mode:0o700});
    await symlink(real,alias);
    const handle=await open(root,fsConstants.O_RDONLY|fsConstants.O_DIRECTORY|fsConstants.O_NOFOLLOW);
    try{
      const admitted=await openPinnedSystemdCredentialSubdirectory(handle,['real','leaf']);
      try{assert.equal((await admitted.stat()).isDirectory(),true);}
      finally{await admitted.close();}
      for(const components of [['alias','leaf'],['..'],['real/leaf']])
        await assert.rejects(openPinnedSystemdCredentialSubdirectory(handle,components));
      await chmod(real,0o777);
      await assert.rejects(openPinnedSystemdCredentialSubdirectory(handle,['real','leaf']),
        /NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED/);
    }finally{await handle.close();}
  });
});
linuxTest('service credential loader refuses noncanonical systemd directory strings',()=>{
  const uid=process.geteuid();
  for(const directory of ['/run/credentials/../elsewhere','/run/credentials/./unit',
    '/run/credentials/unit/','/run/credentials/','/run/user/'+uid+'/systemd/units/../unit'])
    assert.throws(()=>createSystemdCredentialDirectoryLoader({credentialsDirectory:directory}),
      /NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED/);
});
linuxTest('accepts only a native user-systemd credential service directory',()=>{
  const uid=process.geteuid();
  const userRoot='/run/user/'+uid+'/credentials/';
  const valid=userRoot+'rc012-native-worker-key@emad.service';
  assert.equal(typeof createSystemdCredentialDirectoryLoader({credentialsDirectory:valid}),
    'function');
  assert.equal(typeof createSystemdCredentialDirectoryLoader({
    credentialsDirectory:'/run/credentials/rc012-native-worker-qa.service'
  }),'function','retain system-service credential compatibility');
  for(const directory of [
    userRoot+'rc012-native-worker-key@emad.service/nested',
    userRoot+'../elsewhere.service',
    userRoot+'rc012-native-worker-qa.timer',
    userRoot+'.service',
    userRoot+'rc012-native-worker-qa.service/../elsewhere.service',
    '/run/user/'+(uid+1)+'/credentials/rc012-native-worker-qa.service'
  ])assert.throws(()=>createSystemdCredentialDirectoryLoader({credentialsDirectory:directory}),
    /NATIVE_WORKER_CREDENTIAL_DIRECTORY_UNTRUSTED/);
});

linuxTest('FIFO credential is rejected promptly before any blocking read',async()=>{
  await withCredentialDirectory(async directory=>{
    const fifo=join(directory,'worker-ed25519-seed');
    const make=spawnSync('/usr/bin/mkfifo',[fifo],{encoding:'utf8',timeout:2000});
    assert.equal(make.status,0,make.stderr);
    await chmod(fifo,0o400);
    await chmod(directory,0o500);
    // A separate child timeout makes this a bounded regression even if the
    // implementation accidentally returns to a blocking FIFO open.
    const source=String.raw`
      import {open} from 'node:fs/promises';
      import {constants} from 'node:fs';
      import {readPinnedSystemdCredentialFromDirectoryHandle as read} from './src/native-worker-key-provider-linux.mjs';
      const h=await open(process.argv[1],constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
      try {await read(h);process.exitCode=9;}
      catch(e){if(e.code!=='NATIVE_WORKER_KEY_CREDENTIAL_INVALID')process.exitCode=8;}
      finally{await h.close();}
    `;
    const child=spawnSync(process.execPath,['--input-type=module','-e',source,directory],
      {encoding:'utf8',timeout:3000});
    assert.equal(child.status,0,child.error?.message??child.stderr);
  });
});

test('rejects a credential that does not match the independently pinned key ID',async()=>{
  const f=keyFixture(),supplied=Buffer.from(f.seed);
  const provider=createSystemdWorkerKeyProvider({
    profileId:'emad',expectedKeyId:'f'.repeat(64),
    loadCredential:async()=>supplied
  });
  await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_ID_MISMATCH/);
  assert.equal(supplied.every(byte=>byte===0),true);
});

test('rejects missing, wrong-sized and non-Buffer credentials without fallback generation',async t=>{
  await t.test('missing credential',async()=>{
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:'a'.repeat(64),
      loadCredential:async()=>{throw new Error('not delivered');}
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_UNAVAILABLE/);
  });
  await t.test('wrong-sized credential',async()=>{
    const supplied=Buffer.alloc(31,7);
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:'a'.repeat(64),
      loadCredential:async()=>supplied
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_INVALID/);
    assert.equal(supplied.every(byte=>byte===0),true);
  });
  await t.test('non-Buffer credential',async()=>{
    const provider=createSystemdWorkerKeyProvider({
      profileId:'emad',expectedKeyId:'a'.repeat(64),
      loadCredential:async()=>new Uint8Array(32)
    });
    await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_CREDENTIAL_INVALID/);
  });
});

test('requires a trusted profile, pinned key fingerprint and credential loader',()=>{
  assert.throws(()=>createSystemdWorkerKeyProvider({
    expectedKeyId:'a'.repeat(64),loadCredential:async()=>Buffer.alloc(32)
  }),/NATIVE_WORKER_KEY_PROVIDER_CONFIGURATION_REQUIRED/);
  assert.throws(()=>createSystemdWorkerKeyProvider({
    profileId:'../emad',expectedKeyId:'a'.repeat(64),loadCredential:async()=>Buffer.alloc(32)
  }),/NATIVE_WORKER_KEY_PROVIDER_CONFIGURATION_REQUIRED/);
  assert.throws(()=>createSystemdWorkerKeyProvider({
    profileId:'emad',expectedKeyId:'not-a-hash',loadCredential:async()=>Buffer.alloc(32)
  }),/NATIVE_WORKER_KEY_PROVIDER_CONFIGURATION_REQUIRED/);
  assert.throws(()=>createSystemdWorkerKeyProvider({
    profileId:'emad',expectedKeyId:'a'.repeat(64)
  }),/NATIVE_WORKER_KEY_PROVIDER_CONFIGURATION_REQUIRED/);
});

test('an unpinned Ed25519 seed never returns a private key and its buffer is zeroed',async()=>{
  const supplied=Buffer.alloc(32,0xff);
  const provider=createSystemdWorkerKeyProvider({
    profileId:'emad',expectedKeyId:'a'.repeat(64),loadCredential:async()=>supplied
  });
  await assert.rejects(provider.loadPrivateKey(),/NATIVE_WORKER_KEY_ID_MISMATCH|NATIVE_WORKER_KEY_MATERIAL_INVALID/);
  assert.equal(supplied.every(byte=>byte===0),true);
});
