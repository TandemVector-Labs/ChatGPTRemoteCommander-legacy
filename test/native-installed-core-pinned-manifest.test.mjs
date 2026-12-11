import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {verifyInstalledCoreAgainstPinnedManifest,verifyCompiledCore}
  from '../tools/universal-install/native-core-integrity.mjs';

const COMMIT='a'.repeat(40),TREE='b'.repeat(40);
const digest=x=>createHash('sha256').update(x).digest('hex');
function withFixture(run){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pinned-core-'));
  const coreRoot=path.join(root,'installed','core');
  const sourceManifest=path.join(root,'independently-pinned','source-manifest.json');
  fs.mkdirSync(path.join(coreRoot,'src'),{recursive:true});
  fs.mkdirSync(path.dirname(sourceManifest),{recursive:true});
  const files={
    'package.json':'{"name":"commander"}\n',
    'config.json':'{"mode":"native"}\n',
    'src/server-v0.3.mjs':'export const healthy=true;\n'
  };
  const manifest={
    schema:2,head:COMMIT,tree:TREE,count:Object.keys(files).length,
    files:Object.fromEntries(Object.entries(files).map(
      ([name,body])=>[name,digest(Buffer.from(body))]))
  };
  for(const [name,body] of Object.entries(files))
    fs.writeFileSync(path.join(coreRoot,name),body);
  const bytes=Buffer.from(JSON.stringify(manifest)+'\n');
  fs.writeFileSync(sourceManifest,bytes);
  fs.writeFileSync(path.join(coreRoot,'source-manifest.json'),bytes);
  const args={coreRoot,sourceManifest,expectedManifestSha256:digest(bytes),
    expectedCommit:COMMIT};
  try{return run({args,root,files,manifest,bytes,coreRoot,sourceManifest});}
  finally{fs.rmSync(root,{recursive:true,force:true});}
}

test('independent source pin verifies exactly three installed Core files with narrow admission flags',()=>{
  withFixture(({args})=>{
    const verified=verifyInstalledCoreAgainstPinnedManifest(args);
    assert.deepEqual(verified,{
      schema:'rc012-installed-core-local-pinned-manifest-v1',
      sourceCommit:COMMIT,sourceTree:TREE,filesVerified:3,
      manifestSha256:args.expectedManifestSha256,
      mutableRuntimeExcludedFiles:0,mutableRuntimeBytesUnverified:false,
      installedCoreFileBytesVerified:true,
      trustedInstalledPackageIdentityVerified:false,
      publisherSignatureVerified:false,
      currentChatConnectorVerified:false,
      ownerConsentGranted:false,routeChanged:false
    });
    assert.ok(Object.isFrozen(verified));
  });
});

test('missing or caller-asserted manifest digest is not trusted',()=>{
  withFixture(({args})=>{
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,expectedManifestSha256:'0'.repeat(64)
    }),/NATIVE_CORE_MANIFEST_OWNER_PIN_MISMATCH/);
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,expectedManifestSha256:undefined
    }),/NATIVE_CORE_INDEPENDENT_PIN_REQUIRED/);
  });
});

test('the external reference must not be the installed self-asserted manifest',()=>{
  withFixture(({args,coreRoot})=>{
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,sourceManifest:path.join(coreRoot,'source-manifest.json')
    }),/NATIVE_CORE_INDEPENDENT_SOURCE_REQUIRED/);
  });
});

test('installed manifest differs from externally pinned bytes, even if internally consistent',()=>{
  withFixture(({args,coreRoot,manifest})=>{
    const forged={...manifest,head:'f'.repeat(40)};
    fs.writeFileSync(path.join(coreRoot,'source-manifest.json'),
      JSON.stringify(forged)+'\n');
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_SOURCE_MANIFEST_CHANGED/);
  });
});

test('a tampered installed file fails even though the manifest is pinned',()=>{
  withFixture(({args,coreRoot})=>{
    fs.writeFileSync(path.join(coreRoot,'src','server-v0.3.mjs'),
      'export const healthy=false;\n');
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_SHA256_MISMATCH/);
  });
});

test('a self-consistently forged reference cannot override owner-pinned manifest SHA',()=>{
  withFixture(({args,coreRoot,sourceManifest,manifest})=>{
    const newBody='export const healthy=false;\n';
    fs.writeFileSync(path.join(coreRoot,'src','server-v0.3.mjs'),newBody);
    const forged={...manifest,files:{...manifest.files,
      'src/server-v0.3.mjs':digest(Buffer.from(newBody))}};
    const bytes=Buffer.from(JSON.stringify(forged)+'\n');
    fs.writeFileSync(sourceManifest,bytes);
    fs.writeFileSync(path.join(coreRoot,'source-manifest.json'),bytes);
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_MANIFEST_OWNER_PIN_MISMATCH/);
  });
});

test('extra and missing installed files fail the complete tree requirement',()=>{
  withFixture(({args,coreRoot})=>{
    fs.writeFileSync(path.join(coreRoot,'unapproved.js'),'x');
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_UNLISTED_FILE/);
    fs.rmSync(path.join(coreRoot,'unapproved.js'));
    fs.rmSync(path.join(coreRoot,'package.json'));
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_MISSING_FILE/);
  });
});

test('wrong source commit fails even with a correct manifest hash',()=>{
  withFixture(({args})=>{
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,expectedCommit:'e'.repeat(40)
    }),/NATIVE_CORE_BAD_MANIFEST/);
  });
});

test('noncanonical paths and a parent alias are never accepted as installed source',t=>{
  withFixture(({args,root,coreRoot})=>{
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,coreRoot:coreRoot+path.sep+'..'+path.sep+'core'
    }),/NATIVE_CORE_PIN_PATH_INVALID/);
    const alias=path.join(root,'alias');
    try{fs.symlinkSync(path.dirname(coreRoot),alias,'junction');}
    catch(e){if(['EPERM','EACCES','ENOTSUP'].includes(e?.code))return t.diagnostic('junction creation unavailable');throw e;}
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest({
      ...args,coreRoot:path.join(alias,'core')
    }),/NATIVE_CORE_PIN_PARENT_UNTRUSTED|NATIVE_CORE_PIN_PATH_ALIAS/);
  });
});

test('oversized installed file is rejected before buffering or hashing it',()=>{
  withFixture(({args,coreRoot})=>{
    fs.truncateSync(path.join(coreRoot,'src','server-v0.3.mjs'),
      64*1024*1024+1);
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_FILE_SIZE_INVALID/);
  });
});

test('real Windows-style var/mcp-runtime.json is excluded only for installed-byte checks',()=>{
  withFixture(({args,coreRoot,sourceManifest})=>{
    const mutable=path.join(coreRoot,'var','mcp-runtime.json');
    fs.mkdirSync(path.dirname(mutable));
    fs.writeFileSync(mutable,'{"state":"runtime-only"}\n');
    const result=verifyInstalledCoreAgainstPinnedManifest(args);
    assert.equal(result.filesVerified,3);
    assert.equal(result.mutableRuntimeExcludedFiles,1);
    assert.equal(result.mutableRuntimeBytesUnverified,true);
    assert.equal(result.trustedInstalledPackageIdentityVerified,false);
    assert.equal(result.currentChatConnectorVerified,false);
    // The CI package extractor remains strictly immutable, without exceptions.
    assert.throws(()=>verifyCompiledCore({
      coreRoot,sourceManifest,expectedCommit:COMMIT
    }),/NATIVE_CORE_UNLISTED_FILE/);
  });
});

test('unexpected neighbor in the mutable runtime directory is still denied',()=>{
  withFixture(({args,coreRoot})=>{
    const runtime=path.join(coreRoot,'var');
    fs.mkdirSync(runtime);
    fs.writeFileSync(path.join(runtime,'mcp-runtime.json'),'{}');
    fs.writeFileSync(path.join(runtime,'unrecognized.json'),'{}');
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_UNLISTED_FILE/);
  });
});

test('oversized runtime state is rejected without reading its contents',()=>{
  withFixture(({args,coreRoot})=>{
    const runtime=path.join(coreRoot,'var');
    fs.mkdirSync(runtime);
    const file=path.join(runtime,'mcp-runtime.json');
    fs.writeFileSync(file,'{}');
    fs.truncateSync(file,16385);
    assert.throws(()=>verifyInstalledCoreAgainstPinnedManifest(args),
      /NATIVE_CORE_MUTABLE_RUNTIME_INVALID/);
  });
});
