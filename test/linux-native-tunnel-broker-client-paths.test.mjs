import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {readLinuxNativeOwnerPrivateFile} from '../src/linux-native-tunnel-broker-client.mjs';

test('native Witness client binds the same owner-private file and rejects aliased ancestry',
 {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-client-path-'));
  try{
    const owner=path.join(root,'owner'),alias=path.join(root,'alias');
    fs.mkdirSync(owner,{mode:0o700});
    const file=path.join(owner,'pin.txt');
    fs.writeFileSync(file,'synthetic-no-production-key',{mode:0o600});
    assert.equal(readLinuxNativeOwnerPrivateFile(file,process.getuid()).toString('utf8'),
      'synthetic-no-production-key');
    fs.symlinkSync(owner,alias,'dir');
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(path.join(alias,'pin.txt'),process.getuid()),
      {code:'RC012_NATIVE_WITNESS_DIRECTORY_UNSAFE'});
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(owner+'/../owner/pin.txt',process.getuid()),
      {code:'RC012_NATIVE_WITNESS_PATH_INVALID'});
    const leafAlias=path.join(owner,'pin-alias.txt');
    fs.symlinkSync(file,leafAlias,'file');
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(leafAlias,process.getuid()),
      {code:'RC012_NATIVE_WITNESS_PATH_UNSAFE'});
    const hardlink=path.join(owner,'pin-hardlink.txt');
    fs.linkSync(file,hardlink);
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(file,process.getuid()),
      {code:'RC012_NATIVE_WITNESS_PATH_UNSAFE'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
