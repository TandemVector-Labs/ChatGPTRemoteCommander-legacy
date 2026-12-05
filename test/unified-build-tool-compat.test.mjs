import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const pkg=createRequire(path.join(root,'packaging/unified/package.json'));

test('installed electron-builder legacy glob and dir-compare retain callable minimatch APIs',()=>{
  // This test is intentionally run AFTER packaging/unified npm ci on both CI OSes.
  // Source-only lockfile checks cannot prove the actual Node resolution/API.
  const glob=pkg('glob');
  const compare=pkg('dir-compare');
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-build-dep-'));
  try{
    const left=path.join(tmp,'left'),right=path.join(tmp,'right');
    fs.mkdirSync(left);fs.mkdirSync(right);
    fs.writeFileSync(path.join(left,'example.txt'),'value');
    fs.writeFileSync(path.join(right,'example.txt'),'value');
    fs.writeFileSync(path.join(left,'ignored.tmp'),'omit');
    assert.deepEqual(glob.sync('*.txt',{cwd:left}),['example.txt']);
    const result=compare.compareSync(left,right,{
      compareContent:true,excludeFilter:'*.tmp'
    });
    assert.equal(result.same,true);
    assert.equal(result.equalFiles,1);
  }finally{
    fs.rmSync(tmp,{force:true,recursive:true});
  }
});

// Validate the real ASAR creation path, not only glob.sync/dir-compare.
// A direct glob v14 override with the legacy ASAR v3 silently deadlocks here.
test('installed ASAR packs a real file using the secure glob dependency',async()=>{
  const asar=pkg('@electron/asar');
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-asar-dep-'));
  try{
    const source=path.join(tmp,'source'),output=path.join(tmp,'app.asar');
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source,'payload.txt'),'RC012_ASAR_COMPAT');
    await asar.createPackage(source,output);
    assert.ok(fs.statSync(output).size>0);
    assert.equal(asar.extractFile(output,'payload.txt').toString('utf8'),'RC012_ASAR_COMPAT');
  }finally{
    fs.rmSync(tmp,{force:true,recursive:true});
  }
});

test('the legacy temp cleanup path used by Squirrel dependencies remains functional',()=>{
  const temp=pkg('temp').track();
  const output=temp.mkdirSync('rc012-temp-clean-');
  fs.writeFileSync(path.join(output,'receipt.txt'),'RC012');
  const receipt=temp.cleanupSync();
  assert.ok(receipt.dirs>=1);
  assert.equal(fs.existsSync(output),false);
});