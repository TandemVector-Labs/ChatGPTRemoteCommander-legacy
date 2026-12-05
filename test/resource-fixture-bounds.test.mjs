import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const base = path.dirname(fileURLToPath(import.meta.url));
function probe(file, args, cwd) {
  return spawnSync(process.execPath, [path.join(base, file), ...args], {
    encoding:'utf8',timeout:3000,maxBuffer:16384,windowsHide:true,...(cwd?{cwd}:{})
  });
}
test('async output fixture rejects unbounded allocation and timers without creating output', () => {
  for(const args of [ ['large','1048577'], ['large','Infinity'], ['large','-1'],
    ['sleep','120001'], ['sleep','NaN'], ['linger-stdio','x','','120001'] ]) {
    const result = probe('async-operation-fixture.mjs',args);
    assert.equal(result.status,2,JSON.stringify({args,error:String(result.error),signal:result.signal}));
    assert.match(result.stderr,/QA_FIXTURE_INTEGER_OUT_OF_RANGE/);
    assert.equal(result.stdout,'');
  }
});
test('tunnel log fixture rejects huge buffers, chunk counts and aggregate output before writing a pid file', () => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-tunnel-'));
  try {
    for(const args of [['0','65536'],['129','65536'],['12','1048577'],['64','1048576']]) {
      const result=probe('tunnel-log-child-fixture.mjs',args,root);
      assert.equal(result.status,2,JSON.stringify({args,error:String(result.error),signal:result.signal}));
      assert.match(result.stderr,/TUNNEL_FIXTURE_UNBOUNDED_INPUT/);
      assert.equal(result.stdout,'');
      assert.equal(fs.existsSync(path.join(root,'child.pid')),false);
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});