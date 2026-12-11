import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const check = fileURLToPath(new URL('../tools/runner-policy-continuity.mjs', import.meta.url));
const call = (left,right) => spawnSync(process.execPath,[check,left,right],{encoding:'utf8',timeout:5000});
function fixture(t) {
  const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-runner-continuity-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const state=path.join(root,'state');
  fs.mkdirSync(state,{mode:0o700});
  const first=path.join(state,'current.json'),second=path.join(state,'candidate.json');
  const text=JSON.stringify({durableWorkflows:{runner:{enabled:true,provider:{kind:'command'},maxActions:4}}});
  fs.writeFileSync(first,text,{mode:0o600});
  fs.writeFileSync(second,text,{mode:0o600});
  return {root,state,first,second,text};
}
test('canonical ordinary files still pass and readback preserves the files',t=>{
  const {first,second,text}=fixture(t);
  const result=call(first,second);
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/RUNNER_CONTINUITY_PASS/);
  assert.equal(fs.readFileSync(first,'utf8'),text);
  assert.equal(fs.readFileSync(second,'utf8'),text);
});
test('redirected directory is not an admitted configuration root',t=>{
  const {root,state,first,second}=fixture(t);
  const alias=path.join(root,'alias');
  try { fs.symlinkSync(state,alias,process.platform==='win32'?'junction':'dir'); }
  catch(error) {
    if(process.platform==='win32'&&['EPERM','EACCES','ENOTSUP'].includes(error?.code))return t.skip('junction unavailable to the test account');
    throw error;
  }
  const result=call(first,path.join(alias,path.basename(second)));
  assert.equal(result.status,3,result.stderr);
  assert.match(result.stderr,/RUNNER_CONTINUITY_BLOCK INVALID_FILE/);
});
test('policy differences remain blocked when both files are canonical',t=>{
  const {first,second}=fixture(t);
  fs.writeFileSync(second,JSON.stringify({durableWorkflows:{runner:{enabled:false}}}));
  const result=call(first,second);
  assert.equal(result.status,3,result.stderr);
  assert.match(result.stderr,/RUNNER_CONTINUITY_BLOCK RUNNER_DISABLED/);
});
