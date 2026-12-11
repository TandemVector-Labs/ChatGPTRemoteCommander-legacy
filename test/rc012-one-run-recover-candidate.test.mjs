import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {admitProof} from '../tools/rc012-one-run-recover-candidate.mjs';

const A='a'.repeat(40),B='b'.repeat(40),C='c'.repeat(64);
const valid={schema:'rc012-one-run-proof/v1',state:'SOURCE_VERIFIED_ONLY',
  releaseAllowed:false,baseSha:A,sourceCommit:B,sourceTree:A,
  sha256:C,prPins:[{number:816,sha:B}],
  deltaBundle:{name:'candidate-delta.bundle',sha256:C,bytes:500}};

test('accepts only pinned source proof with explicit NoPromote boundary',()=>{
  assert.equal(admitProof(valid).sourceCommit,B);
  assert.throws(()=>admitProof({...valid,releaseAllowed:true}),/RECOVERY_PROOF_NOT_ADMITTED/);
  assert.throws(()=>admitProof({...valid,sourceTree:'HEAD'}),/RECOVERY_PROOF_NOT_ADMITTED/);
  assert.throws(()=>admitProof({...valid,prPins:[{number:0,sha:A}]}),
    /RECOVERY_PROOF_NOT_ADMITTED/);
  assert.throws(()=>admitProof({...valid,prPins:[{number:816,sha:B},{number:816,sha:A}]}),
    /RECOVERY_DUPLICATE_PR_PINS/);
  assert.throws(()=>admitProof({...valid,deltaBundle:{name:'evil',sha256:C}}),
    /RECOVERY_BUNDLE_NOT_ADMITTED/);
});
test('refuses standalone invocation outside confirmed NoPromote scope',()=>{
  const script=fileURLToPath(new URL('../tools/rc012-one-run-recover-candidate.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script],{
    env:{...process.env,RC012_ONE_RUN_NOPROMOTE:'0'},
    encoding:'utf8',timeout:12000});
  assert.equal(result.status,2);
  assert.match(result.stderr,/RECOVERY_NOPROMOTE_SCOPE_REQUIRED/);
});
