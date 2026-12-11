import test from 'node:test';
import assert from 'node:assert/strict';
import {TARGETS,chooseOriginalArtifact,verifyCustodian}
  from '../tools/rc012-historical-asset-recovery.mjs';

const JOBS=[
  [145955275987,'windows-latest — source-pinned installer'],
  [145955276307,'ubuntu-24.04 — source-pinned installer'],
  [145955276314,'Linux owner-scoped encrypted credentials v256+ (NoPromote)'],
  [145956596309,'Windows + Linux - same Core source, zero live deployment'],
  [145956654382,'Source-pinned native QA provenance (NoPromote)'],
  [145956875937,'Windows NSIS old-to-candidate-to-old rollback (NoPromote)']
];
const original=(p,expired=false)=>{
  const t=TARGETS[p];
  return {artifacts:[{id:t.originalId,name:t.originalName,
    digest:t.originalDigest,expired}]};
};
const custodianRun=()=>({
  id:47609371127,head_sha:'0a458879fc7f3bce76b69a42016846b6a4a54841',
  head_branch:'feat/rc012-phone-j01-credential-bridge-20261205',
  run_attempt:1,event:'workflow_dispatch',status:'completed',conclusion:'success'
});
const custodianJobs=()=>({jobs:JOBS.map(([id,name])=>({
  id,name,status:'completed',conclusion:'success'
}))});
const copyArtifacts=p=>{
  const t=TARGETS[p];
  return {artifacts:[{id:t.copyId,name:t.copyName,digest:t.copyDigest,expired:false}]};
};
const mutation=(value,key,replacement)=>({...value,[key]:replacement});

for(const platform of ['linux','windows']){
  test(platform+': original exact artifact is preferred until expiration',()=>{
    assert.equal(chooseOriginalArtifact(original(platform),platform),'original');
    assert.equal(chooseOriginalArtifact(original(platform,true),platform),'copy');
    assert.equal(chooseOriginalArtifact({artifacts:[]},platform),'copy');
  });
  test(platform+': altered original record never silently selects copy',()=>{
    const source=original(platform);
    for(const variant of [
      {artifacts:[{...source.artifacts[0],digest:'sha256:'+'a'.repeat(64)}]},
      {artifacts:[{...source.artifacts[0],id:99}]},
      {artifacts:[{...source.artifacts[0],name:'wrong'}]},
      {artifacts:[...source.artifacts,source.artifacts[0]]},
      {artifacts:[{...source.artifacts[0],expired:'false'}]}
    ]) assert.throws(()=>chooseOriginalArtifact(variant,platform),
      /RC012_HISTORY_ORIGINAL_RECORD_MISMATCH/);
    assert.throws(()=>chooseOriginalArtifact({},platform),
      /RC012_HISTORY_ORIGINAL_LIST_INVALID/);
  });
  test(platform+': original-unavailable can use only pinned six-job successful custodian',()=>{
    assert.deepEqual(verifyCustodian(
      custodianRun(),custodianJobs(),copyArtifacts(platform),platform
    ),{run:47609371127,name:TARGETS[platform].copyName,source:'verified-copy'});
  });
  test(platform+': invalid custodian source/event/status/attempt are rejected',()=>{
    for(const [key,val] of [
      ['id',10],['head_sha','b'.repeat(40)],['head_branch','main'],
      ['event','pull_request'],['status','in_progress'],['conclusion','failure'],
      ['run_attempt',2]
    ]) assert.throws(()=>verifyCustodian(
      mutation(custodianRun(),key,val),custodianJobs(),copyArtifacts(platform),platform
    ),/RC012_HISTORY_CUSTODIAN_RUN_UNVERIFIED/);
  });
  test(platform+': incomplete/duplicate/unqualified custodian jobs are rejected',()=>{
    const full=custodianJobs().jobs;
    for(const jobs of [
      full.slice(0,-1),
      [...full,full[0]],
      full.map((x,i)=>i===0?{...x,conclusion:'failure'}:x),
      full.map((x,i)=>i===0?{...x,name:'other'}:x),
      full.map((x,i)=>i===0?{...x,status:'in_progress'}:x)
    ]) assert.throws(()=>verifyCustodian(
      custodianRun(),{jobs},copyArtifacts(platform),platform
    ),/RC012_HISTORY_CUSTODIAN_JOBS_UNVERIFIED/);
  });
  test(platform+': expired, mismatched and ambiguous copy archives rejected',()=>{
    const good=copyArtifacts(platform).artifacts[0];
    for(const archives of [
      [{...good,expired:true}],
      [{...good,digest:'sha256:'+'0'.repeat(64)}],
      [{...good,id:55}],
      [{...good,name:'wrong'}],
      [good,good],
      []
    ]) assert.throws(()=>verifyCustodian(
      custodianRun(),custodianJobs(),{artifacts:archives},platform
    ),/RC012_HISTORY_CUSTODIAN_ARCHIVE_UNVERIFIED/);
  });
}
test('unknown platform fails closed',()=>{
  assert.throws(()=>chooseOriginalArtifact({artifacts:[]},'darwin'),
    /RC012_HISTORY_OS_UNSUPPORTED/);
});

import {recover} from '../tools/rc012-historical-asset-recovery.mjs';

function simulateRecovery(platform,originalRecord,overrides={}){
  const calls=[];
  const data={
    original:originalRecord,
    copyRun:custodianRun(),
    copyJobs:custodianJobs(),
    copyArtifacts:copyArtifacts(platform),
    ...overrides
  };
  const api=endpoint=>{
    calls.push(endpoint);
    if(endpoint.includes('/runs/46696156234/artifacts?'))return data.original;
    if(endpoint.includes('/runs/47609371127/attempts/1/jobs?'))return data.copyJobs;
    if(endpoint.includes('/runs/47609371127/attempts/1'))return data.copyRun;
    if(endpoint.includes('/runs/47609371127/artifacts?'))return data.copyArtifacts;
    throw Error('UNEXPECTED_GH_ENDPOINT');
  };
  const selected=[];
  const opts={api,platform:platform==='linux'?'linux':'win32',token:'test-token'};
  return {run:()=>{const x=recover([platform],opts);selected.push(x);return x;},calls,selected};
}
for(const platform of ['linux','windows']){
  test(platform+': full original-gone workflow uses verified copy',()=>{
    for(const source of [{artifacts:[]},original(platform,true)]){
      const o=simulateRecovery(platform,source);
      o.run();
      assert.equal(o.selected.length,1);
      assert.equal(o.selected[0].run,47609371127);
      assert.equal(o.selected[0].name,TARGETS[platform].copyName);
      assert.equal(o.calls.length,4);
    }
  });
  test(platform+': original exact source does not fetch mirror',()=>{
    const o=simulateRecovery(platform,original(platform));
    o.run();
    assert.equal(o.selected.length,1);
    assert.equal(o.selected[0].run,46696156234);
    assert.equal(o.calls.length,1);
  });
  test(platform+': malicious original or copy metadata fails before download',()=>{
    const badOriginal=simulateRecovery(platform,{artifacts:[{
      ...original(platform).artifacts[0],digest:'sha256:'+ 'a'.repeat(64)
    }]});
    assert.throws(badOriginal.run,/RC012_HISTORY_ORIGINAL_RECORD_MISMATCH/);
    assert.equal(badOriginal.selected.length,0);
    const badCopy=simulateRecovery(platform,{artifacts:[]},{
      copyArtifacts:{artifacts:[{
        ...copyArtifacts(platform).artifacts[0],expired:true
      }]}
    });
    assert.throws(badCopy.run,/RC012_HISTORY_CUSTODIAN_ARCHIVE_UNVERIFIED/);
    assert.equal(badCopy.selected.length,0);
  });
  test(platform+': no token or host mismatch cannot reach GitHub',()=>{
    const a=simulateRecovery(platform,{artifacts:[]});
    assert.throws(()=>recover([platform],{
      api:()=>{throw Error('MUST_NOT_CALL');},
      platform:platform==='linux'?'linux':'win32',token:''
    }),/RC012_HISTORY_GITHUB_TOKEN_REQUIRED/);
    assert.equal(a.calls.length,0);
  });
}

import {readFileSync} from 'node:fs';
test('Linux and Windows hosted upgrade workflows invoke the same pinned copy gate before effects',()=>{
  const yaml=readFileSync(new URL('../.github/workflows/unified-installer-pilot.yml',import.meta.url),'utf8');
  const linux=yaml.split('      - name: Fetch exact attested historical Linux DEB (NoPromote)')[1]
    ?.split('      - name: Retain verified historical Linux DEB')[0];
  const windows=yaml.split('      - name: Fetch old exact-source built NSIS from previous qualified run')[1]
    ?.split('      - name: Retain verified historical Windows NSIS')[0];
  assert.ok(linux&&windows);
  assert.ok(linux.includes('node tools/rc012-historical-asset-recovery.mjs linux'));
  assert.ok(windows.includes('node tools/rc012-historical-asset-recovery.mjs windows'));
  assert.ok(linux.includes('gh run download "$selected_run"'));
  assert.ok(windows.includes('gh run download $selection.run'));
  for(const scope of [linux,windows]){
    assert.match(scope,/46696156234/);
    assert.match(scope,/17b586c0930b0051de14444696fd4de29e87ef7c/);
    assert.match(scope,/workflow_dispatch/);
    assert.match(scope,/attestation verify/);
    assert.match(scope,/--source-digest/);
    assert.match(scope,/--deny-self-hosted-runners/);
  }
  assert.ok(yaml.includes('test/rc012-historical-asset-recovery.test.mjs'));
});

test('restoration selector performs no caller-directed disk access',()=>{
  const helper=readFileSync(new URL('../tools/rc012-historical-asset-recovery.mjs',import.meta.url),'utf8');
  assert.doesNotMatch(helper,/\b(?:lstatSync|readFileSync|writeFileSync|realpathSync|readdirSync|spawnSync)\b/);
  const workflow=readFileSync(new URL('../.github/workflows/unified-installer-pilot.yml',import.meta.url),'utf8');
  const linux=workflow.split('      - name: Fetch exact attested historical Linux DEB')[1]
    ?.split('      - name: Retain verified historical Linux DEB')[0];
  const windows=workflow.split('      - name: Fetch old exact-source built NSIS')[1]
    ?.split('      - name: Retain verified historical Windows NSIS')[0];
  assert.ok(linux?.includes('sha256sum -c -'));
  assert.ok(linux?.includes('gh attestation verify'));
  assert.ok(windows?.includes('Get-FileHash'));
  assert.ok(windows?.includes('gh attestation verify'));
});

test('Phone J01 crypto-only QA is main/PR scoped; historical run branch remains an immutable fact'
,()=>{
 const yaml=readFileSync(new URL('../.github/workflows/rc012-phone-j01-credential-qa.yml',import.meta.url),'utf8');
 assert.match(yaml,/push:\s*\n\s+branches:\s*\n\s+- main/);
 assert.match(yaml,/pull_request:/);
 assert.doesNotMatch(yaml,/feat\/rc012-phone-j01-credential-bridge-20261205/);
 const originalHistoricalRun=custodianRun();
 assert.equal(originalHistoricalRun.head_branch,'feat/rc012-phone-j01-credential-bridge-20261205');
 assert.equal(verifyCustodian(originalHistoricalRun,custodianJobs(),copyArtifacts('linux'),'linux').source,'verified-copy');
});
