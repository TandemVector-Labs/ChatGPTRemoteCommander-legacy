import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {inspectGitTar,verifySourceRecord} from
  '../tools/rc012-one-run-verify-artifact.mjs';

const SHA='a'.repeat(40);
function git(dir,...args){
  const res=spawnSync('git',args,{cwd:dir,encoding:'utf8',timeout:12000});
  assert.equal(res.status,0,res.stderr||String(res.error));
  return res.stdout.trim();
}
function fixture(t){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-proof-test-'));
  t.after(()=>{fs.rmSync(root,{recursive:true,force:true});});
  git(root,'init','-q');
  git(root,'config','user.name','RC012 QA');
  git(root,'config','user.email','qa@example.invalid');
  fs.mkdirSync(path.join(root,'src'));
  fs.writeFileSync(path.join(root,'src','server.mjs'),'console.log("fixture");\n');
  git(root,'add','.');
  git(root,'commit','-qm','single source fixture');
  const base=git(root,'rev-parse','HEAD');
  fs.writeFileSync(path.join(root,'src','extra.mjs'),'export const example=true;\n');
  git(root,'add','.');
  git(root,'commit','-qm','candidate commit');
  const commit=git(root,'rev-parse','HEAD');
  const tree=git(root,'rev-parse','HEAD^{tree}');
  const tar=path.join(root,'test.tar');
  git(root,'archive','--format=tar','--output='+tar,'HEAD');
  const bytes=fs.readFileSync(tar);
  const bundlePath=path.join(root,'delta.bundle');
  git(root,'bundle','create',bundlePath,'HEAD','^'+base);
  const bundle=fs.readFileSync(bundlePath);
  const record={schema:'rc012-one-run-preview/v1',
    repository:'GOD13emad/ChatGPTRemoteCommander',
    state:'CANDIDATE_PREPARED',mode:'NO_PROMOTE',
    releaseAllowed:false,remoteWritesAllowed:false,failureCode:null,
    baseSha:base,prs:[{number:816,sha:commit,tree,action:'MERGE'}],
    gates:{windowsCI:'NOT_RUN',linuxCI:'NOT_RUN',codeQL:'NOT_RUN'},
    candidate:{commit,tree,name:'candidate-source.tar',
      archiveBytes:bytes.length,archiveSha256:createHash('sha256').update(bytes).digest('hex'),
      deltaBundle:{name:'candidate-delta.bundle',bytes:bundle.length,
        sha256:createHash('sha256').update(bundle).digest('hex')},
      acceptance:'SOURCE_PREVIEW_ONLY'}};
  return {root,bytes,bundle,record,commit,tree};
}

test('reconstructs trusted archive identity from PAX commit, not names alone',t=>{
  const {bytes,bundle,record,commit,tree}=fixture(t);
  const contents=inspectGitTar(bytes);
  assert.equal(contents.commit,commit);
  assert.ok(contents.fileCount>=2);
  const proof=verifySourceRecord(record,bytes,bundle);
  assert.equal(proof.sourceTree,tree);
  assert.equal(proof.sourceCommit,commit);
  assert.equal(proof.state,'SOURCE_VERIFIED_ONLY');
  assert.equal(proof.releaseAllowed,false);
  assert.equal(proof.windowsCI,'NOT_RUN');
});

test('rejects tampered bytes, misleading gate status, and mismatched commit',t=>{
  const {bytes,bundle,record}=fixture(t);
  const changed=Buffer.from(bytes);
  changed[changed.length-1200]^=1;
  assert.throws(()=>verifySourceRecord(record,changed,bundle),/SOURCE_ARCHIVE_SHA256_MISMATCH/);
  assert.throws(()=>verifySourceRecord({...record,releaseAllowed:true},bytes,bundle),
    /SOURCE_MANIFEST_SCOPE_INVALID/);
  assert.throws(()=>verifySourceRecord({...record,gates:{windowsCI:'SUCCESS'}},bytes,bundle),
    /SOURCE_MANIFEST_GATE_FORGERY/);
  assert.throws(()=>verifySourceRecord({...record,candidate:{...record.candidate,commit:SHA}},bytes,bundle),
    /SOURCE_TAR_COMMIT_IDENTITY_MISMATCH/);
});

test('refuses traversal TAR members and unsupported link types before extraction',t=>{
  const {bytes}=fixture(t);
  for(const mode of ['traversal','control','link']){
    const altered=Buffer.from(bytes);
    // Git archive begins with one 512-byte global PAX header + its data block.
    const header=altered.subarray(1024,1536);
    assert.equal(String.fromCharCode(altered[156]),'g');
    if(mode==='traversal'){
      header.fill(0,0,100);
      header.write('../escaped',0,'ascii');
    }else if(mode==='control'){
      header.fill(0,0,100);
      header.write('bad\\nfile',0,'utf8');
    }else{
      header[156]='2'.charCodeAt(0);
    }
    header.fill(32,148,156);
    let sum=0;
    for(const n of header)sum+=n;
    header.write(sum.toString(8).padStart(6,'0')+'\0 ',148,'ascii');
    assert.throws(()=>inspectGitTar(altered),
      mode==='link'?/TAR_UNSAFE_MEMBER_TYPE/:/TAR_UNSAFE_MEMBER_PATH/);
  }
});

test('rejects missing and modified Git delta bundles',t=>{
  const {bytes,bundle,record}=fixture(t);
  assert.throws(()=>verifySourceRecord(record,bytes),/SOURCE_DELTA_BUNDLE_MANIFEST_INVALID/);
  const changed=Buffer.from(bundle);
  changed[Math.floor(changed.length/2)]^=1;
  assert.throws(()=>verifySourceRecord(record,bytes,changed),
    /SOURCE_DELTA_BUNDLE_SHA256_MISMATCH/);
  const proof=verifySourceRecord(record,bytes,bundle);
  assert.equal(proof.deltaBundle.bytes,bundle.length);
  assert.equal(proof.prPins[0].number,816);
});

test('dedicated CLI verifies fixed artifact paths and creates an immutable NoPromote proof',t=>{
  const {root,bytes,bundle,record}=fixture(t);
  fs.writeFileSync(path.join(root,'candidate-source.tar'),bytes);
  fs.writeFileSync(path.join(root,'candidate-delta.bundle'),bundle);
  fs.writeFileSync(path.join(root,'integration-manifest.json'),JSON.stringify(record));
  const script=fileURLToPath(new URL('../tools/rc012-one-run-verify-artifact-cli.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script],{cwd:root,encoding:'utf8',timeout:15000});
  assert.equal(result.status,0,result.stderr);
  const proof=JSON.parse(fs.readFileSync(path.join(root,'candidate-proof.json'),'utf8'));
  assert.equal(proof.state,'SOURCE_VERIFIED_ONLY');
  assert.equal(proof.releaseAllowed,false);
  assert.equal(proof.sourceCommit,record.candidate.commit);
  assert.equal(proof.sha256,record.candidate.archiveSha256);
});
test('dedicated CLI denies missing and symlink-substituted artifacts before writing proof',t=>{
  const {root,bytes,bundle,record}=fixture(t);
  const script=fileURLToPath(new URL('../tools/rc012-one-run-verify-artifact-cli.mjs',import.meta.url));
  const run=()=>spawnSync(process.execPath,[script],{cwd:root,encoding:'utf8',timeout:15000});
  assert.equal(run().status,2);
  fs.writeFileSync(path.join(root,'candidate-delta.bundle'),bundle);
  fs.writeFileSync(path.join(root,'integration-manifest.json'),JSON.stringify(record));
  if(process.platform!=='win32'){
    fs.symlinkSync(path.join(root,'test.tar'),path.join(root,'candidate-source.tar'));
    const denied=run();
    assert.equal(denied.status,2);
    assert.match(denied.stderr,/RC012_SOURCE_VERIFY_BLOCKED/);
  }else{
    fs.writeFileSync(path.join(root,'candidate-source.tar'),Buffer.from('bad archive'));
    assert.equal(run().status,2);
  }
  assert.equal(fs.existsSync(path.join(root,'candidate-proof.json')),false);
});
