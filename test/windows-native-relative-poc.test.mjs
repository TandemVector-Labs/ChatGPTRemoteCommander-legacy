// Experimental Windows handle-rooted publisher security fixture.
// Intentionally NOT a production acceptance or Commander backend integration.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const helper=fileURLToPath(new URL('../tools/commander-transfer-mesh/windows-relative-publisher-poc.ps1',import.meta.url));
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const run=(root,id,hash,manifest)=>spawnSync('powershell.exe',[
  '-NoProfile','-NonInteractive','-File',helper,
  '-Root',root,'-Peer','Linux','-Id',id,'-ExpectedSha',hash,
  '-ManifestBase64',Buffer.from(manifest).toString('base64')
],{encoding:'utf8',timeout:25000,windowsHide:true});

test('Windows native POC creates verified payload and exclusive manifest relative to pinned directories',
  {skip:process.platform!=='win32'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win-native-relative-poc-'));
  try {
    const root=path.join(base,'store'),id='poc-race-001';
    const stage=path.join(root,'staging','Linux'),dest=path.join(root,'pairs','Linux','transfers',id);
    fs.mkdirSync(stage,{recursive:true}); fs.mkdirSync(dest,{recursive:true});
    const payload=Buffer.from('QA_ONLY_NATIVE_RELATIVE_PUBLISH_NONSECRET');
    const manifest=JSON.stringify({schema:1,id,sha256:sha(payload)})+'\n';
    fs.writeFileSync(path.join(stage,id+'.part'),payload);
    const p=run(root,id,sha(payload),manifest);
    assert.equal(p.error,undefined,String(p.error||''));
    assert.equal(p.status,0,p.stderr);
    const receipt=JSON.parse(p.stdout.trim());
    assert.equal(receipt.status,'QA_PUBLISHED_NOT_PRODUCTION');
    assert.equal(receipt.sha256,sha(payload));
    assert.deepEqual(fs.readFileSync(path.join(dest,'payload.bin')),payload);
    assert.equal(fs.readFileSync(path.join(dest,'manifest.json'),'utf8'),manifest);
    assert.equal(fs.existsSync(path.join(stage,id+'.part')),true,
      'POC deliberately leaves staging cleanup for future native transaction work');
    const again=run(root,id,sha(payload),manifest);
    assert.notEqual(again.status,0,'a second publish must not overwrite existing verified payload');
    assert.deepEqual(fs.readFileSync(path.join(dest,'payload.bin')),payload);
    assert.equal(fs.readFileSync(path.join(dest,'manifest.json'),'utf8'),manifest);
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});}
});

test('Windows native POC rejects a reparse ancestor without writing outside approved root',
  {skip:process.platform!=='win32'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win-native-reparse-poc-'));
  try {
    const root=path.join(base,'store'),id='poc-reparse-002';
    const stage=path.join(root,'staging','Linux'),foreign=path.join(base,'foreign');
    fs.mkdirSync(stage,{recursive:true});
    fs.mkdirSync(path.join(foreign,'Linux','transfers',id),{recursive:true});
    const payload=Buffer.from('QA_ONLY_JUNCTION_REJECT_NONSECRET');
    fs.writeFileSync(path.join(stage,id+'.part'),payload);
    fs.symlinkSync(foreign,path.join(root,'pairs'),'junction');
    const result=run(root,id,sha(payload),JSON.stringify({id})+'\n');
    assert.notEqual(result.status,0,'junction must be rejected');
    assert.match(result.stderr,/WIN_DIRECTORY_OR_REPARSE_UNSAFE|WIN_NT_OPEN_FAILED/);
    assert.equal(fs.existsSync(path.join(foreign,'Linux','transfers',id,'payload.bin')),false);
    assert.equal(fs.existsSync(path.join(foreign,'Linux','transfers',id,'manifest.json')),false);
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});}
});

test('Windows native POC detects changed staging content before publication',
  {skip:process.platform!=='win32'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win-native-hash-poc-'));
  try {
    const root=path.join(base,'store'),id='poc-hash-003';
    const stage=path.join(root,'staging','Linux'),dest=path.join(root,'pairs','Linux','transfers',id);
    fs.mkdirSync(stage,{recursive:true});fs.mkdirSync(dest,{recursive:true});
    fs.writeFileSync(path.join(stage,id+'.part'),'QA_CHANGED_STAGE_PAYLOAD');
    const invalid=sha(Buffer.from('QA_ORIGINAL_STAGE_PAYLOAD'));
    const res=run(root,id,invalid,JSON.stringify({id})+'\n');
    assert.notEqual(res.status,0,'wrong SHA must fail before publication');
    assert.match(res.stderr,/WIN_SOURCE_HASH_MISMATCH/);
    assert.equal(fs.existsSync(path.join(dest,'payload.bin')),false);
    assert.equal(fs.existsSync(path.join(dest,'manifest.json')),false);
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});}
});
