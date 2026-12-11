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
// This experimental Windows fixture executes only known, immutable OS paths.
// Never derive an executable from environment, PATH, a fixture or an RPC input.
// This QA fixture intentionally supports Windows installed on C: only, and
// fails closed on other layouts rather than launching an unpinned executable.
const NATIVE_QA_PS7=String.raw`C:\Program Files\PowerShell\7\pwsh.exe`;
const NATIVE_QA_PS5=String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
const selectNativeQaShell=()=>{
  if(process.platform!=='win32')throw new Error('WIN_NATIVE_QA_WINDOWS_ONLY');
  if(fs.existsSync(NATIVE_QA_PS7))return NATIVE_QA_PS7;
  if(fs.existsSync(NATIVE_QA_PS5))return NATIVE_QA_PS5;
  throw new Error('WIN_NATIVE_QA_TRUSTED_POWERSHELL_NOT_FOUND');
};

const run=(root,id,hash,manifest,{recover=false}={})=>spawnSync(selectNativeQaShell(),[
  '-NoProfile','-NonInteractive','-File',helper,
  '-Root',root,'-Peer','Linux','-Id',id,'-ExpectedSha',hash,
  '-ManifestBase64',Buffer.from(manifest).toString('base64'),...(recover?['-Recover']:[])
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
    // Each walk must retain its volume handle and every traversed component
    // until the publication and stage disposition complete, even on Windows.
    const depth=p=>1+path.relative(path.parse(p).root,p).split(path.sep).filter(Boolean).length;
    assert.equal(receipt.pinnedDirectoryHandles,depth(stage)+depth(dest),
      'all directory-chain handles must remain retained at publication');
    assert.deepEqual(fs.readFileSync(path.join(dest,'payload.bin')),payload);
    assert.equal(fs.readFileSync(path.join(dest,'manifest.json'),'utf8'),manifest);
    assert.equal(fs.existsSync(path.join(stage,id+'.part')),false,
      'pinned-handle disposition retires exact staged file after manifest publication');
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

test('Windows native POC recovery reuses exact previously published bytes without replacing payload',
  {skip:process.platform!=='win32'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win-native-recovery-poc-'));
  try {
    const root=path.join(base,'store'),id='poc-recovery-004';
    const stage=path.join(root,'staging','Linux'),dest=path.join(root,'pairs','Linux','transfers',id);
    fs.mkdirSync(stage,{recursive:true}); fs.mkdirSync(dest,{recursive:true});
    const bytes=Buffer.from('QA_ONLY_RECOVER_EXACT_PUBLISH_NONSECRET');
    const originalHash=sha(bytes),manifest=JSON.stringify({schema:1,id,sha256:originalHash})+'\n';
    fs.writeFileSync(path.join(stage,id+'.part'),bytes);
    fs.writeFileSync(path.join(dest,'payload.bin'),bytes); // prior crash after payload, before manifest
    const result=run(root,id,originalHash,manifest,{recover:true});
    assert.equal(result.status,0,result.stderr);
    assert.equal(JSON.parse(result.stdout.trim()).status,'QA_RECOVERED_NOT_PRODUCTION');
    assert.deepEqual(fs.readFileSync(path.join(dest,'payload.bin')),bytes);
    assert.equal(fs.readFileSync(path.join(dest,'manifest.json'),'utf8'),manifest);
    assert.equal(fs.existsSync(path.join(stage,id+'.part')),false,
      'source stage is removed by the exact pinned file handle only after manifest');
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});}
});

test('Windows native POC recovery refuses forged previously published bytes and preserves stage',
  {skip:process.platform!=='win32'},()=>{
  const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-win-native-forged-poc-'));
  try {
    const root=path.join(base,'store'),id='poc-recovery-bad-005';
    const stage=path.join(root,'staging','Linux'),dest=path.join(root,'pairs','Linux','transfers',id);
    fs.mkdirSync(stage,{recursive:true}); fs.mkdirSync(dest,{recursive:true});
    const legit=Buffer.from('QA_NONSECRET_RECOVERY_EXPECTED'),forged=Buffer.alloc(legit.length,0x58);
    fs.writeFileSync(path.join(stage,id+'.part'),legit);
    fs.writeFileSync(path.join(dest,'payload.bin'),forged);
    const result=run(root,id,sha(legit),JSON.stringify({id})+'\n',{recover:true});
    assert.notEqual(result.status,0,'forged payload must not be accepted');
    assert.match(result.stderr,/WIN_RECOVERY_PAYLOAD_HASH_MISMATCH/);
    assert.equal(fs.existsSync(path.join(dest,'manifest.json')),false);
    assert.deepEqual(fs.readFileSync(path.join(dest,'payload.bin')),forged);
    assert.deepEqual(fs.readFileSync(path.join(stage,id+'.part')),legit);
  }finally{fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});}
});


// A pinned file identity is insufficient if an ordinary concurrent writer
// can change its contents between verification and manifest publication.
for (const recover of [false,true]) {
  test('Windows native POC rejects an already-open data writer ('+(recover?'recovery payload':'staging input')+')',
    {skip:process.platform!=='win32'},()=>{
    const base=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-native-writer-conflict-'));
    let writer;
    try {
      const root=path.join(base,'store'),id='poc-sharing-006';
      const stage=path.join(root,'staging','Linux'),dest=path.join(root,'pairs','Linux','transfers',id);
      fs.mkdirSync(stage,{recursive:true});fs.mkdirSync(dest,{recursive:true});
      const bytes=Buffer.from('QA_ONLY_PINNED_CONTENT_WRITER_CONFLICT');
      const part=path.join(stage,id+'.part'),payload=path.join(dest,'payload.bin');
      fs.writeFileSync(part,bytes);
      if(recover)fs.writeFileSync(payload,bytes);
      // Deliberately keep a writable handle open but never change any bytes.
      writer=fs.openSync(recover?payload:part,'r+');
      const result=run(root,id,sha(bytes),JSON.stringify({id,sha256:sha(bytes)})+'\n',{recover});
      assert.equal(result.error,undefined,String(result.error||''));
      assert.notEqual(result.status,0,'publication must refuse an active writer before attesting content');
      assert.match(result.stderr,/WIN_NT_OPEN_FAILED_C0000043/);
      assert.equal(fs.existsSync(path.join(dest,'manifest.json')),false);
      assert.deepEqual(fs.readFileSync(part),bytes);
      if(recover)assert.deepEqual(fs.readFileSync(payload),bytes);
      else assert.equal(fs.existsSync(payload),false);
    }finally{
      if(writer!==undefined)fs.closeSync(writer);
      fs.rmSync(base,{recursive:true,force:true,maxRetries:6,retryDelay:100});
    }
  });
}

test('Windows QA chooses installed PowerShell 7 without altering execution policy',
  {skip:process.platform!=='win32'},()=>{
  const selected=selectNativeQaShell();
  if(fs.existsSync(NATIVE_QA_PS7))assert.equal(selected,NATIVE_QA_PS7);
  else assert.equal(selected,NATIVE_QA_PS5);
  const probe=spawnSync(selected,['-NoProfile','-NonInteractive','-Command',
    '$PSVersionTable.PSVersion.Major'],{encoding:'utf8',timeout:8000,windowsHide:true});
  assert.equal(probe.error,undefined,String(probe.error||''));
  assert.equal(probe.status,0,probe.stderr);
  assert.ok(Number.parseInt(probe.stdout,10)>=5);
});
