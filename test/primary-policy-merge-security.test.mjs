import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';

const helper=path.resolve(import.meta.dirname,'../tools/merge-primary-policy.mjs');

async function privateFixture(t,prefix){
  const root=process.platform==='win32'
    ?path.join(os.homedir(),prefix+randomUUID())
    :fs.mkdtempSync(path.join(os.tmpdir(),prefix));
  if(process.platform==='win32'){
    assert.equal(fs.existsSync(root),false);
    await ensureWindowsMonitorDirectories([root],{create:true});
  }
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  return root;
}

test('primary owner policy inputs use pinned regular files; aliases and hardlinks fail before overlay write',async t=>{
  const root=await privateFixture(t,'rc-primary-policy-input-');
  const active=path.join(root,'active.json');
  const local=path.join(root,'local.json');
  const output=path.join(root,'owner-policy-effective-qa.json');
  const content=JSON.stringify({marker:'preserved-active'});
  fs.writeFileSync(active,content,{mode:0o600});
  fs.writeFileSync(local,JSON.stringify({marker:'canonical'}),{mode:0o600});
  const run=(a,b)=>spawnSync(process.execPath,[helper,
    '--active',a,'--local',b,'--output',output],{
    encoding:'utf8',timeout:10000,windowsHide:true
  });
  const clean=run(active,local);
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  assert.equal(JSON.parse(fs.readFileSync(output,'utf8')).marker,'preserved-active');
  fs.unlinkSync(output);

  const hardlink=path.join(root,'canonical-hardlink.json');
  fs.linkSync(local,hardlink);
  const linked=run(active,hardlink);
  assert.notEqual(linked.status,0,'hardlink input must never authorize a policy overlay');
  assert.match(linked.stderr,/PRIMARY_POLICY_LOCAL_UNTRUSTED/);
  assert.equal(fs.existsSync(output),false,'denial must occur before output creation');
  assert.equal(fs.readFileSync(active,'utf8'),content);
  fs.unlinkSync(hardlink);

  const alias=path.join(root,'active-alias.json');
  try{fs.symlinkSync(active,alias,'file');}
  catch(error){
    if(['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))
      return t.diagnostic('OS does not permit synthetic file symlink; hardlink case covered');
    throw error;
  }
  const symlinked=run(alias,local);
  assert.notEqual(symlinked.status,0,'symlink input must never authorize a policy overlay');
  assert.match(symlinked.stderr,/PRIMARY_POLICY_ACTIVE_UNTRUSTED/);
  assert.equal(fs.existsSync(output),false);
  assert.equal(fs.readFileSync(active,'utf8'),content);
});

test('primary policy rejects symlinked parent and shared-writable owner input directories',async t=>{
  const root=await privateFixture(t,'rc-primary-policy-ancestors-');
  const owner=path.join(root,'private'),alias=path.join(root,'alias');
  const active=path.join(owner,'active.json'),local=path.join(owner,'local.json');
  const output=path.join(root,'owner-policy-effective-qa.json');
  fs.mkdirSync(owner,{mode:0o700});
  fs.writeFileSync(active,'{"marker":"active"}',{mode:0o600});
  fs.writeFileSync(local,'{"marker":"local"}',{mode:0o600});
  const run=(chosen)=>spawnSync(process.execPath,[helper,
    '--active',active,'--local',chosen,'--output',output],{
    encoding:'utf8',timeout:10000,windowsHide:true
  });
  const clean=run(local);
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  fs.rmSync(output);
  if(process.platform!=='win32'){
    fs.chmodSync(owner,0o777);
    try{
      const shared=run(local);
      assert.notEqual(shared.status,0,'shared-writable parent must not admit policy');
      assert.match(shared.stderr,/PRIMARY_POLICY_ACTIVE_UNTRUSTED/);
      assert.equal(fs.existsSync(output),false);
    }finally{fs.chmodSync(owner,0o700);}
  }
  try{fs.symlinkSync(owner,alias,process.platform==='win32'?'junction':'dir');}
  catch(error){
    if(['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))
      return t.diagnostic('OS does not permit a disposable directory alias');
    throw error;
  }
  const rejected=run(path.join(alias,'local.json'));
  assert.notEqual(rejected.status,0,'aliased parent must fail before policy output');
  assert.match(rejected.stderr,/PRIMARY_POLICY_LOCAL_UNTRUSTED/);
  assert.equal(fs.existsSync(output),false);

  // A raw symlink/.. path is not equivalent to its lexical path.resolve():
  // after following the symlink, the OS may read a different private file.
  const foreign=path.join(root,'other'),child=path.join(foreign,'child');
  fs.mkdirSync(child,{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(foreign,'local.json'),'{"marker":"foreign"}',{mode:0o600});
  const pivot=path.join(owner,'pivot');
  fs.symlinkSync(child,pivot,process.platform==='win32'?'junction':'dir');
  const rawTraversal=pivot+path.sep+'..'+path.sep+'local.json';
  assert.equal(path.resolve(rawTraversal),local,
    'test requires the lexically approved path to differ from actual alias resolution');
  const traversal=run(rawTraversal);
  assert.notEqual(traversal.status,0,'raw symlink/.. traversal must fail before output');
  assert.match(traversal.stderr,/PRIMARY_POLICY_LOCAL_UNTRUSTED/);
  assert.equal(fs.existsSync(output),false);
  assert.equal(fs.readFileSync(active,'utf8'),'{"marker":"active"}');
});


test('retained owner-private stage blocks repeated failed retries until explicit recovery',async t=>{
  const root=await privateFixture(t,'rc-primary-policy-retained-');
  const active=path.join(root,'active.json'),local=path.join(root,'local.json');
  const output=path.join(root,'owner-policy-effective-qa.json');
  fs.writeFileSync(active,'{"marker":"active"}',{mode:0o600});
  fs.writeFileSync(local,'{"marker":"local"}',{mode:0o600});
  const retained=path.join(root,'.'+path.basename(output)+'.tmp-'+randomUUID());
  const sentinel='retained-for-owner-recovery';
  fs.writeFileSync(retained,sentinel,{mode:0o600,flag:'wx'});
  const baseline=fs.readdirSync(root).sort();
  const run=()=>spawnSync(process.execPath,[helper,
    '--active',active,'--local',local,'--output',output],{
    encoding:'utf8',timeout:45000,windowsHide:true
  });
  for(let i=0;i<5;i++){
    const denied=run();
    assert.notEqual(denied.status,0,'retry must not allocate another private stage');
    assert.match(denied.stderr,/PRIMARY_POLICY_OUTPUT_UNTRUSTED/);
    assert.deepEqual(fs.readdirSync(root).sort(),baseline,
      'repeated denial must not allocate or destroy any path');
    assert.equal(fs.readFileSync(retained,'utf8'),sentinel);
    assert.equal(fs.existsSync(output),false);
  }
  // An owner explicitly resolves this synthetic fixture. Production does not
  // automatically delete a potentially replaced stage by pathname.
  fs.unlinkSync(retained);
  const completed=run();
  assert.equal(completed.status,0,completed.stderr||completed.stdout);
  assert.equal(JSON.parse(fs.readFileSync(output,'utf8')).marker,'active');
});

// The output is just as privileged as the owner-policy inputs. Fail before
// mkdir or rename whenever its path, ownership or inode is untrusted.
test('owner-policy output rejects aliases, hardlinks, shared directories and arbitrary writes',async t=>{
  const root=await privateFixture(t,'rc-primary-policy-output-');
  const active=path.join(root,'active.json'),local=path.join(root,'local.json');
  fs.writeFileSync(active,'{"marker":"active"}',{mode:0o600});
  fs.writeFileSync(local,'{"marker":"local"}',{mode:0o600});
  const valid=path.join(root,'owner-policy-effective-qa.json');
  const run=out=>spawnSync(process.execPath,[helper,
    '--active',active,'--local',local,'--output',out],{
    encoding:'utf8',timeout:45000,windowsHide:true
  });
  const clean=run(valid);
  assert.equal(clean.status,0,clean.stderr||clean.stdout);
  assert.equal(JSON.parse(fs.readFileSync(valid,'utf8')).marker,'active');
  const previous=fs.readFileSync(valid,'utf8');
  assert.equal(run(valid).status,0,'existing private owner output supports safe replacement');
  assert.equal(fs.readFileSync(valid,'utf8'),previous);
  fs.rmSync(valid);

  const unsafe=path.join(root,'unrelated.json');
  const badName=run(unsafe);
  assert.notEqual(badName.status,0);
  assert.match(badName.stderr,/PRIMARY_POLICY_OUTPUT_UNTRUSTED/);
  assert.equal(fs.existsSync(unsafe),false);

  const noParent=path.join(root,'missing','owner-policy-effective-qa.json');
  const absent=run(noParent);
  assert.notEqual(absent.status,0);
  assert.equal(fs.existsSync(path.dirname(noParent)),false,
    'an untrusted missing output parent must not be created');

  const victim=path.join(root,'victim.json');
  fs.writeFileSync(victim,'{"marker":"never overwrite"}',{mode:0o600});
  const hard=path.join(root,'owner-policy-effective-qa.json');
  fs.linkSync(victim,hard);
  const hardAttempt=run(hard);
  assert.notEqual(hardAttempt.status,0);
  assert.equal(fs.readFileSync(victim,'utf8'),'{"marker":"never overwrite"}');
  fs.unlinkSync(hard);

  const aliased=path.join(root,'owner-policy-effective-qa.json');
  try{
    fs.symlinkSync(victim,aliased,'file');
    const deny=run(aliased);
    assert.notEqual(deny.status,0);
    assert.equal(fs.readFileSync(victim,'utf8'),'{"marker":"never overwrite"}');
    fs.unlinkSync(aliased);
  }catch(error){if(!['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))throw error;}

  const privateDir=path.join(root,'private');
  fs.mkdirSync(privateDir,{mode:0o700});
  const outputInPrivate=path.join(privateDir,'owner-policy-effective-qa.json');
  if(process.platform!=='win32'){
    fs.chmodSync(privateDir,0o777);
    try{
      const group=run(outputInPrivate);
      assert.notEqual(group.status,0);
      assert.equal(fs.existsSync(outputInPrivate),false);
    }finally{fs.chmodSync(privateDir,0o700);}
  }
  const alias=path.join(root,'alias');
  try{
    fs.symlinkSync(privateDir,alias,process.platform==='win32'?'junction':'dir');
    const deny=run(path.join(alias,'owner-policy-effective-qa.json'));
    assert.notEqual(deny.status,0);
    assert.equal(fs.existsSync(outputInPrivate),false);
  }catch(error){if(!['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error?.code))throw error;}

  const rawTraversal=path.join(root,'private')+path.sep+'..'+path.sep+
    'owner-policy-effective-qa.json';
  assert.equal(path.resolve(rawTraversal),valid);
  const traversal=run(rawTraversal);
  assert.notEqual(traversal.status,0);
  assert.equal(fs.existsSync(valid),false);
  assert.equal(fs.readFileSync(victim,'utf8'),'{"marker":"never overwrite"}');
});

test('native Windows owner-policy stage refuses collision without leaking paths',async t=>{
  if(process.platform!=='win32')return t.skip('Windows native ACL only');
  const root=await privateFixture(t,'rc-primary-policy-native-stage-');
  const file=path.join(root,'.owner-policy-effective-qa.json.tmp-'+randomUUID());
  const {writeWindowsOwnerPolicyStage}=await import('../src/windows-owner-policy-stage.mjs');
  const originalEntries=fs.readdirSync(root).sort();
  assert.throws(()=>writeWindowsOwnerPolicyStage(file,Buffer.alloc(8388609)),
    /PRIMARY_POLICY_OUTPUT_UNTRUSTED/);
  assert.deepEqual(fs.readdirSync(root).sort(),originalEntries,
    'oversized input must not allocate any new file in the owner-private root');
  const bytes=Buffer.from('{"owner":"user","payload":"bounded"}');
  writeWindowsOwnerPolicyStage(file,bytes);
  await ensureWindowsMonitorDirectories([root],{create:false,ownerFiles:[file]});
  // Keep the same opened inode for the before/after comparison. A second
  // pathname read after a separate stat could observe an intervening swap.
  const stageFd=fs.openSync(file,fs.constants.O_RDONLY
    |(fs.constants.O_NOFOLLOW??0));
  try{
    const before=fs.fstatSync(stageFd,{bigint:true});
    assert.equal(before.nlink,1n);
    const readPinned=()=>{
      const snapshot=Buffer.alloc(bytes.length);
      const n=fs.readSync(stageFd,snapshot,0,snapshot.length,0);
      assert.equal(n,snapshot.length,'read exact original stage bytes');
      return snapshot;
    };
    assert.deepEqual(readPinned(),bytes);
    // A native CREATE_NEW collision must not overwrite data or leak the local
    // stage path/ACL through the node wrapper's inherited stderr.
    const helper=path.resolve(import.meta.dirname,'../src/windows-owner-policy-stage.mjs');
    const url=(await import('node:url')).pathToFileURL(helper).href;
    const code='import {writeWindowsOwnerPolicyStage} from '+JSON.stringify(url)
      +';try{writeWindowsOwnerPolicyStage('+JSON.stringify(file)
      +',Buffer.from("{\\"overwrite\\":true}"));process.exitCode=2}'
      +'catch(error){if(error?.code!=="PRIMARY_POLICY_OUTPUT_UNTRUSTED")process.exitCode=3}';
    const deny=spawnSync(process.execPath,['--input-type=module','-e',code],{
      encoding:'utf8',timeout:45000,windowsHide:true
    });
    assert.equal(deny.status,0,'existing stage must fail via generic refusal');
    assert.equal(deny.stderr,'','native error details must never reach caller stderr');
    const after=fs.fstatSync(stageFd,{bigint:true});
    assert.equal(after.dev,before.dev,'native stage stays on same device');
    assert.equal(after.ino,before.ino,'native stage retains pinned inode');
    assert.equal(after.nlink,1n,'native stage remains singly linked');
    assert.deepEqual(readPinned(),bytes,'CREATE_NEW never overwrites pinned stage');
  }finally{fs.closeSync(stageFd)}
});
