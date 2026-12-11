import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';
import {spawnSync} from 'node:child_process';
import {mergeExplicitOwnerGuiPolicy} from '../src/owner-gui-policy.mjs';
import {writeWindowsOwnerPolicyStage} from '../src/windows-owner-policy-stage.mjs';

const active = () => ({powerMode:{guiControl:{enabled:true,allowMouse:true,allowKeyboard:true}},runtimeState:'existing-runtime'});
// The hosted Windows runner may have an aliased TMP root and an elevated
// token whose default file owner is Administrators. Test the REAL strict
// owner policy with its existing native user-owned CREATE_NEW primitive.
const tmp = async () => {
  if(process.platform!=='win32')
    return fs.mkdtempSync(path.join(os.tmpdir(),'rc-owner-overlay-'));
  const root=path.join(os.homedir(),'rc-owner-overlay-'+randomUUID());
  assert.equal(fs.existsSync(root),false);
  await ensureWindowsMonitorDirectories([root],{create:true});
  return fs.realpathSync.native(root);
};
const ownerKey = root => {
  if(process.platform==='win32'){
    const key=path.join(root,'.owner-policy-effective-auth.json.tmp-'+randomUUID());
    writeWindowsOwnerPolicyStage(key,Buffer.from('a'.repeat(64)));
    return key;
  }
  const key=path.join(root,'auth.key');
  fs.writeFileSync(key,'a'.repeat(64),{mode:0o600});
  return key;
};
const sample = (file) => ({ownerGuiDelegation:{enabled:true,port:48837,authFile:file}});

test('no owner policy stays absent despite Full Power and GUI enabled',async()=>{
  const x=await mergeExplicitOwnerGuiPolicy(active(),{powerMode:{enabled:true}});
  assert.equal(x.merged,false);
  assert.equal(x.config.ownerGuiDelegation,undefined);
});

test('explicit observe-only local policy preserves all unrelated active configuration',async()=>{
  const root=await tmp();
  try {
    const secret=ownerKey(root);
    const baseline=active(),local=sample(secret);
    const x=await mergeExplicitOwnerGuiPolicy(baseline,local);
    assert.equal(x.merged,true);
    assert.deepEqual(x.config.ownerGuiDelegation,{enabled:true,port:48837,authFile:secret});
    assert.equal(x.config.runtimeState,'existing-runtime');
    assert.equal(x.config.powerMode.guiControl.allowMouse,true);
    assert.equal(baseline.ownerGuiDelegation,undefined);
    assert.equal(local.ownerGuiDelegation.enabled,true);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('invalid or unauthorized policy fails closed before any overlay',async()=>{
  const root=await tmp();
  try {
    const key=ownerKey(root);
    const candidates=[
      {ownerGuiDelegation:{enabled:true,port:80,authFile:key}},
      {ownerGuiDelegation:{enabled:true,port:48837,authFile:'relative.txt'}},
      {ownerGuiDelegation:{enabled:true,port:48837,authFile:path.join(root,'absent.key')}},
      {ownerGuiDelegation:{enabled:true,port:48837,authFile:key,mode:'takeover'}},
      {ownerGuiDelegation:{enabled:false,authFile:key}}
    ];
    for(const c of candidates)await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),c),/OWNER_GUI_POLICY_/);
    const disabled=await mergeExplicitOwnerGuiPolicy(active(),{ownerGuiDelegation:{enabled:false}});
    assert.deepEqual(disabled.config.ownerGuiDelegation,{enabled:false});
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy({powerMode:{guiControl:{enabled:false}}},sample(key)),/CORE_GUI_DISABLED/);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native primary policy merger transmits only opted-in observation fields',async()=>{
  const root=await tmp();
  try {
    const key=ownerKey(root);
    const af=path.join(root,'active.json'),lf=path.join(root,'local.json'),out=path.join(root,'owner-policy-effective-qa.json');
    fs.writeFileSync(af,JSON.stringify(active()),{mode:0o600});
    fs.writeFileSync(lf,JSON.stringify(sample(key)),{mode:0o600});
    const run=spawnSync(process.execPath,['tools/merge-primary-policy.mjs','--active',af,'--local',lf,'--output',out],{encoding:'utf8'});
    assert.equal(run.status,0,run.stderr);
    const receipt=JSON.parse(run.stdout);
    assert.equal(receipt.merged,true);
    assert.equal(receipt.status,'EXPLICIT_OWNER_GUI_POLICY');
    const merged=JSON.parse(fs.readFileSync(out));
    assert.deepEqual(merged.ownerGuiDelegation,{enabled:true,port:48837,authFile:key});
    assert.equal(merged.runtimeState,'existing-runtime');
    assert.ok(!JSON.stringify(receipt).includes('a'.repeat(64)));
    const bad=sample(key);bad.ownerGuiDelegation.mode='takeover';
    fs.writeFileSync(lf,JSON.stringify(bad),{mode:0o600});
    const reject=spawnSync(process.execPath,['tools/merge-primary-policy.mjs','--active',af,'--local',lf,'--output',out],{encoding:'utf8'});
    assert.notEqual(reject.status,0);
    assert.equal(JSON.parse(fs.readFileSync(out)).ownerGuiDelegation.authFile,key,'rejected mutation must preserve prior output');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Linux owner GUI credential admission rejects public file, shared parent and aliases',async t=>{
  if(process.platform!=='linux')return t.skip('Linux Unix-mode owner contract');
  const root=await tmp();
  try{
    const key=path.join(root,'auth.key');
    fs.writeFileSync(key,'a'.repeat(64),{mode:0o600});
    const policy=sample(key);
    assert.equal((await mergeExplicitOwnerGuiPolicy(active(),policy)).merged,true);
    fs.chmodSync(key,0o644);
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),policy),/AUTH_ACCESS_UNTRUSTED/);
    fs.chmodSync(key,0o600);
    fs.chmodSync(root,0o755);
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),policy),/AUTH_ACCESS_UNTRUSTED/);
    fs.chmodSync(root,0o700);
    const alias=path.join(root,'alias.key');
    fs.symlinkSync(key,alias);
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),sample(alias)),/AUTH_PATH_UNTRUSTED|AUTH_NOT_REGULAR/);
    fs.unlinkSync(alias);
    const hardlink=path.join(root,'hard.key');
    fs.linkSync(key,hardlink);
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),policy),/AUTH_NOT_REGULAR/);
    fs.unlinkSync(hardlink);
    assert.equal((await mergeExplicitOwnerGuiPolicy(active(),policy)).merged,true);
  }finally{fs.chmodSync(root,0o700);fs.rmSync(root,{recursive:true,force:true});}
});

test('Windows native owner GUI credential admission rejects public ACL',async t=>{
  if(process.platform!=='win32')return t.skip('Windows native SID/DACL only');
  const root=await tmp();
  try {
    const key=ownerKey(root);
    assert.equal((await mergeExplicitOwnerGuiPolicy(active(),sample(key))).merged,true);
    const result=spawnSync('icacls.exe',[key,'/grant','*S-1-1-0:(R)'],{
      encoding:'utf8',windowsHide:true,timeout:10000
    });
    assert.equal(result.status,0,'synthetic ACL mutation must complete');
    await assert.rejects(()=>mergeExplicitOwnerGuiPolicy(active(),sample(key)),
      /OWNER_GUI_POLICY_AUTH_ACCESS_UNTRUSTED/);
  } finally {fs.rmSync(root,{recursive:true,force:true});}
});
