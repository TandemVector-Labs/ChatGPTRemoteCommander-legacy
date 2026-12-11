import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import {
  writeBrowserLeaseMarker, readBrowserLeaseMarker, removeBrowserLeaseMarker,
  reapOrphanedIsolatedBrowserProfiles
} from '../src/browser-lease-store.mjs';

const iso=name=>path.join(name,'isolated-mustest1a-0123456789ab');

test('browser lease marker is exact, private and removable', async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-lease-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const profile=iso(root);
  const marker=writeBrowserLeaseMarker({profileDir:profile,instance:'default',isolated:true,createdAt:1000,expiresAt:9000,ownerPid:123});
  assert.equal(marker.profileDir,path.resolve(profile));
  const stored=readBrowserLeaseMarker(profile);
  assert.equal(stored.ownerPid,123);
  assert.equal(stored.expiresAt,9000);
  const mode=fs.statSync(path.join(profile,'.remote-commander-lease.json')).mode & 0o777;
  if(process.platform!=='win32')assert.equal(mode,0o600);
  assert.equal(removeBrowserLeaseMarker(profile),true);
  assert.equal(readBrowserLeaseMarker(profile),null);
});

test('startup reaper preserves a live unexpired isolated profile', async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-reap-live-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const profile=iso(root);
  await writeFile(path.join(profile,'keep.txt'),'keep',{flag:'w'}).catch(async()=>{
    fs.mkdirSync(profile,{recursive:true});await writeFile(path.join(profile,'keep.txt'),'keep');
  });
  writeBrowserLeaseMarker({profileDir:profile,isolated:true,createdAt:1000,expiresAt:9000,ownerPid:321});
  const result=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>true});
  assert.equal(result.scanned,1);
  assert.equal(result.skippedActive,1);
  assert.equal(result.reaped,0);
  assert.equal(fs.existsSync(profile),true);
});

test('startup reaper removes owner-dead and expired isolated profiles only', async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-reap-dead-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const dead=path.join(root,'isolated-mustest2b-111111111111');
  const expired=path.join(root,'isolated-mustest3c-222222222222');
  const invalid=path.join(root,'isolated-mustest4d-333333333333');
  const persistent=path.join(root,'default');
  for(const p of [dead,expired,invalid,persistent])fs.mkdirSync(p,{recursive:true});
  writeBrowserLeaseMarker({profileDir:dead,isolated:true,createdAt:1000,expiresAt:9000,ownerPid:111});
  writeBrowserLeaseMarker({profileDir:expired,isolated:true,createdAt:1000,expiresAt:2000,ownerPid:222});
  fs.writeFileSync(path.join(invalid,'user-data'),'preserve');
  fs.writeFileSync(path.join(persistent,'user-data'),'preserve');
  const result=reapOrphanedIsolatedBrowserProfiles({
    instanceRoot:root,now:5000,
    processAlive:pid=>pid===222
  });
  assert.equal(result.scanned,3);
  assert.equal(result.reaped,2);
  assert.equal(result.invalid,1);
  assert.equal(fs.existsSync(dead),false);
  assert.equal(fs.existsSync(expired),false);
  assert.equal(fs.existsSync(invalid),true,'unowned/invalid isolated directory must fail closed');
  assert.equal(fs.existsSync(persistent),true,'persistent profile must never be startup-reaped');
});

test('persistent profile cannot receive an isolated lease marker', async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'rc-browser-persistent-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const persistent=path.join(root,'default');
  fs.mkdirSync(persistent,{recursive:true});
  assert.equal(writeBrowserLeaseMarker({profileDir:persistent,isolated:false,expiresAt:9000}),null);
  assert.equal(fs.existsSync(path.join(persistent,'.remote-commander-lease.json')),false);
});

test('existing isolated lease reaper recovers only its bound private Chromium temp',{skip:process.platform!=='linux'},async t=>{
 const {prepareOwnedChromiumTemp}=await import('../src/browser-linux-temp.mjs');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-temp-reap-'));
 const profile=iso(root);fs.mkdirSync(profile,{mode:0o700});
 const other=fs.mkdtempSync('/tmp/rcb-');
 const r=prepareOwnedChromiumTemp({profileDir:profile,isolated:true,headless:true,tmpdir:'/long/'.repeat(20)});
 t.after(()=>{if(fs.existsSync(r.privateTempDir))r.release();fs.rmSync(other,{recursive:true,force:true});fs.rmSync(root,{recursive:true,force:true});});
 fs.writeFileSync(other+'/sentinel','keep');
 writeBrowserLeaseMarker({profileDir:profile,isolated:true,createdAt:1000,expiresAt:9000,ownerPid:123});
 const live=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>true});
 assert.equal(live.skippedActive,1);assert.equal(fs.existsSync(r.privateTempDir),true);
 const dead=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>false});
 assert.equal(dead.reaped,1);assert.equal(fs.existsSync(r.privateTempDir),false);
 assert.equal(fs.existsSync(profile),false);assert.equal(fs.readFileSync(other+'/sentinel','utf8'),'keep');
});

test('reaper preserves profile record and replacement directory on private temp identity mismatch',{skip:process.platform!=='linux'},async t=>{
 const {prepareOwnedChromiumTemp}=await import('../src/browser-linux-temp.mjs');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-temp-reap-mismatch-'));
 const profile=iso(root);fs.mkdirSync(profile,{mode:0o700});
 const r=prepareOwnedChromiumTemp({profileDir:profile,isolated:true,headless:true,tmpdir:'/long/'.repeat(20)});
 assert.equal(r.env.TMPDIR,r.privateTempDir);
 const dir=r.privateTempDir,held=dir+'-held';
 fs.renameSync(dir,held);fs.mkdirSync(dir,{mode:0o700});fs.writeFileSync(dir+'/sentinel','keep');
 t.after(()=>{if(fs.existsSync(held)){fs.rmSync(dir,{recursive:true,force:true});fs.renameSync(held,dir);}if(fs.existsSync(dir))r.release();fs.rmSync(root,{recursive:true,force:true});});
 writeBrowserLeaseMarker({profileDir:profile,isolated:true,createdAt:1000,expiresAt:9000,ownerPid:123});
 const result=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>false});
 assert.equal(result.reaped,0);assert.equal(fs.existsSync(profile),true);
 assert.equal(result.profiles[0].status,'DEFER_PRIVATE_TEMP_CLEANUP');
 assert.equal(fs.readFileSync(dir+'/sentinel','utf8'),'keep');
 fs.unlinkSync(dir+'/sentinel');fs.rmdirSync(dir);fs.renameSync(held,dir);
 const recovered=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>false});
 assert.equal(recovered.reaped,1);assert.equal(fs.existsSync(dir),false);
});

test('private temp recovery rejects a forged one-sided record and symlink without deleting another directory',{skip:process.platform!=='linux'},async t=>{
 const {prepareOwnedChromiumTemp,recoverOwnedChromiumTemp}=await import('../src/browser-linux-temp.mjs');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-temp-reap-record-'));
 const profile=iso(root);fs.mkdirSync(profile,{mode:0o700});
 const other=fs.mkdtempSync('/tmp/rcb-');
 const r=prepareOwnedChromiumTemp({profileDir:profile,isolated:true,headless:true,tmpdir:'/long/'.repeat(20)});
 const name='.remote-commander-private-temp.json';
 const file=path.join(profile,name),data=fs.readFileSync(file,'utf8');
 t.after(()=>{if(fs.existsSync(profile)&&fs.existsSync(r.privateTempDir)){fs.rmSync(file,{force:true});fs.writeFileSync(file,data,{mode:0o600});}r.release();fs.rmSync(other,{recursive:true,force:true});fs.rmSync(root,{recursive:true,force:true});});
 fs.writeFileSync(other+'/sentinel','keep');
 const st=fs.lstatSync(other,{bigint:true}),forged={...JSON.parse(data),temp:other,tempIdentity:{dev:String(st.dev),ino:String(st.ino)}};
 fs.writeFileSync(file,JSON.stringify(forged));
 assert.throws(()=>recoverOwnedChromiumTemp(profile),/BROWSER_PRIVATE_TEMP_RECORD_INVALID/);
 assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_RECORD_INVALID/);
 assert.equal(fs.readFileSync(other+'/sentinel','utf8'),'keep');
 fs.unlinkSync(file);fs.symlinkSync(path.join(r.privateTempDir,name),file);
 assert.throws(()=>recoverOwnedChromiumTemp(profile),e=>e.code==='ELOOP');
 assert.equal(fs.existsSync(r.privateTempDir),true);
 fs.unlinkSync(file);fs.writeFileSync(file,data,{mode:0o600});
 r.release();assert.equal(fs.existsSync(r.privateTempDir),false);
});

test('missing bound temp path is not a deletion receipt and retains profile recovery record',{skip:process.platform!=='linux'},async t=>{
 const {prepareOwnedChromiumTemp,recoverOwnedChromiumTemp}=await import('../src/browser-linux-temp.mjs');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-temp-reap-renamed-'));
 const profile=iso(root);fs.mkdirSync(profile,{mode:0o700});
 const r=prepareOwnedChromiumTemp({profileDir:profile,isolated:true,headless:true,tmpdir:'/long/'.repeat(20)});
 const dir=r.privateTempDir,held=dir+'-held',file=path.join(profile,'.remote-commander-private-temp.json');
 const original=fs.readFileSync(file,'utf8'),identity=fs.lstatSync(dir,{bigint:true});
 try{
  fs.writeFileSync(dir+'/sentinel','keep');
  fs.renameSync(dir,held);
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  assert.throws(()=>recoverOwnedChromiumTemp(profile),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  assert.equal(fs.readFileSync(file,'utf8'),original);
  assert.equal(fs.readFileSync(held+'/sentinel','utf8'),'keep');
  fs.unlinkSync(file);
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_RECORD_INVALID/);
  fs.writeFileSync(file,original,{mode:0o600});
  fs.renameSync(held,dir);r.release();r.release();
  assert.equal(fs.existsSync(dir),false);
 }finally{
  if(fs.existsSync(held))fs.renameSync(held,dir);
  if(fs.existsSync(dir)){
   const current=fs.lstatSync(dir,{bigint:true});
   assert.equal(current.dev,identity.dev);assert.equal(current.ino,identity.ino);
   fs.rmSync(dir,{recursive:true});
  }
  fs.rmSync(root,{recursive:true,force:true});
 }
});

test('bound private temp pathname loss retains recovery record and fences reaper',{skip:process.platform!=='linux'},async()=>{
 const {prepareOwnedChromiumTemp,recoverOwnedChromiumTemp}=await import('../src/browser-linux-temp.mjs');
 const root=await mkdtemp(path.join(os.tmpdir(),'rc-temp-reap-missing-'));
 const profile=iso(root);fs.mkdirSync(profile,{mode:0o700});
 const r=prepareOwnedChromiumTemp({profileDir:profile,isolated:true,headless:true,tmpdir:'/long/'.repeat(20)});
 const dir=r.privateTempDir,held=dir+'-held',identity=fs.lstatSync(dir);
 const record=path.join(profile,'.remote-commander-private-temp.json');
 try{
  writeBrowserLeaseMarker({profileDir:profile,isolated:true,createdAt:1000,expiresAt:2000,ownerPid:123});
  fs.writeFileSync(dir+'/synthetic-marker','inert');
  fs.renameSync(dir,held);
  assert.throws(()=>recoverOwnedChromiumTemp(profile),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_CLEANUP_UNCONFIRMED/);
  const deferred=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>false});
  assert.equal(deferred.reaped,0);
  assert.equal(deferred.profiles[0].status,'DEFER_PRIVATE_TEMP_CLEANUP');
  assert.ok(fs.existsSync(record));
  assert.equal(fs.readFileSync(held+'/synthetic-marker','utf8'),'inert');
  fs.renameSync(held,dir);
  const recovered=reapOrphanedIsolatedBrowserProfiles({instanceRoot:root,now:5000,processAlive:()=>false});
  assert.equal(recovered.reaped,1);
  assert.equal(fs.existsSync(dir),false);
  assert.equal(fs.existsSync(profile),false);
  // A stale local handle cannot independently attest the reaper's completed cleanup.
  assert.throws(()=>r.release(),/BROWSER_PRIVATE_TEMP_RECORD_INVALID/);
 }finally{
  for(const name of [held,dir]){
   if(!fs.existsSync(name))continue;
   const current=fs.lstatSync(name);
   if(current.dev!==identity.dev||current.ino!==identity.ino)throw Error('FIXTURE_IDENTITY_CHANGED');
   fs.rmSync(name,{recursive:true});
  }
  fs.rmSync(root,{recursive:true,force:true});
 }
});
