import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createOwnerProfileLabels}=require('../packaging/unified/profile-display-names.cjs');
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-owner-label-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const appDataDir=path.join(root,'appData'),userDataDir=path.join(root,'userData');
 const tunnel=path.join(appDataDir,'tunnel-client');
 fs.mkdirSync(tunnel,{recursive:true});fs.mkdirSync(userDataDir);
 return {root,appDataDir,userDataDir,tunnel,store:createOwnerProfileLabels({appDataDir,userDataDir})};
}
test('Emad MMZ Saeid are display labels, not altered technical IDs',t=>{
 const f=fixture(t);
 for(const id of ['chatgpt-remote-commander','MMZ','saeed-emad'])
  fs.writeFileSync(path.join(f.tunnel,id+'.yaml'),'KEEP_TUNNEL');
 assert.deepEqual(Object.fromEntries(f.store.list().map(x=>[x.profileId,x.displayName])),{
  'chatgpt-remote-commander':'Emad',MMZ:'MMZ','saeed-emad':'Saeid'
 });
 assert.equal(fs.existsSync(path.join(f.userDataDir,'profile-display-names.json')),false);
});
test('owner edits local display name without changing any tunnel YAML',t=>{
 const f=fixture(t);
 for(const id of ['chatgpt-remote-commander','MMZ','saeed-emad'])
  fs.writeFileSync(path.join(f.tunnel,id+'.yaml'),'KEEP_TUNNEL');
 const before=fs.readFileSync(path.join(f.tunnel,'saeed-emad.yaml'));
 assert.equal(f.store.rename('saeed-emad','Saeid Personal').displayName,'Saeid Personal');
 assert.equal(createOwnerProfileLabels(f).list().find(x=>x.profileId==='saeed-emad').displayName,'Saeid Personal');
 assert.equal(f.store.list().find(x=>x.profileId==='MMZ').displayName,'MMZ');
 assert.deepEqual(fs.readFileSync(path.join(f.tunnel,'saeed-emad.yaml')),before);
});
test('unregistered profiles and unsafe names fail without any write',t=>{
 const f=fixture(t);fs.writeFileSync(path.join(f.tunnel,'MMZ.yaml'),'KEEP');
 for(const [id,name] of [['../../escape','Emad'],['not-enrolled','Saeid'],['MMZ','bad\nname'],['MMZ','<script>'],['MMZ','']])
  assert.throws(()=>f.store.rename(id,name),/RC012_PROFILE_/);
 assert.equal(fs.existsSync(path.join(f.userDataDir,'profile-display-names.json')),false);
});

test('prototype-like valid profile IDs remain literal labels with no inherited property access',t=>{
 const f=fixture(t);
 for(const id of ['constructor','toString'])
  fs.writeFileSync(path.join(f.tunnel,id+'.yaml'),'KEEP');
 assert.equal(f.store.list().find(x=>x.profileId==='constructor').displayName,'constructor');
 assert.equal(f.store.list().find(x=>x.profileId==='toString').displayName,'toString');
 assert.equal(f.store.rename('constructor','Owner Local').displayName,'Owner Local');
 const saved=JSON.parse(fs.readFileSync(path.join(f.userDataDir,'profile-display-names.json'),'utf8'));
 assert.equal(Object.hasOwn(saved.labels,'constructor'),true);
 assert.equal(saved.labels.constructor,'Owner Local');
 assert.equal(Object.hasOwn(Object.prototype,'Owner Local'),false);
 assert.throws(()=>f.store.rename('__proto__','Owner Local'),/RC012_PROFILE_/);
});
test('symlinked owner label file is rejected instead of followed',t=>{
 if(process.platform==='win32')return t.skip('Windows symlink rights are deployment-specific');
 const f=fixture(t);fs.writeFileSync(path.join(f.tunnel,'MMZ.yaml'),'KEEP');
 const target=path.join(f.root,'untrusted.json');
 fs.writeFileSync(target,JSON.stringify({schema:'rc012-owner-profile-labels-v1',labels:{MMZ:'Injected'}}));
 fs.symlinkSync(target,path.join(f.userDataDir,'profile-display-names.json'));
 assert.throws(()=>f.store.list(),/RC012_PROFILE_LABEL_FILE_UNTRUSTED/);
});
