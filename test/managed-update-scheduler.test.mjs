import test from 'node:test';
import assert from 'node:assert/strict';
import {linuxUnitFiles,deployManagedUpdaterSources}
  from '../tools/universal-install/managed-update-scheduler.mjs';

test('universal scheduler runs only the user-local signed staging command',()=>{
 const s=linuxUnitFiles({nodeBinary:'/usr/bin/node',
   ghBinary:'/usr/bin/gh',
   runner:'/home/owner/.local/lib/ChatGPTRemoteCommander/native-auto-updater/managed-updates.mjs'});
 assert.match(s.service,/^ExecStart=\/usr\/bin\/node .* --stage$/m);
 assert.match(s.service,/NoNewPrivileges=true/);
 assert.match(s.service,/ProtectSystem=full/);
 assert.match(s.timer,/OnUnitActiveSec=6h/);
 assert.match(s.timer,/Persistent=true/);
 assert.ok(s.timer.split('\n').includes('OnCalendar=*-*-* 00/6:00:00'), 'persistent calendar fallback must remain schedulable after lost monotonic state');
 assert.doesNotMatch(s.service,/--apply|--attested-gui-approval|pkexec|sudo/);
 assert.throws(()=>linuxUnitFiles({nodeBinary:'/usr/bin/node',
   ghBinary:'/usr/bin/gh',runner:'/tmp/unsafe\nExecStart=/bin/sh'}),/UNSAFE_PATH/);
});

test('one cross-platform source refresh is atomic, rerunnable and retains one previous',async()=>{
 const fs=await import('node:fs');
 const os=await import('node:os');
 const path=await import('node:path');
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-autosource-'));
 const source=path.join(tmp,'reviewed'),destination=path.join(tmp,'deployed');
 fs.mkdirSync(source,{mode:0o700});
 try{
   const names=['managed-updates.mjs','signed-native-provenance.mjs','release-admission-0.12.mjs',
     'sigstore-tuf-bootstrap-root.json'];
   for(const name of names)fs.writeFileSync(path.join(source,name),
     name==='sigstore-tuf-bootstrap-root.json'
       ?fs.readFileSync(new URL('../tools/universal-install/sigstore-tuf-bootstrap-root.json',import.meta.url))
       :'initial-safe-source:'.repeat(15),{mode:0o600});
   const runner=deployManagedUpdaterSources({sourceDir:source,destinationDir:destination});
   assert.equal(runner,path.join(destination,'managed-updates.mjs'));
   assert.equal(deployManagedUpdaterSources({sourceDir:source,destinationDir:destination}),runner);
   assert.equal(fs.existsSync(path.join(destination,'managed-updates.mjs.previous')),false);
   fs.writeFileSync(path.join(source,'managed-updates.mjs'),
     'revised-safe-source:'.repeat(15),{flag:'w',mode:0o600});
   deployManagedUpdaterSources({sourceDir:source,destinationDir:destination});
   assert.equal(fs.readFileSync(runner,'utf8'),'revised-safe-source:'.repeat(15));
   assert.equal(fs.readFileSync(runner+'.previous','utf8'),'initial-safe-source:'.repeat(15));
   assert.equal(fs.existsSync(path.join(destination,'signed-native-provenance.mjs.previous')),false);
   const tufRoot=fs.readFileSync(new URL('../tools/universal-install/sigstore-tuf-bootstrap-root.json',import.meta.url));
   assert.deepEqual(fs.readFileSync(path.join(destination,'sigstore-tuf-bootstrap-root.json')),tufRoot,
     'isolated deployed signed verifier must retain its adjacent pinned TUF bootstrap');
   assert.equal(fs.existsSync(path.join(destination,'sigstore-tuf-bootstrap-root.json.previous')),false);
   fs.writeFileSync(path.join(tmp,'non-directory'),'not a directory');
   assert.throws(()=>deployManagedUpdaterSources({
     sourceDir:source,destinationDir:path.join(tmp,'non-directory')}),/ALIAS_DENIED/);
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});


test('updater source deployment rejects aliased parents before any outside-root mutation',async()=>{
 const fs=await import('node:fs');
 const os=await import('node:os');
 const path=await import('node:path');
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-updater-parent-alias-'));
 try{
  const src=path.join(tmp,'source'),outside=path.join(tmp,'outside');
  fs.mkdirSync(src);fs.mkdirSync(outside);
  for(const name of ['release-admission-0.12.mjs','signed-native-provenance.mjs',
   'managed-updates.mjs','sigstore-tuf-bootstrap-root.json'])
    fs.writeFileSync(path.join(src,name),'safe content'.repeat(32));
  const alias=path.join(tmp,'alias');
  fs.symlinkSync(outside,alias,process.platform==='win32'?'junction':'dir');
  for(const args of [
   {sourceDir:src,destinationDir:path.join(alias,'updater')},
   {sourceDir:src,destinationDir:alias+'/../outside/updater'},
   {sourceDir:path.join(alias,'reviewed'),destinationDir:path.join(tmp,'updater')}
  ]){
   assert.throws(()=>deployManagedUpdaterSources(args),/ALIAS_DENIED/);
  }
  assert.deepEqual(fs.readdirSync(outside),[]);
  assert.equal(fs.existsSync(path.join(tmp,'updater')),false);
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

test('Linux staging unit preserves spaces and literal specifiers without shell expansion',()=>{
 const s=linuxUnitFiles({nodeBinary:'/opt/Node Runtime/node',
   ghBinary:'/opt/GitHub CLI/gh',
   runner:'/home/owner/RC %h/managed-updates.mjs'});
 assert.ok(s.service.split('\n').includes(
   'Environment="PATH=/opt/GitHub CLI:/opt/Node Runtime:/usr/bin:/bin"'));
 assert.ok(s.service.split('\n').includes('WorkingDirectory=/home/owner/RC %%h'));
 assert.ok(s.service.split('\n').includes(
   'ExecStart="/opt/Node Runtime/node" "/home/owner/RC %%h/managed-updates.mjs" --stage'));
 assert.match(s.service,/NoNewPrivileges=true/);
 assert.doesNotMatch(s.service,/--apply|--attested-gui-approval|pkexec|sudo/);
});

test('Linux staging unit rejects ambiguous path syntax before rendering',()=>{
 const safe={nodeBinary:'/usr/bin/node',ghBinary:'/usr/bin/gh',
   runner:'/home/owner/managed-updates.mjs'};
 for(const value of ['/tmp/$HOME/run.mjs','/tmp/a:b/run.mjs','/tmp/a\tb/run.mjs',
   '/tmp/a"/run.mjs','/tmp/a\\/run.mjs','/tmp/a\u0000b/run.mjs',
   '/tmp/../run.mjs','/tmp/./run.mjs','/tmp/a /run.mjs',
   '//tmp/run.mjs','C:\\temp\\run.mjs']){
   assert.throws(()=>linuxUnitFiles({...safe,runner:value}),/UNSAFE_PATH/);
 }
 assert.throws(()=>linuxUnitFiles({...safe,ghBinary:'/opt/a:b/gh'}),/UNSAFE_PATH/);
});


test('staging and scheduler share native owner roots and reject redirected environment without writes',async()=>{
 const fs=await import('node:fs');
 const os=await import('node:os');
 const path=await import('node:path');
 const {spawnSync}=await import('node:child_process');
 const home=os.userInfo().homedir;
 // R157 deliberately redirects the parent HOME and LOCALAPPDATA to an
 // isolated fixture. Exercise the positive native-owner contract only in
 // a read-only child with the real account paths; do not change the runner
 // environment or the production updater's fail-closed checks.
 const nativeEnv=Object.fromEntries(Object.entries(process.env)
   .filter(([key])=>!['HOME','USERPROFILE','LOCALAPPDATA'].includes(key.toUpperCase())));
 nativeEnv.HOME=home;
 nativeEnv.USERPROFILE=home;
 nativeEnv.LOCALAPPDATA=path.join(home,'AppData','Local');
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-updater-env-'));
 try{
  const updater=JSON.stringify(new URL('../tools/universal-install/managed-updates.mjs',import.meta.url).href);
  const scheduler=JSON.stringify(new URL('../tools/universal-install/managed-update-scheduler.mjs',import.meta.url).href);
  const imports='import {stageDirectory} from '+updater+';import {targetRoot} from '+scheduler;
  const local=path.join(home,'AppData','Local','ChatGPTRemoteCommander');
  const expectedStage=process.platform==='win32'?path.join(home,'.rc012-native-auto-update-staging'):
   path.join(home,'.cache','chatgpt-remote-commander','native-auto-update-staging');
  const expectedTarget=process.platform==='win32'?path.join(local,'native-auto-updater'):
   path.join(home,'.local','lib','ChatGPTRemoteCommander','native-auto-updater');
  const positive=spawnSync(process.execPath,['--input-type=module','-e',
   imports+';import assert from "node:assert/strict";assert.equal(stageDirectory(),process.argv[1]);assert.equal(targetRoot(),process.argv[2]);',
   expectedStage,expectedTarget],{env:nativeEnv,encoding:'utf8',timeout:6000});
  assert.equal(positive.status,0,positive.stderr);
  const script=imports+
   ';for(const fn of [stageDirectory,targetRoot]){try{fn();throw Error("unexpected acceptance")}catch(e){if(e.code!==process.argv[1])throw e;}}';
  const check=(env,code)=>{
   const r=spawnSync(process.execPath,['--input-type=module','-e',script,code],
     {env,encoding:'utf8',timeout:6000});
   assert.equal(r.status,0,r.stderr);
  };
  check({...nativeEnv,HOME:tmp,USERPROFILE:tmp,LOCALAPPDATA:tmp},'RC012_AUTO_UPDATE_OWNER_HOME_MISMATCH');
  if(process.platform==='win32')
   check({...nativeEnv,LOCALAPPDATA:tmp},'RC012_AUTO_UPDATE_LOCALAPPDATA_MISMATCH');
  assert.deepEqual(fs.readdirSync(tmp),[]);
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});


test('trusted root-owned Linux package sources are allowed only as non-writable inputs',async()=>{
 const {trustedLinuxUpdaterSourceMetadata}=await import('../tools/universal-install/managed-update-scheduler.mjs');
 const me=typeof process.getuid==='function'?process.getuid():1000;
 const source={uid:0,mode:0o100644,size:1200,nlink:1,
   isFile:()=>true,isSymbolicLink:()=>false};
 assert.equal(trustedLinuxUpdaterSourceMetadata(source,{ownerUid:me}),true);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,mode:0o100666},{ownerUid:me}),false);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,uid:999999},{ownerUid:me}),false);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,nlink:2},{ownerUid:me}),false);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,isSymbolicLink:()=>true},{ownerUid:me}),false);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,size:256*1024+1},{ownerUid:me}),false);
 assert.equal(trustedLinuxUpdaterSourceMetadata({...source,uid:me,mode:0o100600},{ownerUid:me}),true);
});


test('updater source pin rejects substitution between metadata validation and read without publishing replacement',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-source-pin-race-'));
 const src=path.join(root,'source'),dst=path.join(root,'destination');
 const names=['release-admission-0.12.mjs','signed-native-provenance.mjs','managed-updates.mjs',
   'sigstore-tuf-bootstrap-root.json'];
 fs.mkdirSync(src,{mode:0o700});
 for(const name of names)
   fs.writeFileSync(path.join(src,name),'ORIGINAL_VALID_SOURCE_'.repeat(12),{flag:'wx',mode:0o600});
 const target=path.join(src,names[0]),old=path.join(root,'original-preserved');
 const replacement='SUBSTITUTED_UNTRUSTED_CONTENT_'.repeat(12);
 let swapped=false;
 const readOriginal=fs.readFileSync,openOriginal=fs.openSync;
 function swap(file){
   if(file===target&&!swapped){
     swapped=true;
     fs.renameSync(target,old);
     fs.writeFileSync(target,replacement,{flag:'wx',mode:0o600});
   }
 }
 try{
   t.mock.method(fs,'readFileSync',function(file,...args){
     swap(file);return readOriginal.call(fs,file,...args);
   });
   t.mock.method(fs,'openSync',function(file,...args){
     swap(file);return openOriginal.call(fs,file,...args);
   });
   assert.throws(()=>deployManagedUpdaterSources({sourceDir:src,destinationDir:dst}),
     /RC012_AUTO_UPDATE_TIMER_INSTALLED_SOURCE_UNTRUSTED/);
   assert.equal(swapped,true);
   assert.equal(fs.readFileSync(target,'utf8'),replacement);
   assert.equal(fs.readFileSync(old,'utf8'),'ORIGINAL_VALID_SOURCE_'.repeat(12));
   assert.deepEqual(fs.readdirSync(dst),[],'no substituted bytes may be installed');
 }finally{
   t.mock.restoreAll();
   fs.rmSync(root,{recursive:true,force:true});
 }
});
