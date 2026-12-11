import test from 'node:test';
import assert from 'node:assert/strict';
import {linuxUnitFiles,deployManagedUpdaterSources,
  selectScheduledNodeBinary,trustedLinuxPackagedNodeMetadata,
  isExactOwnerWindowsStageTask}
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

// A real DEB embeds Node at one root-owned path. The updater timer must not
// become unavailable when the separately installed dev23 QA tree is retired.
test('native updater timer selects trusted installed Linux Node over old runtime',()=>{
 const packaged='/usr/lib/chatgpt-remote-commander/runtime/node';
 const st={uid:0,nlink:1,mode:0o100755,
   isFile:()=>true,isSymbolicLink:()=>false};
 const checks=[];
 assert.equal(selectScheduledNodeBinary({platform:'linux',
   currentExecutable:'/home/owner/dev23-qa/node',
   linuxPackageNode:packaged,stat:file=>file===packaged?st:null,
   checkChain:dir=>checks.push(dir)}),packaged);
 assert.deepEqual(checks,['/usr/lib/chatgpt-remote-commander/runtime']);
 for(const untrusted of [{...st,uid:1000},{...st,nlink:2},
   {...st,mode:0o100777},{...st,mode:0o100644},
   {...st,isSymbolicLink:()=>true},{...st,uid:undefined}]){
   assert.equal(trustedLinuxPackagedNodeMetadata(untrusted),false);
   assert.throws(()=>selectScheduledNodeBinary({platform:'linux',
     currentExecutable:'/home/owner/dev23-qa/node',linuxPackageNode:packaged,
     stat:file=>file===packaged?untrusted:null,checkChain:()=>{}}),
     /NODE_RUNTIME_UNTRUSTED/);
 }
});

test('clean host timer uses currently running Node, not PATH or old dev23',()=>{
 const running=process.platform==='win32'
   ?'C:\\Program Files\\nodejs\\node.exe':'/opt/native-node/bin/node';
 const st={nlink:1,isFile:()=>true,isSymbolicLink:()=>false};
 const pathOS=process.platform==='win32'?'win32':'linux';
 assert.equal(selectScheduledNodeBinary({platform:pathOS,
   currentExecutable:running,stat:file=>file===running?st:null,
   checkChain:()=>{}}),running);
 assert.throws(()=>selectScheduledNodeBinary({platform:pathOS,
   currentExecutable:'node',stat:file=>file==='node'?st:null,checkChain:()=>{}}),
   /NODE_RUNTIME_UNTRUSTED/);
 assert.throws(()=>selectScheduledNodeBinary({platform:pathOS,
   currentExecutable:running,stat:file=>file===running?{...st,nlink:2}:null,
   checkChain:()=>{}}),/NODE_RUNTIME_UNTRUSTED/);
});


// Existing Windows scheduler registration is idempotent ONLY for exact task
// identity, owner, 6h timer, and limited privileges. This runs on both OSes
// without executing or registering a Windows Task.
test('existing Windows signed-stage task is accepted only with exact owner, action and schedule',()=>{
  const nodeBinary='C:\\Program Files\\nodejs\\node.exe';
  const runner='C:\\Users\\Owner\\AppData\\Local\\ChatGPTRemoteCommander\\native-auto-updater\\managed-updates.mjs';
  const ownerSid='S-1-5-21-10-20-30-1001';
  const xml=[
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger></Triggers>',
    '<Principals><Principal id="Author"><UserId>'+ownerSid+'</UserId>',
    '<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>',
    '<Actions Context="Author"><Exec><Command>'+nodeBinary+'</Command>',
    '<Arguments>"'+runner+'" --stage</Arguments></Exec></Actions></Task>'
  ].join('\n');
  const exact={xml,ownerSid,nodeBinary,runner};
  assert.equal(isExactOwnerWindowsStageTask(exact),true);
  assert.equal(isExactOwnerWindowsStageTask({...exact,
    nodeBinary:'c:\\program files\\nodejs\\NODE.exe'}),true,
    'Windows OS paths are case-insensitive, not name-only');
  for(const [idx,changed] of [
    {...exact,ownerSid:'S-1-5-21-10-20-30-1002'},
    {...exact,nodeBinary:'C:\\Other\\node.exe'},
    {...exact,runner:runner+'.old'},
    {...exact,xml:xml.replace('PT6H','PT1H')},
    {...exact,xml:xml.replace('LeastPrivilege','HighestAvailable')},
    {...exact,xml:xml.replace('InteractiveToken','Password')},
    {...exact,xml:xml.replace(' --stage',' --apply')},
    {...exact,xml:xml.replace('<Exec>','<Exec/><Exec>')},
    {...exact,xml:xml.replace('</Actions>','<ComHandler/></Actions>')},
    {...exact,xml:xml.replace('</Triggers>','<LogonTrigger/></Triggers>')},
    {...exact,xml:xml.replace('</Exec>','<WorkingDirectory>C:\\Outside</WorkingDirectory></Exec>')},
    // All keep the owner/action/schedule otherwise identical.
    {...exact,xml:xml.replace('xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"',
      'xmlns="https://attacker.invalid/?x=http://schemas.microsoft.com/windows/2004/02/mit/task"')},
    {...exact,xml:xml.replace('xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"',
      'xmlns="https://attacker.invalid" note="http://schemas.microsoft.com/windows/2004/02/mit/task"')},
    {...exact,xml:xml.replace('xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"',
      'note=\'fake xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"\'')},
    {...exact,xml:xml.replace('xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"',
      'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" xmlns="https://attacker.invalid"')},
    {...exact,xml:xml.replace('xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"',
      'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" xmlns:evil="https://attacker.invalid"')},
    // A valid Microsoft root cannot authenticate descendants rebound to
    // a foreign default XML namespace (Actions, trigger or principal).
    {...exact,xml:xml.replace('<Actions Context="Author">',
      '<Actions xmlns="https://attacker.invalid" Context="Author">')},
    {...exact,xml:xml.replace('<Triggers>',
      '<Triggers xmlns="https://attacker.invalid">')},
    {...exact,xml:xml.replace('<Principals>',
      '<Principals xmlns="https://attacker.invalid">')},
    {...exact,xml:xml.replace('<Exec>',
      '<Exec xmlns="https://attacker.invalid">')},
    {...exact,xml:xml.replace('<TimeTrigger>',
      '<TimeTrigger xmlns="https://attacker.invalid">')},
    {...exact,xml:xml.replace('<Task xmlns=', '<Other/><Task xmlns=')},
    {...exact,xml:xml.replace('</Task>', '</Task><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"></Task>')},
    {...exact,xml:xml.replace('<Task xmlns=', '<x:Task xmlns=')},
    {...exact,xml:''},
    {...exact,xml:'<Task/>'.repeat(10000)}
  ].entries())assert.equal(isExactOwnerWindowsStageTask(changed),false,
    'mutation '+idx+' must never be treated as our stage-only timer');
});

test('Windows native omitted LUA RunLevel and exact quoted Command preserve strict owner timer',()=>{
  const nodeBinary='C:\\Program Files\\nodejs\\node.exe';
  const runner='C:\\Users\\Owner\\AppData\\Local\\ChatGPTRemoteCommander\\native-auto-updater\\managed-updates.mjs';
  const ownerSid='S-1-5-21-10-20-30-1001';
  const xml=[
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary>',
    '<Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger></Triggers>',
    '<Principals><Principal id="Author"><UserId>'+ownerSid+'</UserId>',
    '<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>',
    '<Actions Context="Author"><Exec><Command>'+nodeBinary+'</Command>',
    '<Arguments>"'+runner+'" --stage</Arguments></Exec></Actions></Task>'
  ].join('\n');
  const accepts=input=>isExactOwnerWindowsStageTask({xml:input,ownerSid,nodeBinary,runner});
  const omitted=xml.replace('<RunLevel>LeastPrivilege</RunLevel>','');
  assert.equal(accepts(omitted),true,'Task Scheduler omitted RunLevel means default LUA');
  const quoted=xml.replace('<Command>'+nodeBinary+'</Command>',
    '<Command>"'+nodeBinary+'"</Command>');
  assert.equal(accepts(quoted),true,'one exact outer pair of schtasks quotes');
  assert.equal(accepts(quoted.replace('"'+nodeBinary+'"','&quot;'+nodeBinary+'&quot;')),true);
  for(const changed of [
    omitted.replace('</Principal>','<GroupId>S-1-5-32-544</GroupId></Principal>'),
    omitted.replace('</Principal>','<RunLevel/></Principal>'),
    omitted.replace('</Principal>','<RunLevel>HighestAvailable</RunLevel></Principal>'),
    omitted.replace('</Principal>','<RunLevel>LeastPrivilege</RunLevel><RunLevel>HighestAvailable</RunLevel></Principal>'),
    omitted.replace('</Principals>','</Principals><RunLevel>LeastPrivilege</RunLevel>'),
    omitted.replace('</Principal>','<ns:RunLevel>HighestAvailable</ns:RunLevel></Principal>'),
    quoted.replace('"'+nodeBinary+'"','""'+nodeBinary+'""'),
    quoted.replace('"'+nodeBinary+'"','"C:\\Other\\node.exe"'),
    quoted.replace('"'+nodeBinary+'"','"'+nodeBinary),
    quoted.replace('"'+nodeBinary+'"','"'+nodeBinary+'" '),
    omitted.replace('</Triggers>','<IdleTrigger/></Triggers>'),
    omitted.replace('</TimeTrigger>','<RandomDelay>PT1H</RandomDelay></TimeTrigger>'),
    omitted.replace('<StartBoundary>2026-01-01T00:00:00</StartBoundary>',''),
    omitted.replace(' --stage',' --apply')
  ])assert.equal(accepts(changed),false,'foreign/ambiguous/elevated task must be denied');
});

test('Windows existing stage task rejects explicit disabled task or trigger while accepting schema defaults',()=>{
  const nodeBinary='C:\\Program Files\\nodejs\\node.exe';
  const runner='C:\\Users\\Owner\\AppData\\Local\\ChatGPTRemoteCommander\\native-auto-updater\\managed-updates.mjs';
  const ownerSid='S-1-5-21-10-20-30-1001';
  const xml=[
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger></Triggers>',
    '<Principals><Principal id="Author"><UserId>'+ownerSid+'</UserId>',
    '<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>',
    '<Actions Context="Author"><Exec><Command>'+nodeBinary+'</Command>',
    '<Arguments>"'+runner+'" --stage</Arguments></Exec></Actions></Task>'
  ].join('\n');
  const accepts=xml=>isExactOwnerWindowsStageTask({xml,ownerSid,nodeBinary,runner});
  assert.equal(accepts(xml),true,'Task Scheduler omitted Enabled implies schema default true');
  for(const enabled of ['true','1']){
    assert.equal(accepts(xml.replace('</Task>','<Settings><Enabled>'+enabled+'</Enabled></Settings></Task>')),true,
      'explicitly enabled task '+enabled);
    assert.equal(accepts(xml.replace('<TimeTrigger>','<TimeTrigger><Enabled>'+enabled+'</Enabled>')),true,
      'explicitly enabled trigger '+enabled);
  }
  for(const enabled of ['false','0']){
    assert.equal(accepts(xml.replace('</Task>','<Settings><Enabled>'+enabled+'</Enabled></Settings></Task>')),false,
      'disabled task settings '+enabled+' must reconcile');
    assert.equal(accepts(xml.replace('<TimeTrigger>','<TimeTrigger><Enabled>'+enabled+'</Enabled>')),false,
      'disabled trigger '+enabled+' must reconcile');
  }
  for(const changed of [
    xml.replace('</Task>','<Settings><Enabled>false</Enabled><Enabled>true</Enabled></Settings></Task>'),
    xml.replace('<TimeTrigger>','<TimeTrigger><Enabled>false</Enabled><Enabled>true</Enabled>'),
    xml.replace('</Task>','<Settings><Enabled/></Settings></Task>'),
    xml.replace('<TimeTrigger>','<TimeTrigger><Enabled>&#116;rue</Enabled>'),
    xml.replace('</Task>','<Settings><Enabled>TRUE</Enabled></Settings></Task>')
  ])assert.equal(accepts(changed),false,'ambiguous or noncanonical Enabled must reconcile');
});

test('Windows owner timer rejects all extra schedule and action siblings and missing StartBoundary',()=>{
  const nodeBinary='C:\\Program Files\\nodejs\\node.exe';
  const runner='C:\\Users\\Owner\\AppData\\Local\\ChatGPTRemoteCommander\\native-auto-updater\\managed-updates.mjs';
  const ownerSid='S-1-5-21-10-20-30-1001';
  const xml=[
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary>',
    '<Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger></Triggers>',
    '<Principals><Principal id="Author"><UserId>'+ownerSid+'</UserId>',
    '<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>',
    '<Actions Context="Author"><Exec><Command>'+nodeBinary+'</Command>',
    '<Arguments>"'+runner+'" --stage</Arguments></Exec></Actions></Task>'
  ].join('\n');
  const accepts=input=>isExactOwnerWindowsStageTask({xml:input,ownerSid,nodeBinary,runner});
  assert.equal(accepts(xml),true);
  const changes=[
    xml.replace('</Triggers>','<IdleTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></IdleTrigger></Triggers>'),
    xml.replace('</Triggers>','<IdleTrigger/></Triggers>'),
    xml.replace('<StartBoundary>2026-01-01T00:00:00</StartBoundary>',''),
    xml.replace('<StartBoundary>2026-01-01T00:00:00</StartBoundary>','<StartBoundary>not-a-date</StartBoundary>'),
    xml.replace('</TimeTrigger>','<RandomDelay>PT5H</RandomDelay></TimeTrigger>'),
    xml.replace('</StartBoundary>','</StartBoundary><EndBoundary>2026-01-02T00:00:00</EndBoundary>'),
    xml.replace('</Interval>','</Interval><Duration>PT1M</Duration>'),
    xml.replace('</Exec>','</Exec><SendEmail><To>qa@example.invalid</To></SendEmail>'),
    xml.replace('</Exec>','</Exec><ShowMessage><Title>X</Title><Body>Y</Body></ShowMessage>'),
    xml.replace('</Repetition>','</Repetition><Repetition><Interval>PT6H</Interval></Repetition>'),
    xml.replace('</Task>','<Settings><RunOnlyIfIdle>true</RunOnlyIfIdle></Settings></Task>'),
    xml.replace('</Task>','<Settings><RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable></Settings></Task>'),
    xml.replace('</Principal>','<RequiredPrivileges><Privilege>SeDebugPrivilege</Privilege></RequiredPrivileges></Principal>'),
  ];
  for(const [index,changed] of changes.entries()){
    assert.equal(accepts(changed),false,'unsafe native task mutation '+index+' must be denied');
  }
});
