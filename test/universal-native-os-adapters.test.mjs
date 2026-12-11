import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {createNativeOsAdapter,cleanFreshLinuxOwnerState,
  windowsNativePowerShell, LINUX_PRIVILEGED_DPKG_STAGE,
  recoverWindowsCanaryOrDeny}
  from '../tools/universal-install/native-os-adapters.mjs';
import {executeNativeTransaction}
  from '../tools/universal-install/native-transaction.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const spec=(platform,dir)=>{
  const newFile=path.join(dir,'Remote-Commander-Unified-0.12.0-dev.9-'+
    (platform==='linux'?'Linux-amd64.deb':'Windows-x64.exe'));
  const oldFile=path.join(dir,'Remote-Commander-Unified-0.12.0-dev.8-'+
    (platform==='linux'?'Linux-amd64.deb':'Windows-x64.exe'));
  const b1=Buffer.alloc(2048,12),b2=Buffer.alloc(2048,34);
  fs.writeFileSync(newFile,b2);
  fs.writeFileSync(oldFile,b1);
  return {product:'ChatGPTRemoteCommander',platform,architecture:'x64',
    expectedCommit:'d'.repeat(40),
    candidate:{path:newFile,sha256:sha(b2),version:'0.12.0-dev.9'},
    previous:{path:oldFile,sha256:sha(b1),version:'0.12.0-dev.8'}
  };
};
function mockedAdapter(platform,events){
  let installed='0.12.0-dev.8';
  const run=(bin,args)=>{
    events.push({bin,args});
    if(platform==='linux'){
      if(bin==='dpkg-deb'){
        const field=args[2];
        return {code:0,stdout:field==='Package'?'chatgpt-remote-commander':
          field==='Architecture'?'amd64':args[1].includes('dev.9')?
            '0.12.0~dev.9':'0.12.0~dev.8',stderr:''};
      }
      if(bin==='dpkg-query')return {code:0,
        stdout:installed.replace('-dev.','~dev.')+'|install ok installed',stderr:''};
      if(bin==='dpkg')return {code:0,stdout:'',stderr:''};
      if(bin==='systemctl')return {code:0,
        stdout:args[1]==='list-units'?'':'ActiveState=active\nMainPID=111\nExecStart=/unchanged/old-core\nInvocationID=11111111111111111111111111111111\nActiveEnterTimestampMonotonic=100',stderr:''};
      if(bin==='pkexec'){
        assert.deepEqual(args.slice(0,3),['/usr/bin/python3','-I','-c']);
        assert.match(args[3],/tempfile\.mkdtemp/);
        installed=args.at(-2).includes('dev.9')
        ?'0.12.0-dev.9':'0.12.0-dev.8';
        return {code:0,stdout:'',stderr:''};}
    }else if(bin.toLowerCase().endsWith('powershell.exe')){
      const src=Buffer.from(args.at(-1),'base64').toString('utf16le');
      if(src.includes('Get-NetTCPConnection'))
        return {code:0,stdout:'f'.repeat(64),stderr:''};
      if(src.includes('Get-ChildItem'))
        return {code:0,stdout:installed,stderr:''};
      if(src.includes('Start-Process')){
        assert.match(src,/WINDOWS_NSIS_OWNER_CONTEXT_REQUIRED/u);
        assert.doesNotMatch(src,/-Verb\s+RunAs|Start-Process\s+-Verb/u);
        installed=src.includes('dev.9')?'0.12.0-dev.9':'0.12.0-dev.8';
        return {code:0,stdout:'NATIVE_NSIS_EXIT_ZERO',stderr:''};
      }
      if(src.includes('VersionInfo.FileVersion'))
        return {code:0,stdout:src.includes('dev.9')?
          '0.12.0-dev.9':'0.12.0-dev.8',stderr:''};
    }
    throw Error('UNEXPECTED_OS_EXEC_'+bin);
  };
  return {adapter:createNativeOsAdapter({
    platform,architecture:'x64',run
  }),get installed(){return installed;}};
}
const approval=async plan=>({
  kind:'native-owner-install-approval',transactionId:plan.transactionId,approved:true
});
const journal=()=>({
  claim:async()=>{},write:async()=>{},close:async()=>{}
});
test('the one native transaction exercises both real OS command interfaces',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-adapter-qa-'));
  try{
    for(const platform of ['windows','linux']){
      const dir=path.join(root,platform);fs.mkdirSync(dir);
      const input=spec(platform,dir),events=[];
      const native=mockedAdapter(platform,events);
      const plan=await executeNativeTransaction({
        action:'plan',input,adapter:native.adapter
      });
      assert.equal(plan.status,'READY_TO_APPLY');
      assert.equal(events.some(x=>x.bin==='pkexec'||(
        x.bin.toLowerCase().endsWith('powershell.exe')&&Buffer.from(x.args.at(-1),'base64')
          .toString('utf16le').includes('Start-Process'))),false);
      const applied=await executeNativeTransaction({
        action:'apply',input,adapter:native.adapter,
        approve:approval,journal:journal()
      });
      assert.equal(applied.status,'NATIVE_PACKAGE_UPGRADED');
      assert.equal(native.installed,'0.12.0-dev.9');
      const rollback=await executeNativeTransaction({
        action:'rollback',input,adapter:native.adapter,
        approve:approval,journal:journal()
      });
      assert.equal(rollback.status,'NATIVE_PACKAGE_ROLLED_BACK');
      assert.equal(native.installed,'0.12.0-dev.8');
      assert.equal(events.filter(x=>x.bin==='pkexec'
        ||x.bin.toLowerCase().endsWith('powershell.exe')&&Buffer.from(x.args.at(-1),'base64')
        .toString('utf16le').includes('Start-Process')).length,2);
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('native Windows adapter needs only built-in PowerShell 5.1 and standard .NET hashing',async()=>{
  const executable=windowsNativePowerShell({env:{SystemRoot:'C:\\WINDOWS'}});
  assert.equal(executable.toLowerCase(),
    'c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe');
  assert.throws(()=>windowsNativePowerShell({
    env:{SystemRoot:'relative\\Windows'}
  }),{code:'UNIVERSAL_NATIVE_WINDOWS_SYSTEMROOT_INVALID'});
  const events=[];
  const native=mockedAdapter('windows',events);
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-win51-adapter-'));
  try{
    const input=spec('windows',dir);
    const plan=await executeNativeTransaction({action:'plan',input,adapter:native.adapter});
    assert.equal(plan.status,'READY_TO_APPLY');
    assert.ok(events.length>=4);
    for(const event of events){
      assert.match(event.bin,/powershell\.exe$/i);
      assert.equal(event.args[0],'-NoLogo');
    }
    const runtime=events.find(e=>Buffer.from(e.args.at(-1),'base64')
      .toString('utf16le').includes('Get-NetTCPConnection'));
    assert.ok(runtime);
    const source=Buffer.from(runtime.args.at(-1),'base64').toString('utf16le');
    assert.match(source,/SHA256\]::Create\(\)/);
    assert.match(source,/BitConverter\]::ToString/);
    assert.doesNotMatch(source,/SHA256\]::HashData|Convert\]::ToHexString/);
    const registry=events.map(e=>Buffer.from(e.args.at(-1),'base64')
      .toString('utf16le')).find(s=>s.includes('Get-ChildItem -LiteralPath $root'));
    assert.match(registry,/\$hits=@\(\)\s+if\(Test-Path -LiteralPath \$root -ErrorAction Stop\)/);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('Windows native fingerprint scopes listeners to owner-bound protected Commander roles',async()=>{
  const calls=[];
  const native=createNativeOsAdapter({platform:'windows',architecture:'x64',
    run:(binary,args)=>{
      assert.match(binary,/powershell\.exe$/i);
      const script=Buffer.from(args.at(-1),'base64').toString('utf16le');
      calls.push(script);
      if(script.includes('Get-NetTCPConnection'))return {
        code:0,stdout:'a'.repeat(64),stderr:''
      };
      if(script.includes('Get-ChildItem -LiteralPath $root'))return {
        code:0,stdout:'ABSENT',stderr:''
      };
      throw Error('UNEXPECTED_WINDOWS_TEST_SCRIPT');
    }
  });
  const result=await native.snapshot();
  assert.equal(result.version,null);
  assert.equal(result.runtime.liveCoreCutover,false);
  const source=calls.find(s=>s.includes('Get-NetTCPConnection'));
  assert.ok(source,'expected protected native Runtime probe');
  assert.match(source,/Get-CimInstance -ClassName Win32_Process/);
  assert.match(source,/GetOwnerSid/);
  assert.match(source,/owner\.Sid -ne \$ownerSid/);
  assert.match(source,/stable-router\.mjs/);
  assert.match(source,/server-v0\.3\.mjs/);
  assert.match(source,/tunnel-log-runner\.mjs/);
  assert.match(source,/Where-Object \{\$targetPids -contains \[int\]\$_.OwningProcess\}/);
  assert.match(source,/CommandSha256/);
  assert.doesNotMatch(source,/\$canonical=\(\$l\|ConvertTo-Json/);
  assert.match(source,/BitConverter\]::ToString/);
  assert.doesNotMatch(source,/Convert\]::ToHexString|HashData/);
});
test('Windows protected runtime probe fails closed on a rejected native owner inspection',async()=>{
  const adapter=createNativeOsAdapter({platform:'windows',architecture:'x64',
    run:(binary,args)=>{
      const script=Buffer.from(args.at(-1),'base64').toString('utf16le');
      if(script.includes('Get-ChildItem -LiteralPath $root'))
        return {code:0,stdout:'ABSENT',stderr:''};
      if(script.includes('Get-NetTCPConnection'))
        return {code:1,stdout:'',stderr:'OWNER_MISMATCH'};
      throw Error('UNEXPECTED_WINDOWS_TEST_SCRIPT');
    }
  });
  await assert.rejects(adapter.snapshot(),{code:'UNIVERSAL_NATIVE_RUNTIME_UNAVAILABLE'});
});
test('both native adapters reject changed package hashes before invoking OS package manager',async()=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-adapter-qa-'));
  try{
    for(const platform of ['windows','linux']){
      const dir=path.join(root,platform);fs.mkdirSync(dir);
      const input=spec(platform,dir),events=[];
      const native=mockedAdapter(platform,events);
      input.candidate.sha256='0'.repeat(64);
      await assert.rejects(executeNativeTransaction({
        action:'plan',input,adapter:native.adapter
      }),{code:'UNIVERSAL_NATIVE_ARTIFACT_SHA256_MISMATCH'});
      assert.equal(events.filter(x=>x.bin==='pkexec').length,0);
    }
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('both adapters reject malformed versions and incomplete native snapshots',async()=>{
  assert.throws(()=>createNativeOsAdapter({platform:'solaris'}),
    {code:'UNIVERSAL_NATIVE_PLATFORM_UNSUPPORTED'});
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-adapter-qa-'));
  try{
    const input=spec('linux',root),native=mockedAdapter('linux',[]);
    input.previous.version='0.12.0-dev.10';
    await assert.rejects(executeNativeTransaction({
      action:'plan',input,adapter:native.adapter
    }),{code:'UNIVERSAL_NATIVE_VERSION_ORDER_INVALID'});
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('fresh rollback uses OS-native dpkg remove and fixed user-local NSIS uninstaller, never arbitrary commands',async t=>{
  const linux=[];
  const l=createNativeOsAdapter({
    platform:'linux',architecture:'x64',run:(cmd,args,options)=>{
      linux.push({cmd,args,options});return {code:0,stdout:'',stderr:''};
    }
  });
  await assert.rejects(l.uninstall(null,{installationKind:'upgrade'}),
    {code:'UNIVERSAL_NATIVE_FRESH_UNINSTALL_NOT_APPROVED'});
  assert.equal(linux.length,0);
  await l.uninstall(null,{installationKind:'fresh'});
  assert.equal(linux.length,1);
  assert.equal(linux[0].cmd,'pkexec');
  assert.deepEqual(linux[0].args,
    ['/usr/bin/dpkg','--remove','chatgpt-remote-commander']);

  const temp=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-uninstall-qa-'));
  const old=process.env.LOCALAPPDATA,oldRoaming=process.env.APPDATA;
  const native=os.userInfo();
  const home=path.join(temp,'native-owner');
  t.mock.method(os,'userInfo',()=>({...native,homedir:home}));
  try{
    const local=path.join(home,'AppData','Local');
    process.env.LOCALAPPDATA=local;
    process.env.APPDATA=path.join(home,'AppData','Roaming');
    const app=path.join(local,'Programs','remote-commander-unified');
    fs.mkdirSync(app,{recursive:true});
    fs.writeFileSync(path.join(app,'Uninstall Remote Commander.exe'),
      Buffer.alloc(2048));
    const actions=[];
    const w=createNativeOsAdapter({
      platform:'windows',architecture:'x64',run:(binary,args,options)=>{
        actions.push({binary,args,options});
        return {code:0,stdout:'NATIVE_NSIS_UNINSTALL_EXIT_ZERO',stderr:''};
      }
    });
    await w.uninstall(null,{installationKind:'fresh'});
    assert.equal(actions.length,1);
    const script=Buffer.from(actions[0].args.at(-1),'base64')
      .toString('utf16le');
    assert.match(script,/Uninstall Remote Commander\.exe/);
    assert.match(script,/WINDOWS_NSIS_OWNER_CONTEXT_REQUIRED/);
    assert.doesNotMatch(script,/-Verb\s+RunAs/);
    assert.match(script,/ArgumentList '\/S'/);
    assert.doesNotMatch(script,/Remove-Item|Set-Acl/);
  }finally{
    if(old===undefined)delete process.env.LOCALAPPDATA;
    else process.env.LOCALAPPDATA=old;
    if(oldRoaming===undefined)delete process.env.APPDATA;
    else process.env.APPDATA=oldRoaming;
    t.mock.restoreAll();
    fs.rmSync(temp,{recursive:true,force:true});
  }
});

test('legacy Windows Commander family is a migration gate, never clean fresh install',async()=>{
  let registryInspections=0;
  const adapter=createNativeOsAdapter({platform:'windows',architecture:'x64',
    run:(binary,args)=>{
      assert.match(binary,/powershell\.exe$/i);
      const source=Buffer.from(args.at(-1),'base64').toString('utf16le');
      assert.match(source,/Get-ChildItem/);
      assert.match(source,/LEGACY_MIGRATION_REQUIRED/);
      assert.doesNotMatch(source,/Start-Process/);
      registryInspections++;
      return {code:0,stdout:'LEGACY_MIGRATION_REQUIRED',stderr:''};
    }
  });
  await assert.rejects(adapter.snapshot(),
    {code:'UNIVERSAL_NATIVE_LEGACY_MIGRATION_REQUIRED'});
  assert.equal(registryInspections,1,
    'must never read or mutate runtime after proving a legacy conflict');
});
test('fresh Linux state permits ONLY its own journal but rejects profiles and orphaned state',()=>{
  const home=fs.mkdtempSync(path.join(os.homedir(),'rc-universal-blank-home-'));
  const root=path.join(home,'.local','state','chatgpt-remote-commander');
  const journal=path.join(root,'rc-universal-native-journal');
  try{
    assert.equal(cleanFreshLinuxOwnerState(home),true);
    fs.mkdirSync(journal,{recursive:true});
    fs.writeFileSync(path.join(journal,'install.lock'),'mock lock');
    fs.writeFileSync(path.join(journal,'events.jsonl'),'mock events');
    assert.equal(cleanFreshLinuxOwnerState(home),true);
    fs.writeFileSync(path.join(root,'profile.json'),'profile');
    assert.equal(cleanFreshLinuxOwnerState(home),false);
    fs.unlinkSync(path.join(root,'profile.json'));
    fs.mkdirSync(path.join(home,'.local','share','ChatGPTRemoteCommander'),
      {recursive:true});
    assert.equal(cleanFreshLinuxOwnerState(home),false);
    fs.rmSync(path.join(home,'.local','share','ChatGPTRemoteCommander'),
      {recursive:true});
    fs.mkdirSync(path.join(home,'.config','chatgpt-remote-commander'),
      {recursive:true});
    assert.equal(cleanFreshLinuxOwnerState(home),false);
    fs.rmSync(path.join(home,'.config','chatgpt-remote-commander'),
      {recursive:true});
    assert.equal(cleanFreshLinuxOwnerState(home),true);
    fs.rmSync(journal,{recursive:true});
    try{
      fs.symlinkSync(home,journal);
      assert.equal(cleanFreshLinuxOwnerState(home),false);
    }catch(error){
      // Windows without Developer Mode cannot create this QA symlink;
      // all positive/negative non-symlink state tests still run there.
      if(!['EPERM','EACCES','ENOTSUP'].includes(error?.code))
        throw error;
    }
  }finally{fs.rmSync(home,{recursive:true,force:true});}
});


test('all native package PowerShell callers use the fixed Windows system executable',()=>{
 const expected=String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
 assert.equal(windowsNativePowerShell({env:{}}),expected);
 assert.equal(windowsNativePowerShell({env:{SystemRoot:String.raw`C:\WINDOWS`}}),expected);
 for(const root of ['D:\\Windows','C:\\Users\\Owner\\Windows','\\\\server\\share',
   'C:\\Windows\\..\\Windows','relative\\Windows','C:/Windows','']){
   assert.throws(()=>windowsNativePowerShell({env:{SystemRoot:root}}),
     {code:'UNIVERSAL_NATIVE_WINDOWS_SYSTEMROOT_INVALID'});
 }
 for(const name of ['managed-updates.mjs','native-cli.mjs','native-os-adapters.mjs']){
   const source=fs.readFileSync(new URL('../tools/universal-install/'+name,import.meta.url),'utf8');
   assert.doesNotMatch(source,/process\.env\.SystemRoot|env\.SystemRoot/);
   assert.match(source,/windowsNativePowerShell\(\)/);
 }
});


test('Windows native uninstall rejects an inherited LOCALAPPDATA redirect before any process starts',async t=>{
  const root=fs.mkdtempSync(path.join(os.homedir(),'rc-native-uninstaller-redirect-'));
  const ownerHome=path.join(root,'native-owner');
  const forged=path.join(root,'forged');
  const prior=process.env.LOCALAPPDATA;
  const native=os.userInfo();
  t.mock.method(os,'userInfo',()=>({...native,homedir:ownerHome}));
  t.after(()=>{
    t.mock.restoreAll();
    if(prior===undefined)delete process.env.LOCALAPPDATA;
    else process.env.LOCALAPPDATA=prior;
    fs.rmSync(root,{recursive:true,force:true});
  });
  fs.mkdirSync(path.join(forged,'Programs','remote-commander-unified'),{recursive:true});
  fs.writeFileSync(path.join(forged,'Programs','remote-commander-unified','Uninstall Remote Commander.exe'),Buffer.alloc(4096,42));
  process.env.LOCALAPPDATA=forged;
  const calls=[];
  const adapter=createNativeOsAdapter({platform:'windows',architecture:'x64',run:(bin,args)=>{
    calls.push({bin,args});return {code:0,stdout:'NATIVE_NSIS_UNINSTALL_EXIT_ZERO',stderr:''};
  }});
  await assert.rejects(adapter.uninstall(null,{installationKind:'fresh'}),
    /UNIVERSAL_NATIVE_UNINSTALLER_UNTRUSTED|UNIVERSAL_NATIVE_WINDOWS_LOCALAPPDATA_MISMATCH/);
  assert.equal(calls.length,0,'forged path must not execute even with a synthetic run adapter');
});


test('Windows native snapshot chooses the native owner roaming directory, not inherited APPDATA',async t=>{
 const root=fs.mkdtempSync(path.join(os.homedir(),'rc-native-roaming-guard-'));
 const native=os.userInfo(),priorLocal=process.env.LOCALAPPDATA,priorRoaming=process.env.APPDATA;
 const home=path.join(root,'native-owner');
 const nativeLocal=path.join(home,'AppData','Local');
 const nativeRoaming=path.join(home,'AppData','Roaming');
 t.mock.method(os,'userInfo',()=>({...native,homedir:home}));
 t.after(()=>{
  if(priorLocal===undefined)delete process.env.LOCALAPPDATA;
  else process.env.LOCALAPPDATA=priorLocal;
  if(priorRoaming===undefined)delete process.env.APPDATA;
  else process.env.APPDATA=priorRoaming;
  t.mock.restoreAll();fs.rmSync(root,{recursive:true,force:true});
 });
 process.env.LOCALAPPDATA=nativeLocal;
 process.env.APPDATA=path.join(root,'attacker-controlled-roaming');
 const scripts=[];
 const w=createNativeOsAdapter({platform:'windows',architecture:'x64',run:(binary,args)=>{
  const script=Buffer.from(args.at(-1),'base64').toString('utf16le');
  scripts.push(script);
  if(script.includes('Get-ChildItem'))return {code:0,stdout:'ABSENT',stderr:''};
  if(script.includes('Get-NetTCPConnection'))return {code:0,stdout:'b'.repeat(64),stderr:''};
  throw Error('UNEXPECTED_PROBE');
 }});
 if(process.platform==='win32'){
  await assert.rejects(w.snapshot(),{code:'UNIVERSAL_NATIVE_WINDOWS_APPDATA_MISMATCH'});
  assert.equal(scripts.length,0);
 }else{
  const observed=await w.snapshot();
  assert.equal(observed.version,null);
  const registry=scripts.find(x=>x.includes('Get-ChildItem'));
  assert.ok(registry);
  assert.ok(registry.includes(nativeRoaming));
  assert.doesNotMatch(registry,/\$env:(?:APPDATA|LOCALAPPDATA)/);
  assert.doesNotMatch(registry,/attacker-controlled-roaming/);
 }
});


test('Linux privileged dpkg stages digest-bound bytes after consent for install and restore',async t=>{
  if(process.platform!=='linux')return t.skip('Linux -I Python staging fixture');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-dpkg-after-consent-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  // A deliberately unprivileged simulator executes the IDENTICAL privileged
  // staging body with only its euid gate and real dpkg invocation substituted.
  // Never run the OS package manager or pkexec in CI fixtures.
  const source=LINUX_PRIVILEGED_DPKG_STAGE
    .replace('if os.geteuid() != 0:\n    deny("ROOT_REQUIRED")',
      'if False:\n    deny("ROOT_REQUIRED")')
    .replaceAll('st.st_uid != 0','st.st_uid != os.geteuid()')
    .replace('subprocess.run(["/usr/bin/dpkg", "--install", dest], check=True, timeout=165)',
      'print("QA_PRIVILEGED_STAGE_DIGEST_BOUND_PASS")');
  assert.notEqual(source,LINUX_PRIVILEGED_DPKG_STAGE);
  assert.match(source,/hashlib\.sha256\(\)/);
  assert.match(source,/os\.O_NOFOLLOW/);
  assert.match(source,/shutil\.rmtree\(stage\)/);
  const input=spec('linux',dir);
  for(const [which,caller] of [['candidate','install'],['previous','restore']]){
    const target=input[which];
    let invoked=0;
    const run=(binary,args)=>{
      assert.equal(binary,'pkexec');
      assert.deepEqual(args.slice(0,3),['/usr/bin/python3','-I','-c']);
      assert.equal(args[3],LINUX_PRIVILEGED_DPKG_STAGE);
      assert.equal(args[4],target.path);
      assert.equal(args[5],target.sha256);
      invoked++;
      // Simulate the writable owner package changing DURING the OS consent
      // interval, after the JavaScript-side pin succeeded.
      fs.writeFileSync(target.path,Buffer.alloc(2048,99));
      const result=spawnSync('/usr/bin/python3',['-I','-c',source,args[4],args[5]],{
        encoding:'utf8',timeout:10000
      });
      assert.notEqual(result.status,0,'root staging must reject late substituted artifact');
      assert.match(result.stderr,/UNIVERSAL_NATIVE_PRIVILEGED_STAGE_SHA256_MISMATCH/);
      assert.doesNotMatch(result.stdout,/QA_PRIVILEGED_STAGE_DIGEST_BOUND_PASS/);
      throw Error('ROOT_STAGE_REJECTED');
    };
    const adapter=createNativeOsAdapter({platform:'linux',architecture:'x64',run});
    await assert.rejects(adapter[caller](target,input),/ROOT_STAGE_REJECTED/);
    assert.equal(invoked,1);
  }
  const positive=path.join(dir,'positive');
  fs.mkdirSync(positive);
  const valid=spec('linux',positive).candidate;
  const result=spawnSync('/usr/bin/python3',['-I','-c',source,valid.path,valid.sha256],{
    encoding:'utf8',timeout:10000
  });
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/QA_PRIVILEGED_STAGE_DIGEST_BOUND_PASS/);
  assert.equal(createHash('sha256').update(fs.readFileSync(valid.path)).digest('hex'),valid.sha256);
});


test('privileged Linux stage refuses post-consent FIFO without waiting for a writer on install and restore',async t=>{
  if(process.platform!=='linux')return t.skip('Linux FIFO file-type gate');
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-dpkg-fifo-after-consent-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  // Isolated fixture invokes the exact privileged stage minus its actual
  // effective-root guard and dpkg effect, never invoking pkexec or dpkg.
  const simulated=LINUX_PRIVILEGED_DPKG_STAGE
    .replace('if os.geteuid() != 0:\n    deny("ROOT_REQUIRED")','if False:\n    deny("ROOT_REQUIRED")')
    .replaceAll('st.st_uid != 0','st.st_uid != os.geteuid()')
    .replace('subprocess.run(["/usr/bin/dpkg", "--install", dest], check=True, timeout=165)',
      'print("UNEXPECTED_NATIVE_DPKG_SIMULATION")');
  for(const [which,verb] of [['candidate','install'],['previous','restore']]){
    const dir=path.join(root,verb);
    fs.mkdirSync(dir);
    const input=spec('linux',dir);
    const target=input[which];
    let invoked=0;
    const adapter=createNativeOsAdapter({platform:'linux',architecture:'x64',run:(binary,args)=>{
      invoked++;
      assert.equal(binary,'pkexec');
      assert.equal(args[3],LINUX_PRIVILEGED_DPKG_STAGE);
      // The untrusted owner can unlink/replace a .deb during polkit consent.
      fs.unlinkSync(target.path);
      const fifo=spawnSync('/usr/bin/python3',['-I','-c',
        'import os,sys;os.mkfifo(sys.argv[1],0o600)',target.path],{
        encoding:'utf8',timeout:1500
      });
      assert.equal(fifo.status,0,fifo.stderr);
      const checked=spawnSync('/usr/bin/python3',['-I','-c',
        simulated,args[4],args[5]],{encoding:'utf8',timeout:1100});
      assert.equal(checked.error,undefined,
        'root must not block opening a substituted FIFO after consent');
      assert.notEqual(checked.status,0,'root must refuse a FIFO without invoking dpkg');
      assert.match(checked.stderr,/UNIVERSAL_NATIVE_PRIVILEGED_STAGE_SOURCE_UNTRUSTED/);
      assert.doesNotMatch(checked.stdout,/UNEXPECTED_NATIVE_DPKG_SIMULATION/);
      throw Error('ROOT_FIFO_DENIED');
    }});
    await assert.rejects(adapter[verb](target,input),/ROOT_FIFO_DENIED/);
    assert.equal(invoked,1);
  }
});

test('owner Windows Canary recovery witness is mandatory before shared NO_CHANGE',async()=>{
  let calls=0;
  await recoverWindowsCanaryOrDeny({recoverUnchanged:async()=>{calls++}});
  assert.equal(calls,1);
  await assert.rejects(recoverWindowsCanaryOrDeny({
    recoverUnchanged:async()=>{calls++;throw Error('OWNER_TASK_STILL_STOPPED')}
  }),{code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'});
  assert.equal(calls,2);
  await assert.rejects(recoverWindowsCanaryOrDeny(null),
    {code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'});
});
