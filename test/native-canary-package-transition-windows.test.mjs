import test from 'node:test';
import assert from 'node:assert/strict';
import {planWindowsNativeCanarySourcePin,prepareWindowsCanaryPackageTransition}
  from '../tools/universal-install/native-canary-package-transition-windows.mjs';

const OLD='b'.repeat(40),NEW='c'.repeat(40);
function config(){
  return Buffer.from(JSON.stringify({
    host:'127.0.0.1',instance:{profile:'default',isolated:true},
    requireTrustedIngress:true,autoUpdate:{enabled:false},
    powerMode:{enabled:false},
    nativeOwnerService:{schema:'rc012-windows-owner-canary-v1',
      tunnelProfile:'chatgpt-remote-commander',sourceHead:OLD,
      httpsPort:53202}
  },null,2)+'\n');
}
test('named native source pin preserves exact Core/Tunnel account binding',()=>{
  for(const name of ['Emad','Saeid','MMZ']){
    const c=JSON.parse(config());
    c.instance.profile=name;
    c.nativeOwnerService.tunnelProfile=name;
    const bytes=Buffer.from(JSON.stringify(c,null,2)+'\n');
    const changed=planWindowsNativeCanarySourcePin(bytes,OLD,NEW);
    assert.deepEqual(JSON.parse(changed.updatedBytes),{
      ...c,nativeOwnerService:{...c.nativeOwnerService,sourceHead:NEW}
    });
    assert.equal(c.nativeOwnerService.sourceHead,OLD);
    const wrong=Buffer.from(JSON.stringify({...c,
      instance:{...c.instance,profile:'default'}},null,2)+'\n');
    assert.throws(()=>planWindowsNativeCanarySourcePin(wrong,OLD,NEW),{
      code:'RC012_CANARY_TRANSITION_CONFIG_UNTRUSTED'
    });
  }
});
test('Windows native canary upgrade is a one-field pinned owner migration',()=>{
  const bytes=config();
  const result=planWindowsNativeCanarySourcePin(bytes,OLD,NEW);
  assert.equal(result.updatedBytes.length,bytes.length);
  assert.deepEqual(JSON.parse(result.updatedBytes),
    {...JSON.parse(bytes),nativeOwnerService:{
      ...JSON.parse(bytes).nativeOwnerService,sourceHead:NEW}});
  assert.equal(JSON.parse(bytes).nativeOwnerService.sourceHead,OLD);
  assert.match(result.updatedSha256,/^[a-f0-9]{64}$/);
  assert.notEqual(result.originalSha256,result.updatedSha256);
});
test('ambiguous owner config, untrusted mode or missing consent boundary fails closed',()=>{
  const bytes=config();
  for(const payload of [
    bytes.toString().replace(OLD,OLD+OLD),
    bytes.toString().replace('"sourceHead":', '"sourceHead": "'+OLD+'", "sourceHead":'),
    bytes.toString().replace('"enabled": false', '"enabled": true'),
    bytes.toString().replace('"profile": "default"', '"profile": "foreign"'),
    bytes.toString().replace('"rc012-windows-owner-canary-v1"','"forged-canary"'),
    bytes.toString().replace('"sourceHead": "'+OLD+'"','"sourceHead": "'+'a'.repeat(40)+'"')
  ])assert.throws(()=>planWindowsNativeCanarySourcePin(
    Buffer.from(payload),OLD,NEW),{code:/RC012_CANARY_TRANSITION_/});
  for(const [from,to] of [[OLD,OLD],['invalid',NEW],[OLD,'invalid']])
    assert.throws(()=>planWindowsNativeCanarySourcePin(bytes,from,to),
      {code:'RC012_CANARY_TRANSITION_INPUT_UNTRUSTED'});
});
test('live owner Canary preflight never starts Task or changes config (opt-in)',{
  skip:process.platform!=='win32'||process.env.RC012_VALIDATE_LIVE_CANARY!=='1'
},async()=>{
  const session=await prepareWindowsCanaryPackageTransition({
    installedVersion:'0.12.0-dev.113',
    runPowerShell:()=>{throw Error('READ_ONLY_LIVE_PREFLIGHT_MUST_NOT_EFFECT')}
  });
  assert.equal(session?.originalVersion,'0.12.0-dev.113');
  assert.match(session?.originalHead,/^[a-f0-9]{40}$/);
  assert.equal(session?.wasRunning,true);
});

async function simulatedOwnerCanary(){
  const fs=(await import('node:fs')).default;
  const os=(await import('node:os')).default;
  const path=(await import('node:path')).default;
  const {createHash}=await import('node:crypto');
  const root=fs.realpathSync.native(fs.mkdtempSync(
    path.join(os.homedir(),'rc012-native-canary-transaction-')));
  const files={core:root,config:path.join(root,'config.json'),
    manifest:path.join(root,'source-manifest.json'),
    package:path.join(root,'package.json')};
  const H=x=>createHash('sha256').update(x).digest('hex');
  fs.writeFileSync(files.config,config());
  let running=true,packageVersion='0.12.0-dev.8',packageHead=OLD,
    failBindingOnce=false;
  function setPackage(version,head){
    packageVersion=version;packageHead=head;
    fs.writeFileSync(files.package,JSON.stringify({version}));
    fs.writeFileSync(files.manifest,JSON.stringify({schema:2,head}));
  }
  setPackage(packageVersion,packageHead);
  const control={
    files,root,
    get running(){return running;},
    get packageVersion(){return packageVersion;},
    get head(){return JSON.parse(fs.readFileSync(files.config)).nativeOwnerService.sourceHead;},
    get backup(){return path.join(root,'.native-owner-source-pin.rollback');},
    stopScript:null,
    corruptConfig(){fs.appendFileSync(files.config,' ')},
    failNextBinding(){failBindingOnce=true},
    setPackage,
    cleanup(){fs.rmSync(root,{recursive:true,force:true})}
  };
  const injections={
    resolveFiles:()=>files,
    inspectTask:()=>({scope:'REGISTERED_READ_ONLY_CANARY',
      schedulerRunning:running}),
    inspectInstalled:(_files,version,expected=null)=>{
      if(version!==packageVersion||
        expected!==null&&expected!==packageHead)
        throw Object.assign(Error('RC012_TEST_INSTALLED_PACKAGE_DRIFT'),
          {code:'RC012_TEST_INSTALLED_PACKAGE_DRIFT'});
      return packageHead;
    },
    inspectBinding:async()=>{
      if(failBindingOnce){failBindingOnce=false;throw Error('MCP_WITNESS_TEMP_FAIL');}
      const raw=fs.readFileSync(files.config);
      return {configPath:files.config,profile:JSON.parse(raw).nativeOwnerService.tunnelProfile,sourceHead:JSON.parse(raw).nativeOwnerService.sourceHead,
        configSha256:H(raw),corePort:53201,protectedPort:53202,
        installedExecutable:'C:\\Owner\\remote-commander-unified\\Remote Commander.exe',
        coreEntrypoint:'C:\\Owner\\remote-commander-unified\\resources\\core\\src\\server-v0.3.mjs'};
    },
    inspectProcess:()=>({schema:'rc-native-owner-process-observation-v1',
      pid:12345,startedAtMs:1720000000000,ownerVerified:true,
      executableVerified:true,parentLauncherVerified:true,
      sameOwnerProcessForBothPorts:true,loopbackOnly:true}),
    inspectWitness:async()=>({scope:'OWNER_PINNED_READ_ONLY_CANARY',
      nativeOwnerProcessVerified:true,legacyCoreProtected:true,
      installedVersion:packageVersion,sourceHead:packageHead}),
    runPowerShell:s=>{
      if(s.includes('Stop-ScheduledTask')){
        control.stopScript=s;
        if(!running)throw Error('TEST_TASK_DOUBLE_STOP');
        running=false;return 'RC012_OWNER_TASK_STOPPED';
      }
      if(s.includes('Start-ScheduledTask')){
        if(running)throw Error('TEST_TASK_DOUBLE_START');
        running=true;return 'RC012_OWNER_TASK_STARTED';
      }
      if(s.includes('[IO.File]::Replace($new,$old,$backup)')){
        const pending=path.join(root,'.native-owner-source-pin.pending');
        const backup=control.backup;
        fs.copyFileSync(files.config,backup,fs.constants.COPYFILE_EXCL);
        fs.copyFileSync(pending,files.config);
        fs.rmSync(pending);
        return 'RC012_CANARY_PIN_REBOUND';
      }
      if(s.includes('[IO.File]::Replace(')&&s.includes('.native-owner-source-pin.superseded')){
        const superseded=path.join(root,'.native-owner-source-pin.superseded');
        fs.copyFileSync(files.config,superseded,fs.constants.COPYFILE_EXCL);
        fs.copyFileSync(control.backup,files.config);
        fs.rmSync(control.backup);
        return 'RC012_CANARY_PIN_RESTORED';
      }
      throw Error('TEST_UNEXPECTED_OS_EFFECT');
    }
  };
  return {control,injections};
}
test('signed owner package upgrade rebinds one source pin and restores only its Task',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    assert.equal(s.wasRunning,true);
    await s.suspend();
    assert.equal(control.running,false);
    assert.match(control.stopScript,/Stop-Process -Id \$pinPid/);
    assert.match(control.stopScript,/GetOwnerSid/);
    assert.match(control.stopScript,/ToUnixTimeMilliseconds/);
    assert.match(control.stopScript,/RC012_CANARY_TRANSITION_ORPHAN_IDENTITY_DRIFT/);
    control.setPackage('0.12.0-dev.9',NEW);
    const receipt=await s.complete({version:'0.12.0-dev.9',expectedHead:NEW});
    assert.equal(receipt.nativeCanaryRebound,true);
    assert.equal(receipt.mainChatCutover,false);
    assert.equal(control.head,NEW);
    assert.equal(control.running,true);
    assert.equal((await import('node:fs')).existsSync(control.backup),false);
    const rollback=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.9',...injections
    });
    await rollback.suspend();
    control.setPackage('0.12.0-dev.8',OLD);
    const reverted=await rollback.complete({version:'0.12.0-dev.8',expectedHead:OLD});
    assert.equal(reverted.nativeCanaryRebound,true);
    assert.equal(control.head,OLD);
    assert.equal(control.running,true);
  }finally{control.cleanup();}
});
test('failed NSIS before package swap restores prior owner canary without spoofed success',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    await s.recoverUnchanged();
    assert.equal(control.head,OLD);
    assert.equal(control.running,true);
  }finally{control.cleanup();}
});
test('failed post-install witness reconciles private source-pin backup before signed rollback',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    control.failNextBinding();
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),/MCP_WITNESS_TEMP_FAIL/);
    assert.equal(control.running,false);
    assert.equal(control.head,NEW);
    assert.equal((await import('node:fs')).existsSync(control.backup),true);
    await s.prepareRollbackRecovery();
    assert.equal(control.head,OLD);
    control.setPackage('0.12.0-dev.8',OLD);
    const receipt=await s.complete({version:'0.12.0-dev.8',expectedHead:OLD});
    assert.equal(receipt.nativeCanaryRebound,true);
    assert.equal(control.running,true);
    assert.equal(control.head,OLD);
  }finally{control.cleanup();}
});
test('concurrent config write refuses owner-canary upgrade before source pin mutation',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    control.corruptConfig();
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),{code:'RC012_CANARY_TRANSITION_CONCURRENT_CONFIG_CHANGE'});
    assert.equal(control.head,OLD);
    assert.equal(control.running,false);
  }finally{control.cleanup();}
});

test('unverified orphan process witness blocks Task effect before package mutation',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const session=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      inspectProcess:()=>({pid:12345,startedAtMs:1720000000000})
    });
    await assert.rejects(session.suspend(),
      {code:'RC012_CANARY_TRANSITION_PINNED_PROCESS_REQUIRED'});
    assert.equal(control.running,true);
    assert.equal(control.stopScript,null);
    assert.equal(control.head,OLD);
  }finally{control.cleanup();}
});

test('owner Task Running becomes verified only after pinned listeners appear',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const originalProcess=injections.inspectProcess;
    let reads=0,retries=0;
    const session=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      inspectProcess:()=>{
        reads++;
        if(reads===2||reads===3)
          throw Object.assign(Error('RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'),
            {code:'RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'});
        return originalProcess();
      },
      sleep:async()=>{retries++;}
    });
    assert.equal(reads,1);
    await session.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    const receipt=await session.complete({version:'0.12.0-dev.9',
      expectedHead:NEW});
    assert.equal(receipt.nativeCanaryRebound,true);
    assert.equal(control.running,true);
    assert.equal(control.head,NEW);
    assert.equal(retries,2);
    assert.equal(reads,4);
  }finally{control.cleanup();}
});
test('foreign Canary owner process is never treated as a startup delay',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const originalProcess=injections.inspectProcess;
    let reads=0,retries=0;
    const session=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      inspectProcess:()=>{
        reads++;
        if(reads===2)
          throw Object.assign(Error('RC_NATIVE_CANARY_PROCESS_UNVERIFIED_OWNER_MISMATCH'),
            {code:'RC_NATIVE_CANARY_PROCESS_UNVERIFIED_OWNER_MISMATCH'});
        return originalProcess();
      },
      sleep:async()=>{retries++;}
    });
    await session.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    await assert.rejects(session.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),
      {code:'RC_NATIVE_CANARY_PROCESS_UNVERIFIED_OWNER_MISMATCH'});
    assert.equal(retries,0);
    assert.equal(reads,2);
    assert.equal(control.head,NEW);
  }finally{control.cleanup();}
});

async function useRealWindowsPrivatePinEffect(injections){
  const {spawnSync}=await import('node:child_process');
  const originalRun=injections.runPowerShell;
  let verifiedEffects=0;
  injections.runPowerShell=(script,...rest)=>{
    const forward=script.includes('[IO.File]::Replace($new,$old,$backup)');
    const restore=script.includes('RC012_CANARY_PIN_RESTORED')
      &&script.includes('[IO.File]::Replace(');
    if(!forward&&!restore)return originalRun(script,...rest);
    assert.ok(script.includes('function Get-Rc012Sha256('));
    assert.ok(!script.includes('Get-FileHash'));
    const exe='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
    const encoded=Buffer.from(script,'utf16le').toString('base64');
    const p=spawnSync(exe,['-NoLogo','-NoProfile','-NonInteractive',
      '-EncodedCommand',encoded],{
      encoding:'utf8',windowsHide:true,timeout:25000,maxBuffer:16384
    });
    assert.equal(p.status,0,
      'RC012_PRIVATE_PIN_REAL_WINDOWS_EFFECT_FAILED: '+String(p.stderr).slice(-600));
    assert.equal(p.stdout.trim(),
      forward?'RC012_CANARY_PIN_REBOUND':'RC012_CANARY_PIN_RESTORED');
    verifiedEffects++;
    return p.stdout.trim();
  };
  return ()=>verifiedEffects;
}

test('real Windows PowerShell atomically replaces a private owner-only source pin',{
  skip:process.platform!=='win32'
},async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const effects=await useRealWindowsPrivatePinEffect(injections);
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    const result=await s.complete({version:'0.12.0-dev.9',expectedHead:NEW});
    assert.equal(result.nativeCanaryRebound,true);
    assert.equal(effects(),1);
    assert.equal(control.head,NEW);
    assert.equal(control.running,true);
  }finally{control.cleanup();}
});
test('real Windows PowerShell restores exact private source pin after failed witness',{
  skip:process.platform!=='win32'
},async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const effects=await useRealWindowsPrivatePinEffect(injections);
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    control.failNextBinding();
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),/MCP_WITNESS_TEMP_FAIL/);
    assert.equal(control.head,NEW);
    assert.equal((await import('node:fs')).existsSync(control.backup),true);
    await s.prepareRollbackRecovery();
    assert.equal(control.head,OLD);
    control.setPackage('0.12.0-dev.8',OLD);
    const receipt=await s.complete({version:'0.12.0-dev.8',expectedHead:OLD});
    assert.equal(receipt.nativeCanaryRebound,true);
    assert.equal(control.running,true);
    assert.equal(effects(),2);
    assert.equal((await import('node:fs')).existsSync(control.backup),false);
  }finally{control.cleanup();}
});

test('slow owner Task startup beyond 25s succeeds only after verified pinned listeners',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const originalProcess=injections.inspectProcess;
    let reads=0,monotonicMs=1000;
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      now:()=>monotonicMs,
      sleep:async()=>{monotonicMs+=5000;},
      inspectProcess:()=>{
        reads++;
        if(reads>=2&&reads<=7)
          throw Object.assign(Error('RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'),{
            code:'RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'
          });
        return originalProcess();
      }
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    const result=await s.complete({version:'0.12.0-dev.9',expectedHead:NEW});
    assert.equal(result.nativeCanaryRebound,true);
    assert.ok(monotonicMs-1000>25000,'the old 25s bound would reject this real startup class');
    assert.equal(reads,8);
    assert.equal(control.head,NEW);
    assert.equal(control.running,true);
  }finally{control.cleanup();}
});
test('absent owner Canary listeners beyond 90s still deny without spoofing a PASS',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const originalProcess=injections.inspectProcess;
    let beforeStartup=true,monotonicMs=1000;
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      now:()=>monotonicMs,
      sleep:async()=>{monotonicMs+=15000;},
      inspectProcess:()=>{
        if(beforeStartup)return originalProcess();
        throw Object.assign(Error('RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'),{
          code:'RC_NATIVE_CANARY_PROCESS_UNVERIFIED_LISTENER_MISMATCH'
        });
      }
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    beforeStartup=false;
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),{
      code:'RC012_CANARY_TRANSITION_STARTUP_LISTENERS_NOT_VERIFIED'
    });
    assert.ok(monotonicMs-1000>=90000);
    assert.equal(control.head,NEW);
    assert.equal(control.running,true);
    assert.equal((await import('node:fs')).existsSync(control.backup),true);
  }finally{control.cleanup();}
});

test('rollback recovery of a running owner Task uses monotonic callable clock',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      now:()=>1000,
      sleep:async()=>{throw Error('UNEXPECTED_SLEEP_AFTER_READY');}
    });
    await s.prepareRollbackRecovery();
    assert.equal(control.running,false);
    assert.equal(control.head,OLD);
    assert.ok(control.stopScript?.includes('Stop-ScheduledTask'));
  }finally{control.cleanup();}
});
test('rollback recovery refuses a foreign running owner process without stopping Task',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    let prepared=false;
    const originalProcess=injections.inspectProcess;
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections,
      now:()=>1000,
      inspectProcess:()=>{
        if(!prepared)return originalProcess();
        throw Object.assign(Error('RC012_TEST_UNTRUSTED_RUNNING_OWNER_PROCESS'),{
          code:'RC012_CANARY_TRANSITION_STARTUP_PROCESS_UNTRUSTED'
        });
      }
    });
    prepared=true;
    await assert.rejects(s.prepareRollbackRecovery(),{
      code:'RC012_CANARY_TRANSITION_STARTUP_PROCESS_UNTRUSTED'
    });
    assert.equal(control.running,true);
    assert.equal(control.stopScript,null);
    assert.equal(control.head,OLD);
  }finally{control.cleanup();}
});

test('unverified Windows pin replacement preserves pending stage and rejects recovery',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const originalRun=injections.runPowerShell;
    injections.runPowerShell=script=>{
      if(script.includes('[IO.File]::Replace($new,$old,$backup)'))
        throw Error('SYNTHETIC_FAILED_PIN_REPLACE');
      return originalRun(script);
    };
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),/SYNTHETIC_FAILED_PIN_REPLACE/);
    const fs=(await import('node:fs')).default;
    const path=(await import('node:path')).default;
    const pending=path.join(control.root,'.native-owner-source-pin.pending');
    const bytes=fs.readFileSync(pending);
    assert.ok(bytes.length>64,'uncertain pending stage preserved');
    assert.equal(control.head,OLD);
    assert.equal(control.running,false);
    await assert.rejects(s.prepareRollbackRecovery(),{
      code:'RC012_CANARY_TRANSITION_RECOVERY_UNVERIFIED'
    });
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),{
      code:'RC012_CANARY_TRANSITION_UNRESOLVED_RECOVERY_PRESENT'
    });
    assert.deepEqual(fs.readFileSync(pending),bytes);
  }finally{control.cleanup();}
});

test('pre-existing pending stage is never overwritten by a new Canary pin',async()=>{
  const {control,injections}=await simulatedOwnerCanary();
  try{
    const fs=(await import('node:fs')).default;
    const path=(await import('node:path')).default;
    const pending=path.join(control.root,'.native-owner-source-pin.pending');
    fs.writeFileSync(pending,'FOREIGN_UNRESOLVED_STAGE');
    const s=await prepareWindowsCanaryPackageTransition({
      installedVersion:'0.12.0-dev.8',...injections
    });
    await s.suspend();
    control.setPackage('0.12.0-dev.9',NEW);
    await assert.rejects(s.complete({version:'0.12.0-dev.9',
      expectedHead:NEW}),{
      code:'RC012_CANARY_TRANSITION_UNRESOLVED_RECOVERY_PRESENT'
    });
    assert.equal(fs.readFileSync(pending,'utf8'),'FOREIGN_UNRESOLVED_STAGE');
    assert.equal(control.head,OLD);
    assert.equal(control.running,false);
  }finally{control.cleanup();}
});
