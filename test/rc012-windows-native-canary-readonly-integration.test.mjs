// Exact-HEAD proposed Windows read-only canary adaptation: scoped pure policy regressions.
// No owner GUI, OS task mutation, Tunnel credentials, Worker grant or live service effects.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {
  planWindowsNativeCanaryProfile,stageWindowsNativeCanaryProfile
} from '../tools/universal-install/native-owner-canary-profile-windows.mjs';
import {
  WINDOWS_OWNER_TASK_NAME, WINDOWS_TASK_SNAPSHOT_SCHEMA,
  windowsOwnerCanaryTaskDefinition,windowsOwnerCanaryTaskName,createNativeWindowsOwnerService,
  inspectWindowsCanaryTaskProfile
} from '../tools/universal-install/native-production-windows.mjs';
import {
  inspectNativeActivationReadiness
} from '../tools/universal-install/native-activation-readiness.mjs';

const home='C:\\Users\\Owner';
const ps='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const roaming='C:\\Users\\Owner\\AppData\\Roaming';
const head='a'.repeat(40);
const sourceConfig=()=>({
  host:'127.0.0.1',autoUpdate:{enabled:true},
  powerMode:{enabled:false},allowedRoots:['C:\\Users\\Owner\\projects']
});
const plan=opts=>planWindowsNativeCanaryProfile({
  platform:'win32',roaming,sourceConfig:sourceConfig(),sourceHead:head,
  hostId:'Owner-PC',corePort:53201,httpsPort:53202,...opts
});
const task=()=>windowsOwnerCanaryTaskDefinition({
  platform:'win32',home,powershell:ps
});
const taskSnapshot=()=> {
  const d=task();
  return {
    schema:WINDOWS_TASK_SNAPSHOT_SCHEMA,exists:true,
    taskName:WINDOWS_OWNER_TASK_NAME,taskPath:'\\',
    state:'Running',principalSidMatches:true,
    logonType:'Interactive',runLevel:'Limited',actionCount:1,
    execute:d.execute,arguments:d.arguments,workingDirectory:d.workingDirectory,
    triggerCount:1,logonTriggerOwnerMatches:true,enabled:true,
    // Matches the exact Task Scheduler query contract used on real Windows.
    allowDemandStart:true,multipleInstances:'IgnoreNew'
  };
};
const service=(observation)=>createNativeWindowsOwnerService({
  platform:'win32',home,powershell:ps,queryTask:()=>observation
});
test('Windows native profile always disables effects and pins one owner account',()=>{
  const p=plan();
  const c=JSON.parse(p.bytes);
  assert.equal(p.schema,'rc012-win-owner-canary-profile-plan-v1');
  assert.equal(c.host,'127.0.0.1');
  assert.equal(c.port,53201);
  assert.equal(c.instance.profile,'default');
  assert.deepEqual(c.allowedRoots,[p.dir]);
  assert.equal(c.nativeOwnerService.tunnelProfile,'chatgpt-remote-commander');
  assert.equal(c.nativeOwnerService.httpsPort,53202);
  assert.equal(c.nativeOwnerService.sourceHead,head);
  assert.equal(c.powerMode.enabled,false);
  assert.equal(c.powerMode.fullFilesystem,false);
  assert.equal(c.powerMode.allowShell,false);
  assert.equal(c.powerMode.allowProcessControl,false);
  assert.equal(c.powerMode.allowPermanentDelete,false);
  assert.equal(c.autoUpdate.enabled,false);
  assert.equal(c.requireTrustedIngress,true);
  assert.equal(c.browserCompanionMonitor.enabled,false);
  assert.equal(c.durableWorkflows.enabled,false);
  assert.equal(p.workerGrantIssued,false);
  assert.equal(p.ownerConsentGranted,false);
  assert.equal(p.nativeTaskRegistered,false);
  assert.equal(p.mainChatCutover,false);
});
test('named owner Canary proposals preserve exact identity without any activation authority',()=>{
  for(const name of ['Emad','Saeid','MMZ','Owner-2']){
    const p=plan({tunnelProfile:name});
    const c=JSON.parse(p.bytes);
    assert.equal(c.nativeOwnerService.tunnelProfile,name);
    assert.equal(c.instance.profile,name);
    assert.equal(c.instance.isolated,true);
    assert.equal(c.requireTrustedIngress,true);
    assert.equal(c.powerMode.enabled,false);
    assert.equal(c.autoUpdate.enabled,false);
    assert.notEqual(p.dir,plan().dir,'named technical account has an isolated path');
    assert.equal(p.dir,path.win32.join(p.profilesRoot,name));
    assert.equal(p.configPath,path.win32.join(p.dir,'config.json'));
    assert.equal(p.profileBoundTaskRequired,true);
    assert.equal(p.nativeTaskRegistered,false);
    assert.equal(p.ownerConsentGranted,false);
    assert.equal(p.workerGrantIssued,false);
    assert.equal(p.mainChatCutover,false);
  }
  assert.equal(plan().profileBoundTaskRequired,false);
  for(const name of ['default','DEFAULT','CHATGPT-REMOTE-COMMANDER','../Emad','a..b','Emad/other','CON','NUL.txt','LPT1','Emad.','',null])
    assert.throws(()=>plan({tunnelProfile:name}),{code:'RC012_WIN_CANARY_TUNNEL_PROFILE_INVALID'});
});
test('profile-specific task compatibility reports exact technical ID and never authorizes registration',()=>{
  const legacy=inspectWindowsCanaryTaskProfile({
    tunnelProfile:'chatgpt-remote-commander',coreProfile:'default'
  });
  assert.equal(legacy.status,'LEGACY_TASK_CONTRACT_COMPATIBLE');
  assert.equal(legacy.currentTaskContractCompatible,true);
  for(const name of ['Emad','Saeid','MMZ']){
    const c=JSON.parse(plan({tunnelProfile:name}).bytes);
    const report=inspectWindowsCanaryTaskProfile({
      tunnelProfile:c.nativeOwnerService.tunnelProfile,coreProfile:c.instance.profile
    });
    assert.equal(report.status,'TASK_PROFILE_MISMATCH');
    assert.equal(report.taskProfileMatches,false);
    assert.equal(report.coreProfileMatches,true);
    assert.equal(report.currentTaskContractCompatible,false);
    assert.equal(report.taskRegistrationAuthorized,false);
    assert.equal(report.workerGrantIssued,false);
    assert.equal(report.mainMcpCutover,false);
    const hypothetical=inspectWindowsCanaryTaskProfile({
      tunnelProfile:name,coreProfile:name,taskProfile:name
    });
    assert.equal(hypothetical.status,'NAMED_TASK_SOURCE_CONTRACT_COMPATIBLE');
    assert.equal(hypothetical.currentTaskContractCompatible,true);
    assert.equal(hypothetical.installedTaskVerified,false);
  }
  assert.equal(inspectWindowsCanaryTaskProfile({
    tunnelProfile:'Emad',coreProfile:'default',taskProfile:'Emad'
  }).status,'CORE_PROFILE_MISMATCH');
  assert.equal(inspectWindowsCanaryTaskProfile({
    tunnelProfile:'Emad',coreProfile:'Emad',taskProfile:'emad'
  }).status,'TASK_PROFILE_MISMATCH');
  assert.throws(()=>inspectWindowsCanaryTaskProfile({
    tunnelProfile:'Emad',coreProfile:'Emad',taskProfile:'../Emad'
  }),{code:'RC012_WIN_CANARY_TUNNEL_PROFILE_INVALID'});
});
test('named Windows task plans require an exact owner-account argument and deny legacy adoption',()=>{
  for(const name of ['Emad','Saeid','MMZ']){
    const d=windowsOwnerCanaryTaskDefinition({
      platform:'win32',home,powershell:ps,tunnelProfile:name
    });
    assert.equal(d.taskName,WINDOWS_OWNER_TASK_NAME+'-'+name);
    assert.ok(d.arguments.endsWith(' -TunnelProfile '+name));
    assert.equal(d.runLevel,'Limited');
    assert.equal(d.taskRegistrationAuthorized,false);
    const state={...taskSnapshot(),taskName:d.taskName,arguments:d.arguments};
    const observed=createNativeWindowsOwnerService({
      platform:'win32',home,powershell:ps,tunnelProfile:name,
      queryTask:expectedTaskName=>{
        assert.equal(expectedTaskName,d.taskName);
        return state;
      }
    }).read();
    assert.equal(observed.scope,'REGISTERED_READ_ONLY_CANARY');
    assert.equal(observed.runtimeVerified,false);
    assert.equal(observed.effectAuthorized,false);
    assert.throws(()=>service(state).read(),{
      code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'
    });
  }
});
test('two technical accounts have distinct profile roots and Task identities; cross-profile adoption denied',()=>{
  const a=plan({tunnelProfile:'Emad'}),b=plan({tunnelProfile:'MMZ'});
  assert.notEqual(a.dir.toLowerCase(),b.dir.toLowerCase());
  assert.notEqual(a.configPath.toLowerCase(),b.configPath.toLowerCase());
  assert.notEqual(windowsOwnerCanaryTaskName('Emad'),windowsOwnerCanaryTaskName('MMZ'));
  assert.equal(windowsOwnerCanaryTaskName(),WINDOWS_OWNER_TASK_NAME);
  const emad=windowsOwnerCanaryTaskDefinition({
    platform:'win32',home,powershell:ps,tunnelProfile:'Emad'
  });
  const mmz=windowsOwnerCanaryTaskDefinition({
    platform:'win32',home,powershell:ps,tunnelProfile:'MMZ'
  });
  const owned={...taskSnapshot(),taskName:emad.taskName,arguments:emad.arguments};
  assert.equal(createNativeWindowsOwnerService({
    platform:'win32',home,powershell:ps,tunnelProfile:'Emad',
    queryTask:()=>owned
  }).read().scope,'REGISTERED_READ_ONLY_CANARY');
  assert.throws(()=>createNativeWindowsOwnerService({
    platform:'win32',home,powershell:ps,tunnelProfile:'MMZ',
    queryTask:()=>owned
  }).read(),{code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
  assert.notEqual(emad.taskName,mmz.taskName);
  assert.equal(emad.taskRegistrationAuthorized,false);
  assert.equal(mmz.mainMcpCutover,false);
});

test('named owner Canary staging denies before any filesystem or witness callback',{
  skip:process.platform!=='win32'
},async()=>{
  let called=0;
  const failIfCalled=async()=>{called++;throw Error('UNEXPECTED_NATIVE_EFFECT');};
  await assert.rejects(stageWindowsNativeCanaryProfile({
    tunnelProfile:'Emad',readRoaming:failIfCalled,verifyWitness:failIfCalled,
    ensurePrivate:failIfCalled,checkPort:failIfCalled,readBound:failIfCalled
  }),{code:'RC012_WIN_CANARY_PROFILE_BOUND_TASK_REQUIRED'});
  assert.equal(called,0);
});
test('Windows canary refuses untrusted source inputs or privileged templates',()=>{
  for(const [name,opts] of [
    ['non-Windows',{platform:'linux'}],
    ['relative owner path',{roaming:'relative\\path'}],
    ['unclean owner path',{roaming:'C:\\Users\\Owner\\..\\Other'}],
    ['wrong HEAD',{sourceHead:'a'.repeat(39)}],
    ['wildcard host',{sourceConfig:{...sourceConfig(),host:'0.0.0.0'}}],
    ['privileged source',{sourceConfig:{...sourceConfig(),powerMode:{enabled:true}}}],
    ['pre-disabled updater',{sourceConfig:{...sourceConfig(),autoUpdate:{enabled:false}}}],
    ['collision',{httpsPort:53201}],
    ['privileged port',{corePort:443}],
    ['invalid host',{hostId:'Owner PC'}]
  ]){
    assert.throws(()=>plan(opts),{code:/^RC012_WIN_CANARY_/},name);
  }
});
test('native owner task remains limited, interactive, source pinned and without grant',()=>{
  const d=task();
  assert.equal(d.taskName,WINDOWS_OWNER_TASK_NAME);
  assert.equal(d.logonType,'Interactive');
  assert.equal(d.runLevel,'Limited');
  assert.equal(d.multipleInstances,'IgnoreNew');
  assert.equal(d.taskRegistrationAuthorized,false);
  assert.equal(d.workerGrantIssued,false);
  assert.equal(d.mainMcpCutover,false);
  assert.equal(d.liveCoreChanged,false);
  assert.ok(d.arguments.includes('native-owner-service-launcher-windows.ps1'));
  assert.match(d.arguments,/\-Mode Canary/);
  assert.equal(d.execute,ps);
});
test('foreign or ambiguous owner Task Scheduler observations are denied',()=>{
  for(const [name,delta] of [
    ['wrong principal',{principalSidMatches:false}],
    ['wrong logon token',{logonType:'Password'}],
    ['elevated run level',{runLevel:'Highest'}],
    ['second action',{actionCount:2}],
    ['wrong binary',{execute:'C:\\Users\\Owner\\untrusted.exe'}],
    ['wrong arguments',{arguments:'-Command invoke-untrusted'}],
    ['wrong root',{workingDirectory:'C:\\Temp'}],
    ['two triggers',{triggerCount:2}],
    ['other owner trigger',{logonTriggerOwnerMatches:false}],
    ['task disabled',{enabled:false}],
    ['parallel processes',{multipleInstances:'Parallel'}],
    ['unknown task state',{state:'Unknown'}]
  ]){
    const value={...taskSnapshot(),...delta};
    assert.throws(()=>service(value).read(),{
      code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'
    },name);
  }
});
test('registered task is only a read-only observation, never runtime acceptance',()=>{
  const s=service(taskSnapshot()).read();
  assert.equal(s.scope,'REGISTERED_READ_ONLY_CANARY');
  assert.equal(s.taskRegistered,true);
  assert.equal(s.ownerBound,true);
  assert.equal(s.schedulerRunning,true);
  assert.equal(s.runtimeVerified,false);
  assert.equal(s.effectAuthorized,false);
  assert.equal(s.changesApplied,false);
});
test('unregistered task remains non-operational',()=>{
  assert.deepEqual(service({
    schema:WINDOWS_TASK_SNAPSHOT_SCHEMA,exists:false
  }).read(),{
    scope:'NOT_INSTALLED',taskRegistered:false,ownerBound:false,
    runtimeVerified:false,effectAuthorized:false,changesApplied:false
  });
});
test('Windows native readiness cannot turn task registration into production access',async()=>{
  let witnessCalled=false;
  const r=await inspectNativeActivationReadiness({
    platform:'windows',
    packageFactory:()=>({snapshot:async()=>({
      registeredInstallCount:1,integrityVerified:true,
      version:'0.12.0-dev.101',runtime:{fingerprint:'b'.repeat(64)}
    })}),
    windowsServiceFactory:()=>service(taskSnapshot()),
    windowsCanaryProbe:async()=>{throw Error('WINDOWS_CANARY_NOT_READY');},
    witnessProbe:async()=>{witnessCalled=true;throw Error('UNQUALIFIED');}
  });
  assert.equal(r.packageState,'INSTALLED');
  assert.equal(r.packageIntegrityVerified,true);
  assert.equal(r.serviceState,'REGISTERED_READ_ONLY_CANARY');
  assert.equal(r.windowsOwnerTaskRegistered,true);
  assert.equal(r.nativeCandidateServiceObserved,false);
  assert.equal(r.legacyCoreProtected,false);
  assert.equal(r.witnessState,'UNVERIFIED');
  assert.equal(witnessCalled,false);
  assert.equal(r.productionActivationAuthorized,false);
  assert.equal(r.ownerConsentGranted,false);
  assert.equal(r.signedWorkerGrantVerified,false);
  assert.equal(r.mainChatCutoverVerified,false);
  assert.equal(r.changesApplied,false);
  assert.ok(r.blockers.includes('ownerCandidateServiceRequired'));
  assert.ok(r.blockers.includes('signedWorkerGrantRequired'));
});
test('Windows readiness refuses forged runtime proof and unsupported OS',async()=>{
  const r=await inspectNativeActivationReadiness({
    platform:'windows',
    packageFactory:()=>({snapshot:async()=>({
      registeredInstallCount:1,integrityVerified:true,
      version:'0.12.0-dev.101',runtime:{fingerprint:'b'.repeat(64)}
    })}),
    windowsServiceFactory:()=>({read:()=>({
      scope:'REGISTERED_READ_ONLY_CANARY',
      taskRegistered:true,ownerBound:true,runtimeVerified:true,
      changesApplied:false
    })})
  });
  assert.equal(r.nativeCandidateServiceObserved,false);
  assert.equal(r.windowsOwnerTaskRegistered,false);
  assert.equal(r.serviceState,'UNKNOWN');
  assert.equal(r.productionActivationAuthorized,false);
  await assert.rejects(inspectNativeActivationReadiness({platform:'other'}),{
    code:'RC012_READINESS_UNSUPPORTED_PLATFORM'
  });
});
test('failed Windows owner canary post-write verification never deletes a private profile', {
  skip:process.platform!=='win32'
}, async()=>{
  const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
  const sourceHead=execFileSync('git',['rev-parse','HEAD'],{
    cwd:repo,encoding:'utf8',timeout:10000
  }).trim();
  const sourceConfig=JSON.parse(await fs.readFile(
    path.join(repo,'config.json'),'utf8'));
  const roaming=await fs.mkdtemp(path.join(os.tmpdir(),'rc012-toctou-'));
  const opts={
    sourceHead,sourceConfig,hostId:'Owner-PC',corePort:53201,httpsPort:53202,
    readRoaming:async()=>roaming,
    verifyWitness:async()=>({
      authenticated:true,controlPlanePollOk:true,
      healthzStatus:200,readyzStatus:200
    }),
    checkPort:async()=>{},
    ensurePrivate:async(paths,{create=false}={})=>{
      if(create)for(const dir of paths)await fs.mkdir(dir,{recursive:true});
    }
  };
  const expected=planWindowsNativeCanaryProfile({
    platform:'win32',roaming,sourceHead,sourceConfig,
    hostId:'Owner-PC',corePort:53201,httpsPort:53202
  });
  try{
    await fs.mkdir(expected.profilesRoot,{recursive:true});
    // Simulate a failure after fs.open('wx') succeeds and the bytes are
    // durably written. The installed owner path is never used by this test.
    await assert.rejects(stageWindowsNativeCanaryProfile({
      ...opts,readBound:async()=>{throw Error('RC012_SYNTHETIC_READBACK_DENIED');}
    }),/RC012_SYNTHETIC_READBACK_DENIED/);
    const persisted=await fs.readFile(expected.configPath,'utf8');
    assert.equal(persisted,expected.bytes);
    // Subsequent attempts MUST fail closed, not replace or clean the file.
    await assert.rejects(stageWindowsNativeCanaryProfile({
      ...opts,readBound:async()=>({
        configRaw:Buffer.from(expected.bytes),configPath:expected.configPath
      })
    }),{code:'RC012_WIN_CANARY_PROFILE_ALREADY_EXISTS'});
    assert.equal(await fs.readFile(expected.configPath,'utf8'),persisted);
  }finally{
    await fs.rm(roaming,{recursive:true,force:true});
  }
});