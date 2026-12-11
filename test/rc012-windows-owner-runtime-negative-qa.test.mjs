import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {
  createNativeWindowsOwnerService,
  windowsOwnerCanaryTaskDefinition,
  WINDOWS_OWNER_TASK_NAME,
  WINDOWS_TASK_SNAPSHOT_SCHEMA
} from '../tools/universal-install/native-production-windows.mjs';
import {inspectNativeActivationReadiness} from '../tools/universal-install/native-activation-readiness.mjs';

const home = 'C:\\Users\\QAOwner';
const powershell = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const options = Object.freeze({platform:'win32', home, powershell});
const plan = windowsOwnerCanaryTaskDefinition(options);
const snapshot = () => ({
  schema:WINDOWS_TASK_SNAPSHOT_SCHEMA,
  exists:true, taskName:WINDOWS_OWNER_TASK_NAME, taskPath:'\\',
  state:'Running', principalSidMatches:true,
  logonType:'Interactive',runLevel:'Limited',actionCount:1,
  execute:plan.execute,arguments:plan.arguments,
  workingDirectory:plan.workingDirectory,triggerCount:1,
  logonTriggerOwnerMatches:true, enabled:true, allowDemandStart:true,
  multipleInstances:'IgnoreNew'
});
const read = s => createNativeWindowsOwnerService({...options,queryTask:()=>s}).read();

test('read-only Windows task plan is exact and side-effect-free', () => {
  assert.equal(plan.taskRegistrationAuthorized,false);
  assert.equal(plan.liveCoreChanged,false);
  assert.equal(plan.workerGrantIssued,false);
  assert.equal(plan.mainMcpCutover,false);
  assert.equal(plan.runLevel,'Limited');
  assert.equal(plan.multipleInstances,'IgnoreNew');
});

test('correct Running owner Task Scheduler entry is NOT trusted runtime/witness', () => {
  const got=read(snapshot());
  assert.equal(got.scope,'REGISTERED_READ_ONLY_CANARY');
  assert.equal(got.taskRegistered,true);
  assert.equal(got.ownerBound,true);
  assert.equal(got.schedulerRunning,true);
  assert.equal(got.runtimeVerified,false);
  assert.equal(got.effectAuthorized,false);
  assert.equal(got.changesApplied,false);
});

test('Ready task is registered, never live owner runtime', () => {
  const got=read({...snapshot(),state:'Ready'});
  assert.equal(got.taskRegistered,true);
  assert.equal(got.schedulerRunning,false);
  assert.equal(got.runtimeVerified,false);
});

test('disabled owner Task is an inert candidate and never implies runtime', () => {
  const got=read({...snapshot(),state:'Disabled',enabled:false,allowDemandStart:false});
  assert.equal(got.scope,'REGISTERED_DISABLED_INERT');
  assert.equal(got.taskRegistered,true);
  assert.equal(got.ownerBound,true);
  assert.equal(got.schedulerRunning,false);
  assert.equal(got.runtimeVerified,false);
  assert.equal(got.effectAuthorized,false);
  assert.equal(got.changesApplied,false);
  assert.throws(()=>read({...snapshot(),state:'Disabled',enabled:true}),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
  assert.throws(()=>read({...snapshot(),state:'Disabled',enabled:false,allowDemandStart:true}),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'},
    'disabled candidate with manual demand-start allowed is not qualified');
  assert.throws(()=>read({...snapshot(),state:'Disabled',enabled:false,allowDemandStart:'false'}),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
});

test('absent native task never implies owner admission', () => {
  const got=read({schema:WINDOWS_TASK_SNAPSHOT_SCHEMA,exists:false});
  assert.equal(got.scope,'NOT_INSTALLED');
  assert.equal(got.runtimeVerified,false);
  assert.equal(got.effectAuthorized,false);
});

const bad=[
  ['wrong-owner-principal',{principalSidMatches:false}],
  ['foreign-logon-owner',{logonTriggerOwnerMatches:false}],
  ['wrong-task-name',{taskName:'ForeignNativeOwner'}],
  ['foreign-task-path',{taskPath:'\\Foreign\\'}],
  ['wrong-action-path',{execute:'C:\\Windows\\System32\\cmd.exe'}],
  ['foreign-launcher-args',{arguments:'-NoProfile -File C:\\Users\\Foreign\\start.ps1'}],
  ['wrong-working-directory',{workingDirectory:'C:\\Users\\Foreign'}],
  ['multiple-actions',{actionCount:2}],
  ['multiple-triggers',{triggerCount:2}],
  ['elevated-task',{runLevel:'Highest'}],
  ['password-logon',{logonType:'Password'}],
  ['disabled-task-state-conflict',{enabled:false}],
  ['nonboolean-demand-start',{allowDemandStart:'true'}],
  ['duplicate-instance-policy',{multipleInstances:'Parallel'}],
  ['untrusted-task-state',{state:'Unknown'}]
];
for(const [name,override] of bad){
  test('fail-closed task identity mismatch: '+name,()=>{
    assert.throws(()=>read({...snapshot(),...override}),
      {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
  });
}
test('fabricated runtime receipt and extra fields are denied',()=>{
  assert.throws(()=>read({...snapshot(),runtimeVerified:true}),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
  assert.throws(()=>read({...snapshot(),processId:1234}),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
});
test('incomplete task observation rejected before acceptance',()=>{
  const s=snapshot(); delete s.arguments;
  assert.throws(()=>read(s),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
});
test('foreign-prototype snapshot rejected',()=>{
  assert.throws(()=>read(Object.assign(Object.create(null),snapshot())),
    {code:'RC012_WINDOWS_OWNER_TASK_OBSERVATION_UNTRUSTED'});
});
test('task observation requires demand-start state on every registered task',()=>{
  const s=snapshot();delete s.allowDemandStart;
  assert.throws(()=>read(s),
    {code:'RC012_WINDOWS_OWNER_TASK_IDENTITY_NOT_QUALIFIED'});
});
test('missing task snapshot cannot contain a forged acceptance',()=>{
  assert.throws(()=>read({schema:WINDOWS_TASK_SNAPSHOT_SCHEMA,exists:false,runtimeVerified:true}),
    {code:'RC012_WINDOWS_OWNER_TASK_OBSERVATION_UNTRUSTED'});
});
test('readiness cannot promote Windows task or spoofed witness into production',async()=>{
  const packageFactory=()=>({snapshot:async()=>({
    registeredInstallCount:1,integrityVerified:true,
    version:'0.12.0-dev.101',runtime:{fingerprint:'a'.repeat(64)}
  })});
  let witnessCalled=false;
  const r=await inspectNativeActivationReadiness({
    platform:'windows',packageFactory,
    windowsServiceFactory:()=>({read:()=>read(snapshot())}),
    // Use the Windows probe contract, never a live owner-machine observation.
    windowsCanaryProbe:async()=>{witnessCalled=true;return {authenticated:true,healthzStatus:200,readyzStatus:200};}
  });
  assert.equal(r.packageIntegrityVerified,true);
  assert.equal(r.windowsOwnerTaskRegistered,true);
  assert.equal(r.serviceState,'REGISTERED_READ_ONLY_CANARY');
  assert.equal(r.nativeCandidateServiceObserved,false);
  assert.equal(r.nativeHealthObserved,false);
  assert.equal(r.witnessState,'UNVERIFIED');
  assert.equal(r.ownerConsentGranted,false);
  assert.equal(r.signedWorkerGrantVerified,false);
  assert.equal(r.productionActivationAuthorized,false);
  assert.equal(r.mainChatCutoverVerified,false);
  assert.equal(r.changesApplied,false);
  assert.equal(witnessCalled,true);
  assert.ok(r.blockers.includes('nativeOwnerConsentRequired'));
});

test('disabled candidate never starts by mutable name or spoofed localhost health',async()=>{
  const script=readFileSync(new URL('../tools/universal-install/native-owner-service-register-windows.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
  assert.match(script,/New-ScheduledTaskSettingsSet -Disable -DisallowDemandStart /);
  assert.match(script,/\[bool\]\$t\.Settings\.Enabled -ne \$false/);
  assert.match(script,/\[bool\]\$t\.Settings\.AllowDemandStart -ne \$false/);
  assert.match(script,/\[string\]\$t\.State -ne 'Disabled'/);
  assert.doesNotMatch(script,/\bStart-ScheduledTask\b/);
  assert.doesNotMatch(script,/Invoke-RestMethod/);
  assert.match(script,/REGISTERED_DISABLED_NO_START_PASS/);
  let witnessCalled=false;
  const r=await inspectNativeActivationReadiness({
    platform:'windows',
    packageFactory:()=>({snapshot:async()=>({
      registeredInstallCount:1,integrityVerified:true,
      version:'0.12.0-dev.101',runtime:{fingerprint:'a'.repeat(64)}
    })}),
    windowsServiceFactory:()=>({read:()=>read({...snapshot(),state:'Disabled',enabled:false,allowDemandStart:false})}),
    witnessProbe:async()=>{witnessCalled=true;return {authenticated:true,healthzStatus:200,readyzStatus:200};}
  });
  assert.equal(witnessCalled,false);
  assert.equal(r.serviceState,'REGISTERED_DISABLED_INERT');
  assert.equal(r.windowsOwnerTaskRegistered,true);
  assert.equal(r.nativeCandidateServiceObserved,false);
  assert.equal(r.nativeHealthObserved,false);
  assert.equal(r.productionActivationAuthorized,false);
  assert.equal(r.ownerConsentGranted,false);
  assert.equal(r.signedWorkerGrantVerified,false);
  assert.equal(r.changesApplied,false);
});

test('task registration failures never perform name-addressed destructive cleanup',()=>{
  const script=readFileSync(new URL('../tools/universal-install/native-owner-service-register-windows.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
  assert.match(script,/\$attemptId=\[guid\]::NewGuid\(\)\.ToString\('N'\)/);
  assert.match(script,/Register-ScheduledTask[\s\S]*-Description \$taskDescription -ErrorAction Stop/);
  assert.match(script,/if\(\[string\]\$t\.Description -cne \$taskDescription -or/);
  assert.match(script,/Failed verification preserves the Task for owner review/);
  const cleanup=script.slice(script.lastIndexOf('}catch{\n  $original=$_'));
  assert.ok(cleanup.startsWith('}catch{\n  $original=$_'));
  assert.match(cleanup,/if\(-not \$created\)\{/);
  assert.match(cleanup,/REGISTRATION_OUTCOME_UNKNOWN_LEFT_UNMODIFIED/);
  assert.match(cleanup,/POSTREGISTER_UNVERIFIED_LEFT_UNMODIFIED/);
  assert.doesNotMatch(cleanup,/\b(?:Stop|Unregister|Disable)-ScheduledTask\b/);
  assert.match(cleanup,/throw \$original/);
});