// End-to-end MCP checks against an isolated server copy. Never contacts live ports.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createHash, randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { probeWindowsAdministrator } from '../src/windows-admin-token.mjs';
import { processContainmentAvailable } from '../src/process-containment.mjs';
const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
// Never print raw fetch errors, sockets, paths or child stderr in hosted R157.
function classifyMcpTransportFailure(error,phase,child){
 const accepted=new Set(['ECONNREFUSED','ECONNRESET','ETIMEDOUT','EPIPE',
   'EHOSTUNREACH','ENETUNREACH','UND_ERR_SOCKET','UND_ERR_CONNECT_TIMEOUT']);
 const observed=error?.cause?.code;
 const cause=typeof observed==='string'&&accepted.has(observed)
   ?observed:error?.name==='TimeoutError'?'TIMEOUT':'UNCLASSIFIED';
 const stage=phase==='JSON'?'JSON_INVALID':'FETCH_'+cause;
 const childState=!child?'UNKNOWN':child.exitCode===null?'RUNNING':'EXITED';
 const safe=new TypeError('WORKFLOW_HTTP_CLIENT_FAILURE');
 safe.code='WORKFLOW_HTTP_'+stage+'_'+childState;
 return safe;
}
// A configured Windows ephemeral range can include Fetch-forbidden ports
// (observed 6667). Reserve an available high loopback port explicitly.
async function port(){
 for(let attempt=0;attempt<32;attempt++){
  const s=net.createServer(),p=randomInt(49152,65536);
  try{
   await new Promise((resolve,reject)=>{s.once('error',reject);s.listen({host:'127.0.0.1',port:p,exclusive:true},resolve);});
   await new Promise((resolve,reject)=>s.close(error=>error?reject(error):resolve()));
   return p;
  }catch(error){
   if(s.listening)await new Promise(resolve=>s.close(resolve));
   if(!['EADDRINUSE','EACCES'].includes(error?.code))throw error;
  }
 }
 throw Error('WORKFLOW_HTTP_NO_SAFE_LOOPBACK_PORT');
}
async function fixture(enabled,{forceNoCessation=false,forcedFirstBindError=null}={}){
 const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc-wf-http-'))),app=path.join(root,'app'),project=path.join(root,'project');
 fs.mkdirSync(project);fs.mkdirSync(app);fs.cpSync(path.join(repo,'src'),path.join(app,'src'),{recursive:true});
 if(forceNoCessation&&process.platform==='win32'){
  // The trusted pinned interpreter is deliberately unavailable ONLY in this
  // disposable fixture. Production code has no environment bypass switch.
  const source=path.join(app,'src','process-containment.mjs');
  const original=fs.readFileSync(source,'utf8');
  const pins=original.split(/\r?\n/).filter(line=>line.startsWith('const WINDOWS_NATIVE_PWSH='));
  assert.equal(pins.length,1,'fixture requires one pinned native shell source');
  const impossible="const WINDOWS_NATIVE_PWSH="+JSON.stringify('C:\\rc012-qa-missing-native\\pwsh.exe')+';';
  fs.writeFileSync(source,original.replace(pins[0],impossible));
 }
 if(process.platform==='win32'){
  const runnerRoot=path.join(repo,'tools','windows-job-runner');
  const manifest=JSON.parse(fs.readFileSync(path.join(runnerRoot,'release-manifest.json'),'utf8'));
  const relative=manifest.runner.split('/');
  const source=path.join(runnerRoot,...relative);
  assert.ok(fs.existsSync(source),'Windows workflow fixture requires the pinned native Job Object runner');
  assert.equal(createHash('sha256').update(fs.readFileSync(source)).digest('hex'),manifest.runnerSha256);
  const target=path.join(app,'tools','windows-job-runner',...relative);
  fs.mkdirSync(path.dirname(target),{recursive:true});fs.copyFileSync(source,target);
  const containmentScript=path.join(repo,'tools','run-owned-process-tree-windows.ps1');
  assert.ok(fs.existsSync(containmentScript),'Windows workflow fixture requires the owned-process-tree PowerShell helper');
  fs.copyFileSync(containmentScript,path.join(app,'tools','run-owned-process-tree-windows.ps1'));
 }
 let p=await port();const config={host:'127.0.0.1',port:p,deviceName:'WorkflowFixture',allowedRoots:[root],allowedPrograms:['node','git'],maxCommandMs:10000,maxReadBytes:524288,maxWriteBytes:524288,auditLog:'var/audit.jsonl',capabilityProfile:{tier:'STANDARD'},powerMode:{enabled:false,fullFilesystem:false,allowShell:false,allowProcessControl:false,backupRoot:path.join(root,'backups'),guiControl:{enabled:false}}};
 if(enabled)config.durableWorkflows={enabled:true,directory:path.join(root,'memory'),executionTools:['system_status','list_directory','read_text','write_text','run_project_command']};
 const cfg=path.join(app,'config.json');
 const writeConfig=()=>{
  const raw=JSON.stringify(config);
  fs.writeFileSync(cfg,raw);
  return createHash('sha256').update(raw).digest('hex');
 };
 // Fixed diagnostic subprocess for platform-independent bind-error tests.
 if(forcedFirstBindError!==null&&!['EADDRINUSE','EACCES'].includes(forcedFirstBindError))
  throw Error('WORKFLOW_HTTP_TEST_BIND_ERROR_INVALID');
 const simulatedFailure=path.join(root,'simulated-bind-error.mjs');
 if(forcedFirstBindError!==null){
  const message=forcedFirstBindError==='EADDRINUSE'
    ?'Error: listen EADDRINUSE: address already in use 127.0.0.1:'
    :'Error: listen EACCES: permission denied 127.0.0.1:';
  fs.writeFileSync(simulatedFailure,
    'process.stderr.write('+JSON.stringify(message)+'+process.argv[2]+String.fromCharCode(10));process.exit(1);');
 }
 let expectedHash=writeConfig(),child,output='';
 const start=async()=>{
  // Port availability can change between preflight and the child bind.
  // Retry ONLY a proven native EADDRINUSE, within the original 30s budget.
  const deadline=Date.now()+30000;
  for(let attempt=0;attempt<3;attempt++){
   if(attempt){p=await port();config.port=p;expectedHash=writeConfig();}
   output='';
   const simulated=forcedFirstBindError!==null&&attempt===0;
   child=spawn(process.execPath,simulated
     ?[simulatedFailure,String(p)]
     :[path.join(app,'src','server-v0.3.mjs')],{cwd:app,env:{...process.env,...(forceNoCessation?{XDG_RUNTIME_DIR:''}:{}),REMOTE_COMMANDER_CONFIG:cfg},stdio:['ignore','pipe','pipe']});
   child.stdout.on('data',d=>output=(output+d).slice(-20000));
   child.stderr.on('data',d=>output=(output+d).slice(-20000));
   let collision=false;
   while(Date.now()<deadline){
    if(child.exitCode!==null){
     collision=/listen EADDRINUSE: address already in use 127\.0\.0\.1:\d+/.test(output);
     break;
    }
    try{
     const response=await fetch(`http://127.0.0.1:${p}/health`,{headers:{Connection:'close'},signal:AbortSignal.timeout(500)});
     const health=await response.json();
     assert.equal(health.configSha256,expectedHash);
     return;
    }catch(error){if(error.code==='ERR_ASSERTION')throw error;}
    await pause(50);
   }
   if(!collision||attempt===2)throw Error((child.exitCode!==null?'start failed ':'health timeout ')+output);
  }
 };
 const stop=async()=>{if(child&&child.exitCode===null){const closed=once(child,'close');child.kill();await closed;}};
 const rpc=async(name,args={})=>{
  const uri='http://127.0.0.1:'+p+'/mcp';
  const init={method:'POST',headers:{'Content-Type':'application/json',Connection:'close'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}}),
    signal:AbortSignal.timeout(30000)};
  let response;
  try{response=await fetch(uri,init);}
  catch(error){throw classifyMcpTransportFailure(error,'FETCH',child);}
  try{return await response.json();}
  catch(error){throw classifyMcpTransportFailure(error,'JSON',child);}
 };
 const invoke=async(name,args)=>{const r=await rpc(name,args);assert.ok(!r.error,JSON.stringify(r));assert.equal(r.result.isError,false,JSON.stringify(r));return r.result.structuredContent;};
 return {root,project,get p(){return p;},config,invoke,rpc,start,stop,async dispose(){
  await stop();
  // On Windows, native process close and ephemeral filesystem handles can
  // settle at different instants. Keep bounded cleanup and fail on EBUSY
  // after the deadline; never skip cleanup or conceal a persistent process.
  await fs.promises.rm(root,{recursive:true,force:true,maxRetries:60,retryDelay:100});
 }};
}
test('fixture retries native-shaped EADDRINUSE on both OS and re-pins health hash',async()=>{
 const f=await fixture(false,{forcedFirstBindError:'EADDRINUSE'}),initial=f.p;
 try{
  await f.start();
  assert.notEqual(f.p,initial);
  assert.equal(f.p,f.config.port);
  const response=await fetch('http://127.0.0.1:'+f.p+'/health');
  assert.equal(response.status,200);
  const health=await response.json();
  assert.equal(health.configSha256,
    createHash('sha256').update(JSON.stringify(f.config)).digest('hex'));
 }finally{await f.dispose();}
});
test('non-EADDRINUSE child failure refuses retry and retains original port',async()=>{
 const f=await fixture(false,{forcedFirstBindError:'EACCES'}),initial=f.p;
 try{
  await assert.rejects(f.start(),/EACCES/);
  assert.equal(f.p,initial);
 }finally{await f.dispose();}
});
test('Linux actual occupied loopback port exercises the native retry path',{
 skip:process.platform!=='linux'
},async()=>{
 const f=await fixture(false),originalPort=f.p;
 const sockets=new Set();
 const blocker=net.createServer(socket=>{
  sockets.add(socket);
  socket.on('close',()=>sockets.delete(socket));
 });
 let listening=false;
 try{
  await new Promise((resolve,reject)=>{
   blocker.once('error',reject);
   blocker.listen({host:'127.0.0.1',port:originalPort,exclusive:true},resolve);
  });
  listening=true;
  await f.start();
  assert.notEqual(f.p,originalPort,'test server must not reuse an occupied address');
  assert.equal(f.p,f.config.port);
  const response=await fetch('http://127.0.0.1:'+f.p+'/health');
  assert.equal(response.status,200);
  const health=await response.json();
  assert.equal(health.configSha256,
    createHash('sha256').update(JSON.stringify(f.config)).digest('hex'));
 }finally{
  await f.dispose();
  for(const socket of sockets)socket.destroy();
  if(listening)await new Promise(resolve=>blocker.close(resolve));
 }
});

// Hosted elevated Windows cannot access legacy unauthenticated MCP.
// Never disable quarantine just to permit a positive test.
async function nonElevatedPositiveOrSafeDenial(t,f){
 if(process.platform!=='win32')return true;
 const token=await probeWindowsAdministrator();
 if(token?.ok===true&&token.isAdmin===false&&token.isSystem===false&&token.elevation==='standard')return true;
 const health=await (await fetch(`http://127.0.0.1:${f.p}/health`)).json();
 assert.equal(health.privilegedLegacyHttpQuarantined,true);
 const response=await fetch(`http://127.0.0.1:${f.p}/mcp`,{
  method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}})
 });
 assert.equal(response.status,403);
 assert.deepEqual(await response.json(),{error:'trusted_transport_required'});
 t.skip('elevated or unverified Windows token: secure MCP denial verified; positive requires non-admin host');
 return false;
}
test('Windows MCP denies process effects when pinned native containment is absent',async t=>{
 if(process.platform!=='win32')return t.skip('Windows native process-denial contract');
 const f=await fixture(true,{forceNoCessation:true});
 try{
  await f.start();
  if(!(await nonElevatedPositiveOrSafeDenial(t,f)))return;
  await f.invoke('workflow_create',{id:'unavailable_win',root:f.project,
    goal:'Prove source-mocked native containment absence denies process effects',
    acceptance:['No command executes'],steps:[{id:'command',title:'Do not execute'}]});
  const reply=await f.rpc('workflow_call',{id:'unavailable_win',stepId:'command',
    expectedRevision:1,tool:'run_project_command',
    arguments:{program:'node',args:['--version'],cwd:f.project}});
  assert.equal(reply.result?.isError,true);
  assert.equal(reply.result?.content?.[0]?.text,'WORKFLOW_CESSATION_PROVIDER_UNAVAILABLE');
  const state=await f.invoke('workflow_get',{id:'unavailable_win'});
  assert.equal(state.state.steps[0].status,'pending');
 }finally{await f.dispose();}
});
test('live MCP create/write/read/checkpoint/restart/resume without repeating side effect',async t=>{
 const f=await fixture(true);let phase='setup';try{
  phase='server-start';await f.start();phase='owner-admission';if(!(await nonElevatedPositiveOrSafeDenial(t,f)))return;phase='system-status';const status=await f.invoke('system_status');assert.equal(status.durableWorkflows.revision,'durable-workflows-r2');
  phase='workflow-status';const meta=await f.invoke('workflow_status');assert.equal(meta.automaticReplay,false);
  phase='workflow-create';await f.invoke('workflow_create',{id:'e2e',root:f.project,goal:'Test durable MCP',acceptance:['readback verified'],steps:[{id:'write',title:'Write once'},{id:'read',title:'Read'},{id:'command',title:'Version'}]});
  const request={id:'e2e',stepId:'write',expectedRevision:1,tool:'write_text',arguments:{path:'proof.txt',mode:'append',content:'one'}};
  phase='write';let r=await f.invoke('workflow_call',request);assert.equal(r.outcome,'RECORDED_NOT_VALIDATED');assert.equal(r.revision,3);
  phase='read';r=await f.invoke('workflow_call',{id:'e2e',stepId:'read',expectedRevision:3,tool:'read_text',arguments:{path:'proof.txt'}});assert.equal(r.result.text,'one');
  const commandRequest={id:'e2e',stepId:'command',expectedRevision:5,
    tool:'run_project_command',arguments:{program:'node',args:['--version'],cwd:f.project}};
  phase='containment-probe';const containmentAvailable=await processContainmentAvailable();
  if(!containmentAvailable){phase='containment-unavailable-denial';
    // A rootless/ephemeral Linux container without a real systemd user cgroup
    // is not qualified to prove owned process cessation. Assert the production
    // fail-closed result instead of weakening oneWriterPerRoot or forging a
    // command success. Full positive execution runs on a qualified host.
    const denied=await f.rpc('workflow_call',commandRequest);
    phase='containment-unavailable-assertions';
    assert.equal(denied.result?.isError,true,JSON.stringify(denied));
    assert.equal(denied.result.content?.[0]?.text,'WORKFLOW_CESSATION_PROVIDER_UNAVAILABLE');
    assert.equal(fs.readFileSync(path.join(f.project,'proof.txt'),'utf8'),'one');
    return t.skip('native process cessation unavailable; exact fail-closed refusal verified');
  }
  phase='containment-positive-command';r=await f.invoke('workflow_call',commandRequest);phase='command';assert.equal(r.result.exitCode,0);
  phase='checkpoint';await f.invoke('workflow_checkpoint',{id:'e2e',expectedRevision:7,files:['proof.txt'],nextAction:'Review acceptance',summary:'Readback matches'});
  phase='restart';await f.stop();await f.start();phase='replay';r=await f.invoke('workflow_call',request);assert.equal(r.cachedReceipt,true);assert.equal(fs.readFileSync(path.join(f.project,'proof.txt'),'utf8'),'one');
  phase='resume';const resume=await f.invoke('workflow_resume',{id:'e2e'});assert.deepEqual(resume.blockers,[]);assert.equal(resume.acceptanceStatus,'UNVALIDATED');
  phase='export';const exported=await f.invoke('workflow_export',{id:'e2e'});assert.equal(exported.bundle.state.revision,8);
 }catch(error){
  // R157 keeps raw test output private. Emit ONLY bounded, pre-allowlisted
  // categorical diagnostics so a repeated hosted failure is actionable.
  console.log('R157_WORKFLOW_HTTP_FAILURE_STAGE='+phase);
  const code=typeof error?.code==='string'&&
    /^(?:ERR_ASSERTION|WORKFLOW_[A-Z0-9_]{1,60}|EACCES|EPERM|ENOENT|EADDRINUSE)$/.test(error.code)
    ?error.code:null;
  if(code)console.log('R157_WORKFLOW_HTTP_FAILURE_CODE='+code);
  const safeName=['AssertionError','TypeError','Error','AggregateError','SystemError','SyntaxError','ReferenceError'].includes(error?.name)
    ?error.name:'UNCLASSIFIED';
  console.log('R157_WORKFLOW_HTTP_FAILURE_NAME='+safeName);
  if(code==='ERR_ASSERTION'){
    const scalar=value=>typeof value==='boolean'||(typeof value==='number'&&Number.isFinite(value))
      ?value:typeof value==='string'&&['QUEUED','RUNNING','SUCCEEDED','FAILED','TIMED_OUT','CANCELLED','UNCERTAIN','UNVERIFIED','RECORDED_NOT_VALIDATED'].includes(value)?value:null;
    const operator=typeof error.operator==='string'&&/^[A-Za-z]{1,24}$/.test(error.operator)
      ?error.operator:null;
    console.log('R157_WORKFLOW_HTTP_FAILURE_ASSERTION='+JSON.stringify({
      operator,actual:scalar(error.actual),expected:scalar(error.expected)
    }));
  }
  throw error;
 }finally{await f.dispose();}
});
test('Linux MCP denies workflow process launch without native cessation proof',async t=>{
 if(process.platform!=='linux')return t.skip('Linux native process containment only');
 const f=await fixture(true,{forceNoCessation:true});
 try{
  await f.start();
  await f.invoke('workflow_create',{id:'uncontained',root:f.project,goal:'Fail closed without a cgroup provider',
    acceptance:['no child process started'],steps:[{id:'command',title:'Do not execute'}]});
  const result=await f.rpc('workflow_call',{id:'uncontained',stepId:'command',expectedRevision:1,
    tool:'run_project_command',arguments:{program:'node',args:['--version'],cwd:f.project}});
  assert.equal(result.result?.isError,true,JSON.stringify(result));
  assert.equal(result.result?.content?.[0]?.text,'WORKFLOW_CESSATION_PROVIDER_UNAVAILABLE');
  const state=await f.invoke('workflow_get',{id:'uncontained'});
  assert.equal(state.state.steps[0].status,'pending','denied command must not reserve or execute a step');
 }finally{await f.dispose();}
});
test('host-approved wrapper does not inherit full-filesystem access outside workflow root',async t=>{
 const f=await fixture(true);try{await f.start();if(!(await nonElevatedPositiveOrSafeDenial(t,f)))return;fs.writeFileSync(path.join(f.root,'outside.txt'),'must not read');
  await f.invoke('workflow_create',{id:'scope',root:f.project,goal:'Scope test',acceptance:['blocked'],steps:[{id:'read',title:'Read'}]});
  const r=await f.invoke('workflow_call',{id:'scope',stepId:'read',expectedRevision:1,tool:'read_text',arguments:{path:'../outside.txt'}});
  assert.equal(r.outcome,'UNCERTAIN');assert.equal(r.result,null);assert.equal(JSON.stringify(r).includes('must not read'),false);
 }finally{await f.dispose();}
});
test('disabled mode exposes no workflow tools and creates no memory database',async t=>{
 const f=await fixture(false);try{await f.start();if(!(await nonElevatedPositiveOrSafeDenial(t,f)))return;const status=await f.invoke('system_status');assert.equal(status.durableWorkflows.enabled,false);
  const r=await f.rpc('workflow_list');assert.equal(r.error.code,-32602);assert.equal(fs.existsSync(path.join(f.root,'memory')),false);
 }finally{await f.dispose();}
});

test('native MCP roadmap, owner placement, priority, pause, and restart preserve exact DAG',async t=>{
 const f=await fixture(true);
 try{
  await f.start();if(!(await nonElevatedPositiveOrSafeDenial(t,f)))return;
  const created=await f.invoke('workflow_create',{id:'owner_roadmap',root:f.project,
    goal:'Finish the accepted scoped project',
    acceptance:['Evidence is verified'],
    steps:[
      {id:'a',title:'User route A',dependsOn:[]},
      {id:'b',title:'User route B',dependsOn:[]},
      {id:'finish',title:'Verify deliverable',dependsOn:['a','b']}
    ]});
  const map=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(map.revision,created.state.revision);
  assert.deepEqual(map.steps.map(s=>s.id),['a','b','finish']);
  assert.deepEqual(map.steps.at(-1).waitingFor,['a','b']);
  assert.equal(map.nextStep,'a');
  assert.equal(map.autorunEnabled,false);
  const prioritized=await f.invoke('workflow_plan_prioritize',{
    id:'owner_roadmap',expectedRevision:map.revision,
    operationId:'owner-choice-b-a',orderedStepIds:['b','a','finish'],
    reason:'Owner explicitly selects route B before independent route A'});
  assert.equal(prioritized.action,'PRIORITIZED');
  assert.equal(prioritized.state.steps[0].id,'b');
  const current=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(current.nextStep,'b');
  assert.equal(current.recordedPriorityChanges,1);
  const proposal=await f.invoke('workflow_plan_insert',{
    id:'owner_roadmap',expectedRevision:current.revision,
    operationId:'owner-new-validation',targetStepId:'finish',
    steps:[{id:'qa',title:'Verify new explicit user requirement'}],
    reason:'Owner chose a new check before final evidence acceptance'});
  assert.equal(proposal.cachedReceipt,false);
  assert.deepEqual(proposal.state.steps.map(s=>s.id),['b','a','qa','finish']);
  assert.deepEqual(proposal.state.steps.at(-1).dependsOn,['a','b','qa']);
  await f.stop();await f.start();
  const recovered=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(recovered.recordedPriorityChanges,1);
  assert.equal(recovered.recordedPlanExtensions,1);
  assert.deepEqual(recovered.steps.map(s=>s.id),['b','a','qa','finish']);
  assert.equal(recovered.nextStep,'b');
  const duplicate=await f.invoke('workflow_plan_insert',{
    id:'owner_roadmap',expectedRevision:current.revision,
    operationId:'owner-new-validation',targetStepId:'finish',
    steps:[{id:'qa',title:'Verify new explicit user requirement'}],
    reason:'Owner chose a new check before final evidence acceptance'});
  assert.equal(duplicate.cachedReceipt,true);
  const after=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(after.revision,recovered.revision);
  const edit=await f.invoke('workflow_plan_edit',{
    id:'owner_roadmap',expectedRevision:after.revision,
    operationId:'owner-reword-qa-step',
    stepId:'qa',title:'Owner-approved clarified QA criterion',
    reason:'Owner changed a pending step description'});
  assert.equal(edit.action,'EDITED');
  const withEditedTitle=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(withEditedTitle.recordedPendingEdits,1);
  assert.equal(withEditedTitle.steps.find(s=>s.id==='qa').title,'Owner-approved clarified QA criterion');
  const control=await f.invoke('workflow_control',{
    id:'owner_roadmap',expectedRevision:withEditedTitle.revision,
    action:'pause',reason:'Owner wants to review the map before any action'});
  const paused=await f.invoke('workflow_roadmap',{id:'owner_roadmap'});
  assert.equal(paused.roadmapEditable,false);
  assert.equal(paused.readyForNextStep,false);
  assert.equal(control.state.control.intent,'PAUSED');
  // Read-only calls never execute any approved or new step.
  assert.ok(paused.steps.every(s=>s.status==='pending'));
 }finally{await f.dispose();}
});
test('R157 MCP client transport categories exclude untrusted cause messages',()=>{
 const credentialLike=new TypeError('fixture-secret-123 user-local path');
 credentialLike.cause={code:'ECONNRESET'};
 const reset=classifyMcpTransportFailure(credentialLike,'FETCH',{exitCode:null});
 assert.equal(reset.code,'WORKFLOW_HTTP_FETCH_ECONNRESET_RUNNING');
 assert.equal(reset.name,'TypeError');
 assert.doesNotMatch(JSON.stringify(reset),/fixture-secret-123/);
 const untrusted=classifyMcpTransportFailure({name:'TypeError',cause:{code:'HOME_PRIVATE_PATH'}},'FETCH',{exitCode:1});
 assert.equal(untrusted.code,'WORKFLOW_HTTP_FETCH_UNCLASSIFIED_EXITED');
 const badJson=classifyMcpTransportFailure(new SyntaxError('sensitive response text'),'JSON',null);
 assert.equal(badJson.code,'WORKFLOW_HTTP_JSON_INVALID_UNKNOWN');
});
