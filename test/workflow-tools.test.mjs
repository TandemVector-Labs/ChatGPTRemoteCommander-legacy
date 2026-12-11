import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createWorkflowTools,WORKFLOW_TOOL_DEFINITIONS,PROJECT_ENGINE_TOOL_DEFINITIONS} from '../src/workflow-tools.mjs';
const fixture=()=>{
 const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc-wf-adapter-')));
 const base={config:{durableWorkflows:{enabled:true,directory:path.join(root,'state')}},roots:[root],device:'fixture',configSha256:'0'.repeat(64),lookup:name=>({name,inputSchema:{type:'object'}}),validateSchema:()=>[],dispatch:async()=>({ok:true})};
 const tool=createWorkflowTools(base);
 return {root,base,tool,dispose(){tool.close();fs.rmSync(root,{recursive:true,force:true});}};
};
test('signed Worker registry uses the same durable WorkflowStore, not an MCP method',async()=>{
 const f=fixture();
 try{
  const registry=f.tool.ownerWorkerRegistry;
  for(const name of ['get','register','isRevoked','revoke'])
   assert.equal(typeof registry[name],'function');
  assert.equal(await registry.get('cw_'+'0'.repeat(64)),null);
  assert.equal(f.tool.definitions.some(x=>x.name==='worker.register'
    ||x.name==='ownerWorkerRegistry'||x.name==='grant_admin'),false);
  assert.equal(f.tool.definitions.length,
    WORKFLOW_TOOL_DEFINITIONS.length+PROJECT_ENGINE_TOOL_DEFINITIONS.length);
 }finally{f.dispose();}
});

test('disabled adapter cannot silently create memory',()=>assert.throws(()=>createWorkflowTools({config:{}}),/DISABLED/));
test('catalog preserves original tools and adds autonomy controls with unique names',()=>{
 assert.equal(new Set(WORKFLOW_TOOL_DEFINITIONS.map(d=>d.name)).size,WORKFLOW_TOOL_DEFINITIONS.length);
 for(const name of ['workflow_status','workflow_create','workflow_get','workflow_roadmap','workflow_plan_insert','workflow_plan_edit','workflow_plan_prioritize','workflow_list','workflow_note','workflow_search','workflow_checkpoint','workflow_needs_chat','workflow_resume','workflow_call','workflow_reconcile','workflow_export'])assert.ok(WORKFLOW_TOOL_DEFINITIONS.some(d=>d.name===name),name);
 assert.equal(WORKFLOW_TOOL_DEFINITIONS.find(d=>d.name==='workflow_call').annotations.destructiveHint,true);
 assert.equal(WORKFLOW_TOOL_DEFINITIONS.find(d=>d.name==='workflow_needs_chat').annotations.openWorldHint,false);
});
test('project-engine tool schema stays stable when runner is disabled',async()=>{
 const f=fixture();try{
  for(const def of PROJECT_ENGINE_TOOL_DEFINITIONS)assert.ok(f.tool.definitions.some(x=>x.name===def.name),def.name);
  await assert.rejects(f.tool.execute('workflow_run_status',{runId:'disabled'}),/WORKFLOW_RUNNER_DISABLED/);
 }finally{f.dispose();}
});
test('default execution policy excludes shell, deletion, credentials and recursive workflow calls',async()=>{const f=fixture();try{
 await f.tool.execute('workflow_create',{id:'x',root:f.root,goal:'Goal',acceptance:['Observe'],steps:[{id:'a',title:'Step'}]});
 for(const name of ['run_shell','delete_path','kill_process','workflow_call'])await assert.rejects(f.tool.execute('workflow_call',{id:'x',stepId:'a',expectedRevision:1,tool:name,arguments:{}}),/NOT_APPROVED/);
 assert.equal((await f.tool.execute('workflow_get',{id:'x'})).state.revision,1);
}finally{f.dispose();}});
test('durable workflows cannot perform or acquire interactive desktop takeover',async()=>{const f=fixture();let tool;try{
 tool=createWorkflowTools({...f.base,config:{durableWorkflows:{enabled:true,directory:path.join(f.root,'gui-direct-only'),executionTools:['gui_session_begin','gui_screenshot','gui_mouse_click']}}});
 await tool.execute('workflow_create',{id:'x',root:f.root,goal:'Observe without takeover',acceptance:['No input'],steps:[{id:'a',title:'Step'}]});
 await assert.rejects(tool.execute('workflow_call',{id:'x',stepId:'a',expectedRevision:1,tool:'gui_session_begin',arguments:{mode:'takeover',explicitUserAuthorization:'old authorization'}}),/GUI_TAKEOVER_REQUIRES_DIRECT_USER_SESSION/);
 await assert.rejects(tool.execute('workflow_call',{id:'x',stepId:'a',expectedRevision:1,tool:'gui_mouse_click',arguments:{}}),/GUI_TAKEOVER_REQUIRES_DIRECT_USER_SESSION/);
 assert.equal((await tool.execute('workflow_get',{id:'x'})).state.revision,1);
}finally{tool?.close();f.dispose();}});
test('process management tools are denied even when explicitly allowlisted',async()=>{
 const f=fixture();let tool;
 try{
  tool=createWorkflowTools({...f.base,config:{durableWorkflows:{
   enabled:true,directory:path.join(f.root,'process-tools'),
   executionTools:['kill_process','start_terminal','send_terminal','stop_terminal']
  }}});
  await tool.execute('workflow_create',{id:'x',root:f.root,goal:'No process control',acceptance:['No unmanaged processes'],steps:[{id:'a',title:'Step'}]});
  for(const name of ['kill_process','start_terminal','send_terminal','stop_terminal']){
   await assert.rejects(tool.execute('workflow_call',{id:'x',stepId:'a',expectedRevision:1,tool:name,arguments:{}}),/WORKFLOW_PROCESS_TOOL_NOT_SUPPORTED/);
  }
  assert.equal((await tool.execute('workflow_get',{id:'x'})).state.revision,1);
 }finally{tool?.close();f.dispose();}
});
test('underlying schema is mandatory before invocation',async()=>{const f=fixture();let tool;try{
 tool=createWorkflowTools({...f.base,validateSchema:()=>['invalid']});await tool.execute('workflow_create',{id:'x',root:f.root,goal:'Goal',acceptance:['Observe'],steps:[{id:'a',title:'Step'}]});
 await assert.rejects(tool.execute('workflow_call',{id:'x',stepId:'a',expectedRevision:1,tool:'read_text',arguments:{}}),/ARGUMENTS_INVALID/);
}finally{tool?.close();f.dispose();}});
test('unsafe host policy rejected at initialization',()=>{const f=fixture();try{assert.throws(()=>createWorkflowTools({...f.base,config:{durableWorkflows:{enabled:true,directory:path.join(f.root,'other'),executionTools:['credential_dump']}}}),/INVALID_TOOL_POLICY/);}finally{f.dispose();}});
test('image observations preserve MCP content with durable receipt, never cache frame output',async()=>{const f=fixture();let tool;try{
 tool=createWorkflowTools({...f.base,config:{durableWorkflows:{enabled:true,directory:path.join(f.root,'images'),executionTools:['gui_screenshot']}},dispatch:async()=>({__mcpContent:[{type:'image',mimeType:'image/png',data:'ABCD'}],__structuredContent:{frame:'ephemeral'}})});
 await tool.execute('workflow_create',{id:'x',root:f.root,goal:'Image',acceptance:['Observe'],steps:[{id:'a',title:'Inspect'}]});
 const args={id:'x',stepId:'a',expectedRevision:1,tool:'gui_screenshot',arguments:{}};const a=await tool.execute('workflow_call',args);assert.equal(a.__mcpContent[0].type,'image');
 const b=await tool.execute('workflow_call',args);assert.equal(b.cachedReceipt,true);assert.equal(b.__mcpContent,undefined);
}finally{tool?.close();f.dispose();}});

test('runtime runner policy disables inherited command providers outside explicit Full Power', async () => {
  const f = fixture();
  let tool;
  try {
    const config = {
      capabilityProfile: {
        id: 'standard-runtime',
        tier: 'STANDARD',
        explicitlyAuthorized: false,
        grantedCapabilities: [],
        disabledCapabilities: []
      },
      powerMode: {
        enabled: true,
        fullFilesystem: true,
        allowShell: true,
        allowProcessControl: true,
        allowPermanentDelete: false,
        guiControl: { enabled: true }
      },
      durableWorkflows: {
        ...f.base.config.durableWorkflows,
        executionTools: ['read_text'],
        runner: {
          enabled: true,
          autoTick: false,
          provider: { kind: 'command', executable: process.execPath, args: [], timeoutMs: 30000 },
          allowedTools: ['read_text']
        }
      }
    };
    tool = createWorkflowTools({ ...f.base, config });
    const status = await tool.execute('workflow_status', {});
    assert.equal(status.runnerConfigured, false);
    assert.equal(status.runnerPolicyStatus, 'AUTHORITY_DISABLED');
  } finally {
    tool?.close();
    f.dispose();
  }
});
test('runtime runner policy preserves an explicitly authorized Full Power command provider', async () => {
  const f = fixture();
  let tool;
  try {
    const config = {
      capabilityProfile: {
        id: 'full-power-runtime',
        tier: 'FULL_POWER',
        explicitlyAuthorized: true,
        grantedCapabilities: [],
        disabledCapabilities: []
      },
      powerMode: {
        enabled: true,
        fullFilesystem: true,
        allowShell: true,
        allowProcessControl: true,
        allowPermanentDelete: false,
        guiControl: { enabled: true }
      },
      durableWorkflows: {
        ...f.base.config.durableWorkflows,
        executionTools: ['read_text'],
        runner: {
          enabled: true,
          autoTick: false,
          provider: { kind: 'command', executable: process.execPath, args: [], timeoutMs: 30000 },
          allowedTools: ['read_text']
        }
      }
    };
    tool = createWorkflowTools({ ...f.base, config });
    const status = await tool.execute('workflow_status', {});
    assert.equal(status.runnerConfigured, true);
    assert.equal(status.runnerPolicyStatus, 'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER');
  } finally {
    tool?.close();
    f.dispose();
  }
});
test('runtime runner policy preserves a trusted injected planner independently of local command configuration', async () => {
  const f = fixture();
  let tool;
  try {
    const config = {
      capabilityProfile: {
        id: 'standard-injected-runtime',
        tier: 'STANDARD',
        explicitlyAuthorized: false,
        grantedCapabilities: [],
        disabledCapabilities: []
      },
      powerMode: { enabled: false, fullFilesystem: false, allowShell: false, allowProcessControl: false },
      durableWorkflows: {
        ...f.base.config.durableWorkflows,
        executionTools: ['read_text'],
        runner: { enabled: true, autoTick: false, allowedTools: ['read_text'] }
      }
    };
    tool = createWorkflowTools({ ...f.base, config, planner: {
      describe: () => ({ kind: 'fixture', available: true, model: 'model-a', reasoningEffort: 'high' }),
      plan: async () => ({ actions: [] })
    } });
    const status = await tool.execute('workflow_status', {});
    assert.equal(status.runnerConfigured, true);
    assert.equal(status.runnerPolicyStatus, 'PRESERVED_INJECTED_PLANNER');
  } finally {
    tool?.close();
    f.dispose();
  }
});

test('explicit engine revocation disables trusted injected planner without dispatch',async()=>{
  const f=fixture();let t;let calls=0;
  try{
    const config={capabilityProfile:{id:'fixture',tier:'STANDARD',explicitlyAuthorized:false,
      disabledCapabilities:['workflow.project_engine']},powerMode:{enabled:false},
      durableWorkflows:{...f.base.config.durableWorkflows,directory:path.join(f.root,'revoked'),
      executionTools:['read_text'],runner:{enabled:true,autoTick:false,allowedTools:['read_text']}}};
    t=createWorkflowTools({...f.base,config,dispatch:async()=>{calls++;throw Error('unexpected dispatch')},
      planner:{describe:()=>({kind:'fixture',available:true}),plan:async()=>{calls++;throw Error('unexpected planner')}}});
    const status=await t.execute('workflow_status',{});
    assert.equal(status.runnerConfigured,false);assert.equal(status.runnerPolicyStatus,'EXPLICITLY_DISABLED');
    await assert.rejects(t.execute('workflow_run_status',{runId:'disabled'}),/WORKFLOW_RUNNER_DISABLED/);
    assert.equal(calls,0);
  }finally{t?.close();f.dispose();}
});

test('workflow scheduler intervals stay finite and within Node timer bounds',()=>{
 const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc-wf-timer-')));
 const create=(intervalMs)=>createWorkflowTools({
  config:{durableWorkflows:{enabled:true,directory:path.join(root,'state'),executionTools:['read_text'],
   scheduler:{enabled:true,intervalMs}}},
  roots:[root],device:'fixture',configSha256:'0'.repeat(64),
  lookup:name=>({name,inputSchema:{type:'object'}}),
  validateSchema:()=>[],dispatch:async()=>({ok:true})
 });
 try{
  let coercions=0;
  const trap={valueOf(){coercions++;throw Error('UNTRUSTED_COERCION');}};
  for(const value of [2147483648,Number.MAX_SAFE_INTEGER,NaN,Infinity,-Infinity,
    -1,0,999,1000.5,'5000',null,trap]){
   let tool=null;
   try{
    assert.throws(()=>{tool=create(value)},/WORKFLOW_SCHEDULER_INTERVAL_INVALID/);
   }finally{tool?.close();}
  }
  assert.equal(coercions,0,'untrusted valueOf must never execute');
  for(const value of [undefined,1000,5000,3_600_000]){
   const tool=create(value);
   try{assert.ok(tool.schedulerTick);}finally{tool.close();}
  }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native-broker FULL_ACCESS keeps the host tier and uses only FULL_POWER workflow authority',async()=>{
 const f=fixture();let t;
 try{
  const config={
   capabilityProfile:{id:'default',tier:'FULL_ACCESS',explicitlyAuthorized:true,
    source:'native-broker-verified-enrollment',persistAcrossUpdates:true,
    disabledCapabilities:[]},
   powerMode:{enabled:true,fullFilesystem:true,allowShell:true},
   durableWorkflows:{enabled:true,directory:path.join(f.root,'native-accepted')}
  };
  t=createWorkflowTools({...f.base,config});
  await t.execute('workflow_create',{id:'native',root:f.root,goal:'Qualified owner workflow',
   acceptance:['Scope retained'],steps:[{id:'one',title:'Inspect'}]});
  const state=(await t.execute('workflow_get',{id:'native'})).state;
  assert.equal(state.authority.tier,'FULL_POWER');
  assert.equal(state.authority.profileId,'default');
  assert.equal(config.capabilityProfile.tier,'FULL_ACCESS');
  assert.equal(config.capabilityProfile.source,'native-broker-verified-enrollment');
 }finally{t?.close();f.dispose();}
});
test('unverified FULL_ACCESS never gains WorkflowStore authority',()=>{
 const f=fixture();
 try{
  const c={capabilityProfile:{id:'default',tier:'FULL_ACCESS',explicitlyAuthorized:true,
     source:'unverified-owner',persistAcrossUpdates:true},
   powerMode:{enabled:true,fullFilesystem:true},
   durableWorkflows:{enabled:true,directory:path.join(f.root,'unverified-owner')}};
  assert.throws(()=>createWorkflowTools({...f.base,config:c}),
   /WORKFLOW_FULL_ACCESS_OWNER_NOT_AUTHORIZED/);
  c.capabilityProfile.source='native-broker-verified-enrollment';
  c.capabilityProfile.explicitlyAuthorized=false;
  assert.throws(()=>createWorkflowTools({...f.base,config:c}),
   /WORKFLOW_FULL_ACCESS_OWNER_NOT_AUTHORIZED/);
 }finally{f.dispose();}
});
