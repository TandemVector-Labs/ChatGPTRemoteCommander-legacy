import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {once} from 'node:events';
import {WorkflowStore} from '../src/workflow-store.mjs';
import {processContainmentAvailable} from '../src/process-containment.mjs';
import {runContainedLocalAiInference} from '../src/local-ai-contained-inference.mjs';
const model='qwen3:4b-instruct';
const fakeScope=()=>({workflowId:'qa',stepId:'one',operationId:'qa-only',rootFingerprint:'a'.repeat(64),revision:1,leaseId:'b'.repeat(64),fencingToken:1});
test('contained local AI denies cloud aliases and missing owner-bound workflow scope before dispatch',async()=>{
 let executed=0;const attempted=async()=>{executed++;throw Error('UNEXPECTED_EXECUTION');};
 const args={provider:'ollama',endpoint:'http://127.0.0.1:11434',prompt:'SAFE',workflowScope:fakeScope(),runContained:attempted};
 await assert.rejects(runContainedLocalAiInference({...args,model:'fake:cloud'}),/LOCAL_AI_CONTAINED_ARGUMENTS_INVALID/);
 await assert.rejects(runContainedLocalAiInference({...args,model,workflowScope:null}),/LOCAL_AI_CONTAINMENT_SCOPE_REQUIRED/);
 await assert.rejects(runContainedLocalAiInference({...args,model,endpoint:'https://remote.invalid'}),/LOCAL_AI_ENDPOINT_NOT_LOOPBACK/);
 assert.equal(executed,0);
});
test('unattested API keys are rejected before worker stdin or PATH-controlled helper receives input',async()=>{
 let launches=0;
 const denied=()=>{launches++;throw Error('MUST_NOT_EXECUTE');};
 for(const provider of ['colibri','llama-cpp','ollama']){
  await assert.rejects(runContainedLocalAiInference({provider,apiKey:'SYNTHETIC_TEST_KEY',
   endpoint:'http://127.0.0.1:8000',model:'synthetic-local',prompt:'SAFE',
   workflowScope:fakeScope(),runContained:denied}),
   {code:'LOCAL_AI_BEARER_ENDPOINT_UNATTESTED'});
 }
 assert.equal(launches,0,'no helper, network, or stdin should receive a key');
});
test('contained worker refuses fabricated cessation proofs and does not inherit ambient secrets',async()=>{
 let observed=null;const args={provider:'ollama',endpoint:'http://127.0.0.1:11434',model,prompt:'SAFE',workflowScope:fakeScope(),
 runContained:async opts=>{observed=opts;return {exitCode:0,timedOut:false,isError:false,truncated:false,stdout:JSON.stringify({provider:'ollama',model,done:true,response:'READY'}),processCessationProof:{...fakeScope(),activeProcesses:0,verified:true}};}};
 await assert.rejects(runContainedLocalAiInference(args),/LOCAL_AI_CONTAINMENT_PROOF_INVALID/);
 assert.equal(observed.program,process.execPath);
 assert.deepEqual(observed.args.map(x=>path.basename(x)),['local-ai-contained-worker.mjs']);
 assert.equal(typeof observed.input,'string');
 assert.equal(JSON.parse(observed.input).prompt,'SAFE');
 assert.equal('OPENAI_API_KEY' in observed.env,false);
 assert.equal('GITHUB_TOKEN' in observed.env,false);
 assert.equal('GH_TOKEN' in observed.env,false);
});
test('real Linux cgroup Worker + SQLite WorkflowStore record one loopback model effect and replay safely',async t=>{
 if(process.platform!=='linux'||!(await processContainmentAvailable()))return t.skip('requires owner systemd + cgroup native fencing');
 const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-workflow-contained-ai-')));
 let store=null,generationCalls=0,probeCalls=0,dispatchCount=0;
 const server=http.createServer(async(req,res)=>{
  res.setHeader('content-type','application/json');
  if(req.url==='/api/tags'&&req.method==='GET'){
   probeCalls++;res.end(JSON.stringify({models:[{name:model,size:1234}]}));return;
  }
  if(req.url==='/api/generate'&&req.method==='POST'){
   let body='';for await(const chunk of req){body+=chunk.toString('utf8');if(body.length>16384){res.writeHead(413);res.end();return;}}
   const payload=JSON.parse(body);
   assert.equal(payload.model,model);assert.equal(payload.prompt,'QA READY');
   assert.equal(payload.stream,false);assert.equal(payload.keep_alive,'0s');
   generationCalls++;res.end(JSON.stringify({model,response:'READY',done:true,eval_count:1}));return;
  }
  res.writeHead(404);res.end('{}');
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 try{
  store=new WorkflowStore({directory:path.join(root,'state'),rootLeaseDirectory:path.join(root,'root-leases'),allowedRoots:[root],device:'qa-host',configSha256:'2'.repeat(64),authority:{profileId:'qa-profile',tier:'STANDARD'}});
  store.create({id:'localai',root,goal:'Synthetic model one native process under durable journal',acceptance:['Exact one effect'],steps:[{id:'infer',title:'Synthetic provider one-shot'}]});
  const input={id:'localai',stepId:'infer',expectedRevision:1,tool:'local_ai_generate',arguments:{requestId:'synthetic-local-only',model,prompt:'QA READY'}};
  const endpoint='http://127.0.0.1:'+server.address().port;
  const first=await store.call(input,{validate:async()=>{},dispatch:async(_tool,_args,_state,scope)=>{
   dispatchCount++;return runContainedLocalAiInference({provider:'ollama',endpoint,model,prompt:'QA READY',numPredict:8,workflowScope:scope});
  }});
  const second=await store.call(input,{validate:async()=>{throw Error('REPLAY_VALIDATE');},dispatch:async()=>{throw Error('REPLAY_DISPATCH');}});
  assert.equal(first.outcome,'RECORDED_NOT_VALIDATED');
  assert.equal(first.operation.status,'EXECUTED');
  assert.equal(first.result.response,'READY');
  assert.equal(first.receipt.processCessationProof.activeProcesses,0);
  assert.equal(first.receipt.processCessationProof.provider,'systemd-service-exit-type-cgroup');
  assert.equal(second.cachedReceipt,true);
  assert.equal(store.get('localai').state.steps[0].status,'recorded');
  assert.equal(dispatchCount,1);assert.equal(probeCalls,1);assert.equal(generationCalls,1);
 }finally{store?.close();await new Promise(resolve=>server.close(resolve));fs.rmSync(root,{recursive:true,force:true});}
});
