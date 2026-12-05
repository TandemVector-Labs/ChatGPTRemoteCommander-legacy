import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeOllamaEndpoint,probeLocalOllama,selectLocalModel,chooseQualifiedProvider,generateLocalOllama,inspectLocalAiHostResources
} from '../src/local-ai-provider.mjs';

const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json'}});
const catalog={models:[{name:'qwen3:4b-instruct',size:2700000000},{name:'small:latest',size:1234}]};
const fakeTags=async(url,options)=>{assert.equal(url,'http://127.0.0.1:11434/api/tags');assert.equal(options.redirect,'error');return json(catalog);};

test('default uses literal IPv4 loopback with no discovery or cloud',()=>{
  assert.equal(normalizeOllamaEndpoint(),'http://127.0.0.1:11434');
  assert.equal(normalizeOllamaEndpoint('http://[::1]:11434'),'http://[::1]:11434');
});
for(const bad of ['http://localhost:11434','http://192.168.1.2:11434','https://127.0.0.1:11434',
  'http://127.0.0.1:11434/x','http://127.0.0.1:11434/?q=1','http://x:y@127.0.0.1:11434',
  'http://127.0.0.1:11434/#fragment','http://127.0.0.1','file:///etc/passwd']) {
  test('rejects unsafe Ollama base '+bad,()=>assert.throws(()=>normalizeOllamaEndpoint(bad),/LOCAL_AI_ENDPOINT/));
}
test('catalog is actually observed and faithfully listed',async()=>{
  const p=await probeLocalOllama({fetchImpl:fakeTags});
  assert.equal(p.available,true);
  assert.deepEqual(p.models,[{name:'qwen3:4b-instruct',sizeBytes:2700000000},{name:'small:latest',sizeBytes:1234}]);
});
test('network error fails closed with no invented model',async()=>{
  const p=await probeLocalOllama({fetchImpl:async()=>{throw new Error('secret token leak?');}});
  assert.equal(p.available,false);assert.equal(p.reason,'LOCAL_AI_UNAVAILABLE');
  assert.deepEqual(p.models,[]);assert.equal(JSON.stringify(p).includes('secret'),false);
});
test('HTTP error and invalid JSON never claim provider ready',async()=>{
  assert.equal((await probeLocalOllama({fetchImpl:async()=>json({error:'bad'},503)})).reason,'LOCAL_AI_HTTP_STATUS');
  assert.equal((await probeLocalOllama({fetchImpl:async()=>new Response('not json')})).reason,'LOCAL_AI_INVALID_JSON');
});
test('rejects catalog duplicate and malformed entries',async()=>{
  assert.equal((await probeLocalOllama({fetchImpl:async()=>json({models:[{name:'x'},{name:'x'}]})})).reason,'LOCAL_AI_CATALOG_DUPLICATE');
  assert.equal((await probeLocalOllama({fetchImpl:async()=>json({models:[{name:'bad\\nvalue'}]})})).reason,'LOCAL_AI_CATALOG_INVALID');
});
test('response cap rejects oversized body before parse',async()=>{
  const p=await probeLocalOllama({fetchImpl:async()=>new Response('x'.repeat(140000))});
  assert.equal(p.reason,'LOCAL_AI_RESPONSE_TOO_LARGE');
});
test('prioritized available selection and conservative size guard',async()=>{
  const p=await probeLocalOllama({fetchImpl:fakeTags});
  assert.equal(selectLocalModel(p,['unknown','small:latest']).model,'small:latest');
  assert.equal(selectLocalModel(p,['qwen3:4b-instruct'],{maxModelBytes:2000}).ready,false);
  assert.equal(selectLocalModel(p,['small:latest'],{maxModelBytes:2000}).ready,true);
  assert.equal(selectLocalModel({available:false}).reason,'LOCAL_AI_NOT_READY');
});
test('no cloud fallback without explicit three-way qualification',()=>{
  const cloud=[{id:'external',model:'safe-model',ready:true,explicitlyConnected:true,privacyApproved:true}];
  assert.equal(chooseQualifiedProvider({cloudProviders:cloud}).ready,false);
  assert.equal(chooseQualifiedProvider({offlineOnly:false,allowCloudFallback:true,cloudConsent:false,cloudProviders:cloud}).ready,false);
  assert.equal(chooseQualifiedProvider({offlineOnly:false,allowCloudFallback:true,cloudConsent:true,cloudProviders:[{...cloud[0],privacyApproved:false}]}).ready,false);
  assert.deepEqual(chooseQualifiedProvider({offlineOnly:false,allowCloudFallback:true,cloudConsent:true,cloudProviders:cloud}),{
    ready:true,provider:'external',model:'safe-model',scope:'CLOUD_EXPLICIT_CONSENT',reason:'QUALIFIED_CLOUD_PROVIDER_SELECTED'
  });
});
test('verified local model preferred to cloud despite cloud consent',async()=>{
  const localProbe=await probeLocalOllama({fetchImpl:fakeTags});
  const result=chooseQualifiedProvider({localProbe,preferredModels:['small:latest'],offlineOnly:false,allowCloudFallback:true,cloudConsent:true,
    cloudProviders:[{id:'external',model:'remote',ready:true,explicitlyConnected:true,privacyApproved:true}]});
  assert.equal(result.provider,'ollama');assert.equal(result.scope,'LOCAL_LOOPBACK');
});
test('bounded local generate checks installed model and never uses cloud',async()=>{
  let calls=0;
  const fetchImpl=async(url,options)=>{
    calls++;
    assert.ok(url.startsWith('http://127.0.0.1:11434/api/'));
    if(url.endsWith('/api/tags'))return json(catalog);
    assert.equal(url,'http://127.0.0.1:11434/api/generate');
    assert.equal(options.redirect,'error');
    const body=JSON.parse(options.body);
    assert.equal(body.stream,false);assert.equal(body.keep_alive,'0s');
    assert.equal(body.options.num_predict,16);assert.equal(body.model,'small:latest');
    return json({model:'small:latest',response:'READY',done:true,eval_count:2});
  };
  const result=await generateLocalOllama({model:'small:latest',prompt:'Reply READY',numPredict:16,fetchImpl});
  assert.equal(result.response,'READY');assert.equal(result.evalCount,2);assert.equal(calls,2);
});
test('uninstalled model is denied before generation',async()=>{
  let calls=0;
  await assert.rejects(()=>generateLocalOllama({model:'unknown:latest',prompt:'test',fetchImpl:async()=>{calls++;return json(catalog);}}),/LOCAL_AI_MODEL_NOT_INSTALLED/);
  assert.equal(calls,1);
});
test('generation must be complete and output budget enforced',async()=>{
  const fetchImpl=async(url)=>url.endsWith('/api/tags')?json(catalog):json({response:'partial',done:false});
  await assert.rejects(()=>generateLocalOllama({model:'small:latest',prompt:'x',fetchImpl}),/LOCAL_AI_GENERATION_INVALID/);
  await assert.rejects(()=>generateLocalOllama({model:'small:latest',prompt:'x',numPredict:999,fetchImpl}),/LOCAL_AI_OUTPUT_BUDGET_INVALID/);
});

test('Ollama cloud aliases are quarantined even when advertised by local daemon',async()=>{
  const p=await probeLocalOllama({fetchImpl:async()=>json({models:[
    {name:'kimi-k2.7-code:cloud',size:320},
    {name:'glm-5.2:CLOUD',size:290},
    {name:'qwen3:4b-instruct',size:2497293803}
  ]})});
  assert.equal(p.available,true);
  assert.deepEqual(p.models,[{name:'qwen3:4b-instruct',sizeBytes:2497293803}]);
  assert.deepEqual(p.excludedCloudModels,['kimi-k2.7-code:cloud','glm-5.2:CLOUD']);
  assert.equal(selectLocalModel(p,['kimi-k2.7-code:cloud']).ready,false);
  assert.equal(chooseQualifiedProvider({localProbe:p,preferredModels:['glm-5.2:CLOUD']}).ready,false);
  assert.equal(selectLocalModel(p,['qwen3:4b-instruct']).ready,true);
});
test('cannot select a forged cloud model from a caller-supplied local probe',()=>{
  const fake={provider:'ollama',available:true,models:[{name:'glm-5.2:cloud',sizeBytes:290}]};
  assert.equal(selectLocalModel(fake).ready,false);
  assert.equal(chooseQualifiedProvider({localProbe:fake,offlineOnly:true}).ready,false);
});
test('generation refuses cloud aliases before any HTTP requests',async()=>{
  let calls=0;
  await assert.rejects(()=>generateLocalOllama({
    model:'kimi-k2.7-code:cloud',prompt:'this must stay offline',
    fetchImpl:async()=>{calls++;return json(catalog);}
  }),/LOCAL_AI_CLOUD_MODEL_FORBIDDEN/);
  await assert.rejects(()=>generateLocalOllama({
    model:'glm-5.2:CLOUD',prompt:'this must stay offline',
    fetchImpl:async()=>{calls++;return json(catalog);}
  }),/LOCAL_AI_CLOUD_MODEL_FORBIDDEN/);
  assert.equal(calls,0);
});

test('CPU and system RAM observation stays separate from unverified GPU and model fit',()=>{
  const host=inspectLocalAiHostResources({platform:'linux',arch:'x64',systemRamBytes:16*1024**3,
    freeSystemRamBytes:8*1024**3,logicalCpus:8});
  assert.deepEqual(host,{schema:1,platform:'linux',arch:'x64',systemRamBytes:16*1024**3,
    freeSystemRamBytes:8*1024**3,logicalCpus:8,gpuStatus:'NOT_CHECKED',modelFitStatus:'UNVERIFIED'});
  const current=inspectLocalAiHostResources();
  assert.ok(current.systemRamBytes>=current.freeSystemRamBytes);
  assert.ok(current.logicalCpus>=1);
  assert.equal(current.modelFitStatus,'UNVERIFIED');
});
test('invalid resource telemetry cannot qualify a model or host',()=>{
  assert.throws(()=>inspectLocalAiHostResources({systemRamBytes:100,freeSystemRamBytes:101}),/LOCAL_AI_RESOURCE_SNAPSHOT_INVALID/);
  assert.throws(()=>inspectLocalAiHostResources({logicalCpus:0}),/LOCAL_AI_RESOURCE_SNAPSHOT_INVALID/);
  assert.throws(()=>inspectLocalAiHostResources({platform:'unknown-os'}),/LOCAL_AI_RESOURCE_SNAPSHOT_INVALID/);
});


test('generation rejects conflicting Ollama response model identity',async()=>{
  let calls=0;
  const fetchImpl=async url=>{
    calls++;
    return url.endsWith('/api/tags') ? json(catalog) : json({
      model:'another-model:latest',response:'FORGED',done:true,eval_count:1
    });
  };
  await assert.rejects(()=>generateLocalOllama({
    model:'small:latest',prompt:'Reply READY',fetchImpl
  }),/LOCAL_AI_GENERATION_MODEL_MISMATCH/);
  assert.equal(calls,2);
});


test('missing Ollama generation model identity fails closed even on done:true',async()=>{
  let calls=0;
  const fetchImpl=async url=>{
    calls++;
    return url.endsWith('/api/tags')?json(catalog):json({response:'UNATTRIBUTED',done:true});
  };
  await assert.rejects(()=>generateLocalOllama({model:'small:latest',prompt:'Reply READY',fetchImpl}),
    /LOCAL_AI_GENERATION_MODEL_MISMATCH/);
  assert.equal(calls,2);
});


test('Ollama size-suffixed Cloud tags are denied before local execution',async()=>{
  // Official Ollama cloud examples include :480b-cloud and :120b-cloud, not only :cloud.
  const aliases=['qwen3-coder:480b-cloud','gpt-oss:120b-cloud','gpt-oss:20b-cloud','deepseek-v3.1:671b-CLOUD'];
  const probe=await probeLocalOllama({fetchImpl:async()=>json({models:[
    {name:'small:latest',size:1234},...aliases.map(name=>({name,size:0}))
  ]})});
  assert.equal(probe.available,true);
  assert.deepEqual(probe.models,[{name:'small:latest',sizeBytes:1234}]);
  assert.deepEqual(probe.excludedCloudModels,aliases);
  assert.equal(selectLocalModel(probe,aliases).ready,false);
  // Even a forged caller-supplied probe cannot launder remote aliases as local.
  const forged={...probe,models:aliases.map(name=>({name,sizeBytes:0}))};
  assert.equal(selectLocalModel(forged,aliases).ready,false);
  assert.equal(chooseQualifiedProvider({localProbe:forged,preferredModels:aliases}).ready,false);
  let calls=0;
  for(const model of aliases){
    await assert.rejects(()=>generateLocalOllama({model,prompt:'must never reach remote',
      fetchImpl:async()=>{calls++;return json({models:[]});}
    }),/LOCAL_AI_CLOUD_MODEL_FORBIDDEN/);
  }
  assert.equal(calls,0);
});
