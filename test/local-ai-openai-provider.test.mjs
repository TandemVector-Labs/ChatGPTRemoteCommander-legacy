import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LOCAL_AI_PROVIDER_PORTS,LOCAL_AI_PROVIDER_ORDER,normalizeLocalProviderEndpoint,
  probeLocalOpenAiCompatible,probeLocalColibri,probeLocalLlamaCpp,
  generateLocalOpenAiCompatible,generateLocalColibri,generateLocalLlamaCpp,
  selectLocalProviderModel,chooseHybridProvider,probeLocalProvider,
  localProviderApiKeyEnvironment
} from '../src/local-ai-openai-provider.mjs';

function json(data,status=200){
  return new Response(JSON.stringify(data),{
    status,headers:{'content-type':'application/json'}
  });
}
function colibriFetch({models=[{id:'qwen36-35b',context_length:8192,capabilities:['tools','thinking']}],
  chat={model:'qwen36-35b',choices:[{index:0,message:{role:'assistant',content:'READY'},finish_reason:'stop'}],
    usage:{completion_tokens:1}},health={status:'ok'},status=200}={}){
  const calls=[];
  const fetchImpl=async(url,init={})=>{
    calls.push({url,init});
    if(url.endsWith('/health'))return json(health,status);
    if(url.endsWith('/v1/models'))return json({object:'list',data:models},status);
    if(url.endsWith('/v1/chat/completions'))return json(chat,status);
    return json({error:'not found'},404);
  };
  return {fetchImpl,calls};
}

test('local OpenAI-compatible providers have fixed loopback defaults',()=>{
  assert.deepEqual(LOCAL_AI_PROVIDER_PORTS,{
    colibri:8000,'llama-cpp':8080,vllm:8000,'lm-studio':1234,localai:8080
  });
  assert.deepEqual(LOCAL_AI_PROVIDER_ORDER,['ollama','colibri','llama-cpp','vllm','lm-studio','localai']);
  assert.equal(normalizeLocalProviderEndpoint('colibri'),'http://127.0.0.1:8000');
  assert.equal(normalizeLocalProviderEndpoint('llama-cpp'),'http://127.0.0.1:8080');
  assert.equal(normalizeLocalProviderEndpoint('lm-studio'),'http://127.0.0.1:1234');
  assert.equal(normalizeLocalProviderEndpoint('vllm','http://[::1]:8123'),'http://[::1]:8123');
});
test('remote, hostname, wildcard, HTTPS and malformed endpoints are rejected',()=>{
  for(const value of [
    'http://localhost:8000','http://192.168.1.20:8000','http://0.0.0.0:8000',
    'https://127.0.0.1:8000','http://127.0.0.1:8000/path',
    'http://127.0.0.1:8000/?q=1','http://user:pass@127.0.0.1:8000',
    'http://127.0.0.1:0','file:///tmp/colibri'
  ])assert.throws(()=>normalizeLocalProviderEndpoint('colibri',value),e=>
    ['LOCAL_AI_ENDPOINT_INVALID','LOCAL_AI_ENDPOINT_NOT_LOOPBACK'].includes(e.code));
  assert.throws(()=>normalizeLocalProviderEndpoint('unknown'),{code:'LOCAL_AI_PROVIDER_INVALID'});
});
test('Colibri health and model catalog use no unauthenticated bearer',async()=>{
  const {fetchImpl,calls}=colibriFetch();
  const result=await probeLocalColibri({fetchImpl});
  assert.equal(result.available,true);
  assert.equal(result.provider,'colibri');
  assert.equal(result.endpoint,'http://127.0.0.1:8000');
  assert.deepEqual(result.models,[{
    name:'qwen36-35b',sizeBytes:null,capabilities:['tools','thinking'],contextLength:8192
  }]);
  assert.deepEqual(calls.map(x=>new URL(x.url).pathname),['/health','/v1/models']);
  assert.ok(calls.every(x=>!Object.hasOwn(x.init.headers,'authorization')));
});
test('Colibri readiness failure does not proceed to model discovery',async()=>{
  const {fetchImpl,calls}=colibriFetch({health:{status:'restarting'}});
  const result=await probeLocalColibri({fetchImpl});
  assert.equal(result.available,false);
  assert.equal(result.reason,'LOCAL_AI_PROVIDER_NOT_READY');
  assert.equal(calls.length,1);
});
test('unattested loopback bearer never reaches a fake listener, including key failures',async()=>{
  let requests=0;
  const fetchImpl=async()=>{requests++;return json({error:'unauthorized'},401);};
  const key='do-not-log-this-secret';
  const result=await probeLocalColibri({fetchImpl,apiKey:key});
  assert.equal(result.available,false);
  assert.equal(result.reason,'LOCAL_AI_BEARER_ENDPOINT_UNATTESTED');
  assert.ok(!JSON.stringify(result).includes(key));
  await assert.rejects(generateLocalColibri({model:'qwen36-35b',prompt:'SAFE',fetchImpl,apiKey:key}),
    {code:'LOCAL_AI_BEARER_ENDPOINT_UNATTESTED'});
  assert.equal(requests,0,'neither catalog nor inference can deliver a bearer');
});
test('OpenAI-compatible model catalogs exclude cloud aliases and reject duplicates',async()=>{
  const {fetchImpl}=colibriFetch({models:[
    {id:'qwen36-35b',capabilities:['tools']},
    {id:'qwen3.6:cloud'}
  ]});
  const result=await probeLocalColibri({fetchImpl});
  assert.equal(result.available,true);
  assert.deepEqual(result.models.map(x=>x.name),['qwen36-35b']);
  assert.deepEqual(result.excludedCloudModels,['qwen3.6:cloud']);
  const duplicate=await probeLocalColibri({fetchImpl:async url=>
    url.endsWith('/health')?json({status:'ok'}):json({data:[{id:'x'},{id:'x'}]})});
  assert.equal(duplicate.available,false);
  assert.equal(duplicate.reason,'LOCAL_AI_CATALOG_DUPLICATE');
});
test('invalid model metadata fails closed rather than selecting a malformed catalog',async()=>{
  const {fetchImpl}=colibriFetch({models:[{id:'qwen36',context_length:-1}]});
  const result=await probeLocalColibri({fetchImpl});
  assert.equal(result.available,false);
  assert.equal(result.reason,'LOCAL_AI_CATALOG_INVALID');
});
test('llama.cpp uses the OpenAI model route without requiring a Colibri health endpoint',async()=>{
  const calls=[];
  const result=await probeLocalLlamaCpp({fetchImpl:async(url,init)=>{
    calls.push({url,init});
    return json({data:[{id:'Qwen3-4B',owned_by:'llama.cpp'}]});
  }});
  assert.equal(result.available,true);
  assert.equal(result.provider,'llama-cpp');
  assert.equal(result.endpoint,'http://127.0.0.1:8080');
  assert.deepEqual(calls.map(x=>new URL(x.url).pathname),['/v1/models']);
});
test('provider selection enforces capabilities, context and model size budgets',()=>{
  const probe={provider:'colibri',available:true,models:[
    {name:'coder',sizeBytes:20,capabilities:['tools','completion'],contextLength:8192},
    {name:'reasoner',sizeBytes:10,capabilities:['tools','thinking'],contextLength:32768}
  ]};
  const selected=selectLocalProviderModel(probe,['coder','reasoner'],{
    provider:'colibri',requiredCapabilities:['thinking'],maxModelBytes:15,minContextLength:16384
  });
  assert.equal(selected.ready,true);
  assert.equal(selected.model,'reasoner');
  assert.deepEqual(selected.capabilities,['tools','thinking']);
  assert.equal(selectLocalProviderModel(probe,['reasoner'],{
    provider:'ollama'
  }).reason,'LOCAL_AI_PROVIDER_MISMATCH');
  assert.equal(selectLocalProviderModel(probe,['reasoner'],{
    requiredCapabilities:['vision']
  }).ready,false);
});
test('capability metadata can be supplied from a verified model registry',()=>{
  const probe={provider:'colibri',available:true,models:[{name:'qwen36',sizeBytes:null}]};
  const selected=selectLocalProviderModel(probe,['qwen36'],{
    modelCapabilities:{qwen36:['tools','thinking']},requiredCapabilities:['thinking']
  });
  assert.equal(selected.ready,true);
  assert.deepEqual(selected.capabilities,['tools','thinking']);
  assert.equal(selectLocalProviderModel(probe,['qwen36'],{
    maxModelBytes:100
  }).ready,false);
});
test('hybrid selection prefers the configured local provider and never silently falls back to cloud',()=>{
  const ollama={provider:'ollama',available:true,models:[{name:'qwen3:4b',sizeBytes:4,capabilities:['completion']}]};
  const colibri={provider:'colibri',available:true,models:[{name:'qwen36-35b',sizeBytes:35,capabilities:['tools','thinking']}]};
  const local=chooseHybridProvider({
    localProbes:[ollama,colibri],preferredProviders:['colibri','ollama'],
    preferredModels:['qwen36-35b'],requiredCapabilities:['thinking']
  });
  assert.equal(local.ready,true);
  assert.equal(local.provider,'colibri');
  assert.equal(local.scope,'LOCAL_LOOPBACK');
  const offline=chooseHybridProvider({
    localProbes:[],offlineOnly:true,allowCloudFallback:true,cloudConsent:true,
    cloudProviders:[{id:'openai',model:'gpt-5',ready:true,explicitlyConnected:true,privacyApproved:true}]
  });
  assert.equal(offline.ready,false);
  assert.equal(offline.reason,'LOCAL_ONLY_OR_CLOUD_NOT_AUTHORIZED');
});
test('cloud fallback is declarative and requires explicit connection and privacy approval',()=>{
  const cloud=[{id:'openai',model:'gpt-5',ready:true,explicitlyConnected:true,privacyApproved:true}];
  const denied=chooseHybridProvider({localProbes:[],offlineOnly:false,allowCloudFallback:true,cloudConsent:false,cloudProviders:cloud});
  assert.equal(denied.ready,false);
  const approved=chooseHybridProvider({localProbes:[],offlineOnly:false,allowCloudFallback:true,cloudConsent:true,cloudProviders:cloud});
  assert.equal(approved.ready,true);
  assert.equal(approved.scope,'CLOUD_EXPLICIT_CONSENT');
  assert.equal(approved.provider,'openai');
});
test('Colibri generation sends bounded non-streaming OpenAI payload and returns exact model identity',async()=>{
  const {fetchImpl,calls}=colibriFetch();
  const result=await generateLocalColibri({
    model:'qwen36-35b',prompt:'Reply with READY only.',numPredict:16,fetchImpl
  });
  assert.equal(result.provider,'colibri');
  assert.equal(result.model,'qwen36-35b');
  assert.equal(result.response,'READY');
  assert.equal(result.done,true);
  assert.equal(result.finishReason,'stop');
  const request=calls.at(-1);
  assert.equal(new URL(request.url).pathname,'/v1/chat/completions');
  assert.equal(Object.hasOwn(request.init.headers,'authorization'),false);
  const payload=JSON.parse(request.init.body);
  assert.equal(payload.model,'qwen36-35b');
  assert.equal(payload.max_tokens,16);
  assert.equal(payload.stream,false);
  assert.deepEqual(payload.messages,[{role:'user',content:'Reply with READY only.'}]);
  assert.ok(!JSON.stringify(result).includes('unit-test-secret'));
});
test('generation refuses cloud model aliases before any provider HTTP request',async()=>{
  let calls=0;
  await assert.rejects(generateLocalColibri({
    model:'qwen3.6:cloud',prompt:'No remote route.',fetchImpl:async()=>{calls++;return json({});}
  }),{code:'LOCAL_AI_CLOUD_MODEL_FORBIDDEN'});
  assert.equal(calls,0);
});
test('generation rejects model identity mismatch, incomplete response and tool calls',async()=>{
  const mismatch=colibriFetch({chat:{model:'other',choices:[{message:{role:'assistant',content:'x'},finish_reason:'stop'}]}});
  await assert.rejects(generateLocalColibri({
    model:'qwen36-35b',prompt:'x',fetchImpl:mismatch.fetchImpl
  }),{code:'LOCAL_AI_GENERATION_MODEL_MISMATCH'});
  const incomplete=colibriFetch({chat:{model:'qwen36-35b',choices:[{message:{role:'assistant',content:'x'},finish_reason:null}]}});
  await assert.rejects(generateLocalColibri({
    model:'qwen36-35b',prompt:'x',fetchImpl:incomplete.fetchImpl
  }),{code:'LOCAL_AI_GENERATION_INCOMPLETE'});
  const tools=colibriFetch({chat:{model:'qwen36-35b',choices:[{message:{role:'assistant',content:'',tool_calls:[{}]},finish_reason:'tool_calls'}]}});
  await assert.rejects(generateLocalColibri({
    model:'qwen36-35b',prompt:'x',fetchImpl:tools.fetchImpl
  }),{code:'LOCAL_AI_GENERATION_INVALID'});
});
test('API-key environment mapping is fixed and does not expose credentials',()=>{
  assert.equal(localProviderApiKeyEnvironment('colibri'),'COLI_API_KEY');
  assert.equal(localProviderApiKeyEnvironment('llama-cpp'),'LLAMA_CPP_API_KEY');
  assert.throws(()=>localProviderApiKeyEnvironment('ollama'),{code:'LOCAL_AI_PROVIDER_INVALID'});
});
test('Ollama dispatch refuses a bearer key rather than silently ignoring it',async()=>{
  await assert.rejects(probeLocalProvider({provider:'ollama',apiKey:'secret'}),{
    code:'LOCAL_AI_API_KEY_UNSUPPORTED'
  });
});
