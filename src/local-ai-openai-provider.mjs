// V1-09: loopback-only OpenAI-compatible local engines (Colibri, llama.cpp, vLLM, LM Studio, LocalAI).
// No daemon start, model download, cloud call, or caller-supplied credentials.
import {isCloudOllamaModel,normalizeOllamaEndpoint,probeLocalOllama,generateLocalOllama} from './local-ai-provider.mjs';

export const LOCAL_AI_PROVIDER_PORTS=Object.freeze({
  colibri:8000,
  'llama-cpp':8080,
  vllm:8000,
  'lm-studio':1234,
  localai:8080
});
export const LOCAL_AI_PROVIDER_ORDER=Object.freeze([
  'ollama','colibri','llama-cpp','vllm','lm-studio','localai'
]);
const MODEL_NAME=/^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}$/;
const CAPABILITY=/^[a-z][a-z0-9_-]{0,31}$/;
const LOOPBACK_HOSTS=new Set(['127.0.0.1','[::1]']);
const MAX_CATALOG_BYTES=128*1024;
const MAX_GENERATE_BYTES=64*1024;

function failure(code){const e=new Error(code);e.code=code;return e;}
function plain(value){
  return value!==null&&typeof value==='object'&&!Array.isArray(value)
    &&(Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null);
}
function boundedTimeout(value){
  if(!Number.isSafeInteger(value)||value<250||value>60000)throw failure('LOCAL_AI_TIMEOUT_INVALID');
  return value;
}
function checkedApiKey(value){
  if(value===undefined||value===null)return null;
  if(typeof value!=='string'||value.length<1||value.length>4096||/[\r\n\0]/.test(value))
    throw failure('LOCAL_AI_API_KEY_INVALID');
  return value;
}
export function isLocalAiProvider(provider){
  return provider==='ollama'||Object.hasOwn(LOCAL_AI_PROVIDER_PORTS,provider);
}
export function normalizeLocalProviderEndpoint(provider,value){
  if(provider==='ollama')return normalizeOllamaEndpoint(value);
  const port=LOCAL_AI_PROVIDER_PORTS[provider];
  if(!port)throw failure('LOCAL_AI_PROVIDER_INVALID');
  const target=value===undefined?'http://127.0.0.1:'+port:value;
  if(typeof target!=='string'||target.length>256)throw failure('LOCAL_AI_ENDPOINT_INVALID');
  let url;
  try{url=new URL(target);}catch{throw failure('LOCAL_AI_ENDPOINT_INVALID');}
  if(url.protocol!=='http:'||!LOOPBACK_HOSTS.has(url.hostname)||url.username||url.password
    ||url.search||url.hash||url.pathname!=='/'||!url.port
    ||!Number.isSafeInteger(Number(url.port))||Number(url.port)<1||Number(url.port)>65535)
    throw failure('LOCAL_AI_ENDPOINT_NOT_LOOPBACK');
  return url.origin;
}
async function requestJson(base,route,{
  fetchImpl=globalThis.fetch,timeoutMs=3000,payload,maxBytes,apiKey
}={}){
  boundedTimeout(timeoutMs);
  if(typeof fetchImpl!=='function')throw failure('LOCAL_AI_FETCH_UNAVAILABLE');
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>1024*1024)
    throw failure('LOCAL_AI_RESPONSE_BUDGET_INVALID');
  // Loopback alone never authenticates the listening process. Until a
  // native PID+binary+socket attestor exists, NEVER transmit bearer secrets.
  // Preserve the API argument for compatibility but explicitly fail closed.
  if(checkedApiKey(apiKey)!==null)throw failure('LOCAL_AI_BEARER_ENDPOINT_UNATTESTED');
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),timeoutMs);
  timer.unref?.();
  let response;
  try{
    const headers={accept:'application/json'};
    if(payload!==undefined)headers['content-type']='application/json';
    response=await fetchImpl(base+route,{
      method:payload===undefined?'GET':'POST',headers,
      ...(payload===undefined?{}:{body:JSON.stringify(payload)}),
      redirect:'error',signal:controller.signal
    });
    if(!response||typeof response.ok!=='boolean'||!response.body)
      throw failure('LOCAL_AI_INVALID_RESPONSE');
    if(!response.ok)throw failure('LOCAL_AI_HTTP_STATUS');
    const length=response.headers?.get?.('content-length');
    if(length!==null&&length!==undefined&&Number.isFinite(Number(length))&&Number(length)>maxBytes)
      throw failure('LOCAL_AI_RESPONSE_TOO_LARGE');
    const chunks=[];
    let total=0;
    for await(const part of response.body){
      const chunk=Buffer.from(part);
      total+=chunk.byteLength;
      if(total>maxBytes){controller.abort();throw failure('LOCAL_AI_RESPONSE_TOO_LARGE');}
      chunks.push(chunk);
    }
    try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
    catch{throw failure('LOCAL_AI_INVALID_JSON');}
  }catch(error){
    if(error?.code?.startsWith?.('LOCAL_AI_'))throw error;
    if(controller.signal.aborted)throw failure('LOCAL_AI_TIMEOUT');
    throw failure('LOCAL_AI_UNAVAILABLE');
  }finally{clearTimeout(timer);}
}
function parseOpenAiCatalog(data){
  if(!plain(data)||!Array.isArray(data.data)||data.data.length>256)
    throw failure('LOCAL_AI_CATALOG_INVALID');
  const models=[],excludedCloudModels=[],seen=new Set();
  for(const row of data.data){
    if(!plain(row)||typeof row.id!=='string'||!MODEL_NAME.test(row.id))
      throw failure('LOCAL_AI_CATALOG_INVALID');
    if(seen.has(row.id))throw failure('LOCAL_AI_CATALOG_DUPLICATE');
    seen.add(row.id);
    if(isCloudOllamaModel(row.id)){excludedCloudModels.push(row.id);continue;}
    const size=row.size_bytes??row.sizeBytes??row.size??null;
    if(size!==null&&(!Number.isSafeInteger(size)||size<0))throw failure('LOCAL_AI_CATALOG_INVALID');
    const caps=row.capabilities??row.supported_capabilities;
    if(caps!==undefined&&(!Array.isArray(caps)||caps.length>32
      ||caps.some(x=>typeof x!=='string'||!CAPABILITY.test(x))))
      throw failure('LOCAL_AI_CATALOG_INVALID');
    const context=row.context_length??row.max_model_len??row.contextLength??null;
    if(context!==null&&(!Number.isSafeInteger(context)||context<1||context>10000000))
      throw failure('LOCAL_AI_CATALOG_INVALID');
    const item={name:row.id,sizeBytes:size};
    if(caps!==undefined)item.capabilities=[...new Set(caps)];
    if(context!==null)item.contextLength=context;
    if(typeof row.owned_by==='string'&&row.owned_by.length<=128)item.ownedBy=row.owned_by;
    models.push(item);
  }
  return {models,excludedCloudModels};
}
export async function probeLocalOpenAiCompatible({
  provider='colibri',endpoint,fetchImpl,timeoutMs=3000,apiKey
}={}){
  const base=normalizeLocalProviderEndpoint(provider,endpoint);
  if(provider==='ollama'||!Object.hasOwn(LOCAL_AI_PROVIDER_PORTS,provider))
    throw failure('LOCAL_AI_PROVIDER_INVALID');
  try{
    if(provider==='colibri'){
      const health=await requestJson(base,'/health',{
        fetchImpl,timeoutMs,maxBytes:16*1024,apiKey
      });
      if(!plain(health)||health.status!=='ok')throw failure('LOCAL_AI_PROVIDER_NOT_READY');
    }
    const catalog=await requestJson(base,'/v1/models',{
      fetchImpl,timeoutMs,maxBytes:MAX_CATALOG_BYTES,apiKey
    });
    const parsed=parseOpenAiCatalog(catalog);
    return {schema:1,provider,endpoint:base,available:true,reason:'LOCAL_AI_READY',...parsed};
  }catch(error){
    return {schema:1,provider,endpoint:base,available:false,
      reason:error?.code??'LOCAL_AI_UNAVAILABLE',models:[],excludedCloudModels:[]};
  }
}
export function selectLocalProviderModel(probe,preferredModels=[],{
  provider=null,maxModelBytes=null,requiredCapabilities=[],modelCapabilities={},minContextLength=null
}={}){
  if(!probe||!isLocalAiProvider(probe.provider)||probe.available!==true||!Array.isArray(probe.models))
    return {ready:false,reason:'LOCAL_AI_NOT_READY',model:null};
  if(provider!==null&&provider!==probe.provider)
    return {ready:false,reason:'LOCAL_AI_PROVIDER_MISMATCH',model:null};
  if(!Array.isArray(preferredModels)||preferredModels.some(x=>typeof x!=='string'||!MODEL_NAME.test(x)))
    throw failure('LOCAL_AI_PREFERENCES_INVALID');
  if(maxModelBytes!==null&&(!Number.isSafeInteger(maxModelBytes)||maxModelBytes<1))
    throw failure('LOCAL_AI_MODEL_BUDGET_INVALID');
  if(!Array.isArray(requiredCapabilities)||requiredCapabilities.length>32
    ||requiredCapabilities.some(x=>typeof x!=='string'||!CAPABILITY.test(x)))
    throw failure('LOCAL_AI_CAPABILITIES_INVALID');
  if(!plain(modelCapabilities))throw failure('LOCAL_AI_CAPABILITY_MAP_INVALID');
  if(minContextLength!==null&&(!Number.isSafeInteger(minContextLength)||minContextLength<1))
    throw failure('LOCAL_AI_CONTEXT_BUDGET_INVALID');
  const ordered=preferredModels.length?preferredModels:probe.models.map(x=>x?.name);
  const byName=new Map(probe.models.filter(x=>x&&typeof x.name==='string').map(x=>[x.name,x]));
  for(const name of ordered){
    const item=byName.get(name);
    if(!item||isCloudOllamaModel(name)||isCloudOllamaModel(item.name))continue;
    const size=item.sizeBytes??null;
    if(maxModelBytes!==null&&(size===null||size>maxModelBytes))continue;
    const capabilities=Array.isArray(item.capabilities)?item.capabilities:
      (Object.hasOwn(modelCapabilities,name)?modelCapabilities[name]:[]);
    if(!Array.isArray(capabilities)||capabilities.some(x=>typeof x!=='string'||!CAPABILITY.test(x)))
      throw failure('LOCAL_AI_CAPABILITIES_INVALID');
    if(requiredCapabilities.some(cap=>!capabilities.includes(cap)))continue;
    const contextLength=item.contextLength??null;
    if(minContextLength!==null&&(contextLength===null||contextLength<minContextLength))continue;
    return {ready:true,reason:'LOCAL_AI_MODEL_SELECTED',provider:probe.provider,model:name,
      modelSizeBytes:size,capabilities:[...capabilities],contextLength};
  }
  return {ready:false,reason:'LOCAL_AI_NO_ELIGIBLE_MODEL',model:null};
}
export function chooseHybridProvider({
  localProbe,localProbes,preferredProviders=[],preferredModels=[],requiredCapabilities=[],
  modelCapabilities={},maxModelBytes=null,minContextLength=null,
  offlineOnly=true,allowCloudFallback=false,cloudConsent=false,cloudProviders=[]
}={}){
  const candidates=localProbes??(localProbe?[localProbe]:[]);
  if(!Array.isArray(candidates)||candidates.length>16)throw failure('LOCAL_AI_PROVIDER_LIST_INVALID');
  const order=preferredProviders.length?preferredProviders:[...LOCAL_AI_PROVIDER_ORDER];
  if(!Array.isArray(order)||order.length>LOCAL_AI_PROVIDER_ORDER.length
    ||order.some(x=>!isLocalAiProvider(x))||new Set(order).size!==order.length)
    throw failure('LOCAL_AI_PREFERENCES_INVALID');
  for(const provider of order){
    const probe=candidates.find(x=>x?.provider===provider);
    if(!probe)continue;
    const selected=selectLocalProviderModel(probe,preferredModels,{
      provider,maxModelBytes,requiredCapabilities,modelCapabilities,minContextLength
    });
    if(selected.ready)return {ready:true,provider,model:selected.model,scope:'LOCAL_LOOPBACK',
      reason:selected.reason,capabilities:selected.capabilities,contextLength:selected.contextLength};
  }
  if(offlineOnly||!allowCloudFallback||!cloudConsent)
    return {ready:false,provider:null,model:null,reason:'LOCAL_ONLY_OR_CLOUD_NOT_AUTHORIZED'};
  if(!Array.isArray(cloudProviders))throw failure('LOCAL_AI_PROVIDER_LIST_INVALID');
  const eligible=cloudProviders.find(x=>x&&typeof x.id==='string'
    &&/^[a-z][a-z0-9-]{0,63}$/.test(x.id)&&x.ready===true
    &&x.explicitlyConnected===true&&x.privacyApproved===true
    &&typeof x.model==='string'&&MODEL_NAME.test(x.model));
  if(!eligible)return {ready:false,provider:null,model:null,reason:'QUALIFIED_CLOUD_PROVIDER_UNAVAILABLE'};
  return {ready:true,provider:eligible.id,model:eligible.model,
    scope:'CLOUD_EXPLICIT_CONSENT',reason:'QUALIFIED_CLOUD_PROVIDER_SELECTED'};
}
export async function generateLocalOpenAiCompatible({
  provider='colibri',endpoint,model,prompt,numPredict=64,timeoutMs=12000,fetchImpl,apiKey
}={}){
  const base=normalizeLocalProviderEndpoint(provider,endpoint);
  if(!Object.hasOwn(LOCAL_AI_PROVIDER_PORTS,provider))throw failure('LOCAL_AI_PROVIDER_INVALID');
  if(typeof model!=='string'||!MODEL_NAME.test(model))throw failure('LOCAL_AI_MODEL_INVALID');
  if(isCloudOllamaModel(model))throw failure('LOCAL_AI_CLOUD_MODEL_FORBIDDEN');
  if(typeof prompt!=='string'||prompt.length<1||prompt.length>16384||prompt.includes('\0'))
    throw failure('LOCAL_AI_PROMPT_INVALID');
  if(!Number.isSafeInteger(numPredict)||numPredict<1||numPredict>512)
    throw failure('LOCAL_AI_OUTPUT_BUDGET_INVALID');
  boundedTimeout(timeoutMs);
  const current=await probeLocalOpenAiCompatible({
    provider,endpoint:base,fetchImpl,timeoutMs:Math.min(timeoutMs,5000),apiKey
  });
  if(!current.available)throw failure(current.reason);
  const selected=selectLocalProviderModel(current,[model],{provider});
  if(!selected.ready||selected.model!==model)throw failure('LOCAL_AI_MODEL_NOT_INSTALLED');
  const data=await requestJson(base,'/v1/chat/completions',{
    fetchImpl,timeoutMs,maxBytes:MAX_GENERATE_BYTES,apiKey,
    payload:{model,messages:[{role:'user',content:prompt}],max_tokens:numPredict,stream:false}
  });
  if(!plain(data)||data.model!==model||!Array.isArray(data.choices)||data.choices.length!==1)
    throw failure('LOCAL_AI_GENERATION_MODEL_MISMATCH');
  const choice=data.choices[0],message=choice?.message;
  if(!plain(message)||message.role!=='assistant'||typeof message.content!=='string'
    ||message.content.length>32768||message.tool_calls||choice.finish_reason==='tool_calls')
    throw failure('LOCAL_AI_GENERATION_INVALID');
  if(!['stop','length'].includes(choice.finish_reason))
    throw failure('LOCAL_AI_GENERATION_INCOMPLETE');
  return {schema:1,provider,model,response:message.content,done:true,
    finishReason:choice.finish_reason,
    evalCount:Number.isSafeInteger(data.usage?.completion_tokens)&&data.usage.completion_tokens>=0
      ?data.usage.completion_tokens:null};
}
export async function probeLocalProvider({provider='ollama',endpoint,fetchImpl,timeoutMs=3000,apiKey}={}){
  if(provider==='ollama'){
    if(apiKey!==undefined&&apiKey!==null)throw failure('LOCAL_AI_API_KEY_UNSUPPORTED');
    return probeLocalOllama({endpoint,fetchImpl,timeoutMs});
  }
  return probeLocalOpenAiCompatible({provider,endpoint,fetchImpl,timeoutMs,apiKey});
}
export async function generateLocalProvider({provider='ollama',endpoint,model,prompt,numPredict=64,timeoutMs=12000,fetchImpl,apiKey}={}){
  if(provider==='ollama'){
    if(apiKey!==undefined&&apiKey!==null)throw failure('LOCAL_AI_API_KEY_UNSUPPORTED');
    return generateLocalOllama({endpoint,model,prompt,numPredict,timeoutMs,fetchImpl});
  }
  return generateLocalOpenAiCompatible({provider,endpoint,model,prompt,numPredict,timeoutMs,fetchImpl,apiKey});
}
export const probeLocalColibri=options=>probeLocalOpenAiCompatible({...options,provider:'colibri'});
export const probeLocalLlamaCpp=options=>probeLocalOpenAiCompatible({...options,provider:'llama-cpp'});
export const probeLocalVllm=options=>probeLocalOpenAiCompatible({...options,provider:'vllm'});
export const probeLocalLmStudio=options=>probeLocalOpenAiCompatible({...options,provider:'lm-studio'});
export const probeLocalLocalAI=options=>probeLocalOpenAiCompatible({...options,provider:'localai'});
export const generateLocalColibri=options=>generateLocalOpenAiCompatible({...options,provider:'colibri'});
export const generateLocalLlamaCpp=options=>generateLocalOpenAiCompatible({...options,provider:'llama-cpp'});
export const generateLocalVllm=options=>generateLocalOpenAiCompatible({...options,provider:'vllm'});
export const generateLocalLmStudio=options=>generateLocalOpenAiCompatible({...options,provider:'lm-studio'});
export const generateLocalLocalAI=options=>generateLocalOpenAiCompatible({...options,provider:'localai'});
export function localProviderApiKeyEnvironment(provider){
  const names={colibri:'COLI_API_KEY','llama-cpp':'LLAMA_CPP_API_KEY',
    vllm:'VLLM_API_KEY','lm-studio':'LM_STUDIO_API_KEY',localai:'LOCALAI_API_KEY'};
  if(!Object.hasOwn(names,provider))throw failure('LOCAL_AI_PROVIDER_INVALID');
  return names[provider];
}
