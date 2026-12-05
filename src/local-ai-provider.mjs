// V1-09: loopback-only, opt-in Ollama adapter; no daemon start, credential access or cloud calls.
import os from 'node:os';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
const MODEL_NAME = /^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}$/;
const CAPABILITY = /^[a-z][a-z0-9_-]{0,31}$/;
// Ollama :cloud aliases route prompts to a remote provider, even through the loopback API.
// Ollama cloud aliases include both :cloud and sized tags such as :120b-cloud.
const CLOUD_MODEL_TAG = /:(?:[a-z0-9._+-]+-)?cloud$/i;
export function isCloudOllamaModel(model) {
  return typeof model === 'string' && CLOUD_MODEL_TAG.test(model);
}
const MAX_CATALOG_BYTES = 128 * 1024;
const MAX_GENERATE_BYTES = 64 * 1024;

function failure(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

export function normalizeOllamaEndpoint(value = 'http://127.0.0.1:11434') {
  if (typeof value !== 'string' || value.length > 256) throw failure('LOCAL_AI_ENDPOINT_INVALID');
  let url;
  try { url = new URL(value); } catch { throw failure('LOCAL_AI_ENDPOINT_INVALID'); }
  if (url.protocol !== 'http:' || !LOOPBACK_HOSTS.has(url.hostname)
      || url.username || url.password || url.search || url.hash || url.pathname !== '/'
      || !url.port || !Number.isSafeInteger(Number(url.port))
      || Number(url.port) < 1 || Number(url.port) > 65535) {
    throw failure('LOCAL_AI_ENDPOINT_NOT_LOOPBACK');
  }
  return url.origin;
}

function boundedTimeout(timeoutMs) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 250 || timeoutMs > 60000) {
    throw failure('LOCAL_AI_TIMEOUT_INVALID');
  }
  return timeoutMs;
}

async function requestJson(base, route, {fetchImpl = globalThis.fetch, timeoutMs = 3000, payload, maxBytes} = {}) {
  boundedTimeout(timeoutMs);
  if (typeof fetchImpl !== 'function') throw failure('LOCAL_AI_FETCH_UNAVAILABLE');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  let response;
  try {
    response = await fetchImpl(base + route, {
      method: payload === undefined ? 'GET' : 'POST',
      headers: payload === undefined ? {accept:'application/json'} : {accept:'application/json','content-type':'application/json'},
      ...(payload === undefined ? {} : {body:JSON.stringify(payload)}),
      redirect:'error',
      signal:controller.signal
    });
    if (!response || typeof response.ok !== 'boolean' || !response.body) throw failure('LOCAL_AI_INVALID_RESPONSE');
    if (!response.ok) throw failure('LOCAL_AI_HTTP_STATUS');
    const length = response.headers?.get?.('content-length');
    if (length !== null && length !== undefined && Number.isFinite(Number(length)) && Number(length) > maxBytes) {
      throw failure('LOCAL_AI_RESPONSE_TOO_LARGE');
    }
    const chunks = [];
    let total = 0;
    for await (const part of response.body) {
      const chunk = Buffer.from(part);
      total += chunk.byteLength;
      if (total > maxBytes) {
        controller.abort();
        throw failure('LOCAL_AI_RESPONSE_TOO_LARGE');
      }
      chunks.push(chunk);
    }
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { throw failure('LOCAL_AI_INVALID_JSON'); }
  } catch (error) {
    if (error?.code?.startsWith?.('LOCAL_AI_')) throw error;
    if (controller.signal.aborted) throw failure('LOCAL_AI_TIMEOUT');
    throw failure('LOCAL_AI_UNAVAILABLE');
  } finally {
    clearTimeout(timer);
  }
}

function parseCatalog(data) {
  if (!data || !Array.isArray(data.models) || data.models.length > 256) {
    throw failure('LOCAL_AI_CATALOG_INVALID');
  }
  const models = [];
  const excludedCloudModels = [];
  const seen = new Set();
  for (const model of data.models) {
    if (!model || typeof model.name !== 'string' || !MODEL_NAME.test(model.name)
        || (model.size !== undefined && (!Number.isSafeInteger(model.size) || model.size < 0))) {
      throw failure('LOCAL_AI_CATALOG_INVALID');
    }
    if (seen.has(model.name)) throw failure('LOCAL_AI_CATALOG_DUPLICATE');
    seen.add(model.name);
    if (isCloudOllamaModel(model.name)) {
      excludedCloudModels.push(model.name);
      continue;
    }
    const item = {name:model.name,sizeBytes:model.size ?? null};
    if (model.capabilities !== undefined) {
      if (!Array.isArray(model.capabilities) || model.capabilities.length > 32
          || model.capabilities.some(x=>typeof x!=='string'||!CAPABILITY.test(x))) {
        throw failure('LOCAL_AI_CATALOG_INVALID');
      }
      item.capabilities=[...new Set(model.capabilities)];
    }
    if (model.details !== undefined && model.details !== null) {
      if (typeof model.details!=='object' || Array.isArray(model.details)) {
        throw failure('LOCAL_AI_CATALOG_INVALID');
      }
      const details=model.details;
      if (typeof details.family==='string' && details.family.length<=128) item.family=details.family;
      if (typeof details.format==='string' && details.format.length<=64) item.format=details.format;
      if (typeof details.parameter_size==='string' && details.parameter_size.length<=64) item.parameterSize=details.parameter_size;
      if (typeof details.quantization_level==='string' && details.quantization_level.length<=64) item.quantizationLevel=details.quantization_level;
      const context=details.context_length ?? model.context_length;
      if (context!==undefined) {
        if (!Number.isSafeInteger(context)||context<1||context>10000000) throw failure('LOCAL_AI_CATALOG_INVALID');
        item.contextLength=context;
      }
    }
    models.push(item);
  }
  return {models,excludedCloudModels};
}

export async function probeLocalOllama({endpoint, fetchImpl, timeoutMs = 3000} = {}) {
  const base = normalizeOllamaEndpoint(endpoint);
  try {
    const catalog = await requestJson(base, '/api/tags', {fetchImpl,timeoutMs,maxBytes:MAX_CATALOG_BYTES});
    const {models,excludedCloudModels} = parseCatalog(catalog);
    return {schema:1,provider:'ollama',endpoint:base,available:true,reason:'LOCAL_AI_READY',models,excludedCloudModels};
  } catch(error) {
    return {schema:1,provider:'ollama',endpoint:base,available:false,reason:error?.code ?? 'LOCAL_AI_UNAVAILABLE',models:[],excludedCloudModels:[]};
  }
}

export function inspectLocalAiHostResources({
  platform = process.platform, arch = process.arch,
  systemRamBytes = os.totalmem(), freeSystemRamBytes = os.freemem(),
  logicalCpus = os.availableParallelism()
} = {}) {
  if (!['win32','linux','darwin'].includes(platform) || !['x64','arm64','ia32','arm'].includes(arch)
      || !Number.isSafeInteger(systemRamBytes) || systemRamBytes < 1
      || !Number.isSafeInteger(freeSystemRamBytes) || freeSystemRamBytes < 0
      || freeSystemRamBytes > systemRamBytes
      || !Number.isSafeInteger(logicalCpus) || logicalCpus < 1) {
    throw failure('LOCAL_AI_RESOURCE_SNAPSHOT_INVALID');
  }
  // RAM counters are physical host observations, not an inference capacity guarantee.
  // GPU/VRAM, model runtime overhead and active concurrency are not attested here.
  return {schema:1,platform,arch,systemRamBytes,freeSystemRamBytes,logicalCpus,
    gpuStatus:'NOT_CHECKED',modelFitStatus:'UNVERIFIED'};
}

export function selectLocalModel(probe, preferredModels = [], {maxModelBytes = null} = {}) {
  if (!probe || probe.provider !== 'ollama' || probe.available !== true || !Array.isArray(probe.models)) {
    return {ready:false,reason:'LOCAL_AI_NOT_READY',model:null};
  }
  if (!Array.isArray(preferredModels) || preferredModels.some(x=>typeof x!=='string'||!MODEL_NAME.test(x))) {
    throw failure('LOCAL_AI_PREFERENCES_INVALID');
  }
  if (maxModelBytes !== null && (!Number.isSafeInteger(maxModelBytes) || maxModelBytes < 1)) {
    throw failure('LOCAL_AI_MODEL_BUDGET_INVALID');
  }
  const ordered = preferredModels.length ? preferredModels : probe.models.map(x=>x.name);
  const byName = new Map(probe.models.map(x=>[x.name,x]));
  for (const name of ordered) {
    const item = byName.get(name);
    if (!item || isCloudOllamaModel(name) || isCloudOllamaModel(item.name)) continue;
    // Disk model size is only a coarse preflight; never claim it proves RAM/VRAM capacity.
    if (maxModelBytes !== null && (item.sizeBytes === null || item.sizeBytes > maxModelBytes)) continue;
    return {ready:true,reason:'LOCAL_AI_MODEL_SELECTED',model:name,modelSizeBytes:item.sizeBytes};
  }
  return {ready:false,reason:'LOCAL_AI_NO_ELIGIBLE_MODEL',model:null};
}

export function chooseQualifiedProvider({localProbe,preferredModels=[],offlineOnly=true,allowCloudFallback=false,cloudConsent=false,cloudProviders=[]}={}) {
  const local=selectLocalModel(localProbe,preferredModels);
  if (local.ready) return {ready:true,provider:'ollama',model:local.model,scope:'LOCAL_LOOPBACK',reason:local.reason};
  if (offlineOnly || !allowCloudFallback || !cloudConsent) {
    return {ready:false,provider:null,model:null,reason:'LOCAL_ONLY_OR_CLOUD_NOT_AUTHORIZED'};
  }
  if (!Array.isArray(cloudProviders)) throw failure('LOCAL_AI_PROVIDER_LIST_INVALID');
  const eligible=cloudProviders.find(x=>x && typeof x.id==='string'
      && /^[a-z][a-z0-9-]{0,63}$/.test(x.id)
      && x.ready===true && x.explicitlyConnected===true && x.privacyApproved===true
      && typeof x.model==='string' && MODEL_NAME.test(x.model));
  if (!eligible) return {ready:false,provider:null,model:null,reason:'QUALIFIED_CLOUD_PROVIDER_UNAVAILABLE'};
  // Declarative routing only; this module never invokes a remote/cloud endpoint.
  return {ready:true,provider:eligible.id,model:eligible.model,scope:'CLOUD_EXPLICIT_CONSENT',reason:'QUALIFIED_CLOUD_PROVIDER_SELECTED'};
}

export async function generateLocalOllama({endpoint,model,prompt,numPredict=64,timeoutMs=12000,fetchImpl}={}) {
  const base=normalizeOllamaEndpoint(endpoint);
  if (typeof model!=='string' || !MODEL_NAME.test(model)) throw failure('LOCAL_AI_MODEL_INVALID');
  if (isCloudOllamaModel(model)) throw failure('LOCAL_AI_CLOUD_MODEL_FORBIDDEN');
  if (typeof prompt!=='string' || prompt.length<1 || prompt.length>16384 || prompt.includes('\0')) {
    throw failure('LOCAL_AI_PROMPT_INVALID');
  }
  if (!Number.isSafeInteger(numPredict) || numPredict<1 || numPredict>512) throw failure('LOCAL_AI_OUTPUT_BUDGET_INVALID');
  const current=await probeLocalOllama({endpoint:base,fetchImpl,timeoutMs:Math.min(timeoutMs,5000)});
  if (!current.available) throw failure(current.reason);
  if (!current.models.some(x=>x.name===model)) throw failure('LOCAL_AI_MODEL_NOT_INSTALLED');
  const data=await requestJson(base,'/api/generate',{
    fetchImpl,timeoutMs,maxBytes:MAX_GENERATE_BYTES,
    payload:{model,prompt,stream:false,options:{num_predict:numPredict},keep_alive:'0s'}
  });
  if (!data || typeof data.response!=='string' || data.response.length>32768 || data.done!==true) {
    throw failure('LOCAL_AI_GENERATION_INVALID');
  }
  // An Ollama generation result must identify the exact authorized local model.
  // Missing identity is not evidence that the returned output came from it.
  if (data.model !== model) {
    throw failure('LOCAL_AI_GENERATION_MODEL_MISMATCH');
  }
  return {schema:1,provider:'ollama',model,response:data.response,done:true,
    evalCount:Number.isSafeInteger(data.eval_count)&&data.eval_count>=0 ? data.eval_count : null};
}
