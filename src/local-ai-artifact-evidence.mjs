// V1-09: immutable host-owned provenance for local model runtimes.
// The caller cannot supply or override this evidence; a platform attestor must prove it.
import {createHash} from 'node:crypto';

const SHA256=/^[a-f0-9]{64}$/;
const MODEL=/^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}$/;
const PATH=/^(?:[A-Za-z]:\\|\/)[^\0\r\n]{1,1023}$/;
const ALLOWED=new Set([
  'schema','provider','modelId','binarySha256','modelSha256','cudaSha256','launcherSha256',
  'pythonSha256','serverSha256','manifestSha256','modelManifestSha256','binaryPath','modelPath',
  'cudaPath','launcherPath','pythonPath','serverPath','manifestPath','modelManifestPath',
  'runtimeVersion','sourceCommit','backend','gpu','architecture','binarySizeBytes','modelSizeBytes',
  'cudaSizeBytes','pythonSizeBytes','serverSizeBytes','modelManifestSizeBytes','binaryMtimeUtc',
  'modelMtimeUtc','cudaMtimeUtc','manifestMtimeUtc','serverMtimeUtc','modelManifestMtimeUtc'
]);
function fail(code){const e=new Error(code);e.code=code;throw e;}
function plain(value){return value!==null&&typeof value==='object'&&!Array.isArray(value)
  &&(Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null);}
function validDate(value){
  return typeof value==='string'&&value.length>=10&&value.length<=64&&Number.isFinite(Date.parse(value));
}
export function normalizeLocalAiArtifactEvidence(value,provider){
  if(provider==='ollama'&&(value===undefined||value===null))return null;
  if(!plain(value)||value.schema!==1||value.provider!==provider)
    fail('LOCAL_AI_ARTIFACT_EVIDENCE_REQUIRED');
  for(const key of Reflect.ownKeys(value)){
    if(typeof key!=='string'||!ALLOWED.has(key))fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
    const descriptor=Object.getOwnPropertyDescriptor(value,key);
    if(!descriptor||!descriptor.enumerable||!Object.hasOwn(descriptor,'value'))
      fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
  }
  if(typeof value.modelId!=='string'||!MODEL.test(value.modelId)
    ||typeof value.binarySha256!=='string'||!SHA256.test(value.binarySha256)
    ||typeof value.modelSha256!=='string'||!SHA256.test(value.modelSha256))
    fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
  if(provider!=='ollama'&&(
    typeof value.binaryPath!=='string'||!PATH.test(value.binaryPath)
    ||typeof value.modelPath!=='string'||!PATH.test(value.modelPath)
    ||!Number.isSafeInteger(value.binarySizeBytes)||value.binarySizeBytes<1
    ||!Number.isSafeInteger(value.modelSizeBytes)||value.modelSizeBytes<1
    ||!validDate(value.binaryMtimeUtc)||!validDate(value.modelMtimeUtc)
  ))fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
  const out={schema:1,provider,modelId:value.modelId,
    binarySha256:value.binarySha256,modelSha256:value.modelSha256};
  for(const key of ['cudaSha256','launcherSha256','pythonSha256','serverSha256',
    'manifestSha256','modelManifestSha256']){
    const item=value[key];
    if(item!==undefined&&item!==null){
      if(typeof item!=='string'||!SHA256.test(item))fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      out[key]=item;
    }
  }
  for(const key of ['binaryPath','modelPath','cudaPath','launcherPath','pythonPath',
    'serverPath','manifestPath','modelManifestPath']){
    const item=value[key];
    if(item!==undefined&&item!==null){
      if(typeof item!=='string'||!PATH.test(item))fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      out[key]=item;
    }
  }
  for(const key of ['runtimeVersion','sourceCommit','backend','gpu','architecture']){
    const item=value[key];
    if(item!==undefined&&item!==null){
      if(typeof item!=='string'||item.length<1||item.length>256)fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      if(key==='sourceCommit'&&!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(item))
        fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      out[key]=item;
    }
  }
  for(const key of ['binarySizeBytes','modelSizeBytes','cudaSizeBytes','pythonSizeBytes',
    'serverSizeBytes','modelManifestSizeBytes']){
    const item=value[key];
    if(item!==undefined&&item!==null){
      if(!Number.isSafeInteger(item)||item<1)fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      out[key]=item;
    }
  }
  for(const key of ['binaryMtimeUtc','modelMtimeUtc','cudaMtimeUtc','manifestMtimeUtc',
    'serverMtimeUtc','modelManifestMtimeUtc']){
    const item=value[key];
    if(item!==undefined&&item!==null){
      if(!validDate(item))fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
      out[key]=item;
    }
  }
  return Object.freeze(out);
}
export function localAiArtifactEvidenceDigest(evidence){
  if(evidence===null)return 'none';
  if(!plain(evidence)||evidence.schema!==1)fail('LOCAL_AI_ARTIFACT_EVIDENCE_INVALID');
  const canonical=Object.keys(evidence).sort().map(k=>[k,evidence[k]]);
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}
export function matchesLocalAiArtifactProof(proof,evidence,digest){
  if(!plain(proof))return false;
  if(evidence===null)return proof.provider===undefined||proof.provider==='ollama';
  if(proof.provider!==evidence.provider||proof.modelId!==evidence.modelId
    ||proof.binarySha256!==evidence.binarySha256||proof.modelSha256!==evidence.modelSha256
    ||proof.artifactEvidenceSha256!==digest)return false;
  for(const key of ['cudaSha256','launcherSha256','pythonSha256','serverSha256',
    'manifestSha256','modelManifestSha256']){
    if(evidence[key]!==undefined&&proof[key]!==evidence[key])return false;
  }
  return true;
}
export function localAiArtifactEvidenceSummary(evidence){
  if(evidence===null)return {provider:'ollama',artifactAttestation:'LEGACY_OWNER_PROCESS_ONLY'};
  return {provider:evidence.provider,modelId:evidence.modelId,
    binarySha256:evidence.binarySha256,modelSha256:evidence.modelSha256,
    ...(evidence.cudaSha256?{cudaSha256:evidence.cudaSha256}:{}),
    ...(evidence.launcherSha256?{launcherSha256:evidence.launcherSha256}:{}),
    ...(evidence.serverSha256?{serverSha256:evidence.serverSha256}:{}),
    ...(evidence.modelManifestSha256?{modelManifestSha256:evidence.modelManifestSha256}:{}),
    ...(evidence.runtimeVersion?{runtimeVersion:evidence.runtimeVersion}:{}),
    ...(evidence.backend?{backend:evidence.backend}:{}),
    artifactAttestation:'EXACT_HASHES_REQUIRED'};
}
