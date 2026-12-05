// One bounded local-model RPC, executed only inside the native workflow process fence.
// This is an internal primitive, not an MCP route or an authorization decision.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {isCloudOllamaModel} from './local-ai-provider.mjs';
import {isLocalAiProvider,normalizeLocalProviderEndpoint} from './local-ai-openai-provider.mjs';
import {runContainedProjectCommand,isTrustedProcessCessationProof} from './process-containment.mjs';

const MODEL=/^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}$/;
const SCRIPT=fileURLToPath(new URL('../tools/local-ai-contained-worker.mjs',import.meta.url));
const deny=code=>{throw Object.assign(new Error(code),{code});};
const scopeOK=s=>s&&typeof s==='object'
 &&['workflowId','stepId','operationId'].every(k=>typeof s[k]==='string'&&s[k].length>0)
 &&/^[a-f0-9]{64}$/.test(s.rootFingerprint??'')
 &&Number.isSafeInteger(s.revision)&&s.revision>=0
 &&/^[a-f0-9]{64}$/.test(s.leaseId??'')
 &&Number.isSafeInteger(s.fencingToken)&&s.fencingToken>0;
const safeEnv=()=>Object.fromEntries(
 ['PATH','HOME','USER','USERNAME','USERDOMAIN','USERPROFILE','SYSTEMROOT','WINDIR',
 'APPDATA','LOCALAPPDATA','TMP','TEMP','TMPDIR','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS']
 .filter(k=>typeof process.env[k]==='string').map(k=>[k,process.env[k]])
);
function trustedWorkerFile(){
 const st=fs.lstatSync(SCRIPT,{throwIfNoEntry:false});
 if(!st?.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size<100||st.size>32768
   ||(process.platform!=='win32'&&((st.mode&0o022)!==0
     ||(typeof process.getuid==='function'&&st.uid!==0&&st.uid!==process.getuid()))))
  deny('LOCAL_AI_CONTAINED_WORKER_UNTRUSTED');
 return SCRIPT;
}
export async function runContainedLocalAiInference({
 provider='ollama',endpoint,model,prompt,numPredict=64,apiKey,workflowScope,
 runContained=runContainedProjectCommand
}={}){
 if(!scopeOK(workflowScope)||typeof runContained!=='function')
  deny('LOCAL_AI_CONTAINMENT_SCOPE_REQUIRED');
 // No optional secret can enter a child process before native executable custody.
 if(apiKey!==undefined&&apiKey!==null)deny('LOCAL_AI_BEARER_ENDPOINT_UNATTESTED');
 if(!isLocalAiProvider(provider)||typeof model!=='string'||!MODEL.test(model)
   ||isCloudOllamaModel(model)
   ||typeof prompt!=='string'||prompt.length<1||prompt.length>16384||prompt.includes('\0')
   ||!Number.isSafeInteger(numPredict)||numPredict<1||numPredict>512
   ||(apiKey!==undefined&&apiKey!==null
     &&(typeof apiKey!=='string'||apiKey.length<1||apiKey.length>4096||/[\r\n\0]/.test(apiKey)))
   ||(provider==='ollama'&&apiKey!=null))deny('LOCAL_AI_CONTAINED_ARGUMENTS_INVALID');
 const base=normalizeLocalProviderEndpoint(provider,endpoint);
 const script=trustedWorkerFile();
 const input=JSON.stringify({provider,endpoint:base,model,prompt,numPredict});
 let native;
 try{
  native=await runContained({program:process.execPath,args:[script],cwd:path.dirname(script),
    timeoutMs:20000,outputLimit:65536,env:safeEnv(),binding:workflowScope,input});
 }catch{deny('LOCAL_AI_CONTAINMENT_UNAVAILABLE');}
 if(!native||native.exitCode!==0||native.timedOut||native.isError
   ||native.truncated||typeof native.stdout!=='string'||native.stdout.length>65536)
  deny('LOCAL_AI_CONTAINED_EFFECT_UNCERTAIN');
 if(!isTrustedProcessCessationProof(native.processCessationProof,workflowScope))
  deny('LOCAL_AI_CONTAINMENT_PROOF_INVALID');
 let result;
 try{result=JSON.parse(native.stdout.trim());}catch{deny('LOCAL_AI_CONTAINED_RESULT_INVALID');}
 if(!result||Object.getPrototypeOf(result)!==Object.prototype
   ||result.provider!==provider||result.model!==model||result.done!==true
   ||typeof result.response!=='string'||result.response.length>32768)
  deny('LOCAL_AI_CONTAINED_RESULT_INVALID');
 return {schema:1,provider,model,done:true,response:result.response,
   evalCount:Number.isSafeInteger(result.evalCount)&&result.evalCount>=0?result.evalCount:null,
   ok:true,operationId:workflowScope.operationId,processCessationProof:native.processCessationProof};
}
