// Fixed local-only worker: stdin is host-owned data, never caller-selected code.
import {generateLocalProvider,isLocalAiProvider} from '../src/local-ai-openai-provider.mjs';
import {isCloudOllamaModel} from '../src/local-ai-provider.mjs';
let bytes=0;const chunks=[];let denied=false;
for await (const chunk of process.stdin){
 bytes+=chunk.byteLength;
 if(bytes>24576){denied=true;break;}
 chunks.push(Buffer.from(chunk));
}
try{
 if(denied)throw Error('LIMIT');
 const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 if(Object.hasOwn(input??{},'apiKey'))throw Error('UNATTESTED_BEARER');
 if(!input||Object.getPrototypeOf(input)!==Object.prototype
   ||Object.keys(input).some(k=>!['provider','endpoint','model','prompt','numPredict','apiKey'].includes(k))
   ||!['provider','endpoint','model','prompt'].every(k=>typeof input[k]==='string')
   ||!isLocalAiProvider(input.provider)||isCloudOllamaModel(input.model)
   ||!Number.isSafeInteger(input.numPredict)||input.numPredict<1||input.numPredict>512)throw Error('INPUT');
 const result=await generateLocalProvider({...input,timeoutMs:10000});
 if(result?.provider!==input.provider||result?.model!==input.model||result?.done!==true
   ||typeof result.response!=='string'||result.response.length>32768)throw Error('RESULT');
 process.stdout.write(JSON.stringify({provider:result.provider,model:result.model,
   done:true,response:result.response,evalCount:result.evalCount??null})+'\n');
}catch{
 // Never disclose input, model output, keys or host details in diagnostics.
 process.stderr.write('LOCAL_AI_CONTAINED_WORKER_DENIED\n');
 process.exitCode=78;
}
