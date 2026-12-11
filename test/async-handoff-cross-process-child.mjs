// Isolated subprocess adapter for testing the REAL V1-06 filesystem claim.
// Synthetic callbacks are deliberately not production ChatGPT authentication.
import path from 'node:path';
import fs from 'node:fs';
import {appendFile,stat} from 'node:fs/promises';
import {createAsyncOperationTools} from '../src/async-operations.mjs';
import {DeliveryStore} from '../src/delivery-store.mjs';

// The parent already launches the real child process inside its private
// synthetic workspace. Derive all filesystem paths from that native cwd and
// a two-option fixture allowlist; argv is no longer a path selector.
const [requestedId,variant]=process.argv.slice(2);
const root=fs.realpathSync.native(process.cwd());
const rootStat=fs.lstatSync(root);
if(!path.isAbsolute(root)||!rootStat.isDirectory()||rootStat.isSymbolicLink()
  ||(process.platform!=='win32'&&(rootStat.mode&0o077)!==0))
  throw new Error('INVALID_CROSS_PROCESS_TEST_WORKSPACE');
if(!['dispatch','crash'].includes(variant)
  ||typeof requestedId!=='string'||!/^[a-f0-9-]{36}$/.test(requestedId))
  throw new Error('INVALID_CROSS_PROCESS_TEST_ARGUMENTS');
const operationRoot=path.join(root,'operations','operations');
const operationId=fs.readdirSync(operationRoot,{withFileTypes:true})
  .filter(entry=>entry.isDirectory()&&/^[a-f0-9-]{36}$/.test(entry.name))
  .map(entry=>entry.name).find(id=>id===requestedId);
if(!operationId)throw new Error('UNKNOWN_CROSS_PROCESS_TEST_OPERATION');
const marker=path.join(root,variant==='dispatch'
  ?'native-process-dispatches.log':'crashed-process-dispatches.log');
const gate=path.join(root,variant==='dispatch'
  ?'allow-native-response.gate':'crashed-process-gate');
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const store=new DeliveryStore({
  directory:path.join(root,'cross-process-store-'+process.pid),scope:'scope1'
});
const protectedDeliveryOrigin={
  admitOperation:async()=>{throw Error('CROSS_PROCESS_TEST_CANNOT_ADMIT');},
  authorizeReplay:async()=>true,
  authorizeAccess:async()=>true,
  authorizeHandoff:async()=>true,
  receiptForTerminal:async()=> 'cross-process-test-receipt',
  publisher:{publish:async()=>({deliveryId:'cross-process-source-delivery'})},
  verifyHandoffReceipt:async()=>true,
  dispatchHandoff:async request=>{
    await appendFile(marker,JSON.stringify({pid:process.pid,key:request.handoffKey})+'\n');
    for(let i=0;i<300;i++){
      try{await stat(gate);break;}
      catch(e){if(e?.code!=='ENOENT')throw e;}
      if(i===299)throw Error('CROSS_PROCESS_GATE_TIMEOUT');
      await sleep(20);
    }
    return {
      handoffId:'cross-process-verified-queue',
      state:'QUEUED',
      handoffKey:request.handoffKey,
      deliveryId:request.deliveryId,
      originAdmissionId:request.originAdmissionId
    };
  }
};
let manager=null;
try{
  manager=createAsyncOperationTools({
    config:{instance:{profile:'test'},asyncOperations:{
      enabled:true,stateDir:path.join(root,'operations'),
      maxOutputBytes:65536,deliveryReconcileMs:60000
    }},
    prepare:async()=>{throw Error('CROSS_PROCESS_TEST_CANNOT_PREPARE');},
    deliveryStore:store,protectedDeliveryOrigin
  });
  const state=await manager.execute('operation_status',{operationId});
  process.stdout.write(JSON.stringify({
    status:state.status,handoffId:state.conversationHandoffId??null,
    pending:state.conversationHandoffPending??false
  })+'\n');
}finally{
  try{await manager?.close();}finally{store.close();}
}
