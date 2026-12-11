import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {createTransferMeshTools} from '../src/transfer-tools.mjs';
const here=path.dirname(fileURLToPath(import.meta.url));
const from=path.join(here,'..','tools','commander-transfer-mesh');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
test('opt-in durable native tools queue asynchronously, verify staging and preserve allowlists',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-native-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.copyFileSync(path.join(from,'durable-send.mjs'),path.join(root,'durable-send.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const allowed=path.join(root,'allowed'),inbox=path.join(root,'inbox');
  fs.mkdirSync(allowed);fs.mkdirSync(inbox);
  const file=path.join(allowed,'file.dat');
  fs.writeFileSync(file,Buffer.alloc(12*1024*1024,0x17));
  const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
    enabled:true,durableEnabled:true,root,sourceRoots:[allowed],destinationRoots:[inbox]
  }}});
  assert.equal(tools.definitions.length,8);
  const initial=await tools.execute('transfer_mesh_enqueue',{peer:'Linux',path:file,id:'native-durable-001'});
  assert.equal(initial.status,'QUEUED');
  let result;
  for(let i=0;i<180;i++){
    result=await tools.execute('transfer_mesh_job_status',{peer:'Linux',id:'native-durable-001'});
    if(result.status==='PUBLISHED')break;
    assert.notEqual(result.status,'FAILED',JSON.stringify(result));
    await sleep(40);
  }
  assert.equal(result.status,'PUBLISHED');
  assert.equal(result.percent,100);
  assert.equal(result.copiedBytes,result.bytes);
  const filePath=path.join(root,'pairs','Linux','transfers','native-durable-001','payload.bin');
  assert.deepEqual(fs.readFileSync(filePath),fs.readFileSync(file));
  await assert.rejects(tools.execute('transfer_mesh_enqueue',{peer:'Linux',path:path.join(root,'node.json'),id:'native-deny-001'}),/TRANSFER_PATH_NOT_ALLOWED/);
  await assert.rejects(tools.execute('transfer_mesh_enqueue',{peer:'Linux',path:file,id:'native-durable-001'}),/CTMESH_DURABLE_ERROR|EEXIST/);
 }finally{await sleep(350);fs.rmSync(root,{recursive:true,force:true,maxRetries:20,retryDelay:150});}
});
test('resume preflight rejects oversized job metadata before any durable effect',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-unsafe-job-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true,maxRetries:10,retryDelay:100}));
 fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
 fs.copyFileSync(path.join(from,'durable-send.mjs'),path.join(root,'durable-send.mjs'));
 fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
 const allowed=path.join(root,'allowed');fs.mkdirSync(allowed);
 const source=path.join(allowed,'source.dat');fs.writeFileSync(source,'synthetic');
 const id='oversized-resume-job-001';
 const folder=path.join(root,'jobs','Linux');fs.mkdirSync(folder,{recursive:true});
 fs.writeFileSync(path.join(folder,id+'.json'),JSON.stringify({
  id,peer:'Linux',path:source,padding:'x'.repeat(65537)
 }));
 const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
  enabled:true,durableEnabled:true,root,sourceRoots:[allowed],destinationRoots:[allowed]
 }}});
 await assert.rejects(tools.execute('transfer_mesh_job_resume',{peer:'Linux',id}),
  /TRANSFER_RECEIPT_RECORD_UNTRUSTED/);
});

test('durable tools remain hidden if configuration does not enable them',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-disabled-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const config={powerMode:{enabled:true},transferMesh:{enabled:true,durableEnabled:false,root,sourceRoots:[root],destinationRoots:[root]}};
  const t=createTransferMeshTools({config});
  assert.equal(t.definitions.length,4);
  assert.equal(t.definitions.some(x=>x.name==='transfer_mesh_enqueue'),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('native durable admission respects per-device explicit maxSourceBytes',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-limit-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.copyFileSync(path.join(from,'durable-send.mjs'),path.join(root,'durable-send.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const allowed=path.join(root,'allowed'),dest=path.join(root,'inbox');
  fs.mkdirSync(allowed);fs.mkdirSync(dest);
  const large=path.join(allowed,'rejected.dat');fs.writeFileSync(large,Buffer.alloc(4096));
  const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
    enabled:true,durableEnabled:true,root,sourceRoots:[allowed],destinationRoots:[dest],
    maxSourceBytes:1024,maxPendingBytes:8192,maxActiveJobs:1
  }}});
  await assert.rejects(tools.execute('transfer_mesh_enqueue',{
    peer:'Linux',path:large,id:'denied-oversized-001'
  }),/TRANSFER_SOURCE_SIZE_QUOTA/);
  assert.equal(fs.existsSync(path.join(root,'jobs','Linux','denied-oversized-001.json')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true,maxRetries:10,retryDelay:100});}
});

test('native Core rejects mixed-version older durable CLI that cannot enforce quotas',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-compat-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.writeFileSync(path.join(root,'durable-send.mjs'),"console.log(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:1,admissionQuotas:false,supports:['enqueue']}));\n");
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  assert.throws(()=>createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
    enabled:true,durableEnabled:true,root,sourceRoots:[root],destinationRoots:[root],
    maxSourceBytes:1024,maxPendingBytes:8192,maxActiveJobs:1
  }}}),/TRANSFER_DURABLE_BACKEND_INCOMPATIBLE/);
  const fallback=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
    enabled:true,durableEnabled:false,root,sourceRoots:[root],destinationRoots:[root]
  }}});
  assert.equal(fallback.definitions.length,4);
  assert.equal(fs.existsSync(path.join(root,'jobs')),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('durable CLI explicitly identifies its quota contract',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-contract-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.copyFileSync(path.join(from,'durable-send.mjs'),path.join(root,'durable-send.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const instance=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
    enabled:true,durableEnabled:true,root,sourceRoots:[root],destinationRoots:[root],
    maxSourceBytes:1024,maxPendingBytes:8192,maxActiveJobs:1
  }}});
  assert.equal(instance.definitions.length,8);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('transient first backend capability check retries once without relaxing the contract',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-coldstart-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const marker=path.join(root,'startup-attempt.txt');
  const backend = [
   "import fs from 'node:fs';",
   "const marker="+JSON.stringify(marker)+";",
   "if (!fs.existsSync(marker)) { fs.writeFileSync(marker,'one'); process.exit(7); }",
   "console.log(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,supports:['enqueue','job-status','resume','cancel']}));"
  ].join('\n');
  fs.writeFileSync(path.join(root,'durable-send.mjs'),backend);
  const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{
   enabled:true,durableEnabled:true,root,sourceRoots:[root],destinationRoots:[root],
   maxSourceBytes:1024,maxPendingBytes:8192,maxActiveJobs:1
  }}});
  assert.equal(tools.definitions.length,8);
  assert.equal(fs.readFileSync(marker,'utf8'),'one');
 }finally{fs.rmSync(root,{recursive:true,force:true,maxRetries:10,retryDelay:100});}
});

test('five-peer durable staging admits MMZ both as sender and recipient',async()=>{
 for(const [fromAlias,toAlias] of [['PC','MMZ'],['MMZ','PC']]){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-mmz-'));
  try{
   fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
   fs.copyFileSync(path.join(from,'durable-send.mjs'),path.join(root,'durable-send.mjs'));
   fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:fromAlias}));
   const allowed=path.join(root,'allowed');fs.mkdirSync(allowed);
   const file=path.join(allowed,'source.dat');const payload=Buffer.from('synthetic five-peer contract');fs.writeFileSync(file,payload);
   const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{enabled:true,durableEnabled:true,root,sourceRoots:[allowed],destinationRoots:[allowed]}}});
   const id='mmz-contract-001';
   assert.equal((await tools.execute('transfer_mesh_enqueue',{peer:toAlias,path:file,id})).status,'QUEUED');
   let result;
   for(let i=0;i<100;i++){
    result=await tools.execute('transfer_mesh_job_status',{peer:toAlias,id});
    if(result.status==='PUBLISHED')break;
    assert.notEqual(result.status,'FAILED');await sleep(40);
   }
   assert.equal(result.status,'PUBLISHED');
   const dst=path.join(root,'pairs',toAlias,'transfers',id);
   assert.deepEqual(fs.readFileSync(path.join(dst,'payload.bin')),payload);
   const manifest=JSON.parse(fs.readFileSync(path.join(dst,'manifest.json'),'utf8'));
   assert.equal(manifest.from,fromAlias);assert.equal(manifest.to,toAlias);
  }finally{await sleep(350);fs.rmSync(root,{recursive:true,force:true,maxRetries:20,retryDelay:150});}
 }
});

test('legacy v2 peer contract rejects MMZ before receipt or backend effects',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-legacy-peers-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  const file=path.join(root,'source.dat');fs.writeFileSync(file,'fixture');
  const marker=path.join(root,'unexpected-effect');
  fs.writeFileSync(path.join(root,'durable-send.mjs'),[
   "import fs from 'node:fs';",
   "if(process.argv[2]==='capabilities')console.log(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,supports:['enqueue','job-status','resume','cancel']}));",
   "else {fs.writeFileSync("+JSON.stringify(marker)+",'unexpected');process.exit(1);}"
  ].join('\n'));
  let challenges=0;
  const receiptAuthority={createChallenge:async()=>{challenges++;throw Error('UNEXPECTED_CHALLENGE');},validateIncomingChallenge:async()=>{},getIssuedReceipt:async()=>{},issueReceipt:async()=>{},verifyReceipt:async()=>{}};
  const tools=createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{enabled:true,durableEnabled:true,receiptsEnabled:true,root,sourceRoots:[root],destinationRoots:[root]}},receiptAuthority});
  await assert.rejects(tools.execute('transfer_mesh_enqueue',{peer:'MMZ',path:file,id:'legacy-mmz-001'}),/TRANSFER_DURABLE_PEER_UNSUPPORTED/);
  assert.equal(challenges,0);assert.equal(fs.existsSync(marker),false);
  const peers=tools.definitions.find(t=>t.name==='transfer_mesh_enqueue').inputSchema.properties.peer.enum;
  assert.deepEqual(peers,['PC','Linux','EmadServer','Amirreza']);
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'MMZ'}));
  await assert.rejects(tools.execute('transfer_mesh_enqueue',{peer:'PC',path:file,id:'legacy-mmz-002'}),/TRANSFER_DURABLE_LOCAL_PEER_UNSUPPORTED/);
  assert.equal(challenges,0);assert.equal(fs.existsSync(marker),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('invalid advertised peer contract is refused instead of overclaiming capability',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-durable-invalid-peers-'));
 try{
  fs.copyFileSync(path.join(from,'pilot-cli.mjs'),path.join(root,'transfer.mjs'));
  fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC'}));
  for(const supportedPeers of [['PC','MMZ','MMZ'],['PC','UNKNOWN'],[],null]){
   fs.writeFileSync(path.join(root,'durable-send.mjs'),"console.log("+JSON.stringify(JSON.stringify({schema:'ctmesh-durable-v1',contractVersion:2,admissionQuotas:true,supports:['enqueue','job-status','resume','cancel'],supportedPeers}))+");");
   assert.throws(()=>createTransferMeshTools({config:{powerMode:{enabled:true},transferMesh:{enabled:true,durableEnabled:true,root,sourceRoots:[root],destinationRoots:[root]}}}),/TRANSFER_DURABLE_BACKEND_INCOMPATIBLE/);
  }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
