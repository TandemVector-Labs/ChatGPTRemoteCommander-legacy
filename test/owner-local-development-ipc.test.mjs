import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {spawnSync} from 'node:child_process';
import {startOwnerLocalDevelopmentIpc} from '../src/owner-local-development-ipc.mjs';
const config=()=>({
 host:'127.0.0.1',instance:{profile:'default-v012'},
 ownerLocalDevelopmentIpc:{enabled:true},
 capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true},
 powerMode:{enabled:true,fullFilesystem:true,allowShell:true}
});
const access=()=>({configuredTier:'FULL_POWER',effectiveTier:'FULL_POWER'});
async function isolated(fn){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'d-'));
 assert.ok(Buffer.byteLength(path.join(dir,'rc012-owner-dev-default-v012.sock'),'utf8')<100,
   'synthetic owner dev IPC socket must fit the enforced 99-byte path budget');
 fs.chmodSync(dir,0o700);
 try{return await fn(dir);}finally{fs.rmSync(dir,{recursive:true,force:true});}
}
function request(socketPath,body){
 return new Promise((resolve,reject)=>{
  const req=http.request({socketPath,method:'POST',path:'/mcp',
   headers:{'content-type':'application/json'}},res=>{
    let out='';res.setEncoding('utf8');res.on('data',x=>out+=x);
    res.on('end',()=>resolve({status:res.statusCode,body:out}));
   });
  req.once('error',reject);req.end(JSON.stringify(body));
 });
}
test('owner-local FULL_POWER uses a private Unix socket and existing Core handler',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 let calls=0;
 const x=await startOwnerLocalDevelopmentIpc({
  config:config(),accessStatus:access(),runtimeDirectory:dir,
  handleRpc:async(req,res)=>{
   calls++;assert.equal(req.method,'POST');assert.equal(req.url,'/mcp');
   let raw='';for await(const chunk of req)raw+=chunk;
   const m=JSON.parse(raw);assert.equal(m.params.name,'system_status');
   res.writeHead(200,{'content-type':'application/json'});
   res.end(JSON.stringify({jsonrpc:'2.0',id:m.id,result:{version:'0.12.0-dev.54'}}));
  }
 });
 try{
  const s=fs.lstatSync(x.socketPath);
  assert.equal(s.isSocket(),true);assert.equal(s.mode&0o777,0o600);
  assert.equal(s.uid,process.getuid());
  const res=await request(x.socketPath,{jsonrpc:'2.0',id:1,
   method:'tools/call',params:{name:'system_status',arguments:{}}});
  assert.equal(res.status,200);
  assert.equal(JSON.parse(res.body).result.version,'0.12.0-dev.54');
  assert.equal(calls,1);
  await assert.rejects(startOwnerLocalDevelopmentIpc({
   config:config(),accessStatus:access(),runtimeDirectory:dir,
   handleRpc:()=>{}
  }),{code:'RC012_DEV_IPC_SOCKET_EXISTS'});
 }finally{await x.close();}
 assert.equal(fs.existsSync(x.socketPath),false);
}));
test('dev socket rejects unapproved and externally bound configurations',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 for(const change of [
  c=>{c.capabilityProfile.tier='STANDARD';},
  c=>{c.capabilityProfile.explicitlyAuthorized=false;},
  c=>{c.host='0.0.0.0';},
  c=>{c.powerMode.allowShell=false;},
  c=>{c.powerMode.fullFilesystem=false;}
 ]){
  const c=config();change(c);
  await assert.rejects(startOwnerLocalDevelopmentIpc({
   config:c,accessStatus:access(),runtimeDirectory:dir,
   handleRpc:()=>{}
  }),{code:'RC012_DEV_IPC_EXPLICIT_LOCAL_POWER_REQUIRED'});
 }
}));
test('server enrollment is read only from owner-pinned config, never inherited env',()=>{
 const source=fs.readFileSync(new URL('../src/server-v0.3.mjs',import.meta.url),'utf8');
 assert.match(source,/const ownerLocalDevRequested=ownerLocalDevSetting\?\.enabled===true;/);
 assert.doesNotMatch(source,/process\.env\.REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC/);
});
test('an inherited legacy env flag cannot enable an owner-unapproved dev socket',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 const c=config();
 c.ownerLocalDevelopmentIpc={enabled:false};
 const previous=process.env.REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC;
 process.env.REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC='1';
 try{
  await assert.rejects(startOwnerLocalDevelopmentIpc({
   config:c,accessStatus:access(),runtimeDirectory:dir,handleRpc:()=>{}
  }),{code:'RC012_DEV_IPC_OWNER_CONFIG_OPT_IN_REQUIRED'});
  assert.equal(fs.readdirSync(dir).length,0);
 }finally{
  if(previous===undefined)delete process.env.REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC;
  else process.env.REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC=previous;
 }
}));
test('dev socket rejects symlinked and shared runtime directories',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 const alias=dir+'-alias';fs.symlinkSync(dir,alias);
 try{
  await assert.rejects(startOwnerLocalDevelopmentIpc({
   config:config(),accessStatus:access(),runtimeDirectory:alias,
   handleRpc:()=>{}
  }),{code:'RC012_DEV_IPC_DIRECTORY_UNTRUSTED'});
  fs.chmodSync(dir,0o750);
  await assert.rejects(startOwnerLocalDevelopmentIpc({
   config:config(),accessStatus:access(),runtimeDirectory:dir,
   handleRpc:()=>{}
  }),{code:'RC012_DEV_IPC_DIRECTORY_UNTRUSTED'});
 }finally{fs.unlinkSync(alias);}
}));

test('dev socket safely reclaims only a crashed same-UID socket',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 const sock=path.join(dir,'rc012-owner-dev-default-v012.sock');
 const source="const net=require('node:net');const s=net.createServer();s.listen(process.argv[1],()=>process.kill(process.pid,'SIGKILL'));" ;
 const child=spawnSync(process.execPath,['-e',source,sock],{timeout:5000});
 assert.equal(child.signal,'SIGKILL',String(child.stderr));
 assert.equal(fs.lstatSync(sock).isSocket(),true);
 const x=await startOwnerLocalDevelopmentIpc({
  config:config(),accessStatus:access(),runtimeDirectory:dir,
  handleRpc:(req,res)=>res.end('OK')
 });
 try{
  assert.equal(x.socketPath,sock);
  assert.equal(fs.lstatSync(sock).mode&0o777,0o600);
 }finally{await x.close();}
 assert.equal(fs.existsSync(sock),false);
}));
test('dev socket refuses an attacker-created file at its name',
 {skip:process.platform!=='linux'},()=>isolated(async dir=>{
 const target=path.join(dir,'rc012-owner-dev-default-v012.sock');
 fs.writeFileSync(target,'DO_NOT_DELETE');
 await assert.rejects(startOwnerLocalDevelopmentIpc({
  config:config(),accessStatus:access(),runtimeDirectory:dir,
  handleRpc:()=>{}
 }),{code:'RC012_DEV_IPC_SOCKET_UNTRUSTED'});
 assert.equal(fs.readFileSync(target,'utf8'),'DO_NOT_DELETE');
}));
