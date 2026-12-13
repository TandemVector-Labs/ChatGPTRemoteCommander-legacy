import test from 'node:test';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { startRouter, writeRouterStateAtomic, proveObservation } from '../src/stable-router.mjs';

test('Windows owner ACL admits trusted Administrators/SYSTEM-owned paths but not untrusted owners or grants',()=>{
 const sid='S-1-5-21-1000-2000-3000-1001',name='C:\\ProgramData\\TestOwned\\state.json';
 const rule=(who,rights)=>({sid:who,rights,access:'Allow'});
 const base={path:name,currentSid:sid,ownerSid:sid,rules:[rule(sid,2032127),rule('S-1-5-18',2032127)]};
 assert.doesNotThrow(()=>proveObservation(base,name));
 for(const ownerSid of ['S-1-5-18','S-1-5-32-544']){
   assert.doesNotThrow(()=>proveObservation({...base,ownerSid},name));
 }
 assert.throws(()=>proveObservation({...base,ownerSid:'S-1-5-32-545'},name),/ROUTER_WINDOWS_ACL_UNPROVEN/);
 assert.throws(()=>proveObservation({...base,rules:[...base.rules,rule('S-1-5-32-545',3)]},name),/ROUTER_WINDOWS_ACL_UNPROVEN/);
 assert.throws(()=>proveObservation({...base,rules:[rule('S-1-5-32-544',2032127)]},name),/ROUTER_WINDOWS_ACL_UNPROVEN/);
});

function temp(){return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc-router-')));}
function listen(server){return new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',()=>resolve(server.address().port));});}
function close(server){return new Promise(resolve=>server.close(resolve));}
function requestLocal(port,pathname,options={}){
 return new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port,path:pathname,method:options.method||'GET',headers:options.headers||{}},res=>{
   const chunks=[];res.on('data',chunk=>chunks.push(Buffer.from(chunk)));res.once('error',reject);res.once('end',()=>{
    const body=Buffer.concat(chunks);
    resolve({status:res.statusCode||0,text:async()=>body.toString('utf8'),json:async()=>JSON.parse(body.toString('utf8'))});
   });
  });
  req.once('error',reject);
  if(options.body!==undefined)req.write(options.body);
  req.end();
 });
}
async function freePort(){
 const s=http.createServer();const p=await listen(s);await close(s);return p;
}
test('stable router switches atomically and drains in-flight request on old backend',async()=>{
 const root=temp();let router,a,b;try{
   let releaseA;const waitA=new Promise(r=>releaseA=r);
   a=http.createServer(async(req,res)=>{
     if(req.url==='/slow'){await waitA;res.writeHead(200,{'content-type':'text/plain'});res.end('A-slow');return;}
     res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({backend:'A',url:req.url}));
   });
   b=http.createServer((req,res)=>{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({backend:'B',url:req.url}));});
   const aPort=await listen(a),bPort=await listen(b),listenPort=await freePort();
   const stateFile=path.join(root,'router.json');
   const baseState={schema:1,profile:'default',generation:1,active:{port:aPort,version:'1.0.0',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()};
   writeRouterStateAtomic(stateFile,baseState);
   router=await startRouter({listenPort,stateFile});
   let r=await requestLocal(listenPort,'/mcp');assert.equal((await r.json()).backend,'A');

   const slow=requestLocal(listenPort,'/slow').then(x=>x.text());
   for(let i=0;i<50;i++){const st=router.status();if(Number(st.inflightByPort[aPort]||0)>0)break;await new Promise(r=>setTimeout(r,10));}
   assert.equal(Number(router.status().inflightByPort[aPort]||0),1);

   writeRouterStateAtomic(stateFile,{...baseState,generation:2,active:{port:bPort,version:'2.0.0',commit:'b'.repeat(40),configSha256:'2'.repeat(64)},updatedAt:new Date().toISOString()},1);
   r=await requestLocal(listenPort,'/mcp');assert.equal((await r.json()).backend,'B');
   assert.equal(Number(router.status().inflightByPort[aPort]||0),1);

   releaseA();assert.equal(await slow,'A-slow');
   for(let i=0;i<50&&Number(router.status().inflightByPort[aPort]||0)>0;i++)await new Promise(r=>setTimeout(r,10));
   assert.equal(Number(router.status().inflightByPort[aPort]||0),0);
   assert.equal(router.status().state.generation,2);
 }finally{
   if(router)await router.close();
   if(a)await close(a);
   if(b)await close(b);
   fs.rmSync(root,{recursive:true,force:true});
 }
});
test('downstream disconnect drains completed upstream response without stranding inflight accounting',async()=>{
 const root=temp();let router,a;try{
   let release;const gate=new Promise(r=>release=r);let backendSaw=false;
   a=http.createServer(async(req,res)=>{
     backendSaw=true;await gate;res.writeHead(200,{'content-type':'application/octet-stream'});
     const chunk=Buffer.alloc(65536,1);
     for(let i=0;i<128;i++){if(!res.write(chunk))await new Promise(resolve=>res.once('drain',resolve));}
     res.end();
   });
   const aPort=await listen(a),listenPort=await freePort(),stateFile=path.join(root,'router.json');
   writeRouterStateAtomic(stateFile,{schema:1,profile:'default',generation:1,active:{port:aPort,version:'1',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()});
   router=await startRouter({listenPort,stateFile});
   const body=Buffer.from(JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'run_shell',arguments:{}}}));
   let clientClosed=false;
   const client=http.request({host:'127.0.0.1',port:listenPort,path:'/mcp',method:'POST',headers:{'content-type':'application/json','content-length':body.length}},res=>{
     res.once('data',()=>{clientClosed=true;res.destroy();});
   });
   client.on('error',()=>{});client.end(body);
   for(let i=0;i<100;i++){if(backendSaw&&Number(router.status().inflightByPort[aPort]||0)===1)break;await new Promise(r=>setTimeout(r,10));}
   assert.equal(backendSaw,true);assert.equal(Number(router.status().inflightByPort[aPort]||0),1);
   release();
   for(let i=0;i<200;i++){if(clientClosed&&Number(router.status().inflightByPort[aPort]||0)===0)break;await new Promise(r=>setTimeout(r,10));}
   assert.equal(clientClosed,true);assert.equal(Number(router.status().inflightByPort[aPort]||0),0);
 }finally{
   if(router)await router.close();
   if(a){a.closeAllConnections?.();await close(a);}
   fs.rmSync(root,{recursive:true,force:true});
 }
});

test('router exposes conservative per-request drain metadata',async()=>{
 const root=temp();let router,a;try{
   let release;const gate=new Promise(r=>release=r);
   a=http.createServer(async(req,res)=>{await gate;res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({ok:true}));});
   const aPort=await listen(a),listenPort=await freePort(),stateFile=path.join(root,'router.json');
   writeRouterStateAtomic(stateFile,{schema:1,profile:'default',generation:1,active:{port:aPort,version:'1',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()});
   router=await startRouter({listenPort,stateFile});
   const sub=requestLocal(listenPort,'/mcp',{method:'POST',headers:{'content-type':'application/json','mcp-method':'subscriptions/listen'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'subscriptions/listen'})}).then(r=>r.json());
   const tool=requestLocal(listenPort,'/mcp',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'run_shell',arguments:{command:'redacted'}}})}).then(r=>r.json());
   for(let i=0;i<80;i++){if(Number(router.status().inflightByPort[aPort]||0)===2)break;await new Promise(r=>setTimeout(r,10));}
   const st=router.status(),details=st.inflightDetailsByPort[aPort];assert.equal(details.length,2);
   const s=details.find(x=>x.rpcMethod==='subscriptions/listen'),m=details.find(x=>x.rpcMethod==='tools/call');
   assert.equal(s.cancellable,true);assert.equal(s.path,'/mcp');
   assert.equal(m.cancellable,false);assert.equal(m.rpcName,'run_shell');
   assert.ok(!JSON.stringify(details).includes('redacted'),'router status must never retain tool arguments');
   release();await Promise.all([sub,tool]);
   for(let i=0;i<50&&Number(router.status().inflightByPort[aPort]||0)>0;i++)await new Promise(r=>setTimeout(r,10));
   assert.equal(Number(router.status().inflightByPort[aPort]||0),0);assert.deepEqual(router.status().inflightDetailsByPort,{});
 }finally{if(router)await router.close();if(a)await close(a);fs.rmSync(root,{recursive:true,force:true});}
});

test('router status and runtime bind the exact loaded source hash',async()=>{
 const root=temp();let router;try{
   const listenPort=await freePort(),deadPort=await freePort(),stateFile=path.join(root,'router.json'),runtimeFile=path.join(root,'router.runtime.json');
   writeRouterStateAtomic(stateFile,{schema:1,profile:'default',generation:1,active:{port:deadPort,version:'1',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()});
   router=await startRouter({listenPort,stateFile,runtimeFile});
   const expected=createHash('sha256').update(fs.readFileSync(new URL('../src/stable-router.mjs',import.meta.url))).digest('hex');
   assert.equal(router.status().sourceSha256,expected);
   const status=await (await requestLocal(listenPort,'/router/status')).json();
   assert.equal(status.sourceSha256,expected);
   const runtime=JSON.parse(fs.readFileSync(runtimeFile,'utf8'));
   assert.equal(runtime.sourceSha256,expected);
   assert.equal(runtime.pid,process.pid);
   assert.equal(runtime.port,listenPort);
 }finally{if(router)await router.close();fs.rmSync(root,{recursive:true,force:true});}
});

test('router generation conflict prevents stale cutover',async()=>{
 const root=temp();try{
   const stateFile=path.join(root,'router.json');
   const s={schema:1,profile:'x',generation:3,active:{port:48000,version:'1',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()};
   writeRouterStateAtomic(stateFile,s);
   assert.throws(()=>writeRouterStateAtomic(stateFile,{...s,generation:4},2),/GENERATION_CONFLICT/);
   assert.equal(JSON.parse(fs.readFileSync(stateFile,'utf8')).generation,3);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('upstream failure cannot underflow inflight accounting',async()=>{
 const root=temp();let router;try{
   const dead=await freePort(),listenPort=await freePort();
   const stateFile=path.join(root,'router.json');
   writeRouterStateAtomic(stateFile,{schema:1,profile:'default',generation:1,active:{port:dead,version:'1',commit:'a'.repeat(40),configSha256:'1'.repeat(64)},updatedAt:new Date().toISOString()});
   router=await startRouter({listenPort,stateFile});
   const r=await requestLocal(listenPort,'/mcp');
   assert.equal(r.status,502);
   for(let i=0;i<20&&Number(router.status().inflightByPort[dead]||0)!==0;i++)await new Promise(r=>setTimeout(r,10));
   assert.equal(Number(router.status().inflightByPort[dead]||0),0);
 }finally{if(router)await router.close();fs.rmSync(root,{recursive:true,force:true});}
});


test('router refuses pre-created temporary state paths without overwriting external data',()=>{
 const root=temp();
 const file=path.join(root,'router-state.json');
 const outside=path.join(root,'synthetic-owner-data.txt');
 const sentinel='SYNTHETIC_OWNER_DATA_UNTOUCHED';
 const state={schema:1,profile:'test',generation:1,active:{port:44000,version:'test',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalOpen=fs.openSync;
 let trapped=false,tempName=null;
 try{
   fs.writeFileSync(outside,sentinel);
   fs.openSync=function(name,flags,mode){
     if(!trapped && typeof name==='string' && name.startsWith(file+'.tmp-') && flags==='wx'){
       trapped=true;tempName=name;
       if(process.platform==='win32'){
         const existing=originalOpen(name,'wx',0o600);
         try{fs.writeSync(existing,Buffer.from('SYNTHETIC_OCCUPIED'));}finally{fs.closeSync(existing);}
       }else fs.symlinkSync(outside,name);
     }
     return originalOpen(name,flags,mode);
   };
   assert.throws(()=>writeRouterStateAtomic(file,state),error=>error.code==='EEXIST');
   assert.equal(trapped,true);
   assert.equal(fs.readFileSync(outside,'utf8'),sentinel);
   assert.equal(fs.existsSync(file),false);
   assert.equal(fs.lstatSync(tempName).isSymbolicLink(),process.platform!=='win32');
 }finally{
   fs.openSync=originalOpen;
   fs.rmSync(root,{recursive:true,force:true});
 }
});

test('router retains exclusively created state temp if its write fails',()=>{
 const root=temp();
 const file=path.join(root,'router-state.json');
 const state={schema:1,profile:'test',generation:1,active:{port:44000,version:'test',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalWrite=fs.writeFileSync;
 let triggered=false;
 try{
   writeRouterStateAtomic(file,state);
   fs.writeFileSync=function(target,...args){
     if(typeof target==='number' && !triggered){
       triggered=true;throw new Error('SYNTHETIC_IO_FAILURE');
     }
     return originalWrite(target,...args);
   };
   assert.throws(()=>writeRouterStateAtomic(file,{...state,generation:2},1),/SYNTHETIC_IO_FAILURE/);
   assert.equal(triggered,true);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,1);
   assert.equal(fs.readdirSync(root).filter(name=>name.includes('.tmp-')).length,1);
 }finally{
   fs.writeFileSync=originalWrite;
   fs.rmSync(root,{recursive:true,force:true});
 }
});


test('router runtime metadata refuses pre-created temporary path and releases listener',async()=>{
 const root=temp(),stateFile=path.join(root,'state.json'),runtimeFile=path.join(root,'runtime.json');
 const outside=path.join(root,'synthetic-external.txt'),sentinel='OWNER_SYNTHETIC_UNTOUCHED';
 const state={schema:1,profile:'test',generation:1,active:{port:45000,version:'1',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const port=await freePort(),originalOpen=fs.openSync;
 let injected=false,alias=null;
 try{
   fs.writeFileSync(outside,sentinel);
   writeRouterStateAtomic(stateFile,state);
   fs.openSync=function(name,flags,mode){
     if(!injected && typeof name==='string' && name.startsWith(runtimeFile+'.tmp-') && flags==='wx'){
       injected=true;alias=name;
       if(process.platform==='win32'){
         const fd=originalOpen(name,'wx',0o600);
         try{fs.writeSync(fd,'SYNTHETIC_CONFLICT');}finally{fs.closeSync(fd);}
       }else fs.symlinkSync(outside,name);
     }
     return originalOpen(name,flags,mode);
   };
   await assert.rejects(()=>startRouter({listenPort:port,stateFile,runtimeFile}),error=>error.code==='EEXIST');
   assert.equal(injected,true);
   assert.equal(fs.readFileSync(outside,'utf8'),sentinel);
   assert.equal(fs.existsSync(runtimeFile),false);
   assert.equal(fs.lstatSync(alias).isSymbolicLink(),process.platform!=='win32');
   const fresh=http.createServer((_req,res)=>res.end('freed'));
   await new Promise((resolve,reject)=>{fresh.once('error',reject);fresh.listen(port,'127.0.0.1',resolve);});
   await close(fresh);
 }finally{
   fs.openSync=originalOpen;
   fs.rmSync(root,{recursive:true,force:true});
 }
});

test('router runtime metadata write failure releases listener and preserves state',async()=>{
 const root=temp(),stateFile=path.join(root,'state.json'),runtimeFile=path.join(root,'runtime.json');
 const state={schema:1,profile:'test',generation:1,active:{port:45000,version:'1',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const port=await freePort(),originalWrite=fs.writeFileSync;
 let tripped=false;
 try{
   writeRouterStateAtomic(stateFile,state);
   fs.writeFileSync=function(destination,...args){
     if(typeof destination==='number'&&!tripped){tripped=true;throw new Error('SYNTHETIC_RUNTIME_IO_FAILURE');}
     return originalWrite(destination,...args);
   };
   await assert.rejects(()=>startRouter({listenPort:port,stateFile,runtimeFile}),/SYNTHETIC_RUNTIME_IO_FAILURE/);
   assert.equal(tripped,true);
   assert.equal(fs.existsSync(runtimeFile),false);
   assert.equal(JSON.parse(fs.readFileSync(stateFile,'utf8')).generation,1);
   assert.equal(fs.readdirSync(root).filter(name=>name.includes('.tmp-')).length,1);
   const fresh=http.createServer((_req,res)=>res.end('freed'));
   await new Promise((resolve,reject)=>{fresh.once('error',reject);fresh.listen(port,'127.0.0.1',resolve);});
   await close(fresh);
 }finally{
   fs.writeFileSync=originalWrite;
   fs.rmSync(root,{recursive:true,force:true});
 }
});

test('router CAS serializes separate processes and rejects concurrent stale generation',()=>{
 const root=temp(),file=path.join(root,'state.json'),oldRename=fs.renameSync;
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const next={...state,generation:2,active:{...state.active,port:41002}};
 const competing={...state,generation:2,active:{...state.active,port:41003}};
 const worker="import {writeRouterStateAtomic} from "+JSON.stringify(new URL('../src/stable-router.mjs',import.meta.url).href)+";\n"+
   "const file=process.env.ROUTER_QA_FILE, state="+JSON.stringify(competing)+";\n"+
   "try {writeRouterStateAtomic(file,state,1);process.exitCode=7;} catch(error) {process.exitCode=error?.message==='ROUTER_STATE_WRITE_LOCKED'?0:9;}\n";
 let seen=false,child;
 try {
   writeRouterStateAtomic(file,state);
   fs.renameSync=function(src,dst){
     if(!seen&&dst===file){
       seen=true;
       child=spawnSync(process.execPath,['--input-type=module','-e',worker],{
         env:{...process.env,ROUTER_QA_FILE:file},encoding:'utf8',timeout:5000
       });
     }
     return oldRename.apply(fs,arguments);
   };
   writeRouterStateAtomic(file,next,1);
   assert.equal(seen,true);
   assert.equal(child?.status,0,JSON.stringify({status:child?.status,signal:child?.signal,stderr:child?.stderr}));
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).active.port,41002);
   fs.renameSync=oldRename;
   assert.throws(()=>writeRouterStateAtomic(file,competing,1),/ROUTER_GENERATION_CONFLICT/);
   writeRouterStateAtomic(file,{...next,generation:3},2);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,3);
   assert.equal(fs.existsSync(file+'.write-lock.sqlite'),true);
 }finally{fs.renameSync=oldRename;fs.rmSync(root,{recursive:true,force:true});}
});

test('router pre-existing lock is fail-closed and never removed by a losing writer',()=>{
 const root=temp(),file=path.join(root,'state.json'),lock=file+'.write-lock';
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 try{
   fs.writeFileSync(lock,'SYNTHETIC_UNCERTAIN_LOCK',{mode:0o600,flag:'wx'});
   assert.throws(()=>writeRouterStateAtomic(file,state),/ROUTER_STATE_WRITE_LOCKED/);
   assert.equal(fs.readFileSync(lock,'utf8'),'SYNTHETIC_UNCERTAIN_LOCK');
   assert.equal(fs.existsSync(file),false);
   fs.unlinkSync(lock);
   writeRouterStateAtomic(file,state);
   assert.equal(fs.lstatSync(lock).isDirectory(),true);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('router refuses POSIX group-writable state parent', {skip:process.platform==='win32'},()=>{
 const root=temp(),file=path.join(root,'state.json');
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 try{
   fs.chmodSync(root,0o770);
   assert.throws(()=>writeRouterStateAtomic(file,state),/ROUTER_STATE_UNTRUSTED_PARENT/);
   assert.equal(fs.existsSync(file),false);
 }finally{fs.chmodSync(root,0o700);fs.rmSync(root,{recursive:true,force:true});}
});


test('router rejects a group/world-writable nonsticky ancestor before first state write', {skip:process.platform==='win32'},()=>{
 const root=temp(),outer=path.join(root,'writable-ancestor'),privateDir=path.join(outer,'private');
 const file=path.join(privateDir,'state.json');
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 try {
  fs.mkdirSync(privateDir,{recursive:true,mode:0o700});fs.chmodSync(outer,0o777);
  assert.throws(()=>writeRouterStateAtomic(file,state),/ROUTER_STATE_UNTRUSTED_ANCESTOR/);
  assert.equal(fs.existsSync(file),false);
  assert.equal(fs.existsSync(file+'.write-lock.sqlite'),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('router rechecks its namespace after lock open to stop initial write ancestor swap', {skip:process.platform==='win32'},()=>{
 const root=temp(),outer=path.join(root,'controlled'),privateDir=path.join(outer,'private'),outside=path.join(root,'outside');
 const file=path.join(privateDir,'state.json'),outsideFile=path.join(outside,'state.json');
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalOpen=fs.openSync;let swapped=false;
 try{
  fs.mkdirSync(privateDir,{recursive:true,mode:0o700});fs.mkdirSync(outside,{mode:0o700});
  fs.writeFileSync(outsideFile,'OUTSIDE_SENTINEL');
  fs.openSync=function(p,...args){
   if(!swapped&&p===file+'.write-lock.sqlite'){
    swapped=true;fs.renameSync(privateDir,privateDir+'-moved');fs.symlinkSync(outside,privateDir,'dir');
   }
   return originalOpen.call(fs,p,...args);
  };
  assert.throws(()=>writeRouterStateAtomic(file,state),/ROUTER_LINK_NOT_ALLOWED/);
  assert.equal(swapped,true);
  assert.equal(fs.readFileSync(outsideFile,'utf8'),'OUTSIDE_SENTINEL');
  assert.equal(fs.existsSync(path.join(privateDir+'-moved','state.json')),false);
  assert.equal(fs.existsSync(path.join(outside,'state.json.write-lock.sqlite')),true);
 }finally{fs.openSync=originalOpen;fs.rmSync(root,{recursive:true,force:true});}
});
test('router preserves post-create replacement and original owner data after failed write',()=>{
 const root=temp(),file=path.join(root,'router-state.json');
 const state={schema:1,profile:'test',generation:1,active:{port:44000,version:'test',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalWrite=fs.writeFileSync;
 let injected=false,tempName=null,movedName=null;
 try{
   writeRouterStateAtomic(file,state);
   fs.writeFileSync=function(target,...args){
     if(typeof target==='number'&&!injected){
       injected=true;
       originalWrite(target,...args);
       fs.closeSync(target);
       const matches=fs.readdirSync(root).filter(n=>n.startsWith('router-state.json.tmp-'));
       assert.equal(matches.length,1);
       tempName=path.join(root,matches[0]);
       movedName=tempName+'.owner-moved';
       fs.renameSync(tempName,movedName);
       originalWrite(tempName,'OTHER_OWNER_REPLACEMENT_SENTINEL');
       throw new Error('SYNTHETIC_POSTCREATE_NAME_REPLACEMENT');
     }
     return originalWrite(target,...args);
   };
   assert.throws(()=>writeRouterStateAtomic(file,{...state,generation:2},1),
     /SYNTHETIC_POSTCREATE_NAME_REPLACEMENT/);
   assert.equal(injected,true);
   assert.equal(fs.readFileSync(tempName,'utf8'),'OTHER_OWNER_REPLACEMENT_SENTINEL');
   assert.equal(JSON.parse(fs.readFileSync(movedName,'utf8')).generation,2);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,1);
 }finally{
   fs.writeFileSync=originalWrite;
   fs.rmSync(root,{recursive:true,force:true});
 }
});


test('router SQLite native lock survives generations without pathname unlink',()=>{
 const root=temp(),file=path.join(root,'state.json'),lock=file+'.write-lock.sqlite';
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalUnlink=fs.unlinkSync;
 try{
   fs.unlinkSync=function(p,...args){
     if(p===lock)throw new Error('ROUTER_LOCK_PATH_UNLINK_ATTEMPT');
     return originalUnlink.call(fs,p,...args);
   };
   writeRouterStateAtomic(file,state);
   const before=fs.lstatSync(lock);
   writeRouterStateAtomic(file,{...state,generation:2},1);
   const after=fs.lstatSync(lock);
   assert.equal(after.dev,before.dev);
   assert.equal(after.ino,before.ino);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,2);
 }finally{fs.unlinkSync=originalUnlink;fs.rmSync(root,{recursive:true,force:true});}
});

test('POSIX router retains substituted SQLite lock on teardown',
 {skip:process.platform==='win32'},()=>{
 const root=temp(),file=path.join(root,'state.json'),lock=file+'.write-lock.sqlite';
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const originalRename=fs.renameSync;let swapped=false,moved=null;
 try{
   writeRouterStateAtomic(file,state);
   fs.renameSync=function(src,dst){
     const result=originalRename.apply(fs,arguments);
     if(!swapped&&dst===file){
       swapped=true;
       moved=lock+'.first-owner';
       originalRename(lock,moved);
       fs.writeFileSync(lock,'OTHER_OWNER_SQLITE_LOCK_SENTINEL',{mode:0o600,flag:'wx'});
     }
     return result;
   };
   assert.throws(()=>writeRouterStateAtomic(file,{...state,generation:2},1),
     /ROUTER_STATE_LOCK_TAMPERED/);
   assert.equal(swapped,true);
   assert.equal(fs.readFileSync(lock,'utf8'),'OTHER_OWNER_SQLITE_LOCK_SENTINEL');
   assert.equal(fs.lstatSync(moved).isFile(),true);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,2);
 }finally{fs.renameSync=originalRename;fs.rmSync(root,{recursive:true,force:true});}
});


test('Router persistent migration fence denies old exclusive-lock writer mid-CAS',()=>{
 const root=temp(),file=path.join(root,'state.json'),legacyLock=file+'.write-lock';
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 const oldWriter=[
   "const fs=require('node:fs');",
   "const f=process.argv[1]+'.write-lock';",
   "try{const fd=fs.openSync(f,'wx',0o600);fs.closeSync(fd);console.log('OLD_PROTOCOL_ADMITTED');process.exitCode=9;}",
   "catch(error){if(['EEXIST','EISDIR','EPERM','EACCES'].includes(error?.code))console.log('OLD_PROTOCOL_REFUSED');else throw error;}"
 ].join('\n');
 const originalRename=fs.renameSync;
 let invoked=false,old=null;
 try{
   writeRouterStateAtomic(file,state);
   assert.equal(fs.lstatSync(legacyLock).isDirectory(),true);
   fs.renameSync=function(src,dst){
     if(!invoked&&dst===file){
       invoked=true;
       old=spawnSync(process.execPath,['-e',oldWriter,file],{encoding:'utf8',timeout:5000});
     }
     return originalRename.apply(fs,arguments);
   };
   writeRouterStateAtomic(file,{...state,generation:2},1);
   assert.equal(invoked,true);
   assert.equal(old?.status,0,old?.stderr||'');
   assert.equal(old?.stdout?.trim(),'OLD_PROTOCOL_REFUSED');
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,2);
   assert.equal(fs.lstatSync(legacyLock).isDirectory(),true);
   fs.renameSync=originalRename;
   writeRouterStateAtomic(file,{...state,generation:3},2);
   assert.equal(JSON.parse(fs.readFileSync(file,'utf8')).generation,3);
 }finally{fs.renameSync=originalRename;fs.rmSync(root,{recursive:true,force:true});}
});

test('Router rejects unknown legacy directory fence and never deletes it',()=>{
 const root=temp(),file=path.join(root,'state.json'),fence=file+'.write-lock';
 const state={schema:1,profile:'qa',generation:1,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}};
 try{
   fs.writeFileSync(fence,'ORPHANED_LEGACY_LOCK_SENTINEL',{mode:0o600,flag:'wx'});
   assert.throws(()=>writeRouterStateAtomic(file,state),/ROUTER_STATE_WRITE_LOCKED/);
   assert.equal(fs.readFileSync(fence,'utf8'),'ORPHANED_LEGACY_LOCK_SENTINEL');
   assert.equal(fs.existsSync(file),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Router Windows native DACL denies broad parent and modified migration fence', {skip:process.platform!=='win32'},()=>{
 const root=temp(),safe=path.join(root,'safe'),broad=path.join(root,'broad');
 const state=g=>({schema:1,profile:'qa',generation:g,active:{port:41001,version:'qa',commit:'a'.repeat(40),configSha256:'b'.repeat(64)}});
 const ps="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
 const poison=String.raw`
$ProgressPreference='SilentlyContinue'
$ErrorActionPreference='Stop'
$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:RC_TEST_TEMP_PATH_B64))
$info=[IO.DirectoryInfo]::new($p)
$acl=$info.GetAccessControl()
$sid=[Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::WriteData,[Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule)
$info.SetAccessControl($acl)
$after=$info.GetAccessControl()
if(-not (@($after.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object{$_.IdentityReference.Value -eq 'S-1-1-0' -and $_.AccessControlType -eq 'Allow'}).Count)){throw 'ACL_NEGATIVE_NOT_APPLIED'}
'INJECTED'
`;
 function addBroadAcl(dir) {
   const r=spawnSync(ps,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(poison,'utf16le').toString('base64')],{
     env:{...process.env,RC_TEST_TEMP_PATH_B64:Buffer.from(dir,'utf8').toString('base64')},
     shell:false,windowsHide:true,encoding:'utf8',timeout:7000,maxBuffer:16000
   });
   assert.equal(r.status,0,r.stderr?.slice(-200)||'Native ACL fixture failed');
   assert.equal(r.stdout.trim(),'INJECTED');
 }
 try{
   fs.mkdirSync(safe);
   const existing=path.join(safe,'state.json');
   writeRouterStateAtomic(existing,state(1));
   addBroadAcl(existing+'.write-lock');
   assert.throws(()=>writeRouterStateAtomic(existing,state(2),1),/ROUTER_WINDOWS_ACL_UNPROVEN/);
   assert.equal(JSON.parse(fs.readFileSync(existing,'utf8')).generation,1);
   fs.mkdirSync(broad);addBroadAcl(broad);
   const newFile=path.join(broad,'state.json');
   assert.throws(()=>writeRouterStateAtomic(newFile,state(1)),/ROUTER_WINDOWS_ACL_UNPROVEN/);
   assert.equal(fs.existsSync(newFile),false);
   assert.equal(fs.existsSync(newFile+'.write-lock'),false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
