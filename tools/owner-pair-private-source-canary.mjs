import {CORE_VERSION} from '../src/runtime-version.mjs';
// Real owner-local v0.12 HTTPS/mTLS canary, never a live Tunnel rebind.
// The candidate boots the actual Core with the installed owner's staged certs.
// Crucially, it intentionally has NO signed Worker or J01 grant; tool admission
// must remain closed. Secrets never enter project files, output or fixtures.
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {mkdtemp,readFile,writeFile,rm,lstat} from 'node:fs/promises';
import {lstatSync,realpathSync,statSync,opendirSync} from 'node:fs';
import {spawn} from 'node:child_process';
import net from 'node:net';
import https from 'node:https';
import tls from 'node:tls';
import {X509Certificate,createHash,randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {ensureWindowsMonitorDirectories} from '../src/browser-companion-windows-private.mjs';
import {createWindowsNativeOwnerSessionProvider}
  from '../src/native-owner-session-provider-windows.mjs';
import {createLinuxNativeOwnerSessionProvider}
  from '../src/native-owner-session-provider-linux.mjs';

const file=fileURLToPath(import.meta.url);
const root=path.resolve(path.dirname(file),'..');
const fail=code=>{throw Object.assign(new Error(code),{code});};
function ownerProvider(){
  if(process.platform==='win32')return createWindowsNativeOwnerSessionProvider();
  if(process.platform==='linux')return createLinuxNativeOwnerSessionProvider();
  fail('RC012_PROTECTED_CANARY_OS_UNSUPPORTED');
}
function validPath(v){
  return typeof v==='string'&&path.isAbsolute(v)&&!v.includes('\0');
}
function ownerPath(value,roots,code){
  if(!validPath(value))fail(code);
  const resolved=path.resolve(value);
  const same=(a,b)=>process.platform==='win32'
    ?a.toLowerCase()===b.toLowerCase():a===b;
  const root=roots.map(r=>path.resolve(r)).find(r=>
    resolved.length>r.length&&same(resolved.slice(0,r.length+1),r+path.sep));
  if(!root)fail(code);
  try{
    const base=lstatSync(root);
    const canonicalRoot=realpathSync.native(root);
    // Hosted OS temp roots may themselves be aliases; no nested alias is admitted.
    const osTempRoot=same(root,path.resolve(os.tmpdir()));
    if(!statSync(root).isDirectory()||
      ((!base.isDirectory()||base.isSymbolicLink()||!same(canonicalRoot,root))
        &&!osTempRoot))fail(code);
    const parts=path.relative(root,resolved).split(path.sep).filter(Boolean);
    if(parts.length<1||parts.length>64||parts.some(x=>x==='.'||x==='..'))
      fail(code);
    let cursor=root;
    for(let i=0;i<parts.length;i++){
      // Every child must be an entry observed in the currently opened parent.
      // Compare the caller's component to the OS entry name, but never use
      // the caller-provided bytes to construct a filesystem access path.
      let observed=null,dir;
      try{
        dir=opendirSync(cursor);
        for(let seen=0;seen<8192;seen++){
          const entry=dir.readSync();
          if(!entry)break;
          if(same(entry.name,parts[i])){observed=entry.name;break;}
        }
      }finally{dir?.closeSync();}
      if(!observed)fail(code);
      cursor=path.join(cursor,observed);
      const st=lstatSync(cursor,{bigint:true});
      const physical=realpathSync.native(cursor);
      const remainder=path.relative(canonicalRoot,physical);
      if(st.isSymbolicLink()||(i<parts.length-1&&!st.isDirectory())
        ||remainder==='..'||remainder.startsWith('..'+path.sep)
        ||path.isAbsolute(remainder))fail(code);
      // The temp parent is shared; every admitted child is owner-controlled.
      if(process.platform!=='win32'&&
        (st.uid!==BigInt(process.getuid())||(st.mode&0o022n)!==0n))fail(code);
    }
    return cursor;
  }catch{fail(code);}
}
async function configState(){
  if(process.env.RC012_PROTECTED_CANARY_SCOPE!=='OWNER_LOCAL_NO_GRANT'
     ||!validPath(process.env.RC012_PROTECTED_CANARY_STATE))
    fail('RC012_PROTECTED_CANARY_SCOPE_REQUIRED');
  const tmpRoot=path.resolve(os.tmpdir());
  const stateFile=ownerPath(process.env.RC012_PROTECTED_CANARY_STATE,[tmpRoot],
    'RC012_PROTECTED_CANARY_STATE_INVALID');
  const parsed=JSON.parse(await readFile(stateFile,'utf8'));
  if(!Number.isInteger(parsed.tlsPort)||parsed.tlsPort<1024||parsed.tlsPort>65535
    ||!validPath(parsed.ownerCertDir)||!validPath(parsed.securityDir)
    ||!validPath(parsed.temporaryRoot))
    fail('RC012_PROTECTED_CANARY_STATE_INVALID');
  const temporaryRoot=ownerPath(parsed.temporaryRoot,[tmpRoot],
    'RC012_PROTECTED_CANARY_STATE_INVALID');
  if(!stateFile.startsWith(temporaryRoot+path.sep))
    fail('RC012_PROTECTED_CANARY_STATE_INVALID');
  // Check all descendants from the OS-selected trusted temp root. Hosted
  // Windows may canonicalize the private stage with a different spelling.
  const securityDir=ownerPath(parsed.securityDir,[tmpRoot],
    'RC012_PROTECTED_CANARY_STATE_INVALID');
  if(!securityDir.startsWith(temporaryRoot+path.sep))
    fail('RC012_PROTECTED_CANARY_STATE_INVALID');
  const home=path.resolve(os.homedir());
  const ownerPairRoot=path.resolve(home,'.local','state','chatgpt-remote-commander');
  const ownerCertDir=ownerPath(parsed.ownerCertDir,[tmpRoot,
    path.resolve(ownerPairRoot,'private-pair-security')],
    'RC012_PROTECTED_CANARY_STATE_INVALID');
  return {...parsed,ownerCertDir,securityDir,temporaryRoot};
}
// Dynamically imported by src/server-v0.3.mjs only when explicitly selected
// by the temporary owner-controlled test child process.
export async function createOwnerPrivatePairBootstrap({profileId}={}){
  const s=await configState();
  const [certificatePem,privateKeyPem,clientCaPem,clientPem]=await Promise.all([
    readFile(path.join(s.ownerCertDir,'server.crt'),'utf8'),
    readFile(path.join(s.ownerCertDir,'server.key'),'utf8'),
    readFile(path.join(s.ownerCertDir,'ca.crt'),'utf8'),
    readFile(path.join(s.ownerCertDir,'client.crt'),'utf8')
  ]);
  const expectedClientLeafDerSha256=createHash('sha256')
    .update(new X509Certificate(clientPem).raw).digest('hex');
  const expectedOwnerSidHash=await ownerProvider().resolveOwnerSidHash();
  const hostId='qa-local-core',principalId='qa-private-local',dummyTunnelHash='a'.repeat(64);
  // All callbacks that would authorize actions are deliberately fail-closed.
  const denied=async()=>fail('RC012_NO_OWNER_WORKER_GRANT_IN_CANARY');
  return {
    port:s.tlsPort,
    identity:{
      hostId,profileId,principalId,
      expectedTunnelIdHash:dummyTunnelHash,expectedOwnerSidHash,
      resolveTransportIdentity:async()=>null
    },
    tls:{certificatePem,privateKeyPem,clientCaPem,expectedClientLeafDerSha256},
    security:{
      directory:s.securityDir,issuer:'commander.local',
      audience:'remote-commander',
      resolveOwnerRoute:denied,
      resolveTrustedToolRoute:denied,
      resolveCurrentOwnerRoute:denied,
      resolveCurrentWorkerId:denied,
      workerAuthority:{authorizeWorker:async()=>null},
      workerRegistry:{get:async()=>null,isRevoked:async()=>true},
      withLease:denied
    }
  };
}
async function freePort(){
  return new Promise((resolve,reject)=>{
    const socket=net.createServer();
    socket.once('error',reject);
    socket.listen(0,'127.0.0.1',()=>{
      const port=socket.address().port;
      socket.close(error=>error?reject(error):resolve(port));
    });
  });
}
async function probeTls(port,ownerCertDir,withClient=true){
  const ca=await readFile(path.join(ownerCertDir,'ca.crt'));
  const credentials=withClient?{
    cert:await readFile(path.join(ownerCertDir,'client.crt')),
    key:await readFile(path.join(ownerCertDir,'client.key'))
  }:{};
  return new Promise(resolve=>{
    const req=https.request({
      host:'127.0.0.1',port,path:'/mcp',method:'POST',minVersion:'TLSv1.3',
      secureContext:tls.createSecureContext({ca,...credentials}),
      headers:{'content-type':'application/json'}
    },res=>{
      const tlsAuthorized=res.socket?.authorized===true;
      const chunks=[];
      res.on('data',c=>chunks.push(c));
      res.on('end',()=>resolve({connected:true,tlsAuthorized,status:res.statusCode,
        body:Buffer.concat(chunks).toString().slice(0,4096)}));
    });
    req.setTimeout(3500,()=>req.destroy());
    req.on('error',()=>resolve({connected:false,tlsAuthorized:false}));
    req.end(JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}}));
  });
}
// Wait for an OBSERVED Core health response, rather than assuming that a
// shared hosted Windows runner starts a full-catalog Core in 100 iterations.
// Keep one bounded deadline, but return early on a confirmed terminal
// native-owner snapshot denial. Never convert missing readiness into PASS.
export async function awaitPrivateCanaryHealth({
  probe,hasExited,now=()=>performance.now(),
  sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms)),timeoutMs=25000
}={}){
  if(typeof probe!=='function'||typeof hasExited!=='function'
    ||typeof now!=='function'||typeof sleep!=='function'
    ||!Number.isSafeInteger(timeoutMs)||timeoutMs<1000||timeoutMs>30000)
    fail('RC012_PROTECTED_CANARY_READINESS_ARGUMENT_INVALID');
  const deadline=now()+timeoutMs;
  let health=null;
  while(now()<deadline){
    if(hasExited())fail('RC012_PROTECTED_CORE_CHILD_EXITED');
    try{
      const res=await probe();
      if(res?.ok===true){
        health=await res.json();
        const ingress=health?.protectedIngress;
        if(ingress?.wired===true
          ||ingress?.code==='NATIVE_OWNER_WINDOWS_SNAPSHOT_FAILED')
          return health;
      }
    }catch{}
    const remaining=deadline-now();
    if(remaining<=0)break;
    await sleep(Math.min(100,remaining));
  }
  return health;
}
// Only fixed canary scratch classes select these OS-derived roots. On
// Windows, create the private directory before any data is written;
// the native helper must not repair or adopt a pre-existing directory.
// Separate the native-owner private-config path constructor from OS temporary
// staging. A caller selecting a config file must never inherit os.tmpdir().
export async function createOwnerPrivateCanaryConfigTemp(){
  const prefix='rc012-owner-canary-config-';
  const parent=path.resolve(os.userInfo().homedir);
  let parentInfo;
  try{parentInfo=await lstat(parent);}
  catch{fail('RC012_PROTECTED_CANARY_TEMP_PARENT_UNSAFE');}
  if(!parentInfo.isDirectory()||parentInfo.isSymbolicLink())
    fail('RC012_PROTECTED_CANARY_TEMP_PARENT_UNSAFE');
  if(process.platform!=='win32'){
    if(parentInfo.uid!==process.getuid()||(parentInfo.mode&0o022)!==0||
      realpathSync.native(parent)!==parent)
      fail('RC012_PROTECTED_CANARY_TEMP_PARENT_UNSAFE');
    return mkdtemp(path.join(parent,prefix));
  }
  const dir=path.join(parent,prefix+randomUUID());
  try{await lstat(dir);fail('RC012_PROTECTED_CANARY_TEMP_COLLISION');}
  catch(error){if(error?.code!=='ENOENT')throw error;}
  await ensureWindowsMonitorDirectories([dir],{create:true});
  return dir;
}
export async function createPrivateCanaryTemp(kind){
  if(kind==='owner-config')return createOwnerPrivateCanaryConfigTemp();
  let prefix;
  switch(kind){
    case 'tls-fixture': prefix='rc012-real-core-tls-ci-';break;
    case 'core': prefix='rc012-real-protected-core-';break;
    default: fail('RC012_PROTECTED_CANARY_TEMP_KIND_INVALID');
  }
  const parent=path.resolve(os.tmpdir());
  if(process.platform!=='win32')return mkdtemp(path.join(parent,prefix));
  const parentInfo=await lstat(parent);
  if(!parentInfo.isDirectory()||parentInfo.isSymbolicLink())
    fail('RC012_PROTECTED_CANARY_TEMP_PARENT_UNSAFE');
  const dir=path.join(parent,prefix+randomUUID());
  try{await lstat(dir);fail('RC012_PROTECTED_CANARY_TEMP_COLLISION');}
  catch(error){if(error?.code!=='ENOENT')throw error;}
  await ensureWindowsMonitorDirectories([dir],{create:true});
  return dir;
}

async function main(){
  if(process.argv.length!==3||!validPath(process.argv[2]))
    fail('RC012_OWNER_CERT_DIR_REQUIRED');
  const tempRoot=path.resolve(os.tmpdir());
  const home=path.resolve(os.homedir());
  const ownerPairRoot=path.resolve(home,'.local','state','chatgpt-remote-commander');
  const ownerCertDir=ownerPath(process.argv[2],[tempRoot,
    path.resolve(ownerPairRoot,'private-pair-security')],
    'RC012_OWNER_CERT_DIR_REQUIRED');
  if(process.platform==='win32')
    await ensureWindowsMonitorDirectories([ownerCertDir],{create:false});
  let temp,child,stderr='',removed=false,configTemp;
  try{
    temp=await createPrivateCanaryTemp('core');
    const tlsPort=await freePort();
    let plainPort=await freePort();
    while(tlsPort===plainPort)plainPort=await freePort();
    const securityDir=path.join(temp,'native-security');
    await import('node:fs/promises').then(({mkdir})=>mkdir(securityDir,{mode:0o700}));
    const ownerCertDirectory=ownerCertDir;
    const ownerStat=await import('node:fs/promises').then(({lstat})=>lstat(ownerCertDirectory));
    if(!ownerStat.isDirectory()||ownerStat.isSymbolicLink())
      fail('RC012_PROTECTED_OWNER_CERT_DIRECTORY_UNSAFE');
    const state=path.join(temp,'state.json');
    // The Windows alternate-config guard requires the first directory
    // below its matched OS root to be private. A fresh direct child of the
    // native owner home meets that contract without modifying AppData ACLs.
    configTemp=process.platform==='win32'
      ?await createPrivateCanaryTemp('owner-config'):temp;
    const configPath=path.join(configTemp,'.local','state','chatgpt-remote-commander','profiles','qa-canary','config.json');
    await import('node:fs/promises').then(({mkdir})=>mkdir(path.dirname(configPath),{recursive:true,mode:0o700}));
    await writeFile(state,JSON.stringify({tlsPort,ownerCertDir,securityDir,
      temporaryRoot:temp}),{mode:0o600});
    const config=JSON.parse(await readFile(path.join(root,'config.json'),'utf8'));
    config.host='127.0.0.1';
    config.port=plainPort;
    // Only the disposable project workspace is a tool root; the owner-private
    // delivery/state directories under temp must remain outside project roots.
    const workspace=path.join(temp,'workspace');
    await import('node:fs/promises').then(({mkdir})=>mkdir(workspace,{mode:0o700}));
    config.allowedRoots=[workspace];
    config.auditLog=path.join(temp,'audit.jsonl');
    config.capabilityProfile={
      schemaVersion:4,id:'qa-owner-private',tier:'FULL_POWER',
      explicitlyAuthorized:true,persistAcrossUpdates:false,
      autoEnableNewCapabilities:false,disabledCapabilities:[],source:'local-test'
    };
    config.powerMode={...config.powerMode,enabled:true,fullFilesystem:true,
      allowShell:true,allowProcessControl:true,allowPermanentDelete:false,
      guiControl:{...config.powerMode.guiControl,enabled:true},
      browserControl:{...config.powerMode.browserControl,enabled:true}};
    config.requireTrustedIngress=true;
    config.trustedIngressConfigured=false;
    config.autoUpdate={...config.autoUpdate,enabled:false};
    config.durableWorkflows={...config.durableWorkflows,enabled:false};
    await writeFile(configPath,JSON.stringify(config),{mode:0o600});
    child=spawn(process.execPath,[path.join(root,'src','server-v0.3.mjs')],{
      cwd:root,windowsHide:true,stdio:['ignore','ignore','pipe'],
      env:{...process.env,HOME:process.platform==='linux'?configTemp:temp,
         USERPROFILE:temp,REMOTE_COMMANDER_CONFIG:configPath,
        REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE:file,
        RC012_PROTECTED_CANARY_SCOPE:'OWNER_LOCAL_NO_GRANT',
        RC012_PROTECTED_CANARY_STATE:state}
    });
    child.stderr.on('data',c=>stderr=(stderr+c.toString()).slice(-700));
    const health=await awaitPrivateCanaryHealth({
      probe:()=>fetch('http://127.0.0.1:'+plainPort+'/health',
        {signal:AbortSignal.timeout(400)}),
      hasExited:()=>child.exitCode!==null||child.signalCode!==null
    });
    if(!health?.protectedIngress?.wired)
      fail('RC012_PROTECTED_INGRESS_FAILED_'+String(health?.protectedIngress?.code??'UNAVAILABLE'));
    assert.equal(health.version,CORE_VERSION);
    assert.equal(health.protectedIngress.ready,false);
    assert.equal(health.privilegedLegacyHttpQuarantined,true);
    const old=await fetch('http://127.0.0.1:'+plainPort+'/mcp',{
      method:'POST',headers:{'content-type':'application/json'},
      body:'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}',
      signal:AbortSignal.timeout(2500)
    });
    assert.equal(old.status,403);
    const tlsWithClient=await probeTls(tlsPort,ownerCertDirectory,true);
    const tlsAnonymous=await probeTls(tlsPort,ownerCertDirectory,false);
    assert.equal(tlsWithClient.connected,true);
    assert.equal(tlsWithClient.tlsAuthorized,true);
    assert.notEqual(tlsWithClient.status,200,'No native J01/Worker grant was issued');
    assert.notEqual(tlsAnonymous.status,200,'Uncredentialed client must never be accepted');
    process.stdout.write(JSON.stringify({
      result:'RC012_OWNER_LOCAL_PROTECTED_SOURCE_CANARY_PASS',
      version:health.version,configuredAccess:health.access?.configuredTier,
      effectiveAccess:health.access?.effectiveTier,
      protectedIngressWired:true,protectedIngressReady:false,
      tlsClientAuthenticated:true,anonymousClientDenied:true,
      legacyHttpQuarantined:true,nativeGrantIssued:false,
      existingTunnelChanged:false,installedCoreChanged:false
    })+'\n');
  }finally{
    if(child&&child.exitCode===null){
      const stopped=new Promise(resolve=>child.once('exit',resolve));
      child.kill();
      await Promise.race([stopped,new Promise(resolve=>setTimeout(resolve,3000))]);
    }
    if(temp)await rm(temp,{recursive:true,force:true});
    if(configTemp&&configTemp!==temp)
      await rm(configTemp,{recursive:true,force:true});
  }
}
if(process.argv[1]&&path.resolve(process.argv[1])===file)
  main().catch(error=>{
    console.error(error?.code??'RC012_PROTECTED_CANARY_FAILED');
    process.exitCode=1;
  });
