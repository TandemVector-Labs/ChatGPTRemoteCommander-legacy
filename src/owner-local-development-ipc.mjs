// Opt-in, owner-local FULL_POWER developer transport. The Unix socket
// does not open a network listener or alter protected mTLS/Worker admissions.
// Ordinary Core schemas, capability restrictions and OS token still apply.
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
function checkDirectory(dir,uid){
 if(typeof dir!=='string'||!path.isAbsolute(dir)||fs.realpathSync.native(dir)!==dir)
  fail('RC012_DEV_IPC_DIRECTORY_UNTRUSTED');
 const s=fs.lstatSync(dir);
 if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==uid||(s.mode&0o077)!==0)
  fail('RC012_DEV_IPC_DIRECTORY_UNTRUSTED');
}
function checkPower(config,access){
 const p=config?.capabilityProfile,m=config?.powerMode;
 if(config?.ownerLocalDevelopmentIpc?.enabled!==true)
  fail('RC012_DEV_IPC_OWNER_CONFIG_OPT_IN_REQUIRED');
 if(p?.explicitlyAuthorized!==true
  ||!['FULL_POWER','FULL_ACCESS'].includes(p?.tier)
  ||!['FULL_POWER','FULL_ACCESS'].includes(access?.effectiveTier)
  ||access?.configuredTier!==p.tier
  ||m?.enabled!==true||m.fullFilesystem!==true||m.allowShell!==true
  ||config?.host!=='127.0.0.1')
  fail('RC012_DEV_IPC_EXPLICIT_LOCAL_POWER_REQUIRED');
}
// Reclaim only an actually dead, same-UID Unix socket from a crashed process.
// Never remove a live listener, non-socket, symlink, or changed path.
async function clearProvablyStaleSocket(socketPath,uid){
 let before;
 try{before=fs.lstatSync(socketPath);}
 catch(err){if(err.code==='ENOENT')return;throw err;}
 if(!before.isSocket()||before.isSymbolicLink()||before.uid!==uid)
  fail('RC012_DEV_IPC_SOCKET_UNTRUSTED');
 const outcome=await new Promise(resolve=>{
  const probe=net.connect({path:socketPath});
  let done=false;
  const finish=value=>{
   if(done)return;done=true;probe.destroy();resolve(value);
  };
  probe.once('connect',()=>finish('ACTIVE'));
  probe.once('error',err=>finish(err.code??'UNKNOWN'));
  probe.setTimeout(300,()=>finish('TIMEOUT'));
 });
 if(outcome==='ACTIVE')fail('RC012_DEV_IPC_SOCKET_EXISTS');
 if(outcome!=='ECONNREFUSED')fail('RC012_DEV_IPC_SOCKET_UNVERIFIED');
 const after=fs.lstatSync(socketPath);
 if(!after.isSocket()||after.isSymbolicLink()||after.uid!==uid
  ||after.dev!==before.dev||after.ino!==before.ino)
  fail('RC012_DEV_IPC_SOCKET_RACED');
 fs.unlinkSync(socketPath);
}
export async function startOwnerLocalDevelopmentIpc({
 config,accessStatus,handleRpc,runtimeDirectory
}={}){
 const uid=process.getuid?.();
 if(process.platform!=='linux'||!Number.isSafeInteger(uid)||uid<1)
  fail('RC012_DEV_IPC_NONROOT_LINUX_REQUIRED');
 checkPower(config,accessStatus);
 const profile=config.instance?.profile;
 if(typeof profile!=='string'||!ID.test(profile)||typeof handleRpc!=='function')
  fail('RC012_DEV_IPC_LOCAL_HANDLER_REQUIRED');
 const dir=runtimeDirectory??path.join('/run/user',String(uid));
 checkDirectory(dir,uid);
 const socketPath=path.join(dir,'rc012-owner-dev-'+profile+'.sock');
 if(Buffer.byteLength(socketPath,'utf8')>=100)
  fail('RC012_DEV_IPC_SOCKET_PATH_TOO_LONG');
 // Only a proved dead socket of the same owner is safely reclaimable.
 await clearProvablyStaleSocket(socketPath,uid);
 const server=http.createServer((req,res)=>{
  Promise.resolve().then(()=>handleRpc(req,res)).catch(()=>{
   if(!res.headersSent)res.writeHead(500,{'cache-control':'no-store'});
   res.end();
  });
 });
 let ino=null,closed=false;
 try{
  await new Promise((resolve,reject)=>{
   const onError=err=>{server.off('listening',onReady);reject(err);};
   const onReady=()=>{server.off('error',onError);resolve();};
   server.once('error',onError);server.once('listening',onReady);
   server.listen(socketPath);
  });
  const s=fs.lstatSync(socketPath);
  if(!s.isSocket()||s.isSymbolicLink()||s.uid!==uid)
   fail('RC012_DEV_IPC_SOCKET_UNTRUSTED');
  fs.chmodSync(socketPath,0o600);
  ino=Object.freeze({dev:s.dev,ino:s.ino});
 }catch(error){server.close();throw error;}
 return Object.freeze({
  socketPath,
  async close(){
   if(closed)return;
   closed=true;
   await new Promise((resolve,reject)=>{
    server.close(err=>err&&err.code!=='ERR_SERVER_NOT_RUNNING'?reject(err):resolve());
    server.closeAllConnections();
   });
   try{
    const s=fs.lstatSync(socketPath);
    if(s.isSocket()&&s.uid===uid&&s.dev===ino.dev&&s.ino===ino.ino)
     fs.unlinkSync(socketPath);
   }catch(err){if(err.code!=='ENOENT')throw err;}
  }
 });
}
