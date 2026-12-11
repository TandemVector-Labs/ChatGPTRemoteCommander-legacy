// Native-owner, READ-ONLY, exact mTLS candidate MCP proof. Never inspects
// an arbitrary URL or Tunnel profile, issues owner consent, binds ChatGPT,
// requests J01 or a Worker action. A real ChatGPT connector Cutover still
// needs an independent current-chat witness and owner-approved transaction.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import tls from 'node:tls';
import {createHash,X509Certificate} from 'node:crypto';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';
import {resolveWindowsNativeOwnerRoamingDirectory}
  from '../../src/native-owner-session-provider-windows.mjs';
import {resolveWindowsEnrolledPairPaths}
  from '../../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';
import {ensureWindowsMonitorDirectories}
  from '../../src/browser-companion-windows-private.mjs';
import {resolvePinnedOwnerTunnelDirectory,readLinuxOwnerTunnelPin}
  from '../../src/linux-private-tunnel-owner-pin.mjs';

const SHA=/^[a-f0-9]{64}$/;
const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const fail=code=>{throw Object.assign(Error(code),{code});};
export const READ_ONLY_INGRESS_SCHEMA='rc-native-connection-ingress-v1';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const METHOD='v2_private_status';

export function verifyReadOnlyPrivateStatusResponse({httpStatus,body}={}){
  if(httpStatus!==200||!Buffer.isBuffer(body)||body.length>4096||body.length<64)
    fail('CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED');
  let rpc,details;
  try{
    rpc=JSON.parse(body.toString('utf8'));
    if(rpc?.jsonrpc!=='2.0'||rpc.id!==93114
      ||rpc.result?.resultType!=='complete'
      ||rpc.result?.isError!==false
      ||!Array.isArray(rpc.result.content)||rpc.result.content.length!==1
      ||rpc.result.content[0]?.type!=='text'
      ||typeof rpc.result.content[0].text!=='string'
      ||rpc.result.content[0].text.length>2048)
      fail('CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED');
    details=JSON.parse(rpc.result.content[0].text);
  }catch{fail('CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED');}
  const keys=['status','scope','transport','ownerSessionRequiredForHostActions',
    'phoneRequired','bluetoothRequired','ownerActionAuthorized',
    'workerGrantIssued','fullAccessConfirmed','hostToolExecuted'];
  if(!details||Object.getPrototypeOf(details)!==Object.prototype
    ||Object.keys(details).sort().join(',')!==keys.sort().join(',')
    ||details.status!=='AUTHENTICATED_PRIVATE_PAIR'
    ||details.scope!=='READ_ONLY_CONNECTION_DIAGNOSTIC'
    ||details.transport!=='owner-pinned-private-tunnel-mtls'
    ||details.ownerSessionRequiredForHostActions!==true
    ||details.phoneRequired!==false||details.bluetoothRequired!==false
    ||details.ownerActionAuthorized!==false||details.workerGrantIssued!==false
    ||details.fullAccessConfirmed!==false||details.hostToolExecuted!==false)
    fail('CONNECTION_INGRESS_RESPONSE_NOT_VERIFIED');
  return Object.freeze({authenticatedOwnerPair:true,
    readOnlyPrivateStatusVerified:true,workerGrantIssued:false,
    ownerActionAuthorized:false});
}

function privateFile(file,max=65536){
  const before=fs.lstatSync(file,{bigint:true});
  if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n
    ||before.size<64n||before.size>BigInt(max)
    ||process.platform==='linux'&&(before.uid!==BigInt(process.getuid())
      ||(before.mode&0o077n)!==0n))
    fail('CONNECTION_INGRESS_PRIVATE_FILE_UNTRUSTED');
  return readPinnedFileSync(file,max,before,'CONNECTION_INGRESS_PRIVATE_FILE_UNTRUSTED');
}

async function nativeOwnerCredentials(platform,profile){
  let dir,ownerPin,paths;
  if(platform==='windows'){
    const roaming=await resolveWindowsNativeOwnerRoamingDirectory();
    paths=resolveWindowsEnrolledPairPaths({roaming,profile});
    dir=paths.pairDir;
    const pinFile=path.join(dir,'owner-tunnel-trust.json');
    // The existing OS-owner ACL helper accepts three private files max.
    // Pin, client certificate and *private key* are the sensitive files;
    // CA/server public certificates still get pinned inode and owner-dir ACL.
    await ensureWindowsMonitorDirectories(
      [paths.ownerRoot,paths.pairRoot,dir],{create:false,
        ownerFiles:[pinFile,path.join(dir,'client.crt'),path.join(dir,'client.key')]});
    const bytes=privateFile(pinFile,4096);
    try{ownerPin=JSON.parse(bytes.toString('utf8'));}
    catch{fail('CONNECTION_INGRESS_ENROLLMENT_INVALID');}
    if(ownerPin?.kind!=='windows-owner-private-one-tunnel'||ownerPin?.schema!==1
      ||ownerPin?.profileId!==profile||!SHA.test(ownerPin?.expectedClientLeafDerSha256??''))
      fail('CONNECTION_INGRESS_ENROLLMENT_INVALID');
  }else if(platform==='linux'){
    const home=os.userInfo().homedir,uid=process.getuid();
    if(typeof home!=='string'||!path.isAbsolute(home))
      fail('CONNECTION_INGRESS_OWNER_HOME_INVALID');
    dir=resolvePinnedOwnerTunnelDirectory({home,profile,ownerUid:uid});
    ownerPin=readLinuxOwnerTunnelPin({directory:dir,ownerUid:uid});
    if(ownerPin?.profileId!==profile||!SHA.test(ownerPin?.expectedClientLeafDerSha256??''))
      fail('CONNECTION_INGRESS_ENROLLMENT_INVALID');
  }else fail('CONNECTION_INGRESS_PLATFORM_INVALID');
  const cert=privateFile(path.join(dir,'client.crt'));
  const key=privateFile(path.join(dir,'client.key'));
  const ca=privateFile(path.join(dir,'ca.crt'));
  const server=privateFile(path.join(dir,'server.crt'));
  let clientX509,serverX509;
  try{
    clientX509=new X509Certificate(cert);
    serverX509=new X509Certificate(server);
  }catch{fail('CONNECTION_INGRESS_CERTIFICATE_INVALID');}
  if(sha(clientX509.raw)!==ownerPin.expectedClientLeafDerSha256
    ||serverX509.checkIP('127.0.0.1')===undefined
    ||Date.parse(clientX509.validFrom)>Date.now()
    ||Date.parse(clientX509.validTo)<=Date.now()
    ||Date.parse(serverX509.validFrom)>Date.now()
    ||Date.parse(serverX509.validTo)<=Date.now())
    fail('CONNECTION_INGRESS_CERTIFICATE_MISMATCH');
  return {cert,key,ca,serverLeafSha256:sha(serverX509.raw)};
}

function requestReadOnlyPrivateStatus(port,credentials){
  const content=Buffer.from(JSON.stringify({
    jsonrpc:'2.0',id:93114,method:'tools/call',
    params:{name:METHOD,arguments:{},
      _meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28',
        'io.modelcontextprotocol/clientCapabilities':{},
        'io.modelcontextprotocol/clientInfo':{
          name:'remote-commander-connection-observer',version:'1.0.0'}}}
  }));
  return new Promise((resolve,reject)=>{
    const req=https.request({
      hostname:'127.0.0.1',port,path:'/mcp',method:'POST',
      cert:credentials.cert,key:credentials.key,ca:credentials.ca,
      rejectUnauthorized:true,minVersion:'TLSv1.3',agent:false,timeout:19000,
      checkServerIdentity:(hostname,cert)=>{
        const error=tls.checkServerIdentity(hostname,cert);
        if(error)return error;
        if(!cert?.raw||sha(cert.raw)!==credentials.serverLeafSha256)
          return Error('CONNECTION_INGRESS_SERVER_PIN_MISMATCH');
      },
      headers:{'content-type':'application/json','content-length':content.length,
        'mcp-protocol-version':'2026-07-28',
        'mcp-method':'tools/call','mcp-name':METHOD}
    },res=>{
      const chunks=[];let total=0;
      res.on('data',bytes=>{
        total+=bytes.length;
        if(total>4096){req.destroy(Error('CONNECTION_INGRESS_BODY_TOO_LARGE'));return;}
        chunks.push(bytes);
      });
      res.on('end',()=>resolve({
        httpStatus:res.statusCode,body:Buffer.concat(chunks,total)
      }));
      res.on('error',reject);
    });
    req.on('timeout',()=>req.destroy(Error('CONNECTION_INGRESS_TIMEOUT')));
    req.on('error',reject);
    req.end(content);
  });
}

export async function inspectConnectionIngress({
  profile,protectedPort,platform=process.platform==='win32'?'windows':process.platform
}={}){
  if(!['linux','windows'].includes(platform)
    ||platform!==(process.platform==='win32'?'windows':process.platform)
    ||typeof profile!=='string'||!PROFILE.test(profile)||['.','..'].includes(profile)
    ||!Number.isSafeInteger(protectedPort)||protectedPort<1024||protectedPort>65535)
    fail('CONNECTION_INGRESS_INPUT_INVALID');
  let credentials;
  try{
    credentials=await nativeOwnerCredentials(platform,profile);
    const received=await requestReadOnlyPrivateStatus(protectedPort,credentials);
    const proof=verifyReadOnlyPrivateStatusResponse(received);
    return Object.freeze({
      schema:READ_ONLY_INGRESS_SCHEMA,platform,profile,protectedPort,
      readOnlyPrivateStatusVerified:proof.readOnlyPrivateStatusVerified,
      authenticatedOwnerPair:proof.authenticatedOwnerPair,
      localPinnedTlsServerVerified:true,
      authenticatedCurrentChatConnectorVerified:false,
      ownerConsentGranted:false,workerGrantIssued:false,
      hostToolExecuted:false,mainRouteChanged:false,
      mainChatCutoverVerified:false,connectionReady:false
    });
  }catch(error){
    const code=error?.code;
    if(typeof code==='string'&&/^(?:CONNECTION_INGRESS_[A-Z0-9_]{3,80}|CONNECTION_AUTHENTICATION_FAILED)$/.test(code))
      fail(code);
    fail('CONNECTION_AUTHENTICATION_FAILED');
  }
}
