#!/usr/bin/env node
// Read-only Commander Transfer Mesh health audit. Never reports Syncthing API keys.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {readPinnedPowerFile} from '../../src/pinned-power-file-read.mjs';
const IDS={
 PC:'EFE6R4U-O3B6JVV-N4OKZFL-7X4U24W-A5GFD4G-TM4OPRK-AXBDALA-OCJUBQ6',
 Linux:'6YUIRAM-GDPWPT4-XXX2DD7-K2M7G23-F246XXK-ENQQ3G2-RHIQI2Y-TDRJGAB',
 MMZ:'SHNJRDO-UUT55KW-GKFAAYO-X7QB33A-VNRTY4H-ES3H3PD-KB5TMCW-GSYEDAR',
 EmadServer:'YMR5MPK-PW254V4-UX6FHRA-IYBRSN6-BGJMRNO-TTKJGX7-MQEOL3R-LP2VOQF',
 Amirreza:'X6EKTD2-6ZF3WUF-L2AQAHU-VYIQACY-A5BXTIP-F5U5UJE-AT6EREF-2PG6UA6'
};
const requestedRoot=process.env.COMMANDER_TRANSFER_HOME || (process.platform==='win32'
 ?path.join(process.env.LOCALAPPDATA||path.join(os.homedir(),'AppData','Local'),'CommanderTransferPilot')
 :path.join(os.homedir(),'.local','share','commander-transfer-pilot'));
function sameCanonicalPath(canonical,requested){
 const normalized=path.normalize(requested);
 return process.platform==='win32'
  ?canonical.toLowerCase()===normalized.toLowerCase()
  :canonical===normalized;
}
function checkedCanonicalPath(requested,code){
 const canonical=fs.realpathSync.native(requested);
 if(!sameCanonicalPath(canonical,requested))throw Error(code);
 return canonical;
}
const output={schema:'ctmesh-doctor-v1',ok:false,alias:null,version:null,apiStatus:'unavailable',
 activePairCount:0,legacyBroadcastPaused:false,staleMisconfiguredActive:0,connectedPeers:0,
 expectedPeers:Object.keys(IDS).length-1,disconnectedPeers:[],connectivityReady:false,transports:{},errors:[]};
function err(e){output.errors.push(String(e?.message||e).slice(0,200).replace(/<apikey>.*?<\/apikey>/ig,'[REDACTED]'));}
export function evaluatePeerConnectivity(connections,alias){
 if(!Object.hasOwn(IDS,alias))throw Error('Unknown local peer');
 const rows=connections?.connections;
 if(!rows||typeof rows!=='object'||Array.isArray(rows))throw Error('Invalid connection response');
 const expected=Object.entries(IDS).filter(([name])=>name!==alias);
 const disconnectedPeers=[],transports={};
 let connectedPeers=0;
 for(const [name,id] of expected){
  const info=rows[id];
  if(info?.connected!==true){disconnectedPeers.push(name);continue;}
  connectedPeers++;
  const kind=String(info.type||'unknown');
  transports[kind]=(transports[kind]||0)+1;
 }
 return {connectedPeers,expectedPeers:expected.length,disconnectedPeers,transports,
  allConnected:disconnectedPeers.length===0};
}
export function assessDaemonIdentity({status,version,alias}){
 if(!Object.hasOwn(IDS,alias)||typeof status?.myID!=='string'||status.myID!==IDS[alias])
   throw new Error('Certificate identity mismatch');
 const current=version?.version;
 if(typeof current!=='string'||current.length>64
  ||!/^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]{1,48})?$/.test(current))
   throw new Error('Invalid Syncthing version');
 return 'syncthing '+current;
}
// The local node identity has already been matched to IDS and the live REST
// status.myID has been checked. Bind each pair to both identities and exact root.
export function isExpectedPeerFolder(folder,{localDeviceId,peerId,root,peerName}={}){
 if(!folder||typeof folder!=='object'||folder.paused)return false;
 const devices=folder.devices;
 if(!Array.isArray(devices)||devices.length!==2)return false;
 const ids=devices.map(d=>d&&typeof d.deviceID==='string'?d.deviceID:null);
 if(ids.some(id=>!id)||new Set(ids).size!==2)return false;
 if(typeof localDeviceId!=='string'||typeof peerId!=='string'||localDeviceId===peerId
  ||!ids.includes(localDeviceId)||!ids.includes(peerId))return false;
 if(typeof folder.path!=='string'||typeof root!=='string'||typeof peerName!=='string')return false;
 try{
  const expected=path.resolve(root,'pairs',peerName);
  if(path.resolve(folder.path)!==expected)return false;
  // A lexical match is not enough: Syncthing follows directory symlinks.
  // Never report an owner-scoped pair as safe if its root, pairs directory
  // or peer leaf is absent, redirected, or not a real directory.
  // A leaf lstat follows a symlink in an ancestor: validate the entire
  // lexical owner-root lineage before trusting Syncthing's pair directory.
  for(let directory=path.resolve(root);;){
    const canonical=checkedCanonicalPath(directory,'DOCTOR_PAIR_DIRECTORY_ALIAS_DENIED');
    const stat=fs.lstatSync(canonical);
    if(!stat.isDirectory()||stat.isSymbolicLink())return false;
    const parent=path.dirname(directory);
    if(parent===directory)break;
    directory=parent;
  }
  for(const directory of [path.resolve(root,'pairs'),expected]){
    const canonical=checkedCanonicalPath(directory,'DOCTOR_PAIR_DIRECTORY_ALIAS_DENIED');
    const stat=fs.lstatSync(canonical);
    if(!stat.isDirectory()||stat.isSymbolicLink())return false;
  }
  return fs.realpathSync(folder.path)===fs.realpathSync(expected);
 }catch{return false;}
}

export function findDuplicateMeshFolderIds(folders){
 if(!Array.isArray(folders))throw Error('Invalid folder response');
 const seen=new Set(),duplicates=new Set();
 for(const folder of folders){
  const id=folder?.id;
  if(typeof id!=='string'||!(id.startsWith('ctmesh-v1-')||id==='ctmesh-pilot-20261013'))continue;
  if(seen.has(id))duplicates.add(id);
  seen.add(id);
 }
 return [...duplicates].sort();
}

// Only reviewed, read-only Syncthing endpoints may receive this diagnostic
// credential, and never through an automatic redirect to another origin.
const DOCTOR_READ_ROUTES=new Set([
 '/rest/noauth/health','/rest/system/status','/rest/system/version',
 '/rest/config/folders','/rest/system/connections'
]);
export async function fetchSyncthingLocal({base,url,key,authenticated=true,fetcher=globalThis.fetch}={}){
 if(!['http://127.0.0.1:8384','http://127.0.0.1:18384'].includes(base)
   ||!DOCTOR_READ_ROUTES.has(url)
   ||(url==='/rest/noauth/health')===authenticated
   ||(authenticated&&(typeof key!=='string'||key.length<1||key.length>256
     ||/[<>\r\n]/.test(key))))
   throw Error('DOCTOR_REST_TARGET_DENIED');
 const headers=authenticated?{'X-API-Key':key}:{};
 const response=await fetcher(base+url,{headers,redirect:'error',cache:'no-store',
   signal:AbortSignal.timeout(2600)});
 if(!response?.ok)throw Error('Local API HTTP '+response?.status);
 return await response.json();
}
async function main(){
try {
 const selectedRoot=path.resolve(requestedRoot);
 const root=checkedCanonicalPath(selectedRoot,'DOCTOR_OWNER_ROOT_ALIAS_DENIED');
 if(!fs.lstatSync(root).isDirectory())throw Error('DOCTOR_OWNER_ROOT_INVALID');
 const nodePath=checkedCanonicalPath(path.join(root,'node.json'),'DOCTOR_NODE_FILE_ALIAS_DENIED');
 let node;
 try{node=JSON.parse((await readPinnedPowerFile(nodePath,64*1024)).toString('utf8'));}
 catch{throw Error('DOCTOR_NODE_RECORD_UNSAFE');}
 if(!node||typeof node!=='object'||Array.isArray(node)||typeof node.alias!=='string'
   ||!Object.hasOwn(IDS,node.alias)||node.deviceID!==IDS[node.alias])throw new Error('Node identity mismatch');
 output.alias=node.alias;
 const configPath=checkedCanonicalPath(path.join(root,'state','config.xml'),'DOCTOR_CONFIG_FILE_ALIAS_DENIED');
 // An owner-selected config must not become an unbounded or aliased input
 // to outbound authentication, even on an otherwise loopback-only doctor.
 const xml=(await readPinnedPowerFile(configPath,2*1024*1024)).toString('utf8');
 const key=xml.match(/<apikey>([^<]+)<\/apikey>/)?.[1];
 if(!key)throw new Error('Local REST key missing');
 const fetchLocal=(base,url,authenticated=true)=>fetchSyncthingLocal({base,url,key,authenticated});
 const candidates=process.platform==='win32'?[8384,18384]:[8384];
 let base;
 for(const port of candidates) {
  const u='http://127.0.0.1:'+port;
  try {const health=await fetchLocal(u,'/rest/noauth/health',false);if(health.status==='OK'){base=u;break;}}catch{}
 }
 if(!base)throw new Error('Local Syncthing REST health unavailable');
 // Authenticate to the loopback daemon and bind its live certificate identity
 // to the reviewed peer map. A diagnostic never executes a pilot-supplied binary.
 const status=await fetchLocal(base,'/rest/system/status');
 const version=await fetchLocal(base,'/rest/system/version');
 output.version=assessDaemonIdentity({status,version,alias:node.alias});
 output.apiStatus='OK';
 const folders=await fetchLocal(base,'/rest/config/folders');
 const connected=await fetchLocal(base,'/rest/system/connections');
 const expected=Object.entries(IDS).filter(([name])=>name!==node.alias).map(([name,id])=>({
  id:'ctmesh-v1-'+[node.alias,name].sort((a,b)=>a.toLowerCase().localeCompare(b.toLowerCase())).join('-').toLowerCase(),
  peerId:id, peerName:name
 }));
 const scoped=folders.filter(f=>f.id?.startsWith('ctmesh-v1-'));
 for(const duplicateId of findDuplicateMeshFolderIds(folders))err(new Error('Duplicate Mesh folder '+duplicateId));
 for(const exp of expected){
  const f=scoped.find(x=>x.id===exp.id);
  if(!isExpectedPeerFolder(f,{localDeviceId:node.deviceID,peerId:exp.peerId,root,peerName:exp.peerName}))
   err(new Error('Invalid pair '+exp.id));
  else output.activePairCount++;
 }
 output.staleMisconfiguredActive=scoped.filter(f=>!expected.some(x=>x.id===f.id)&&!f.paused).length;
 if(output.staleMisconfiguredActive)err(new Error('Unexpected active shared folders'));
 const broadcasts=folders.filter(x=>x.id==='ctmesh-pilot-20261013');
 // A fresh fifth peer has no historical broadcast folder; absence is safe.
 // All entries must be paused; a duplicate active entry cannot be hidden by find().
 output.legacyBroadcastPaused=broadcasts.every(x=>x.paused===true);
 if(!output.legacyBroadcastPaused)err(new Error('Legacy broadcast not paused'));
 const connectivity=evaluatePeerConnectivity(connected,node.alias);
 output.connectedPeers=connectivity.connectedPeers;
 output.expectedPeers=connectivity.expectedPeers;
 output.disconnectedPeers=connectivity.disconnectedPeers;
 output.transports=connectivity.transports;
 if(output.activePairCount!==Object.keys(IDS).length-1)err(new Error('Expected exactly '+(Object.keys(IDS).length-1)+' active pairs'));
 output.ok=output.errors.length===0;
 // Configuration health and live reachability are independent acceptance gates.
 output.connectivityReady=output.ok&&connectivity.allConnected;
}catch(e){err(e);}
console.log(JSON.stringify(output));
if(!output.ok)process.exitCode=1;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))await main();