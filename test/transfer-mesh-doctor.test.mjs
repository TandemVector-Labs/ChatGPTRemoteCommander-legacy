import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';

const doctor=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
const ids={
  PC:'EFE6R4U-O3B6JVV-N4OKZFL-7X4U24W-A5GFD4G-TM4OPRK-AXBDALA-OCJUBQ6',
  Linux:'6YUIRAM-GDPWPT4-XXX2DD7-K2M7G23-F246XXK-ENQQ3G2-RHIQI2Y-TDRJGAB',
  EmadServer:'YMR5MPK-PW254V4-UX6FHRA-IYBRSN6-BGJMRNO-TTKJGX7-MQEOL3R-LP2VOQF',
  Amirreza:'X6EKTD2-6ZF3WUF-L2AQAHU-VYIQACY-A5BXTIP-F5U5UJE-AT6EREF-2PG6UA6'
};
const key='private-fixture-key-DO-NOT-LOG';

function mockFetch(){
 const ids={
   PC:'EFE6R4U-O3B6JVV-N4OKZFL-7X4U24W-A5GFD4G-TM4OPRK-AXBDALA-OCJUBQ6',
   Linux:'6YUIRAM-GDPWPT4-XXX2DD7-K2M7G23-F246XXK-ENQQ3G2-RHIQI2Y-TDRJGAB',
   EmadServer:'YMR5MPK-PW254V4-UX6FHRA-IYBRSN6-BGJMRNO-TTKJGX7-MQEOL3R-LP2VOQF',
   Amirreza:'X6EKTD2-6ZF3WUF-L2AQAHU-VYIQACY-A5BXTIP-F5U5UJE-AT6EREF-2PG6UA6'
 };
 const key='private-fixture-key-DO-NOT-LOG';
 const root=process.env.COMMANDER_TRANSFER_HOME;
 const mode=process.env.CTM_DOCTOR_TEST_MODE;
 const slash=process.platform==='win32'?'\\':'/';
 const result=(value,status=200)=>new Response(JSON.stringify(value),{status});
 globalThis.fetch=async(url,options={})=>{
  const req=new URL(url);
  if(req.origin!=='http://127.0.0.1:8384')throw new Error('Non-loopback API request blocked by fixture');
  if(req.pathname==='/rest/noauth/health'){
   if(options?.headers?.['X-API-Key'])throw new Error('Key sent to noauth probe');
   return result({status:'OK'});
  }
  if(options?.headers?.['X-API-Key']!==key)throw new Error('Unauthenticated fixture request');
  if(mode==='http401'&&req.pathname==='/rest/system/status')return result({error:'unauthorized'},401);
  if(req.pathname==='/rest/system/status'){
   if(mode==='oversized-length')
    return new Response(JSON.stringify({myID:ids.PC}),{status:200,headers:{'content-length':'99999999'}});
   if(mode==='oversized-stream')
    return new Response(new ReadableStream({start(controller){
     controller.enqueue(new TextEncoder().encode(JSON.stringify({myID:ids.PC,padding:'x'.repeat(270000)})));
     controller.close();
    }}),{status:200});
   if(mode==='invalid-json')return new Response('{"myID":',{status:200});
   if(mode==='near-limit')return result({myID:ids.PC,padding:'x'.repeat(240000)});
   return result({myID:mode==='wrong-id'?'TEST_INVALID_DEVICE_ID':ids.PC});
  }
  if(req.pathname==='/rest/system/version')
   return result({version:mode==='invalid-version'?'unexpected version bytes':mode==='prerelease'?'v2.0.0-dev.1+sha.abc':'v1.29.0'});
  if(req.pathname==='/rest/config/folders'){
   const peers=Object.keys(ids).filter(name=>name!=='PC');
   const active=peers.map(name=>({
    id:'ctmesh-v1-'+['PC',name].sort((a,b)=>a.toLowerCase().localeCompare(b.toLowerCase())).join('-').toLowerCase(),
    paused:false,path:root+slash+'pairs'+slash+name,
    devices:[{deviceID:ids.PC},{deviceID:ids[name]}]
   }));
   return result([...active,{id:'ctmesh-pilot-20261013',paused:true}]);
  }
  if(req.pathname==='/rest/system/connections')return result({connections:{}});
  throw new Error('Unexpected API path: '+req.pathname);
 };
}
const preload='('+mockFetch.toString()+')();';

function runDoctor(t,mode='valid',validKey=true){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'tvl-doctor-rest-fixture-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  fs.mkdirSync(path.join(dir,'state'),{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(dir,'node.json'),JSON.stringify({alias:'PC',deviceID:ids.PC}));
  fs.writeFileSync(path.join(dir,'state','config.xml'),
    '<configuration><gui><apikey>'+ (validKey?key:'') +'</apikey></gui></configuration>');
  const preloadPath=path.join(dir,'mock-fetch.mjs');
  fs.writeFileSync(preloadPath,preload,{mode:0o600});
  // No Syncthing binary under fixture root: a health checker must never
  // execute a root/bin path controlled by COMMANDER_TRANSFER_HOME.
  assert.equal(fs.existsSync(path.join(dir,'bin','syncthing')),false);
  const out=spawnSync(process.execPath,
    ['--import',pathToFileURL(preloadPath).href,doctor],
    {cwd:dir,encoding:'utf8',timeout:7000,windowsHide:true,
     env:{...process.env,COMMANDER_TRANSFER_HOME:dir,CTM_DOCTOR_TEST_MODE:mode}});
  assert.equal(out.error,undefined,String(out.error));
  assert.equal(out.signal,null,'Doctor should exit without being killed');
  const report=JSON.parse(out.stdout.trim());
  assert.equal(out.stdout.includes(key),false,'Never leak API key');
  assert.equal(out.stderr.includes(key),false,'Never leak API key to stderr');
  return {out,report};
}

test('doctor succeeds via authenticated loopback REST without any executable in root/bin',t=>{
  const {out,report}=runDoctor(t);
  assert.equal(out.status,0,out.stderr);
  assert.equal(report.ok,true);
  assert.equal(report.alias,'PC');
  assert.equal(report.version,'syncthing v1.29.0');
  assert.equal(report.apiStatus,'OK');
  assert.equal(report.activePairCount,3);
  assert.equal(report.legacyBroadcastPaused,true);
  assert.equal(report.errors.length,0);
});

test('doctor rejects a running device identity different from pinned alias',t=>{
  const {out,report}=runDoctor(t,'wrong-id');
  assert.equal(out.status,1);
  assert.equal(report.ok,false);
  assert.notEqual(report.apiStatus,'OK');
  assert.match(report.errors.join(' '),/Running Syncthing device identity mismatch/);
});

test('doctor accepts a bounded prerelease Syncthing REST version',t=>{
  const {out,report}=runDoctor(t,'prerelease');
  assert.equal(out.status,0,out.stderr);
  assert.equal(report.ok,true);
  assert.equal(report.version,'syncthing v2.0.0-dev.1+sha.abc');
});

test('doctor fails closed on invalid REST runtime version',t=>{
  const {out,report}=runDoctor(t,'invalid-version');
  assert.equal(out.status,1);
  assert.equal(report.ok,false);
  assert.equal(report.version,null);
  assert.match(report.errors.join(' '),/Invalid running Syncthing version/);
});

test('doctor requires a local API key without leaking it',t=>{
  const {out,report}=runDoctor(t,'valid',false);
  assert.equal(out.status,1);
  assert.equal(report.ok,false);
  assert.match(report.errors.join(' '),/Local REST key missing/);
});

test('doctor fails closed when authenticated REST rejects the request',t=>{
  const {out,report}=runDoctor(t,'http401');
  assert.equal(out.status,1);
  assert.equal(report.ok,false);
  assert.match(report.errors.join(' '),/Local API HTTP 401/);
});

test('doctor rejects oversized advertised REST response without exposing API key',t=>{
 const {out,report}=runDoctor(t,'oversized-length');
 assert.equal(out.status,1);
 assert.equal(report.ok,false);
 assert.match(report.errors.join(' '),/Local API response exceeds byte limit/);
});

test('doctor rejects oversized streamed REST response without Content-Length',t=>{
 const {out,report}=runDoctor(t,'oversized-stream');
 assert.equal(out.status,1);
 assert.equal(report.ok,false);
 assert.match(report.errors.join(' '),/Local API response exceeds byte limit/);
});

test('doctor does not echo malformed REST JSON content in diagnostics',t=>{
 const {out,report}=runDoctor(t,'invalid-json');
 assert.equal(out.status,1);
 assert.equal(report.ok,false);
 assert.match(report.errors.join(' '),/Local API invalid JSON/);
});

test('doctor accepts a large valid REST response within the byte budget',t=>{
 const {out,report}=runDoctor(t,'near-limit');
 assert.equal(out.status,0,out.stderr);
 assert.equal(report.ok,true);
});
