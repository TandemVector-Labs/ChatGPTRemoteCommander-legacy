import {test} from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {evaluatePeerConnectivity,assessDaemonIdentity,isExpectedPeerFolder,findDuplicateMeshFolderIds,fetchSyncthingLocal} from '../tools/commander-transfer-mesh/doctor.mjs';

const peers={
 PC:'EFE6R4U-O3B6JVV-N4OKZFL-7X4U24W-A5GFD4G-TM4OPRK-AXBDALA-OCJUBQ6',
 Linux:'6YUIRAM-GDPWPT4-XXX2DD7-K2M7G23-F246XXK-ENQQ3G2-RHIQI2Y-TDRJGAB',
 MMZ:'SHNJRDO-UUT55KW-GKFAAYO-X7QB33A-VNRTY4H-ES3H3PD-KB5TMCW-GSYEDAR',
 EmadServer:'YMR5MPK-PW254V4-UX6FHRA-IYBRSN6-BGJMRNO-TTKJGX7-MQEOL3R-LP2VOQF',
 Amirreza:'X6EKTD2-6ZF3WUF-L2AQAHU-VYIQACY-A5BXTIP-F5U5UJE-AT6EREF-2PG6UA6'
};
const online=()=>Object.fromEntries(Object.values(peers).map(id=>[id,{connected:true,type:'relay-client'}]));
test('duplicate pair IDs and mixed paused/active legacy broadcast cannot pass the folder inventory guard',()=>{
 const record=(id,paused=false)=>({id,paused});
 assert.deepEqual(findDuplicateMeshFolderIds([
  record('ctmesh-v1-mmz-pc'),record('ctmesh-v1-pc-linux'),
  record('ctmesh-v1-mmz-pc'),record('ctmesh-pilot-20261013',true),
  record('ctmesh-pilot-20261013'),record('unrelated-folder'),record('unrelated-folder')
 ]),['ctmesh-pilot-20261013','ctmesh-v1-mmz-pc']);
 assert.deepEqual(findDuplicateMeshFolderIds([
  record('ctmesh-v1-mmz-pc'),record('ctmesh-pilot-20261013',true),
  record('unrelated-folder')
 ]),[]);
 for(const malformed of [null,{},'folders'])assert.throws(
  ()=>findDuplicateMeshFolderIds(malformed),/Invalid folder response/);
});

test('four exact expected remote peers give readiness without counting self',()=>{
 const x=evaluatePeerConnectivity({connections:online()},'MMZ');
 assert.deepEqual({ready:x.allConnected,connected:x.connectedPeers,expected:x.expectedPeers,offline:x.disconnectedPeers},
  {ready:true,connected:4,expected:4,offline:[]});
 assert.deepEqual(x.transports,{'relay-client':4});
});
test('a missing peer remains a failed connectivity gate even with healthy config',()=>{
 const rows=online();rows[peers.EmadServer]={connected:false,type:''};
 const x=evaluatePeerConnectivity({connections:rows},'MMZ');
 assert.equal(x.allConnected,false);
 assert.equal(x.connectedPeers,3);
 assert.deepEqual(x.disconnectedPeers,['EmadServer']);
});
test('absent peer, unknown connected ID and self ID cannot fake full topology',()=>{
 const rows=online();delete rows[peers.PC];
 rows['ATTACKER-UNKNOWN-ID']={connected:true,type:'tcp-client'};
 const x=evaluatePeerConnectivity({connections:rows},'Linux');
 assert.equal(x.allConnected,false);
 assert.equal(x.connectedPeers,3);
 assert.deepEqual(x.disconnectedPeers,['PC']);
});
test('missing or invalid connection API responses fail closed',()=>{
 for(const payload of [null,{}, {connections:null},{connections:[]},{connections:''}]){
  assert.throws(()=>evaluatePeerConnectivity(payload,'PC'),/Invalid connection response/);
 }
 assert.throws(()=>evaluatePeerConnectivity({connections:online()},'invalid'),/Unknown local peer/);
});
test('truthy nonboolean connected flags do not claim online',()=>{
 const rows=online();rows[peers.EmadServer]={connected:'true',type:'tcp-client'};
 assert.equal(evaluatePeerConnectivity({connections:rows},'MMZ').allConnected,false);
});

test('standalone doctor fails closed on unconfigured installation',()=>{
 const tmp=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-offline-'));
 try{
  const script=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
  const r=spawnSync(process.execPath,[script],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:tmp},encoding:'utf8',timeout:5000
  });
  assert.equal(r.status,1,r.stderr);
  const body=JSON.parse(r.stdout);
  assert.equal(body.ok,false);
  assert.equal(body.connectivityReady,false);
  assert.equal(body.expectedPeers,4);
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

test('the doctor never launches the untrusted daemon binary in an environment-selected pilot root', {
  skip:process.platform!=='linux'
},()=>{
  const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-untrusted-bin-'));
  const marker=path.join(root,'binary-was-launched');
  try{
    fs.mkdirSync(path.join(root,'bin'));
    fs.mkdirSync(path.join(root,'state'));
    fs.writeFileSync(path.join(root,'node.json'),JSON.stringify({alias:'PC',deviceID:peers.PC}));
    fs.writeFileSync(path.join(root,'state','config.xml'),'<configuration><gui><apikey>synthetic-doctor-only</apikey></gui></configuration>');
    const exe=path.join(root,'bin','syncthing');
    fs.writeFileSync(exe,'#!/bin/sh\nprintf executed > "$CTMESH_TEST_MARKER"\nprintf "%s\n" "'+peers.PC+'"\n',{mode:0o700});
    const script=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
    const r=spawnSync(process.execPath,[script],{
      env:{...process.env,COMMANDER_TRANSFER_HOME:root,CTMESH_TEST_MARKER:marker},
      encoding:'utf8',timeout:10000
    });
    assert.equal(r.error,undefined,String(r.error));
    assert.equal(r.status,1,r.stderr);
    const report=JSON.parse(r.stdout);
    assert.equal(report.ok,false);
    assert.equal(report.connectivityReady,false);
    assert.equal(fs.existsSync(marker),false,'diagnostic must not run an executable supplied by pilot root');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('peer folder membership binds both verified local and expected peer IDs to the exact pair root',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-pair-audit-'));
 try{
  fs.mkdirSync(path.join(root,'pairs','MMZ'),{recursive:true});
  const options={localDeviceId:peers.PC,peerId:peers.MMZ,root,peerName:'MMZ'};
  const folder={paused:false,devices:[{deviceID:peers.PC},{deviceID:peers.MMZ}],path:path.join(root,'pairs','MMZ')};
  assert.equal(isExpectedPeerFolder(folder,options),true);
  assert.equal(isExpectedPeerFolder({...folder,devices:[{deviceID:peers.Amirreza},{deviceID:peers.MMZ}]},options),false);
  assert.equal(isExpectedPeerFolder({...folder,devices:[{deviceID:peers.PC},{deviceID:peers.PC}]},options),false);
  assert.equal(isExpectedPeerFolder({...folder,paused:true},options),false);
  assert.equal(isExpectedPeerFolder({...folder,path:path.join(root,'private')},options),false);
  assert.equal(isExpectedPeerFolder({...folder,devices:[null,{deviceID:peers.MMZ}]},options),false);
  fs.rmSync(path.join(root,'pairs','MMZ'),{recursive:true,force:true});
  assert.equal(isExpectedPeerFolder(folder,options),false,'missing peer folder cannot be accepted');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('authenticated Syncthing REST status and version preserve doctor identity and version semantics',()=>{
  assert.equal(assessDaemonIdentity({status:{myID:peers.PC},version:{version:'v1.29.6'},alias:'PC'}),'syncthing v1.29.6');
  assert.equal(assessDaemonIdentity({status:{myID:peers.MMZ},version:{version:'v2.0.0-rc.1'},alias:'MMZ'}),'syncthing v2.0.0-rc.1');
});
test('doctor rejects forged daemon identity, wrong alias and malformed version',()=>{
  const valid={status:{myID:peers.PC},version:{version:'v1.29.6'},alias:'PC'};
  for(const changed of [
    {status:{myID:peers.MMZ}},
    {status:{myID:undefined}},
    {alias:'unknown'},
    {version:{version:'v1.29.6\nmalicious'}},
    {version:{version:undefined}},
    {version:{version:'../../bad'}}
  ]){
    assert.throws(()=>assessDaemonIdentity({...valid,...changed}),/identity mismatch|Invalid Syncthing version/);
  }
});
test('Transfer Mesh Doctor refuses pair-root and peer-folder symlink or junction redirection',()=>{
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-pair-'));
 const outside=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-outside-'));
 try{
  fs.mkdirSync(path.join(root,'pairs'));
  const leaf=path.join(root,'pairs','MMZ');
  const real=path.join(outside,'real-data');
  fs.mkdirSync(real);
  fs.symlinkSync(real,leaf,process.platform==='win32'?'junction':'dir');
  const options={localDeviceId:peers.PC,peerId:peers.MMZ,root,peerName:'MMZ'};
  const folder={paused:false,devices:[{deviceID:peers.PC},{deviceID:peers.MMZ}],path:leaf};
  assert.equal(isExpectedPeerFolder(folder,options),false,'symlinked peer root must not be trusted');
  fs.unlinkSync(leaf);
  fs.rmdirSync(path.join(root,'pairs'));
  fs.mkdirSync(path.join(outside,'MMZ'));
  fs.symlinkSync(outside,path.join(root,'pairs'),process.platform==='win32'?'junction':'dir');
  assert.equal(isExpectedPeerFolder(folder,options),false,'symlinked pairs parent must not be trusted');
 }finally{
  fs.rmSync(root,{recursive:true,force:true});
  fs.rmSync(outside,{recursive:true,force:true});
 }
});


test('Transfer Mesh Doctor rejects an ancestor symlink above the owner root',()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-ancestor-'));
 try{
  const real=path.join(scratch,'real'),alias=path.join(scratch,'alias');
  const normalRoot=path.join(real,'pilot');
  fs.mkdirSync(path.join(normalRoot,'pairs','MMZ'),{recursive:true});
  fs.symlinkSync(real,alias,process.platform==='win32'?'junction':'dir');
  const redirectedRoot=path.join(alias,'pilot');
  const folder={paused:false,devices:[{deviceID:peers.PC},{deviceID:peers.MMZ}],
   path:path.join(redirectedRoot,'pairs','MMZ')};
  const options={localDeviceId:peers.PC,peerId:peers.MMZ,root:redirectedRoot,peerName:'MMZ'};
  assert.equal(isExpectedPeerFolder(folder,options),false,
   'a symlinked ancestor of an otherwise regular owner root must fail closed');
  assert.equal(isExpectedPeerFolder({...folder,path:path.join(normalRoot,'pairs','MMZ')},
   {...options,root:normalRoot}),true,'canonical normal parent path remains accepted');
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

test('standalone doctor refuses owner root junction without reading an aliased config',()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-root-alias-'));
 try{
  const real=path.join(scratch,'real'),alias=path.join(scratch,'alias');
  fs.mkdirSync(real,{mode:0o700});
  fs.symlinkSync(real,alias,process.platform==='win32'?'junction':'dir');
  const script=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:alias},encoding:'utf8',timeout:5000
  });
  assert.equal(result.status,1,result.stderr);
  const report=JSON.parse(result.stdout);
  assert.equal(report.ok,false);
  assert.ok(report.errors.some(x=>x.includes('DOCTOR_OWNER_ROOT_ALIAS_DENIED')));
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

test('standalone doctor denies node file aliases before attempting any API connection',
 {skip:process.platform==='win32'},()=>{
 const scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-node-alias-'));
 try{
  const root=path.join(scratch,'root'),outside=path.join(scratch,'outside.json');
  fs.mkdirSync(root,{mode:0o700});
  fs.writeFileSync(outside,JSON.stringify({alias:'PC'}));
  fs.symlinkSync(outside,path.join(root,'node.json'));
  const script=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:root},encoding:'utf8',timeout:5000
  });
  assert.equal(result.status,1,result.stderr);
  const report=JSON.parse(result.stdout);
  assert.equal(report.ok,false);
  assert.ok(report.errors.some(x=>x.includes('DOCTOR_NODE_FILE_ALIAS_DENIED')));
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
});

test('Syncthing diagnostic authenticates only reviewed loopback routes and never follows redirects',async()=>{
 const calls=[];
 const fetcher=async(url,init)=>{
   calls.push({url,redirect:init.redirect,headers:init.headers});
   return {ok:false,status:302};
 };
 await assert.rejects(fetchSyncthingLocal({base:'http://127.0.0.1:8384',url:'/rest/system/status',
   key:'local-test-key',fetcher}),/Local API HTTP 302/);
 assert.deepEqual(calls,[{url:'http://127.0.0.1:8384/rest/system/status',
   redirect:'error',headers:{'X-API-Key':'local-test-key'}}]);
 for(const [base,url,authenticated] of [
   ['http://example.invalid:8384','/rest/system/status',true],
   ['http://127.0.0.1:8384','/rest/../../secret',true],
   ['http://127.0.0.1:8384','/rest/system/status',false],
   ['http://127.0.0.1:8384','/rest/noauth/health',true]
 ]){
  await assert.rejects(fetchSyncthingLocal({base,url,authenticated,
    key:'local-test-key',fetcher}),/DOCTOR_REST_TARGET_DENIED/);
 }
 assert.equal(calls.length,1,'no forbidden request was dispatched');
 const result=await fetchSyncthingLocal({base:'http://127.0.0.1:8384',
   url:'/rest/noauth/health',authenticated:false,
   fetcher:async(_url,init)=>{
     assert.deepEqual(init.headers,{});
     assert.equal(init.redirect,'error');
     return {ok:true,json:async()=>({status:'OK'})};
   }});
 assert.deepEqual(result,{status:'OK'});
});


function doctorNodeRecordFixture(record,verify){
 const root=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'ctmesh-doctor-node-record-'));
 try{
  fs.writeFileSync(path.join(root,'node.json'),record,{mode:0o600});
  const script=fileURLToPath(new URL('../tools/commander-transfer-mesh/doctor.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script],{
   env:{...process.env,COMMANDER_TRANSFER_HOME:root},encoding:'utf8',timeout:5000
  });
  assert.equal(result.error,undefined);
  assert.equal(result.status,1,result.stderr);
  const report=JSON.parse(result.stdout);
  assert.equal(report.ok,false);
  assert.equal(report.apiStatus,'unavailable');
  verify(report,result.stdout);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
}

test('doctor node record denies oversized valid JSON before accepting an identity',()=>{
 doctorNodeRecordFixture(JSON.stringify({alias:'PC',deviceID:peers.PC,padding:'x'.repeat(65536)}),report=>{
  assert.equal(report.alias,null);
  assert.deepEqual(report.errors,['DOCTOR_NODE_RECORD_UNSAFE']);
 });
});
test('doctor node record reports malformed JSON without echoing its contents',()=>{
 doctorNodeRecordFixture('synthetic-private-marker-invalid-json',(report,stdout)=>{
  assert.deepEqual(report.errors,['DOCTOR_NODE_RECORD_UNSAFE']);
  assert.ok(!stdout.includes('synthetic-private-marker'));
 });
});
test('doctor node record never emits an unvalidated alias',()=>{
 doctorNodeRecordFixture(JSON.stringify({alias:'synthetic-untrusted-alias',deviceID:peers.PC}),(report,stdout)=>{
  assert.equal(report.alias,null);
  assert.deepEqual(report.errors,['Node identity mismatch']);
  assert.ok(!stdout.includes('synthetic-untrusted-alias'));
 });
});
test('doctor node record accepts a bounded valid identity before missing configuration fails closed',()=>{
 doctorNodeRecordFixture(JSON.stringify({alias:'PC',deviceID:peers.PC}),report=>{
  assert.equal(report.alias,'PC');
  assert.ok(report.errors.length>0);
  assert.ok(!report.errors.includes('DOCTOR_NODE_RECORD_UNSAFE'));
 });
});
