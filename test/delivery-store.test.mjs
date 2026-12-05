import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {gzipSync} from 'node:zlib';
import { DeliveryStore, digest, stableJson } from '../src/delivery-store.mjs';

function fixture() {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-delivery-'));
  const directory=path.join(root,'state');
  const open=()=>new DeliveryStore({directory,scope:'profile-a'});
  return {root,directory,open,dispose(){fs.rmSync(root,{recursive:true,force:true});}};
}

test('delivery event publish is durable and idempotent across restart',()=>{
  const f=fixture();
  try{
    let store=f.open();
    const first=store.publish({eventKey:'project:run-one:complete',correlationId:'chat-a',source:'project',sourceId:'run-one',kind:'COMPLETED'});
    const again=store.publish({eventKey:'project:run-one:complete',correlationId:'chat-a',source:'project',sourceId:'run-one',kind:'COMPLETED'});
    assert.equal(again.deliveryId,first.deliveryId);
    store.close(); store=f.open();
    const after=store.get(first.deliveryId,'chat-a');
    assert.equal(after.kind,'COMPLETED');
    assert.equal(after.state,'COMPLETED_UNDELIVERED');
    assert.equal(store.health().pending,1);
    store.close();
  } finally { f.dispose(); }
});

test('origin-bound worker identity is validated, durable and part of event idempotency',()=>{
  const f=fixture();let store=f.open();
  const workerIdentity={workerId:'cw_'+'c'.repeat(64),workerKeyId:'d'.repeat(64),workerGrantRevision:7};
  const originReceiptHash='e'.repeat(64);
  try{
    assert.throws(()=>store.publish({eventKey:'operation:missing-worker',correlationId:'chat-a',
      source:'operation',sourceId:'missing-worker',kind:'COMPLETED',bindingId:'a'.repeat(32),
      originReceiptHash}),/DELIVERY_WORKER_IDENTITY_REQUIRED/);
    assert.throws(()=>store.publish({eventKey:'operation:unbound-worker',correlationId:'chat-a',
      source:'operation',sourceId:'unbound-worker',kind:'COMPLETED',workerIdentity}),
      /DELIVERY_WORKER_IDENTITY_REQUIRES_ORIGIN_RECEIPT/);
    assert.throws(()=>store.publish({eventKey:'operation:invalid-worker',correlationId:'chat-a',
      source:'operation',sourceId:'invalid-worker',kind:'COMPLETED',bindingId:'a'.repeat(32),
      originReceiptHash,workerIdentity:{...workerIdentity,workerId:'cw_invalid'}}),
      /DELIVERY_INVALID_WORKER_IDENTITY/);
    const first=store.publish({eventKey:'operation:worker-bound',correlationId:'chat-a',
      source:'operation',sourceId:'worker-bound',kind:'COMPLETED',bindingId:'a'.repeat(32),
      originReceiptHash,workerIdentity});
    assert.deepEqual(first.workerIdentity,workerIdentity);
    store.close();store=f.open();
    assert.deepEqual(store.get(first.deliveryId,'chat-a').workerIdentity,workerIdentity);
    assert.throws(()=>store.publish({eventKey:'operation:worker-bound',correlationId:'chat-a',
      source:'operation',sourceId:'worker-bound',kind:'COMPLETED',bindingId:'a'.repeat(32),
      originReceiptHash,workerIdentity:{...workerIdentity,workerGrantRevision:8}}),
      /DELIVERY_EVENT_CONFLICT/);
  }finally{store.close();f.dispose();}
});

test('completion beacon exposes only bounded pending metadata without artifact contents',()=>{
  const f=fixture(); const store=f.open();
  try{
    const artifact=store.writeArtifact({secretLike:'do-not-inline',summary:'done'});
    const first=store.publish({eventKey:'tool:job-beacon-1:final',correlationId:'req-beacon-1',source:'tool',sourceId:'job-beacon-1',kind:'COMPLETED',artifact});
    store.publish({eventKey:'project:run-beacon-2:end',correlationId:'run-beacon-2',source:'project',sourceId:'run-beacon-2',kind:'BLOCKED',code:'PROJECT_BLOCKED'});
    const beacon=store.beacon(1);
    assert.equal(beacon.pending,2);
    assert.equal(beacon.items.length,1);
    assert.equal(beacon.items[0].correlationId,'run-beacon-2');
    assert.equal(beacon.items[0].artifact,null);
    assert.equal(beacon.hostWakeAvailable,false);
    assert.equal(beacon.identityBoundary,'TRUSTED_PROFILE_NOT_AUTHENTICATED_CHAT');
    assert.equal(JSON.stringify(beacon).includes('do-not-inline'),false);
    const full=store.beacon(5);
    const item=full.items.find(x=>x.deliveryId===first.deliveryId);
    assert.equal(item.artifact.bytes,artifact.bytes);
    assert.equal(item.artifact.sha256,artifact.sha256);
  } finally { store.close(); f.dispose(); }
});

test('same event key with changed payload fails closed',()=>{
  const f=fixture(); const store=f.open();
  try{
    store.publish({eventKey:'project:run-one:end',correlationId:'chat-a',source:'project',sourceId:'run-one',kind:'BLOCKED',code:'PROJECT_BLOCKED'});
    assert.throws(()=>store.publish({eventKey:'project:run-one:end',correlationId:'chat-a',source:'project',sourceId:'run-one',kind:'COMPLETED'}),/DELIVERY_EVENT_CONFLICT/);
  } finally { store.close(); f.dispose(); }
});

test('claim and ack require exact correlation and are idempotent for same attempt',()=>{
  const f=fixture(); const store=f.open();
  try{
    const item=store.publish({eventKey:'project:run-two:wait',correlationId:'chat-a',source:'project',sourceId:'run-two',kind:'WAITING_INPUT'});
    assert.throws(()=>store.claim({deliveryId:item.deliveryId,correlationId:'chat-b',attemptId:'attempt-b'}),/DELIVERY_CORRELATION_MISMATCH/);
    const claimed=store.claim({deliveryId:item.deliveryId,correlationId:'chat-a',attemptId:'attempt-a'});
    assert.equal(claimed.state,'DELIVERY_PENDING');
    assert.equal(claimed.claimed,true);
    const duplicate=store.claim({deliveryId:item.deliveryId,correlationId:'chat-a',attemptId:'attempt-a'});
    assert.equal(duplicate.attempts,1);
    assert.throws(()=>store.claim({deliveryId:item.deliveryId,correlationId:'chat-a',attemptId:'attempt-other'}),/DELIVERY_CLAIM_BUSY/);
    const acked=store.ack({deliveryId:item.deliveryId,correlationId:'chat-a',attemptId:'attempt-a'});
    assert.equal(acked.state,'DELIVERED');
    const repeated=store.ack({deliveryId:item.deliveryId,correlationId:'chat-a',attemptId:'attempt-a'});
    assert.equal(repeated.receiptId,acked.receiptId);
    assert.throws(()=>store.ack({deliveryId:item.deliveryId,correlationId:'chat-b',attemptId:'attempt-a'}),/DELIVERY_CORRELATION_MISMATCH/);
  } finally { store.close(); f.dispose(); }
});

test('artifact storage is content-addressed bounded and chunk-readable through correlation',()=>{
  const f=fixture(); const store=f.open();
  try{
    const result={text:'x'.repeat(40000),nested:{ok:true}};
    const a=store.writeArtifact(result),b=store.writeArtifact(result);
    assert.deepEqual(a,b);
    assert.equal(a.id,digest(Buffer.from(JSON.stringify(result))));
    const item=store.publish({eventKey:'tool:job-one:final',correlationId:'chat-a',source:'tool',sourceId:'job-one',kind:'COMPLETED',artifact:a});
    let offset=0,total=0;
    while(offset!==null){
      const chunk=store.readArtifact({deliveryId:item.deliveryId,correlationId:'chat-a',offset,maxBytes:4096});
      total+=Buffer.from(chunk.data,'base64').length;
      offset=chunk.nextOffset;
    }
    assert.equal(total,a.bytes);
    assert.throws(()=>store.readArtifact({deliveryId:item.deliveryId,correlationId:'chat-b'}),/DELIVERY_CORRELATION_MISMATCH/);
  } finally { store.close(); f.dispose(); }
});

test('archived delivery rejects same-content regular-file swap after lstat',()=>{
 const f=fixture(),store=f.open();
 const nativeLstat=fs.lstatSync;
 try {
  const result={type:'completed',privateData:'artifact-in-private-storage'};
  const ref=store.writeArtifact(result);
  const archive=store.artifactPaths(ref.id).archive;
  fs.writeFileSync(archive,gzipSync(Buffer.from(JSON.stringify(result))),{mode:0o600});
  let hits=0;
  try {
   fs.lstatSync=function(target,...options){
    const st=nativeLstat.call(fs,target,...options);
    if(target===archive&&++hits===2){
     fs.renameSync(archive,archive+'.original');
     fs.copyFileSync(archive+'.original',archive);
    }
    return st;
   };
   assert.throws(()=>store.readArchivedArtifact(archive,ref),/DELIVERY_(?:STATE_ALIAS|ARTIFACT_CHANGED)/);
   assert.equal(hits>=2,true);
  }finally{fs.lstatSync=nativeLstat;}
 }finally{store.close();f.dispose();}
});
// Preserve the full BigInt device/inode and nanosecond identity across both
// pathname and descriptor reads; a same-content copy is NOT the same file.
test('plain delivery rejects same-content regular-file swap after lstat',()=>{
 const f=fixture(),store=f.open();
 const nativeLstat=fs.lstatSync;
 try {
  const result={type:'completed',privateData:'artifact-in-private-storage'};
  const ref=store.writeArtifact(result);
  const item=store.publish({eventKey:'tool:swap-test:final',correlationId:'chat-swap',
    source:'tool',sourceId:'swap-test',kind:'COMPLETED',artifact:ref});
  const plain=store.artifactPaths(ref.id).plain;
  let hits=0;
  try {
   fs.lstatSync=function(target,...options){
    const st=nativeLstat.call(fs,target,...options);
    if(target===plain&&++hits===2){
     fs.renameSync(plain,plain+'.original');
     fs.copyFileSync(plain+'.original',plain);
    }
    return st;
   };
   assert.throws(()=>store.readArtifact({deliveryId:item.deliveryId,correlationId:'chat-swap'}),
     /DELIVERY_(?:STATE_ALIAS|ARTIFACT_CHANGED)/);
   assert.ok(hits>=2);
  }finally{fs.lstatSync=nativeLstat;}
 }finally{store.close();f.dispose();}
});
test('delivery descriptor/path identity uses full 64-bit inode and nanosecond timestamps',()=>{
 const source=fs.readFileSync(new URL('../src/delivery-store.mjs',import.meta.url),'utf8');
 assert.match(source,/fs\.lstatSync\(target, \{bigint:true\}\)/);
 assert.equal((source.match(/fs\.fstatSync\(fd,\{bigint:true\}\)/g)||[]).length,4);
 assert.match(source,/a\.ino === b\.ino/);
 assert.match(source,/a\.mtimeNs === b\.mtimeNs && a\.ctimeNs === b\.ctimeNs/);
 assert.doesNotMatch(source,/a\.mtimeMs===b\.mtimeMs/);
});
test('request reservation deduplicates exact lost acknowledgement and conflicts changed input',()=>{
  const f=fixture(); const store=f.open();
  try{
    const inputHash=digest(stableJson({tool:'write_text',path:'a.txt'}));
    const first=store.reserve({requestId:'request-1',correlationId:'chat-a',tool:'write_text',inputHash,durationMs:1000});
    const duplicate=store.reserve({requestId:'request-1',correlationId:'chat-a',tool:'write_text',inputHash,durationMs:1000});
    assert.equal(duplicate.jobId,first.jobId);
    assert.equal(duplicate.duplicate,true);
    assert.throws(()=>store.reserve({requestId:'request-1',correlationId:'chat-a',tool:'write_text',inputHash:digest('changed'),durationMs:1000}),/REQUEST_ID_CONFLICT/);
  } finally { store.close(); f.dispose(); }
});

test('completed request produces stable artifact delivery when finish acknowledgement is lost',()=>{
  const f=fixture(); const store=f.open();
  try{
    const inputHash=digest('input');
    store.reserve({requestId:'request-2',correlationId:'chat-a',tool:'read_text',inputHash,durationMs:1000});
    const first=store.finish('request-2',{ok:true,data:'result'});
    const duplicate=store.finish('request-2',{ok:true,data:'result'});
    assert.equal(duplicate.deliveryId,first.deliveryId);
    assert.equal(store.list({correlationId:'chat-a'}).items.length,1);
  } finally { store.close(); f.dispose(); }
});

test('expired unfinished request becomes durable UNCERTAIN rather than replay authority',async()=>{
  const f=fixture();
  try{
    let store=f.open();
    store.reserve({requestId:'request-3',correlationId:'chat-a',tool:'write_text',inputHash:digest('input'),durationMs:1000});
    store.close();
    await new Promise(resolve=>setTimeout(resolve,1050));
    store=f.open();
    assert.equal(store.recover().recovered,1);
    const request=store.request('request-3');
    assert.equal(request.status,'UNCERTAIN');
    const event=store.get(request.deliveryId,'chat-a');
    assert.equal(event.kind,'UNCERTAIN');
    assert.equal(event.code,'RECONCILE_BEFORE_NEW_REQUEST');
    store.close();
  } finally { f.dispose(); }
});


test('default delivery location does not inherit workflow or async project state directories', async () => {
  const { deliveryLocation } = await import('../src/delivery-store.mjs');
  const project = path.join(os.tmpdir(), 'rc-project-owned-state');
  const configPath = path.join(project, 'config.json');
  const location = deliveryLocation({
    instance: { profile: 'profile-a' },
    allowedRoots: [project],
    asyncOperations: { stateDir: path.join(project, 'ops') },
    durableWorkflows: { directory: path.join(project, 'workflow') }
  }, configPath);
  assert.equal(location.directory.startsWith(project + path.sep), false);
  assert.equal(location.scope.length, 64);
});


test('explicit delivery scope survives versioned config-path rotation', async () => {
  const { deliveryLocation, stableDeliveryScope } = await import('../src/delivery-store.mjs');
  const scope=stableDeliveryScope({deviceName:'linux-host-a',instance:{profile:'default'}});
  const directory=path.join(os.tmpdir(),'rc-delivery-stable-profile',scope);
  const config={deviceName:'linux-host-a',instance:{profile:'default'},durableDelivery:{directory,scope}};
  const first=deliveryLocation(config,path.join(os.tmpdir(),'runtime-a','config.json'));
  const second=deliveryLocation(config,path.join(os.tmpdir(),'runtime-b','config.json'));
  assert.equal(first.scope,scope);
  assert.equal(second.scope,scope);
  assert.equal(first.directory,path.resolve(directory));
  assert.equal(second.directory,path.resolve(directory));
  assert.notEqual(first.legacyScope,second.legacyScope);
});

test('identity-safe compaction preserves unread state and exact artifact bytes across restart',()=>{
  const f=fixture();
  try{
    let store=f.open();
    const result={text:'compressible-'.repeat(12000),nested:{ok:true}};
    const artifact=store.writeArtifact(result);
    const item=store.publish({eventKey:'tool:compact-one:final',correlationId:'chat-compact',source:'tool',sourceId:'compact-one',kind:'COMPLETED',artifact});
    const before=store.get(item.deliveryId,'chat-compact');
    const beforeRow=store.db.prepare('SELECT * FROM deliveries WHERE scope=? AND id=?').get(store.scope,item.deliveryId);
    const outcome=store.compact({minAgeMs:0,limit:10});
    assert.equal(outcome.archived,1);
    assert.equal(outcome.logicalStateChanged,false);
    assert.equal(outcome.acknowledgementSynthesized,false);
    assert.ok(outcome.reclaimedBytes>0);
    const after=store.get(item.deliveryId,'chat-compact');
    const afterRow=store.db.prepare('SELECT * FROM deliveries WHERE scope=? AND id=?').get(store.scope,item.deliveryId);
    assert.deepEqual(afterRow,beforeRow,'compaction must not mutate any delivery database column');
    assert.equal(after.state,'COMPLETED_UNDELIVERED');
    assert.equal(after.attemptId,before.attemptId);
    assert.equal(after.receiptId,before.receiptId);
    assert.equal(after.correlationId,'chat-compact');
    const paths=store.artifactPaths(artifact.id);
    assert.equal(fs.existsSync(paths.plain),false);
    assert.equal(fs.existsSync(paths.archive),true);
    store.close();

    store=f.open();
    let offset=0; const chunks=[];
    while(offset!==null){
      const chunk=store.readArtifact({deliveryId:item.deliveryId,correlationId:'chat-compact',offset,maxBytes:4096});
      chunks.push(Buffer.from(chunk.data,'base64')); offset=chunk.nextOffset;
      assert.equal(chunk.archived,true);
    }
    assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString('utf8')),result);
    assert.equal(store.get(item.deliveryId,'chat-compact').state,'COMPLETED_UNDELIVERED');
    assert.equal(store.compact({minAgeMs:0,limit:10}).alreadyArchived,1);
    store.close();
  } finally { f.dispose(); }
});

test('repeated bounded compaction advances past already archived artifacts',()=>{
  const f=fixture(); const store=f.open();
  try{
    const artifacts=[];
    for(let i=0;i<3;i++){
      const artifact=store.writeArtifact({index:i,text:String(i).repeat(20000)});
      artifacts.push(artifact);
      store.publish({eventKey:'tool:progress-'+i+':final',correlationId:'chat-progress',source:'tool',sourceId:'progress-'+i,kind:'COMPLETED',artifact});
    }
    const first=store.compact({minAgeMs:0,limit:1});
    const second=store.compact({minAgeMs:0,limit:1});
    const third=store.compact({minAgeMs:0,limit:1});
    assert.equal(first.archived,1);
    assert.equal(second.archived,1);
    assert.equal(third.archived,1);
    assert.equal(store.health().storage.plainArtifacts,0);
    assert.equal(store.health().storage.archivedArtifacts,3);
    assert.equal(store.health().pending,3);
  } finally { store.close(); f.dispose(); }
});

test('compaction excludes pending, unresolved and dead-letter deliveries without synthesizing ack',()=>{
  const f=fixture(); const store=f.open();
  try{
    const completedArtifact=store.writeArtifact({kind:'eligible',text:'x'.repeat(20000)});
    const eligible=store.publish({eventKey:'tool:eligible:final',correlationId:'chat-a',source:'tool',sourceId:'eligible',kind:'COMPLETED',artifact:completedArtifact});

    const waitingArtifact=store.writeArtifact({kind:'waiting',text:'w'.repeat(20000)});
    const waiting=store.publish({eventKey:'tool:waiting:final',correlationId:'chat-a',source:'tool',sourceId:'waiting',kind:'WAITING_INPUT',artifact:waitingArtifact});

    const pendingArtifact=store.writeArtifact({kind:'pending',text:'p'.repeat(20000)});
    const pending=store.publish({eventKey:'tool:pending:final',correlationId:'chat-a',source:'tool',sourceId:'pending',kind:'COMPLETED',artifact:pendingArtifact});
    store.claim({deliveryId:pending.deliveryId,correlationId:'chat-a',attemptId:'attempt-live',leaseMs:60000});

    const deadArtifact=store.writeArtifact({kind:'dead',text:'d'.repeat(20000)});
    const dead=store.publish({eventKey:'tool:dead:final',correlationId:'chat-a',source:'tool',sourceId:'dead',kind:'COMPLETED',artifact:deadArtifact});
    store.db.prepare("UPDATE deliveries SET state='DEAD_LETTER' WHERE scope=? AND id=?").run(store.scope,dead.deliveryId);

    const result=store.compact({minAgeMs:0,limit:20});
    assert.equal(result.archived,1);
    assert.equal(store.get(eligible.deliveryId,'chat-a').state,'COMPLETED_UNDELIVERED');
    assert.equal(store.get(waiting.deliveryId,'chat-a').state,'COMPLETED_UNDELIVERED');
    assert.equal(store.get(pending.deliveryId,'chat-a').state,'DELIVERY_PENDING');
    assert.equal(store.get(dead.deliveryId,'chat-a').state,'DEAD_LETTER');
    assert.equal(fs.existsSync(store.artifactPaths(completedArtifact.id).archive),true);
    assert.equal(fs.existsSync(store.artifactPaths(waitingArtifact.id).plain),true);
    assert.equal(fs.existsSync(store.artifactPaths(pendingArtifact.id).plain),true);
    assert.equal(fs.existsSync(store.artifactPaths(deadArtifact.id).plain),true);
    assert.equal(store.health().storage.oldestPendingCreatedAt!==null,true);
  } finally { store.close(); f.dispose(); }
});

test('archived artifact is deduplicated by content hash and remains profile scoped',()=>{
  const f=fixture();
  try{
    let store=f.open();
    const payload={same:'z'.repeat(50000)};
    const artifact=store.writeArtifact(payload);
    const first=store.publish({eventKey:'tool:shared-one:final',correlationId:'chat-a',source:'tool',sourceId:'shared-one',kind:'COMPLETED',artifact});
    const second=store.publish({eventKey:'tool:shared-two:final',correlationId:'chat-b',source:'tool',sourceId:'shared-two',kind:'COMPLETED',artifact});
    const result=store.compact({minAgeMs:0,limit:20});
    assert.equal(result.archived,1);
    assert.equal(result.scanned,1);
    assert.throws(()=>store.readArtifact({deliveryId:first.deliveryId,correlationId:'chat-b'}),/DELIVERY_CORRELATION_MISMATCH/);
    assert.equal(store.get(second.deliveryId,'chat-b').artifact.sha256,artifact.sha256);
    store.close();

    const other=new DeliveryStore({directory:f.directory,scope:'profile-b'});
    assert.equal(other.health().pending,0);
    assert.equal(other.health().storage.archivedArtifacts,0);
    other.close();
  } finally { f.dispose(); }
});


test('delivery compaction tool is additive and explicitly non-acknowledging',async()=>{
  const {deliveryToolDefinitions}=await import('../src/delivery-tools.mjs');
  const tool=deliveryToolDefinitions.find(x=>x.name==='delivery_compact');
  assert.ok(tool);
  assert.equal(tool.annotations.idempotentHint,true);
  assert.equal(tool.annotations.destructiveHint,false);
  assert.equal(tool.inputSchema.additionalProperties,false);
  assert.match(tool.description,/without acknowledging/i);
});


test('internal transport receipts are reclassified without deleting artifacts or acknowledging user delivery',()=>{
  const f=fixture(); const store=f.open();
  try{
    const transport='transport-'+'a'.repeat(64);
    const transportArtifact=store.writeArtifact({tool:'copy_path',status:'SUCCEEDED',marker:'transport'});
    const internal=store.publish({
      eventKey:'operation:11111111-1111-4111-8111-111111111111:SUCCEEDED',
      correlationId:transport,source:'operation',sourceId:'11111111-1111-4111-8111-111111111111',
      kind:'COMPLETED',artifact:transportArtifact
    });
    const explicitArtifact=store.writeArtifact({tool:'copy_path',status:'SUCCEEDED',marker:'explicit'});
    const explicit=store.publish({
      eventKey:'operation:22222222-2222-4222-8222-222222222222:SUCCEEDED',
      correlationId:'chat-explicit',source:'operation',sourceId:'22222222-2222-4222-8222-222222222222',
      kind:'COMPLETED',artifact:explicitArtifact
    });
    const claimedArtifact=store.writeArtifact({tool:'delete_path',status:'SUCCEEDED',marker:'claimed'});
    const claimed=store.publish({
      eventKey:'operation:33333333-3333-4333-8333-333333333333:SUCCEEDED',
      correlationId:'transport-'+'b'.repeat(64),source:'operation',sourceId:'33333333-3333-4333-8333-333333333333',
      kind:'COMPLETED',artifact:claimedArtifact
    });
    store.claim({deliveryId:claimed.deliveryId,correlationId:'transport-'+'b'.repeat(64),attemptId:'attempt-live',leaseMs:60000});

    const before=store.health();
    assert.equal(before.pending,3);
    const result=store.reclassifyTransportReceipts({limit:100});
    assert.equal(result.reclassified,1);
    assert.equal(result.acknowledgementSynthesized,false);
    assert.equal(result.artifactsDeleted,0);
    assert.equal(result.pendingAfter,2);

    const after=store.health();
    assert.equal(after.pending,2);
    assert.equal(after.transportReceipts,1);
    assert.equal(store.get(internal.deliveryId,transport).state,'TRANSPORT_RECEIPT');
    assert.equal(store.get(explicit.deliveryId,'chat-explicit').state,'COMPLETED_UNDELIVERED');
    assert.equal(store.get(claimed.deliveryId,'transport-'+'b'.repeat(64)).state,'DELIVERY_PENDING');
    assert.equal(store.list({correlationId:transport}).items.length,0);
    assert.equal(store.list({correlationId:transport,includeDelivered:true}).items[0].state,'TRANSPORT_RECEIPT');
    assert.equal(store.claim({deliveryId:internal.deliveryId,correlationId:transport,attemptId:'attempt-after'}).transportReceipt,true);
    const chunk=store.readArtifact({deliveryId:internal.deliveryId,correlationId:transport,maxBytes:16384});
    assert.equal(JSON.parse(Buffer.from(chunk.data,'base64').toString('utf8')).marker,'transport');
    assert.equal(store.beacon(10).items.some(x=>x.deliveryId===internal.deliveryId),false);

    const repeat=store.reclassifyTransportReceipts({limit:100});
    assert.equal(repeat.reclassified,0);
    assert.equal(repeat.pendingAfter,2);
  } finally { store.close(); f.dispose(); }
});

test('transport-receipt repair tool is bounded and explicitly non-acknowledging',async()=>{
  const {deliveryToolDefinitions}=await import('../src/delivery-tools.mjs');
  const tool=deliveryToolDefinitions.find(x=>x.name==='delivery_reclassify_transport_receipts');
  assert.ok(tool);
  assert.equal(tool.annotations.idempotentHint,true);
  assert.equal(tool.annotations.destructiveHint,false);
  assert.equal(tool.inputSchema.properties.limit.maximum,10000);
  assert.equal(tool.inputSchema.additionalProperties,false);
  assert.match(tool.description,/Does not delete artifacts or synthesize user acknowledgement/i);
});


test('delivery health breakdown is read-only and separates unattempted results by kind/source',()=>{
  const f=fixture();const store=f.open();
  try{
    const completed=store.publish({eventKey:'operation:classify-ok',correlationId:'chat-qa',
      source:'operation',sourceId:'qa1',kind:'COMPLETED'});
    const failed=store.publish({eventKey:'operation:classify-failed',correlationId:'chat-qa',
      source:'operation',sourceId:'qa2',kind:'FAILED'});
    store.publish({eventKey:'project:classify-blocked',correlationId:'project-qa',
      source:'project',sourceId:'qa3',kind:'BLOCKED'});
    const first=store.health();
    assert.equal(first.pending,3);
    assert.deepEqual(first.pendingBreakdown, {
      byKind:{BLOCKED:1,COMPLETED:1,FAILED:1},
      bySource:{operation:2,project:1},
      attempted:0
    });
    assert.equal(store.get(completed.deliveryId,'chat-qa').state,'COMPLETED_UNDELIVERED');
    assert.equal(store.get(failed.deliveryId,'chat-qa').state,'COMPLETED_UNDELIVERED');
    const claim=store.claim({deliveryId:completed.deliveryId,correlationId:'chat-qa',
      attemptId:'qa-read-one',leaseMs:1000});
    assert.equal(claim.claimed,true);
    const second=store.health();
    assert.equal(second.pending,3);
    assert.equal(second.pendingBreakdown.attempted,1);
    assert.equal(second.pendingBreakdown.byKind.COMPLETED,1);
    assert.equal(store.get(completed.deliveryId,'chat-qa').state,'DELIVERY_PENDING');
  } finally {store.close();f.dispose();}
});

test('health and beacon distinguish unbound backlog from epoch-bound pending without exposing epoch hashes',()=>{
  const f=fixture();const store=f.open();
  try{
    const unbound=store.publish({eventKey:'operation:legacy-pending',correlationId:'chat-a',
      source:'operation',sourceId:'legacy-pending',kind:'COMPLETED'});
    const prior=store.publish({eventKey:'operation:prior-pending',correlationId:'chat-a',
      source:'operation',sourceId:'prior-pending',kind:'COMPLETED',bindingId:'a'.repeat(32)});
    const current=store.publish({eventKey:'operation:current-pending',correlationId:'chat-a',
      source:'operation',sourceId:'current-pending',kind:'COMPLETED',bindingId:'b'.repeat(32)});
    const delivered=store.publish({eventKey:'operation:already-delivered',correlationId:'chat-a',
      source:'operation',sourceId:'already-delivered',kind:'COMPLETED',bindingId:'c'.repeat(32)});
    store.claim({deliveryId:delivered.deliveryId,correlationId:'chat-a',attemptId:'delivered-attempt'});
    store.ack({deliveryId:delivered.deliveryId,correlationId:'chat-a',attemptId:'delivered-attempt'});
    store.claim({deliveryId:current.deliveryId,correlationId:'chat-a',attemptId:'current-attempt'});
    const health=store.health();
    const beacon=store.beacon(10);
    const expected={unbound:1,epochBound:2};
    assert.equal(health.pending,3);
    assert.deepEqual(health.pendingByBinding,expected);
    assert.equal(beacon.pending,3);
    assert.deepEqual(beacon.pendingByBinding,expected);
    assert.equal(health.pendingByBinding.unbound+health.pendingByBinding.epochBound,health.pending);
    const publicSummary=JSON.stringify({health,beacon});
    for(const epoch of ['a','b','c'])
      assert.equal(publicSummary.includes(digest(epoch.repeat(32))),false);
    assert.equal(publicSummary.includes('bindingEpochHash'),false);
    assert.equal(beacon.items.some(item=>item.deliveryId===unbound.deliveryId),true);
    assert.equal(beacon.items.some(item=>item.deliveryId===prior.deliveryId),true);
    assert.equal(beacon.items.some(item=>item.deliveryId===delivered.deliveryId),false);
  }finally{store.close();f.dispose();}
});

test('durable event lineage stays consent-epoch scoped without rewriting legacy results',()=>{
  const f=fixture();const store=f.open();
  try {
    const old=store.publish({eventKey:'operation:old-lineage',correlationId:'chat-a',
      source:'operation',sourceId:'old',kind:'COMPLETED',bindingId:'a'.repeat(32)});
    const current=store.publish({eventKey:'operation:new-lineage',correlationId:'chat-a',
      source:'operation',sourceId:'new',kind:'COMPLETED',bindingId:'b'.repeat(32)});
    const legacy=store.publish({eventKey:'operation:legacy-lineage',correlationId:'chat-a',
      source:'operation',sourceId:'legacy',kind:'COMPLETED'});
    assert.equal(old.bindingEpochHash,digest('a'.repeat(32)));
    assert.equal(current.bindingEpochHash,digest('b'.repeat(32)));
    assert.equal(legacy.bindingEpochHash,undefined);
    const visible=store.list({correlationId:'chat-a',bindingEpochHash:digest('b'.repeat(32))});
    assert.deepEqual(visible.items.map(row=>row.deliveryId),[current.deliveryId]);
    assert.equal(store.list({correlationId:'chat-a',limit:10}).items.length,3);
    assert.throws(()=>store.publish({eventKey:'operation:old-lineage',correlationId:'chat-a',
      source:'operation',sourceId:'old',kind:'COMPLETED',bindingId:'b'.repeat(32)}),
      /DELIVERY_EVENT_CONFLICT/);
    assert.throws(()=>store.publish({eventKey:'operation:invalid-epoch',correlationId:'chat-a',
      source:'operation',sourceId:'invalid',kind:'COMPLETED',bindingId:'client-input'}),
      /DELIVERY_INVALID_CONSENT_EPOCH/);
  } finally {store.close();f.dispose();}
});

test('workflow root-lease scope requires signed origin and is idempotently persisted',()=>{
  const f=fixture();let store=f.open();
  const workerIdentity={workerId:'cw_'+'c'.repeat(64),workerKeyId:'d'.repeat(64),workerGrantRevision:7};
  const scope={
    workflowId:'sample',stepId:'first',
    operationId:'123e4567-e89b-42d3-a456-426614174000',
    rootFingerprint:'b'.repeat(64),revision:1,
    leaseId:'c'.repeat(64),fencingToken:2
  };
  const event={eventKey:'operation:lease-scope',correlationId:'chat-a',
    source:'operation',sourceId:'lease-scope',kind:'COMPLETED',bindingId:'a'.repeat(32),
    originReceiptHash:'e'.repeat(64),workerIdentity};
  try{
    assert.throws(()=>store.publish({...event,originReceiptHash:null,workerIdentity:null,
      workflowScope:scope}),/DELIVERY_WORKFLOW_SCOPE_REQUIRES_ORIGIN_RECEIPT/);
    for(const bad of [
      {...scope,revision:0},{...scope,leaseId:'fake'},{...scope,unknown:'extra'},
      {...scope,stepId:'WRONG CASE'}
    ]){
      assert.throws(()=>store.publish({...event,workflowScope:bad}),
        /DELIVERY_WORKFLOW_SCOPE_INVALID/);
    }
    const first=store.publish({...event,workflowScope:scope});
    assert.deepEqual(first.workflowScope,scope);
    assert.equal(store.publish({...event,workflowScope:scope}).deliveryId,first.deliveryId);
    store.close();store=f.open();
    const after=store.get(first.deliveryId,'chat-a');
    assert.deepEqual(after.workflowScope,scope);
    assert.equal(after.resultHash,first.resultHash);
    assert.throws(()=>store.publish({...event,workflowScope:{...scope,fencingToken:3}}),
      /DELIVERY_EVENT_CONFLICT/);
    assert.equal(store.get(first.deliveryId,'chat-a').state,'COMPLETED_UNDELIVERED');
  }finally{store.close();f.dispose();}
});

test('plain delivery rejects same-inode mutation during chunk read',()=>{
 const f=fixture(),store=f.open(),nativeRead=fs.readSync;
 try{
  const artifact=store.writeArtifact({text:'a'.repeat(500)});
  const item=store.publish({eventKey:'tool:mutation:final',correlationId:'chat-a',source:'tool',sourceId:'mutation',kind:'COMPLETED',artifact});
  const file=store.artifactPaths(artifact.id).plain;
  const inode=fs.statSync(file).ino;
  let changed=false;
  fs.readSync=function(fd,...args){
   const n=nativeRead.call(fs,fd,...args);
   if(!changed&&fs.fstatSync(fd).ino===inode){
    changed=true;
    const out=fs.openSync(file,'r+');
    try{fs.writeSync(out,Buffer.from('b'),0,1,10);}finally{fs.closeSync(out);}
    const old=new Date(Date.now()-60000);
    fs.utimesSync(file,old,old);
   }
   return n;
  };
  assert.throws(()=>store.readArtifact({deliveryId:item.deliveryId,correlationId:'chat-a'}),/DELIVERY_ARTIFACT_CHANGED/);
  assert.equal(changed,true);
 }finally{fs.readSync=nativeRead;store.close();f.dispose();}
});
