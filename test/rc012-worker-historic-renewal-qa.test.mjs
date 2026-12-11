import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createHash, generateKeyPairSync, sign
} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {WorkflowStore,canonical} from '../src/workflow-store.mjs';
import {deriveWorkerId,verifyWorkerRegistration}
  from '../src/worker-identity-authority.mjs';

// Fully synthetic, expired signed history. Never copies an owner DB,
// enrolls a Worker, touches a Tunnel, or approves an OS/J01 operation.
const CLAIM_FIELDS=[
  'issuer','audience','hostId','profileId','principalId','conversationId',
  'bindingId','workerId','ownerSidHash','deviceProvider','deviceIdHash',
  'tunnelProvider','tunnelIdHash','capabilityPolicyDigest','grantRevision',
  'issuedAtMs','expiresAtMs','nonce'
];
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const binding=epoch=>epoch.toString(16).padStart(32,'0');
const domain='commander.worker.identity.v1';
const digest='a'.repeat(64);

function fixture(t) {
  const root=fs.realpathSync.native(fs.mkdtempSync(
    path.join(os.tmpdir(),'rc012-expired-renewal-qa-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const options={
    directory:path.join(root,'profile'),
    rootLeaseDirectory:path.join(root,'shared','root-leases'),
    allowedRoots:[root],device:'synthetic-qa',
    configSha256:digest,authority:{profileId:'qa'}
  };
  const initial=new WorkflowStore(options);
  initial.close();
  return {root,options,dbPath:path.join(options.rootLeaseDirectory,'root-leases.sqlite')};
}

function synthesizeSignedHistory(db,{policyDriftSeq=null}={}){
  const pair=generateKeyPairSync('ed25519');
  const publicDer=pair.publicKey.export({type:'spki',format:'der'});
  const publicKey=publicDer.toString('base64url'),keyId=sha(publicDer);
  const base={
    issuer:'commander.local',audience:'remote-commander',hostId:'qa-host',
    profileId:'qa',principalId:'qa-owner',conversationId:'qa-chat',
    ownerSidHash:'b'.repeat(64),deviceProvider:'native-key-store',
    deviceIdHash:'c'.repeat(64),tunnelProvider:'openai-secure-mcp-tunnel',
    tunnelIdHash:'d'.repeat(64),capabilityPolicyDigest:'e'.repeat(64)
  };
  const workerId=deriveWorkerId({
    hostId:base.hostId,profileId:base.profileId,
    ownerSidHash:base.ownerSidHash,deviceProvider:base.deviceProvider,
    deviceIdHash:base.deviceIdHash,keyId
  });
  let eventAt=Date.now()-24*60*60*1000;
  let previousDigest='0'.repeat(64),previousEpoch=-1,last=null,renewals=0,epochs=0;
  for(let i=0;i<60;i++){
    // Keep events 1-5 in one epoch so a drift at event 5 is a renewal violation.
    // Spread 16 subsequent epochs across the remaining 55 events.
    const epoch=i<5?0:1+Math.floor((i-5)*15/54);
    if(i>0)eventAt+=epoch===previousEpoch?90_000:150_000;
    if(epoch===previousEpoch)renewals++;else epochs++;
    const claims={
      ...base,
      bindingId:binding(epoch+1),
      workerId,grantRevision:epoch+1,
      issuedAtMs:eventAt-20_000,expiresAtMs:eventAt+120_000,
      nonce:sha('nonsecret-synthetic-nonce:'+i).slice(0,32)
    };
    if(i===policyDriftSeq)claims.capabilityPolicyDigest='f'.repeat(64);
    const signature=sign(null,Buffer.from(JSON.stringify([
      domain,keyId,...CLAIM_FIELDS.map(k=>claims[k])
    ])),pair.privateKey).toString('base64url');
    const envelope={schema:1,keyId,publicKey,claims,signature};
    verifyWorkerRegistration(envelope,{
      now:()=>eventAt,allowExpired:true,maxTtlMs:86400000
    });
    const at=new Date(eventAt).toISOString();
    const event={schema:1,kind:'REGISTERED',workerId,
      bindingId:claims.bindingId,envelope,at};
    const body=canonical(event);
    const nextDigest=sha(previousDigest+'\n'+body);
    const row=db.prepare(
      'INSERT INTO worker_identity_events '+
      '(worker_id,binding_id,kind,body,previous_digest,digest,created_at) '+
      'VALUES(?,?,?,?,?,?,?)'
    ).run(workerId,claims.bindingId,'REGISTERED',body,previousDigest,nextDigest,at);
    assert.equal(Number(row.lastInsertRowid),i+1);
    previousDigest=nextDigest;previousEpoch=epoch;last={envelope,signature,seq:i+1};
  }
  db.prepare('UPDATE worker_identity_meta SET event_count=?,head_digest=? WHERE singleton=1')
    .run(60,previousDigest);
  db.prepare(
    'INSERT INTO worker_identity_registry '+
    '(worker_id,binding_id,signature,envelope,state,event_seq) VALUES(?,?,?,?,?,?)'
  ).run(workerId,last.envelope.claims.bindingId,last.signature,
    canonical(last.envelope),'ACTIVE',last.seq);
  return {workerId,eventCount:60,renewals,epochs,headDigest:previousDigest};
}

function seed(t,options){
  const f=fixture(t);
  const db=new DatabaseSync(f.dbPath,{allowExtension:false});
  let evidence;
  try {
    db.exec('BEGIN IMMEDIATE');
    evidence=synthesizeSignedHistory(db,options);
    db.exec('COMMIT');
  }catch(err){
    try{db.exec('ROLLBACK')}catch{}
    throw err;
  }finally{db.close()}
  return {...f,evidence};
}

test('60-event expired signed history: 43 same-binding renewals, 17 epochs admit without grants',t=>{
  const f=seed(t);
  assert.equal(f.evidence.renewals,43);
  assert.equal(f.evidence.epochs,17);
  const store=new WorkflowStore(f.options);
  try {
    const status=store.workerIdentityJournalStatus();
    assert.equal(status.eventCount,60);
    assert.equal(status.headDigest,f.evidence.headDigest);
    assert.equal(status.registrations,1);
    const projected=store.workerIdentityGet(f.evidence.workerId);
    assert.ok(projected);
    assert.ok(projected.claims.expiresAtMs<Date.now());
    assert.equal(store.workerIdentityIsRevoked(
      f.evidence.workerId,projected.claims.bindingId),false);
  }finally{store.close()}
  const read=new DatabaseSync(f.dbPath,{readOnly:true});
  try {
    const count=read.prepare('SELECT COUNT(*) AS n FROM worker_identity_events').get().n;
    assert.equal(count,60,'accepted historical evidence is not compacted/deleted');
  }finally{read.close()}
});

test('one validly signed same-binding authority drift at event five is rejected',t=>{
  const f=seed(t,{policyDriftSeq:4});
  assert.throws(()=>new WorkflowStore(f.options),{
    workflowCode:'WORKER_IDENTITY_JOURNAL_CORRUPT'
  });
  const read=new DatabaseSync(f.dbPath,{readOnly:true});
  try {
    const firstFive=read.prepare(
      'SELECT binding_id AS id FROM worker_identity_events WHERE seq BETWEEN 1 AND 5 ORDER BY seq'
    ).all();
    assert.equal(firstFive.length,5);
    assert.equal(new Set(firstFive.map(row=>row.id)).size,1,
      'the policy drift at event five must stay in the same Binding epoch');
    assert.equal(read.prepare('SELECT COUNT(*) AS n FROM worker_identity_events').get().n,60);
    assert.equal(read.prepare('SELECT head_digest AS h FROM worker_identity_meta').get().h,
      f.evidence.headDigest);
  }finally{read.close()}
});
