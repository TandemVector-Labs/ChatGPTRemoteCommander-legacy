import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync} from 'node:crypto';
import {deriveWorkerId} from '../src/worker-identity-authority.mjs';
import {ownerApprovedProductionPolicyDigest} from '../src/owner-signer-approved-policy-linux.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function fixture(){
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-signer-approval-'));
 const profile='qa-sign';
 const dir=path.join(home,'.local/state/chatgpt-remote-commander/private-pair-security-'+profile);
 fs.mkdirSync(dir,{recursive:true,mode:0o700});fs.chmodSync(dir,0o700);
 const dbFile=path.join(dir,'v2-access.sqlite');
 const db=new DatabaseSync(dbFile);
 db.exec('CREATE TABLE v2_worker_grants (host TEXT,principal TEXT,profile TEXT,conversation TEXT,worker_id TEXT,status TEXT,binding_id TEXT,key_id TEXT,owner_sid_hash TEXT,device_provider TEXT,device_id_hash TEXT,tunnel_provider TEXT,tunnel_id_hash TEXT,capability_policy_digest TEXT,revision INTEGER,expires_at_ms INTEGER,actor TEXT)');
 db.exec('CREATE TABLE v2_worker_tool_grants (host TEXT,principal TEXT,profile TEXT,conversation TEXT,worker_id TEXT,operation_id TEXT,tool TEXT,kind TEXT,target TEXT,status TEXT,binding_id TEXT,key_id TEXT,owner_sid_hash TEXT,device_provider TEXT,device_id_hash TEXT,tunnel_provider TEXT,tunnel_id_hash TEXT,capability_policy_digest TEXT,expires_at_ms INTEGER,actor TEXT)');
 db.close();fs.chmodSync(dbFile,0o600);
 const uid=process.getuid(),now=Date.now();
 const {publicKey}=generateKeyPairSync('ed25519');
 const keyId=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
 const h=()=> 'a'.repeat(64);
 const evidence={hostId:'qa-host',ownerSidHash:h(),deviceIdHash:'b'.repeat(64),keyId};
 const scopes=[['system_status','host-shell','core-direct'],['gui_status','desktop-seat','current-owner']];
 const digest=hash(['commander.v012.owner-approved-operations.policy.v1',evidence.hostId,profile,scopes.sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)))]);
 const intent={hostId:evidence.hostId,profileId:profile,principalId:'qa-owner',conversationId:'qa-conversation',bindingId:'c'.repeat(64),ownerSidHash:evidence.ownerSidHash,deviceIdHash:evidence.deviceIdHash,tunnelIdHash:'d'.repeat(64),capabilityPolicyDigest:digest,grantRevision:1,expiresAtMs:now+90000};
 const workerId=deriveWorkerId({hostId:evidence.hostId,profileId:profile,ownerSidHash:evidence.ownerSidHash,deviceProvider:'native-key-store',deviceIdHash:evidence.deviceIdHash,keyId});
 const common=[intent.hostId,intent.principalId,profile,intent.conversationId,workerId];
 const common2=[intent.bindingId,evidence.keyId,evidence.ownerSidHash,'native-key-store',evidence.deviceIdHash,'openai-secure-mcp-tunnel',intent.tunnelIdHash,intent.capabilityPolicyDigest];
 const writable=new DatabaseSync(dbFile);
 writable.prepare('INSERT INTO v2_worker_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').run(...common,'ACTIVE',...common2,1,intent.expiresAtMs,intent.principalId);
 const row=writable.prepare('INSERT INTO v2_worker_tool_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
 for(const [tool,kind,target] of scopes)row.run(...common,'owner-policy-scope-v1',tool,kind,target,'ENABLED',...common2,intent.expiresAtMs,intent.principalId);
 writable.close();
 return {home,profile,uid,evidence,intent,dbFile,expected:digest};
}
test('native signer independently verifies exact live owner-approved policy and rejects changed inputs',{skip:process.platform!=='linux'},async()=>{
 const f=fixture();
 try{
  assert.equal(await ownerApprovedProductionPolicyDigest(f),f.expected);
  for(const patch of [{capabilityPolicyDigest:'e'.repeat(64)},{bindingId:'e'.repeat(64)},{grantRevision:2},{tunnelIdHash:'e'.repeat(64)}]){
   await assert.rejects(ownerApprovedProductionPolicyDigest({...f,intent:{...f.intent,...patch}}),{code:'RC012_NATIVE_SIGNER_POLICY_NOT_OWNER_APPROVED'});
  }
  const db=new DatabaseSync(f.dbFile);db.exec("UPDATE v2_worker_tool_grants SET status='REVOKED' WHERE tool='gui_status'");db.close();
  await assert.rejects(ownerApprovedProductionPolicyDigest(f),{code:'RC012_NATIVE_SIGNER_POLICY_NOT_OWNER_APPROVED'});
 }finally{fs.rmSync(f.home,{recursive:true,force:true});}
});
test('native signer denies absent registry or untrusted policy store permissions',{skip:process.platform!=='linux'},async()=>{
 const f=fixture();
 try{fs.chmodSync(f.dbFile,0o644);await assert.rejects(ownerApprovedProductionPolicyDigest(f),{code:'RC012_NATIVE_SIGNER_POLICY_NOT_OWNER_APPROVED'});}
 finally{fs.rmSync(f.home,{recursive:true,force:true});}
});
