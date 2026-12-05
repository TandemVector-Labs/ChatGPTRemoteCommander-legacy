// Independently recheck current owner-approved production policy before
// issuing a native Worker signature. The signer cannot issue grants.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {deriveWorkerId} from './worker-identity-authority.mjs';
const fail=()=>{throw Object.assign(new Error('RC012_NATIVE_SIGNER_POLICY_NOT_OWNER_APPROVED'),{code:'RC012_NATIVE_SIGNER_POLICY_NOT_OWNER_APPROVED'});};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const secure=(p,uid,isDir)=>{
 const s=fs.lstatSync(p);
 if(s.isSymbolicLink()||s.uid!==uid||(s.mode&0o077)!==0
   ||(isDir?!s.isDirectory():!s.isFile()||s.nlink!==1))fail();
};
export async function ownerApprovedProductionPolicyDigest({
  home,profile,uid,evidence,intent,now=Date.now(),databaseFactory=null
}={}){
 try{
  if(typeof home!=='string'||!path.isAbsolute(home)
    ||!Number.isSafeInteger(uid)||uid<1
    ||typeof profile!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(profile)
    ||!evidence||!intent||!Number.isSafeInteger(now)||now<1)fail();
  const dir=path.join(home,'.local/state/chatgpt-remote-commander',
    'private-pair-security-'+profile);
  const dbPath=path.join(dir,'v2-access.sqlite');
  secure(dir,uid,true);secure(dbPath,uid,false);
  const workerId=deriveWorkerId({
    hostId:evidence.hostId,profileId:profile,ownerSidHash:evidence.ownerSidHash,
    deviceProvider:'native-key-store',deviceIdHash:evidence.deviceIdHash,
    keyId:evidence.keyId
  });
  const open=databaseFactory??(p=>import('node:sqlite').then(({DatabaseSync})=>
    new DatabaseSync(p,{readOnly:true})));
  const db=await open(dbPath);
  try{
   const parent=db.prepare('SELECT * FROM v2_worker_grants WHERE host=? AND principal=? AND profile=? AND conversation=? AND worker_id=?')
     .get(intent.hostId,intent.principalId,profile,intent.conversationId,workerId);
   if(!parent||parent.status!=='ACTIVE'
     ||parent.worker_id!==workerId||parent.binding_id!==intent.bindingId
     ||parent.key_id!==evidence.keyId||parent.owner_sid_hash!==evidence.ownerSidHash
     ||parent.device_provider!=='native-key-store'
     ||parent.device_id_hash!==evidence.deviceIdHash
     ||parent.tunnel_provider!=='openai-secure-mcp-tunnel'
     ||parent.tunnel_id_hash!==intent.tunnelIdHash
     ||parent.capability_policy_digest!==intent.capabilityPolicyDigest
     ||Number(parent.revision)!==intent.grantRevision
     ||Number(parent.expires_at_ms)<=now
     ||intent.expiresAtMs>Number(parent.expires_at_ms)
     ||parent.actor!==intent.principalId)fail();
   const rows=db.prepare('SELECT * FROM v2_worker_tool_grants WHERE host=? AND principal=? AND profile=? AND conversation=? AND worker_id=? AND operation_id=?')
     .all(intent.hostId,intent.principalId,profile,intent.conversationId,workerId,'owner-policy-scope-v1');
   if(rows.length<1||rows.length>128)fail();
   const seen=new Set(),scopes=[];
   for(const row of rows){
    if(row.status!=='ENABLED'||row.binding_id!==intent.bindingId
      ||row.key_id!==evidence.keyId||row.owner_sid_hash!==evidence.ownerSidHash
      ||row.device_provider!=='native-key-store'
      ||row.device_id_hash!==evidence.deviceIdHash
      ||row.tunnel_provider!=='openai-secure-mcp-tunnel'
      ||row.tunnel_id_hash!==intent.tunnelIdHash
      ||row.capability_policy_digest!==intent.capabilityPolicyDigest
      ||row.actor!==intent.principalId||Number(row.expires_at_ms)<=now
      ||Number(row.expires_at_ms)>Number(parent.expires_at_ms)
      ||typeof row.tool!=='string'||!/^[a-z][a-z0-9_]{0,79}$/.test(row.tool)
      ||typeof row.kind!=='string'||typeof row.target!=='string')
      fail();
    const scope=[row.tool,row.kind,row.target],id=JSON.stringify(scope);
    if(seen.has(id))fail();
    seen.add(id);scopes.push(scope);
   }
   scopes.sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
   const digest=hash(['commander.v012.owner-approved-operations.policy.v1',
     evidence.hostId,profile,scopes]);
   if(digest!==intent.capabilityPolicyDigest)fail();
   return digest;
  }finally{db.close();}
 }catch{fail();}
}
