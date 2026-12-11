// Owner-local evidence from the EXISTING systemd-creds encrypted Worker key.
// Key bytes are unsealed transiently by the existing audited capsule inspector,
// never returned, persisted, logged or sent through MCP. This attests a native
// key-store identity, not hardware identity or OS privilege. The Core/Worker
// runtime must still enforce independent OS filesystem isolation.
import path from 'node:path';
import {createHash} from 'node:crypto';
import {isProxy} from 'node:util/types';
import {normalizeV2Route} from './v2-routing-contract.mjs';
import {inspectOwnerWorkerKeyCapsule}
  from '../tools/provision-owner-worker-key-linux.mjs';
import {readLinuxOwnerTunnelPin,resolvePinnedOwnerTunnelDirectory}
  from './linux-private-tunnel-owner-pin.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const hash=x=>createHash('sha256').update(x).digest('hex');
export function createLinuxOwnerWorkerKeyEvidence({
  home,profile,hostId,resolveOwnerSidHash,resolveTransportIdentity,
  now=Date.now,inspect=inspectOwnerWorkerKeyCapsule,
  approvedOperationScopes=null
}={}){
  if(process.platform!=='linux'||typeof process.getuid!=='function'
    ||process.getuid()<1||typeof home!=='string'||!path.isAbsolute(home)
    ||typeof profile!=='string'||!ID.test(profile)
    ||typeof hostId!=='string'||!ID.test(hostId)
    ||typeof resolveOwnerSidHash!=='function'
    ||typeof resolveTransportIdentity!=='function'
    ||typeof now!=='function'||typeof inspect!=='function')
    fail('RC012_OWNER_WORKER_KEY_EVIDENCE_CONFIG_INVALID');
  // A production signed-worker identity must not claim the narrow
  // read-only Canary digest when the owner approves a larger named policy.
  // Scope values come exclusively from the installed Core bootstrap.
  let operationPolicy=null;
  if(approvedOperationScopes!==null){
    if(!Array.isArray(approvedOperationScopes)
      ||isProxy(approvedOperationScopes)
      ||Object.getPrototypeOf(approvedOperationScopes)!==Array.prototype
      ||approvedOperationScopes.length<1||approvedOperationScopes.length>128)
      fail('RC012_OWNER_WORKER_POLICY_SCOPES_INVALID');
    const keys=new Set(),rows=[];
    for(const item of approvedOperationScopes){
      if(!item||typeof item!=='object'||Array.isArray(item)||isProxy(item)
        ||Object.getPrototypeOf(item)!==Object.prototype
        ||Object.keys(item).sort().join(',')!=='target,tool'
        ||typeof item.tool!=='string'
        ||!/^[a-z][a-z0-9_]{0,79}$/.test(item.tool))
        fail('RC012_OWNER_WORKER_POLICY_SCOPES_INVALID');
      const target=item.target;
      if(!target||typeof target!=='object'||Array.isArray(target)||isProxy(target)
        ||Object.getPrototypeOf(target)!==Object.prototype
        ||Object.keys(target).sort().join(',')!=='id,kind')
        fail('RC012_OWNER_WORKER_POLICY_SCOPES_INVALID');
      let route;
      try{
        route=normalizeV2Route({
          hostId,profileId:profile,principalId:'owner',
          conversationId:'owner',operationId:'policy',
          target:{kind:target.kind,id:target.id}
        });
      }catch{fail('RC012_OWNER_WORKER_POLICY_SCOPES_INVALID');}
      const entry=[item.tool,route.target.kind,route.target.id];
      const key=JSON.stringify(entry);
      if(keys.has(key))fail('RC012_OWNER_WORKER_POLICY_SCOPES_DUPLICATED');
      keys.add(key);rows.push(Object.freeze(entry));
    }
    rows.sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
    operationPolicy=Object.freeze(rows);
  }
  const uid=process.getuid();
  const pair=resolvePinnedOwnerTunnelDirectory({home,profile,ownerUid:uid});
  const parent=path.join(home,'.local','state','chatgpt-remote-commander');

  // Identify the precise failed read boundary, not the native witness or
  // filesystem data. Keep existing fixed security-denial codes unchanged.
  async function qualifiedRead(stage,read){
    try{return await read();}
    catch(error){
      const code=error?.code??error?.workerIdentityCode??error?.message;
      if(typeof code==='string'
        &&/^(?:RC012_|V2_|NATIVE_OWNER_|WORKER_IDENTITY_)[A-Z0-9_]{1,80}$/.test(code))
        throw error;
      fail('RC012_OWNER_KEY_'+stage+'_UNCLASSIFIED');
    }
  }
  async function resolveVerifiedWorkerKey(){
    const initial=now();
    if(!Number.isSafeInteger(initial)||initial<0)
      fail('RC012_OWNER_WORKER_KEY_EVIDENCE_CLOCK_INVALID');
    const beforeSid=await qualifiedRead('OWNER_PRE',()=>resolveOwnerSidHash());
    if(typeof beforeSid!=='string'||!HEX.test(beforeSid))
      fail('RC012_OWNER_WORKER_KEY_EVIDENCE_OWNER_INVALID');
    const pin=await qualifiedRead('PIN',()=>readLinuxOwnerTunnelPin({
      directory:pair,ownerUid:uid,nowMs:initial}));
    if(pin.profileId!==profile||pin.hostId!==hostId||pin.ownerSidHash!==beforeSid)
      fail('RC012_OWNER_WORKER_KEY_EVIDENCE_TUNNEL_SCOPE_INVALID');
    // The enrolled owner PIN, not the command-line profile selector, chooses
    // the private credential directory after its identity has been verified.
    const credentialDir=path.join(parent,'private-pair-security-'+pin.profileId,'worker-identity');
    const capsule=await qualifiedRead('CAPSULE',()=>inspect({
      home,directory:credentialDir,profile,
      identity:{
        hostId,profileId:profile,expectedOwnerSidHash:beforeSid,
        expectedClientLeafDerSha256:pin.expectedClientLeafDerSha256
      },ownerUid:uid
    }));
    if(capsule.verified!==true||capsule.profileId!==profile
      ||!HEX.test(capsule.keyId)||capsule.receiptSchema!==2)
      fail('RC012_OWNER_WORKER_KEY_EVIDENCE_CAPSULE_INVALID');
    const transport=await qualifiedRead('TUNNEL',()=>resolveTransportIdentity());
    const afterSid=await qualifiedRead('OWNER_POST',()=>resolveOwnerSidHash());
    const time=now();
    if(!Number.isSafeInteger(time)||time<initial
      ||afterSid!==beforeSid
      ||transport?.source!=='native-tunnel-attestor'
      ||transport.provider!=='openai-secure-mcp-tunnel'
      ||transport.profileId!==profile||transport.ownerSidHash!==beforeSid
      ||transport.authenticated!==true||transport.controlPlanePollOk!==true
      ||transport.healthzStatus!==200||transport.readyzStatus!==200
      ||typeof transport.tunnelIdHash!=='string'||!HEX.test(transport.tunnelIdHash)
      ||!Number.isSafeInteger(transport.lastPollAtMs)
      ||transport.lastPollAtMs>time||time-transport.lastPollAtMs>120000
      ||!Number.isSafeInteger(transport.expiresAtMs)
      ||transport.expiresAtMs<=time)
      fail('RC012_OWNER_WORKER_KEY_EVIDENCE_TUNNEL_UNVERIFIED');
    // Bind native-key-store device identity to host, OS owner, the existing
    // enrolled client certificate and the already encrypted Worker key.
    const deviceIdHash=hash(JSON.stringify([
      'commander.native-owner-key-store.device.v1',hostId,profile,
      beforeSid,pin.expectedClientLeafDerSha256,capsule.keyId
    ]));
    const capabilityPolicyDigest=operationPolicy===null
      ?hash(JSON.stringify([
        'commander.v012.read-only-canary.policy.v1',
        hostId,profile,'system_status','host-shell','system-status'
      ]))
      :hash(JSON.stringify([
        'commander.v012.owner-approved-operations.policy.v1',
        hostId,profile,operationPolicy
      ]));
    return Object.freeze({
      source:'native-worker-key-attestor',hostId,profileId:profile,
      ownerSidHash:beforeSid,keyId:capsule.keyId,
      deviceProvider:'native-key-store',deviceIdHash,capabilityPolicyDigest,
      attestedAtMs:time,expiresAtMs:Math.min(time+30000,transport.expiresAtMs),
      verified:true
    });
  }
  return Object.freeze({resolveVerifiedWorkerKey});
}
