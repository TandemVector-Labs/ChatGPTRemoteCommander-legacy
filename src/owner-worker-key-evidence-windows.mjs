// Native, owner-local Windows DPAPI Worker-key identity for the same enrolled
// pinned mTLS Tunnel. Read-only unless the independently approved local
// administration controller subsequently asks its signer to sign a grant.
// No enrollment, elevation, alternate client identity or network endpoint.
import fs from 'node:fs';
import path from 'node:path';
import {createHash,createPublicKey,randomBytes,sign,verify,X509Certificate}
  from 'node:crypto';
import {isProxy} from 'node:util/types';
import {readPinnedFileSync} from './pinned-file-read-sync.mjs';
import {createWindowsDpapiWorkerKeyProvider}
  from './native-worker-key-provider-windows.mjs';
import {signV012NativeWorkerEnrollment}
  from './native-worker-registration-signer.mjs';
import {normalizeV2Route} from './v2-routing-contract.mjs';
import {ensureWindowsMonitorDirectories}
  from './browser-companion-windows-private.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX=/^[a-f0-9]{64}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ident=x=>typeof x==='string'&&ID.test(x)&&x!=='.'&&x!=='..';
const hash=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>typeof x==='string'&&HEX.test(x);
function privateFile(file,max=65536){
  const st=fs.lstatSync(file,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1n
    ||st.size<1n||st.size>BigInt(max))
    fail('RC012_WINDOWS_WORKER_FILE_UNTRUSTED');
  return readPinnedFileSync(file,max,st,'RC012_WINDOWS_WORKER_FILE_UNTRUSTED');
}
function frozenScopeList({hostId,profileId,approvedOperationScopes}){
  if(approvedOperationScopes===null)return null;
  if(!Array.isArray(approvedOperationScopes)
    ||isProxy(approvedOperationScopes)
    ||Object.getPrototypeOf(approvedOperationScopes)!==Array.prototype
    ||approvedOperationScopes.length<1
    ||approvedOperationScopes.length>128)
    fail('RC012_WINDOWS_WORKER_SCOPES_INVALID');
  const seen=new Set(),rows=[];
  for(const entry of approvedOperationScopes){
    if(!entry||typeof entry!=='object'||Array.isArray(entry)
      ||isProxy(entry)||Object.getPrototypeOf(entry)!==Object.prototype
      ||Object.keys(entry).sort().join(',')!=='target,tool'
      ||typeof entry.tool!=='string'
      ||!/^[a-z][a-z0-9_]{0,79}$/.test(entry.tool)
      ||!entry.target||typeof entry.target!=='object'
      ||Array.isArray(entry.target)||isProxy(entry.target)
      ||Object.getPrototypeOf(entry.target)!==Object.prototype
      ||Object.keys(entry.target).sort().join(',')!=='id,kind')
      fail('RC012_WINDOWS_WORKER_SCOPES_INVALID');
    let route;
    try{route=normalizeV2Route({
      hostId,profileId,principalId:'owner',
      conversationId:'owner',operationId:'policy',
      target:{kind:entry.target.kind,id:entry.target.id}
    });}catch{fail('RC012_WINDOWS_WORKER_SCOPES_INVALID');}
    const tuple=Object.freeze([
      entry.tool,route.target.kind,route.target.id
    ]);
    const key=JSON.stringify(tuple);
    if(seen.has(key))fail('RC012_WINDOWS_WORKER_SCOPES_DUPLICATED');
    seen.add(key);rows.push(tuple);
  }
  rows.sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  return Object.freeze(rows);
}

/**
 * The caller is the installed, trusted Windows owner bootstrap, never MCP.
 * resolveNativeWorkerKey must verify the live pinned DPAPI key, including
 * owner ACL/cipher/keyId; no client or untrusted receipt may provide its key.
 * Device identity and policy exactly mirror the Linux owner grant algorithm.
 */
export function createWindowsOwnerWorkerKeyEvidence({
  hostId,profileId,expectedOwnerSidHash,
  expectedClientLeafDerSha256,resolveOwnerSidHash,
  resolveTransportIdentity,resolveNativeWorkerKey,
  approvedOperationScopes=null,now=Date.now
}={}){
  if(process.platform!=='win32'
    ||![hostId,profileId].every(ident)
    ||![expectedOwnerSidHash,expectedClientLeafDerSha256].every(digest)
    ||[resolveOwnerSidHash,resolveTransportIdentity,
      resolveNativeWorkerKey,now].some(x=>typeof x!=='function'))
    fail('RC012_WINDOWS_WORKER_EVIDENCE_BOOTSTRAP_INVALID');
  const policy=frozenScopeList({
    hostId,profileId,approvedOperationScopes
  });
  async function resolveVerifiedWorkerKey(){
    const initial=now();
    if(!Number.isSafeInteger(initial)||initial<1)
      fail('RC012_WINDOWS_WORKER_CLOCK_INVALID');
    const before=await resolveOwnerSidHash();
    if(before!==expectedOwnerSidHash)
      fail('RC012_WINDOWS_WORKER_OWNER_CHANGED');
    // The true native DPAPI reader may load signing material only from the
    // owner-owned encrypted blob. Never accept a key from transport/JSON.
    const raw=await resolveNativeWorkerKey();
    if(!raw||typeof raw!=='object'||Array.isArray(raw)
      ||isProxy(raw)||!digest(raw.keyId)
      ||raw.ownerSidHash!==expectedOwnerSidHash
      ||raw.clientLeafDerSha256!==expectedClientLeafDerSha256
      ||raw.hostId!==hostId||raw.profileId!==profileId
      ||raw.verified!==true)
      fail('RC012_WINDOWS_WORKER_NATIVE_KEY_UNVERIFIED');
    const transport=await resolveTransportIdentity();
    const after=await resolveOwnerSidHash();
    const at=now();
    if(!Number.isSafeInteger(at)||at<initial||after!==before)
      fail('RC012_WINDOWS_WORKER_OWNER_CHANGED');
    if(transport?.source!=='native-tunnel-attestor'
      ||transport.provider!=='openai-secure-mcp-tunnel'
      ||transport.profileId!==profileId
      ||transport.ownerSidHash!==before
      ||transport.authenticated!==true
      ||transport.controlPlanePollOk!==true
      ||transport.healthzStatus!==200||transport.readyzStatus!==200
      ||!digest(transport.tunnelIdHash)
      ||!Number.isSafeInteger(transport.lastPollAtMs)
      ||transport.lastPollAtMs>at||at-transport.lastPollAtMs>120000
      ||!Number.isSafeInteger(transport.expiresAtMs)
      ||transport.expiresAtMs<=at)
      fail('RC012_WINDOWS_WORKER_TUNNEL_UNVERIFIED');
    const deviceIdHash=hash(JSON.stringify([
      'commander.native-owner-key-store.device.v1',
      hostId,profileId,before,expectedClientLeafDerSha256,raw.keyId
    ]));
    const capabilityPolicyDigest=policy===null
      ?hash(JSON.stringify([
        'commander.v012.read-only-canary.policy.v1',
        hostId,profileId,'system_status','host-shell','system-status'
      ]))
      :hash(JSON.stringify([
        'commander.v012.owner-approved-operations.policy.v1',
        hostId,profileId,policy
      ]));
    return Object.freeze({
      source:'native-worker-key-attestor',
      hostId,profileId,ownerSidHash:before,keyId:raw.keyId,
      deviceProvider:'native-key-store',deviceIdHash,
      capabilityPolicyDigest,attestedAtMs:at,
      expiresAtMs:Math.min(at+30000,transport.expiresAtMs),
      verified:true
    });
  }
  return Object.freeze({resolveVerifiedWorkerKey});
}

/**
 * Reads and cryptographically challenges the existing DPAPI CurrentUser key.
 * Directory and fixed receipt must pass the trusted Windows DACL verifier.
 * This does NOT create a key, issue a grant or run an owner consent dialog.
 */
export function createWindowsOwnerDpapiWorkerReader({
  appData,profileId,hostId,expectedOwnerSidHash,
  expectedClientLeafDerSha256,resolveOwnerSidHash
}={}){
  if(process.platform!=='win32'
    ||typeof appData!=='string'||!path.win32.isAbsolute(appData)
    ||![profileId,hostId].every(ident)
    ||![expectedOwnerSidHash,expectedClientLeafDerSha256].every(digest)
    ||typeof resolveOwnerSidHash!=='function')
    fail('RC012_WINDOWS_DPAPI_READER_BOOTSTRAP_INVALID');
  const selected=profileId==='chatgpt-remote-commander'?'default':profileId;
  // Any previously enrolled owner-only profile is eligible; the native PIN,
  // current owner, client certificate and protected directory must still match.
  if(!/^[A-Za-z0-9_-]{1,64}$/.test(profileId))
    fail('RC012_WINDOWS_DPAPI_PROFILE_NOT_ENROLLED');
  const ownerRoot=path.join(appData,'ChatGPTRemoteCommander');
  const pairRoot=path.join(ownerRoot,'private-pair');
  const dir=path.join(pairRoot,selected);
  const identity=path.join(dir,'worker-identity');
  const pinFile=path.join(dir,'owner-tunnel-trust.json');
  const certFile=path.join(dir,'client.crt');
  const receiptFile=path.join(identity,'worker-key-id.json');
  const credential=path.join(identity,'worker-ed25519-seed.dpapi');
  async function readSnapshot(){
    // Native ACL verifier admits at most three roots and three owner files
    // per invocation. Verify every ancestor and both fixed key files without
    // relaxing that contract or automatically repairing permissions.
    await ensureWindowsMonitorDirectories([
      ownerRoot,pairRoot,dir
    ],{create:false,ownerFiles:[pinFile,certFile]});
    await ensureWindowsMonitorDirectories([
      identity
    ],{create:false,ownerFiles:[receiptFile,credential]});
    const pin=JSON.parse(privateFile(pinFile,4096).toString('utf8'));
    const cert=new X509Certificate(privateFile(certFile));
    const leaf=hash(cert.raw);
    if(pin?.schema!==1
      ||pin.kind!=='windows-owner-private-one-tunnel'
      ||pin.profileId!==profileId
      ||pin.hostId!==hostId
      ||pin.ownerSidHash!==expectedOwnerSidHash
      ||pin.expectedClientLeafDerSha256!==expectedClientLeafDerSha256
      ||leaf!==expectedClientLeafDerSha256
      ||Date.parse(cert.validFrom)>Date.now()
      ||Date.parse(cert.validTo)<=Date.now())
      fail('RC012_WINDOWS_DPAPI_PIN_UNVERIFIED');
    const receipt=JSON.parse(privateFile(receiptFile,4096).toString('utf8'));
    const cipher=privateFile(credential,8192);
    if(receipt?.schema!==1||receipt.profileId!==profileId
      ||receipt.hostId!==hostId
      ||receipt.ownerSidHash!==expectedOwnerSidHash
      ||receipt.clientLeafDerSha256!==expectedClientLeafDerSha256
      ||!digest(receipt.keyId)||!digest(receipt.cipherSha256)
      ||hash(cipher)!==receipt.cipherSha256)
      fail('RC012_WINDOWS_DPAPI_RECEIPT_UNVERIFIED');
    return Object.freeze({keyId:receipt.keyId});
  }
  async function loadVerifiedPrivateKey(){
    const before=await resolveOwnerSidHash();
    if(before!==expectedOwnerSidHash)
      fail('RC012_WINDOWS_DPAPI_OWNER_CHANGED');
    const {keyId}=await readSnapshot();
    const provider=createWindowsDpapiWorkerKeyProvider({
      profileId,expectedKeyId:keyId,credentialPath:credential,
      ownerHashMode:'native-j01-v2',resolveOwnerSidHash
    });
    const privateKey=await provider.loadPrivateKey();
    const after=await resolveOwnerSidHash();
    if(after!==before)
      fail('RC012_WINDOWS_DPAPI_OWNER_CHANGED');
    const publicDer=createPublicKey(privateKey).export({
      format:'der',type:'spki'
    });
    if(hash(publicDer)!==keyId)
      fail('RC012_WINDOWS_DPAPI_KEY_UNVERIFIED');
    return Object.freeze({privateKey,keyId});
  }
  return Object.freeze({
    async resolveNativeWorkerKey(){
      const {privateKey,keyId}=await loadVerifiedPrivateKey();
      const challenge=randomBytes(32);
      const signature=sign(null,challenge,privateKey);
      if(!verify(null,challenge,createPublicKey(privateKey),signature))
        fail('RC012_WINDOWS_DPAPI_SIGNATURE_INVALID');
      return Object.freeze({
        keyId,hostId,profileId,ownerSidHash:expectedOwnerSidHash,
        clientLeafDerSha256:expectedClientLeafDerSha256,verified:true
      });
    },
    async signTrustedIntent(intent,resolveVerifiedWorkerKey){
      if(typeof resolveVerifiedWorkerKey!=='function')
        fail('RC012_WINDOWS_SIGNER_EVIDENCE_REQUIRED');
      // Reject caller-shaped accessors, proxies and extra claims before
      // resolving any native key. The only permissible intent comes from
      // the fixed local signed Worker administration controller.
      const intentFields=['hostId','profileId','principalId',
        'conversationId','bindingId','ownerSidHash','deviceIdHash',
        'tunnelIdHash','capabilityPolicyDigest','grantRevision','expiresAtMs'];
      if(!intent||typeof intent!=='object'||Array.isArray(intent)
        ||isProxy(intent)
        ||![Object.prototype,null].includes(Object.getPrototypeOf(intent))
        ||Reflect.ownKeys(intent).length!==intentFields.length
        ||intentFields.some(k=>{
          const d=Object.getOwnPropertyDescriptor(intent,k);
          return !d||!d.enumerable||!Object.hasOwn(d,'value');
        }))
        fail('RC012_WINDOWS_SIGNER_INTENT_INVALID');
      const current=await resolveVerifiedWorkerKey();
      if(!current||current.verified!==true
        ||current.hostId!==hostId||current.profileId!==profileId
        ||current.ownerSidHash!==expectedOwnerSidHash
        ||!digest(current.deviceIdHash)
        ||!digest(current.capabilityPolicyDigest)
        ||intent?.hostId!==hostId||intent.profileId!==profileId
        ||intent.ownerSidHash!==expectedOwnerSidHash
        ||intent.deviceIdHash!==current.deviceIdHash
        ||intent.capabilityPolicyDigest!==current.capabilityPolicyDigest)
        fail('RC012_WINDOWS_SIGNER_OWNER_GRANT_SCOPE_CHANGED');
      const {privateKey,keyId}=await loadVerifiedPrivateKey();
      if(keyId!==current.keyId)
        fail('RC012_WINDOWS_SIGNER_KEY_CHANGED');
      return signV012NativeWorkerEnrollment({intent,privateKey});
    }
  });
}
