// Pure, no-grant route identity preparation for production direct tools.
// Authorization remains exclusively with the native J01/Worker authority.
// This module does NOT deploy a production bootstrap or trust caller identity.
import {createHash,randomBytes} from 'node:crypto';
import {types as utilTypes} from 'node:util';
import {normalizeV2Route} from './v2-routing-contract.mjs';

const TOKEN=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TOOL=/^[a-z][a-z0-9_]{0,79}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const category=tool=>{
 if(tool.startsWith('gui_'))return Object.freeze({kind:'desktop-seat',id:'current-owner'});
 if(tool.startsWith('browser_'))return Object.freeze({kind:'browser-target',id:'owner-browser'});
 // The selected workflow root is one fixed *owner-bootstrap* label;
 // actual source-verified root mapping is enforced by the host-wide root fence.
 if(tool.startsWith('workflow_'))return Object.freeze({
   kind:'workflow-root',id:'owner-configured-workflow-roots'
 });
 return Object.freeze({kind:'host-shell',id:'core-direct'});
};
export function v012ProductionTargetForTool(tool){
 if(typeof tool!=='string'||!TOOL.test(tool))return null;
 return category(tool);
}
// Gateway retry identity uses schema-native Core keys; never alters Core args.
const WORKFLOW_ID=/^[a-z][a-z0-9_-]{0,63}$/;
const OPAQUE_UUID=/^[a-f0-9-]{36}$/;
function canonicalNativeArguments(value){
 const seen=new WeakSet();let count=0;
 function encode(v,depth){
  if(++count>4096||depth>12)
   fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
  if(v===null)return 'null';
  if(typeof v==='string'||typeof v==='boolean')return JSON.stringify(v);
  if(typeof v==='number'&&Number.isFinite(v))return JSON.stringify(v);
  if(!v||typeof v!=='object'||utilTypes.isProxy(v)||seen.has(v))
   fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
  seen.add(v);
  if(Array.isArray(v)){
   if(v.length>1024||Reflect.ownKeys(v).some(k=>
     typeof k!=='string'||(k!=='length'&&!/^(?:0|[1-9]\d*)$/.test(k))))
    fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
   const out=[];
   for(let i=0;i<v.length;i++){
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d?.enumerable||!Object.hasOwn(d,'value'))
     fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
    out.push(encode(d.value,depth+1));
   }
   return '['+out.join(',')+']';
  }
  if(![null,Object.prototype].includes(Object.getPrototypeOf(v)))
   fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
  const keys=Reflect.ownKeys(v);
  if(keys.length>512||keys.some(k=>typeof k!=='string'))
   fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
  return '{'+keys.sort().map(k=>{
   const d=Object.getOwnPropertyDescriptor(v,k);
   if(!d?.enumerable||!Object.hasOwn(d,'value'))
    fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
   return JSON.stringify(k)+':'+encode(d.value,depth+1);
  }).join(',')+'}';
 }
 const serialized=encode(value,0);
 if(Buffer.byteLength(serialized)>65536)
  fail('RC012_PRODUCTION_MUTATION_ARGUMENTS_UNTRUSTED');
 return serialized;
}
function mutationIdentity(tool,args){
 // Canonicalize first: reject accessors and Proxies before reading native keys.
 const argsHash=createHash('sha256')
   .update(canonicalNativeArguments(args)).digest('hex');
 // Native replay fields must be OWN DATA, not inherited getters or prototypes.
 // Canonicalization above has already rejected own accessor descriptors.
 const own=key=>Object.getOwnPropertyDescriptor(args,key)?.value;
 const declared=Object.getOwnPropertyDescriptor(args,'requestId');
 let key=null;
 if(tool==='delivery_claim'||tool==='delivery_ack'){
  const deliveryId=own('deliveryId');
  const correlationId=own('correlationId');
  const attemptId=own('attemptId');
  if(typeof deliveryId!=='string'||!OPAQUE_UUID.test(deliveryId)
    ||typeof correlationId!=='string'||!TOKEN.test(correlationId)
    ||typeof attemptId!=='string'||!TOKEN.test(attemptId))
   fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
  key='delivery:'+deliveryId+':'+correlationId+':'+attemptId;
 }else if(tool==='operation_cancel'){
  const operationId=own('operationId');
  if(typeof operationId!=='string'||!OPAQUE_UUID.test(operationId))
   fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
  key='cancel:'+operationId;
 }else if(tool==='workflow_create'){
  const id=own('id');
  if(typeof id!=='string'||!WORKFLOW_ID.test(id))
   fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
  key='create:'+id;
 }else if(tool.startsWith('workflow_')&&tool!=='workflow_run_resolve'
   &&Object.hasOwn(args,'expectedRevision')){
  const id=own('id'),expectedRevision=own('expectedRevision');
  if(typeof id!=='string'||!WORKFLOW_ID.test(id)
    ||!Number.isSafeInteger(expectedRevision)
    ||expectedRevision<1||expectedRevision>10000)
   fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
  key='cas:'+id+':'+expectedRevision;
 }
 if(key!==null){
  if(declared)fail('RC012_PRODUCTION_MUTATION_NATIVE_KEY_REQUIRED');
  return {version:2,id:key,argsHash};
 }
 if(!declared||!Object.hasOwn(declared,'value')
   ||typeof declared.value!=='string'||!TOKEN.test(declared.value))
  fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
 return {version:1,id:declared.value,argsHash};
}

export function createV012OwnerProductionOperationRoute({
 catalog,isMutation,entropy=()=>randomBytes(16)
}={}){
 if(!Array.isArray(catalog)||catalog.length===0||catalog.length>512
   ||typeof isMutation!=='function'||typeof entropy!=='function')
   fail('RC012_PRODUCTION_ROUTE_BOOTSTRAP_REQUIRED');
 const tools=new Set();
 for(const item of catalog){
  const name=item?.name;
  if(typeof name!=='string'||!TOOL.test(name)||tools.has(name))
    fail('RC012_PRODUCTION_ROUTE_CATALOG_INVALID');
  tools.add(name);
 }
 return function makeRoute({nativeRoute,ownerContext,tool,arguments:args}={}){
  const native=normalizeV2Route(nativeRoute);
  if(!ownerContext||ownerContext.source!=='native-owner-attested'
    ||ownerContext.hostId!==native.hostId
    ||ownerContext.profileId!==native.profileId
    ||ownerContext.principalId!==native.principalId
    ||ownerContext.conversationId!==native.conversationId
    ||typeof ownerContext.bindingId!=='string'
    ||!/^[a-f0-9]{32,64}$/.test(ownerContext.bindingId)
    ||typeof ownerContext.expiresAtMs!=='number'
    ||!Number.isFinite(ownerContext.expiresAtMs)
    ||ownerContext.expiresAtMs<=Date.now())
    fail('RC012_PRODUCTION_ROUTE_NATIVE_OWNER_REQUIRED');
  if(typeof tool!=='string'||!tools.has(tool))
    fail('RC012_PRODUCTION_ROUTE_TOOL_NOT_INSTALLED');
  if(!args||typeof args!=='object'||Array.isArray(args))
    fail('RC012_PRODUCTION_ROUTE_ARGUMENTS_REQUIRED');
  const target=category(tool);
  if(!target)fail('RC012_PRODUCTION_WORKFLOW_ROOT_NOT_ENROLLED');
  let operationId;
  if(isMutation(tool)===true){
   const identity=mutationIdentity(tool,args);
   const payload=[
    identity.version,native.hostId,native.principalId,native.profileId,
    native.conversationId,ownerContext.bindingId,tool,identity.id
   ];
   if(identity.argsHash!==null)payload.push(identity.argsHash);
   const digest=createHash('sha256')
     .update(JSON.stringify(payload)).digest('hex');
   operationId='op-'+digest.slice(0,48);
  }else{
   const bytes=entropy();
   if(!Buffer.isBuffer(bytes)||bytes.length!==16)
    fail('RC012_PRODUCTION_ENTROPY_REQUIRED');
   operationId='op-'+bytes.toString('hex');
  }
  return normalizeV2Route({
   hostId:native.hostId,principalId:native.principalId,
   profileId:native.profileId,conversationId:native.conversationId,
   operationId,target
  });
 };
}

/**
 * Reverify a trusted-gateway route after async owner/Worker admission.
 * A read operation carries an opaque unpredictable server-generated ID,
 * while a mutation is bound to the exact owner epoch/tool/requestId.
 * This verifier grants no privileges: native signed Worker policy remains
 * independently required before invoking a Core effect.
 */
export function createV012OwnerProductionRouteVerifier({
 catalog,isMutation
}={}){
 const plan=createV012OwnerProductionOperationRoute({
  catalog,isMutation,entropy:()=>Buffer.alloc(16)
 });
 const known=new Set(catalog.map(x=>x.name));
 return function verify({route,nativeRoute,ownerContext,tool,arguments:args}={}){
  try{
   if(typeof tool!=='string'||!known.has(tool)
     ||!ownerContext||ownerContext.source!=='native-owner-attested'
     ||typeof ownerContext.expiresAtMs!=='number'
     ||!Number.isFinite(ownerContext.expiresAtMs)
     ||ownerContext.expiresAtMs<=Date.now())return false;
   const r=normalizeV2Route(route),n=normalizeV2Route(nativeRoute);
   if(r.hostId!==n.hostId||r.profileId!==n.profileId
     ||r.principalId!==n.principalId
     ||r.conversationId!==n.conversationId
     ||typeof ownerContext.bindingId!=='string'
     ||!/^[a-f0-9]{32,64}$/.test(ownerContext.bindingId)
     ||ownerContext.hostId!==n.hostId
     ||ownerContext.profileId!==n.profileId
     ||ownerContext.principalId!==n.principalId
     ||ownerContext.conversationId!==n.conversationId)return false;
   const target=category(tool);
   if(!target||r.target.kind!==target.kind||r.target.id!==target.id)
    return false;
   if(isMutation(tool)){
    const expected=plan({nativeRoute:n,ownerContext,tool,arguments:args});
    return r.operationId===expected.operationId;
   }
   return /^op-[a-f0-9]{32}$/.test(r.operationId);
  }catch{return false;}
 };
}
