// Pure, no-grant route identity preparation for production direct tools.
// Authorization remains exclusively with the native J01/Worker authority.
// This module does NOT deploy a production bootstrap or trust caller identity.
import {createHash,randomBytes} from 'node:crypto';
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
   const id=args.requestId;
   if(typeof id!=='string'||!TOKEN.test(id))
    fail('RC012_PRODUCTION_MUTATION_ID_REQUIRED');
   // Scoped to native epoch AND tool; an equal requestId on two tools must
   // not alias the same idempotency/operation receipt.
   const digest=createHash('sha256').update(JSON.stringify([
    1,native.hostId,native.principalId,native.profileId,
    native.conversationId,ownerContext.bindingId,tool,id
   ])).digest('hex');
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
