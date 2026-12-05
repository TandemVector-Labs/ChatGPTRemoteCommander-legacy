// Protected ingress to Core execution identity mapping.
// Keep original caller arguments for native signed authorization and receipt
// digests. Only the trusted production route can supply the Core requestId.
// No HTTP caller, local config JSON, or unsigned grant selects this mode.
import {normalizeV2Route} from './v2-routing-contract.mjs';
const TOKEN=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function resolveV012PrivateMutationArguments({
 tool,args,route,isMutation,productionOperationIdentity=false
}={}){
 if(typeof tool!=='string'||!TOKEN.test(tool)
  ||!args||typeof args!=='object'||Array.isArray(args)
  ||typeof isMutation!=='function'
  ||typeof productionOperationIdentity!=='boolean')
  fail('V012_PRIVATE_MUTATION_ARGUMENTS_INVALID');
 if(isMutation(tool)!==true)return args;
 const r=normalizeV2Route(route);
 if(productionOperationIdentity===true){
  if(typeof args.requestId!=='string'||!TOKEN.test(args.requestId)
    ||!/^op-[a-f0-9]{48}$/.test(r.operationId))
    fail('V012_PRIVATE_PRODUCTION_MUTATION_ID_INVALID');
  // The exact user requestId has already been included in the owner-bound,
  // tool-bound route digest and signed invocation validation. The lower Core
  // idempotency layer must use the resulting independent native operation ID.
  return {...args,requestId:r.operationId};
 }
 const runtimeArgs=args.requestId===undefined
  ?{...args,requestId:r.operationId}:args;
 if(runtimeArgs.requestId!==r.operationId)
  fail('V012_PRIVATE_OPERATION_ID_MISMATCH');
 return runtimeArgs;
}
