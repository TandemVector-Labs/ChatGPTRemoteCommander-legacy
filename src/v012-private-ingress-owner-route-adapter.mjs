// Bridges independently attested owner-pair ingress to the source-native
// exact Worker route resolver. Does not bind, grant or enroll any authority.
// Never accept ownerContext from network message args or caller metadata.
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function createV012PrivateIngressOwnerRouteAdapter({
  resolveOwnerContext,resolveTrustedToolRoute
}={}){
  if(typeof resolveOwnerContext!=='function'
    ||typeof resolveTrustedToolRoute!=='function')
    fail('V012_PRIVATE_INGRESS_ROUTE_ADAPTER_REQUIRED');
  return async function ownerTrustedIngressRoute({
    sessionHandle,nativeRoute,tool,arguments:args
  }={}){
    if(typeof sessionHandle!=='string'||!sessionHandle
      ||!nativeRoute||typeof nativeRoute!=='object'
      ||nativeRoute.conversationId!==sessionHandle)
      fail('V012_PRIVATE_INGRESS_ROUTE_MISMATCH');
    // This callback resolves CURRENT native J01 context from the existing
    // owner stack. Do not copy one from the caller's MCP body or session hint.
    const ownerContext=await resolveOwnerContext(sessionHandle);
    if(ownerContext?.source!=='native-owner-attested'
      ||ownerContext.conversationId!==sessionHandle
      ||ownerContext.hostId!==nativeRoute.hostId
      ||ownerContext.profileId!==nativeRoute.profileId
      ||ownerContext.principalId!==nativeRoute.principalId)
      fail('V012_PRIVATE_INGRESS_OWNER_CONTEXT_MISMATCH');
    // The native Worker resolver still checks bindingId, ownerSidHash,
    // tool/args and current native binding before returning a route.
    return resolveTrustedToolRoute(Object.freeze({
      sessionHandle,nativeRoute,ownerContext,tool,arguments:args
    }));
  };
}
