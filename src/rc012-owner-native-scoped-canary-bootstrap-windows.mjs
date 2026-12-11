// Shared Windows owner-pinned CANARY entry. Same enrolled Tunnel, exact
// native owner session, TLS and no-tool authority as NO_GRANT staging.
// Only the bootstrap scope differs. No service effect, Worker grant or
// permission elevation occurs by importing or invoking this module.
import {createWindowsNonoperationalPrivatePairBootstrap}
  from './rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';

export async function createOwnerPrivatePairBootstrap(options={}){
  return createWindowsNonoperationalPrivatePairBootstrap(
    options,'OWNER_PINNED_READ_ONLY_CANARY');
}
