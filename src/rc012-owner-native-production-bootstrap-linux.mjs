// Explicit, owner-installed production source candidate for the SAME
// account+host mTLS Tunnel and native J01/Ed25519 Worker state.
// Uses the single shared pinned composition; no duplicate Core/Gateway,
// no bearer-proxy fallback, no auto grant or OS elevation.
import {createPinnedOwnerPrivatePairBootstrap}
  from './rc012-owner-native-scoped-canary-bootstrap-linux.mjs';
export async function createOwnerPrivatePairBootstrap(options){
 return createPinnedOwnerPrivatePairBootstrap(options,true);
}
