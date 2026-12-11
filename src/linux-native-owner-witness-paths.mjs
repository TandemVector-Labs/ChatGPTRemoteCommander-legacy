// The owner-enrolled witness runtime paths are per-host inputs, never a
// caller-selected filesystem destination. The enrolled PIN and signed native
// broker remain authoritative for owner, executable and Tunnel identity.
import path from 'node:path';
import {isProxy} from 'node:util/types';

const SEGMENT=/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ALLOWED_KEYS=new Set(['home','profile','uid','qa','socketPath']);

export function resolveLinuxNativeOwnerWitnessPaths(options={}){
  if(!options||typeof options!=='object'||Array.isArray(options)||isProxy(options)
    ||Object.keys(options).some(key=>!ALLOWED_KEYS.has(key)))
    fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
  const {home,profile,uid,qa=false,socketPath:requestedSocketPath}=options;
  if(process.platform!=='linux'||typeof home!=='string'
    ||!path.isAbsolute(home)||path.normalize(home)!==home
    ||!Number.isSafeInteger(uid)||uid<1||uid!==process.getuid()
    ||typeof profile!=='string'||!SEGMENT.test(profile)
    ||profile==='.'||profile==='..'||typeof qa!=='boolean')
    fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
  // A native owner service may select its own named Witness socket. Confine
  // it to this UID's runtime directory and proof.sock; the broker's signed
  // challenge still pins profile, owner, certificate, executable and Tunnel.
  // QA always uses a fixed isolated directory.
  const ownerRuntimeRoot=path.join('/run/user',String(uid));
  let runtimeDirectory=path.join(ownerRuntimeRoot,
    qa?'rc012-core-qa':'rc012-default-witness');
  if(requestedSocketPath!==undefined){
    const candidate=typeof requestedSocketPath==='string'
      ?path.dirname(requestedSocketPath):'';
    const name=path.basename(candidate);
    if(qa||typeof requestedSocketPath!=='string'
      ||path.join(candidate,'proof.sock')!==requestedSocketPath
      ||path.dirname(candidate)!==ownerRuntimeRoot
      ||!/^rc012-[A-Za-z0-9][A-Za-z0-9_-]{0,62}-witness$/.test(name))
      fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
    runtimeDirectory=candidate;
  }
  const socketPath=path.join(runtimeDirectory,'proof.sock');
  const stateRoot=path.resolve(home,'.local','state','chatgpt-remote-commander');
  const publicKeyPath=qa?path.join(runtimeDirectory,'public.pem'):
    path.resolve(stateRoot,'private-pair-security-'+profile,'native-witness','public.pem');
  if(!qa&&!publicKeyPath.startsWith(stateRoot+path.sep))
    fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
  const privateKeyPath=qa?path.join(runtimeDirectory,'private.pem'):
    path.join(home,'.local','state','chatgpt-remote-commander',
      'private-pair-security-'+profile,'native-witness','private.pem');
  return Object.freeze({runtimeDirectory,socketPath,publicKeyPath,privateKeyPath});
}
