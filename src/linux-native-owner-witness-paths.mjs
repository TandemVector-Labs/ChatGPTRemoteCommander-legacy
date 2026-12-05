// The owner-enrolled witness runtime paths are per-host inputs, never a
// caller-selected filesystem destination. The enrolled PIN and signed native
// broker remain authoritative for owner, executable and Tunnel identity.
import path from 'node:path';
import {isProxy} from 'node:util/types';

const SEGMENT=/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const fail=code=>{throw Object.assign(new Error(code),{code});};
const ALLOWED_KEYS=new Set(['home','profile','uid','qa']);

export function resolveLinuxNativeOwnerWitnessPaths(options={}){
  if(!options||typeof options!=='object'||Array.isArray(options)||isProxy(options)
    ||Object.keys(options).some(key=>!ALLOWED_KEYS.has(key)))
    fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
  const {home,profile,uid,qa=false}=options;
  if(process.platform!=='linux'||typeof home!=='string'
    ||!path.isAbsolute(home)||path.normalize(home)!==home
    ||!Number.isSafeInteger(uid)||uid<1||uid!==process.getuid()
    ||typeof profile!=='string'||!SEGMENT.test(profile)
    ||profile==='.'||profile==='..'||typeof qa!=='boolean')
    fail('RC012_OWNER_WITNESS_PATHS_SCOPE_INVALID');
  // The runtime directory is fixed for this OS account. QA and production
  // have separate fixed names; no environment or argv value can redirect it.
  const runtimeDirectory=path.join('/run/user',String(uid),
    qa?'rc012-core-qa':'rc012-default-witness');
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
