import os from 'node:os';
import path from 'node:path';
import { constants } from 'node:fs';
import { lstat, realpath, open, readdir } from 'node:fs/promises';
import { ensureWindowsMonitorDirectories } from './browser-companion-windows-private.mjs';

const key = value => process.platform === 'win32' ? path.resolve(value).toLowerCase() : path.resolve(value);
const sameIdentity = (a, b) => a.dev === b.dev && a.ino === b.ino && a.mode === b.mode;
const sameFile = (a, b) => sameIdentity(a, b) && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
function fail(code) { throw Object.assign(new Error(code), { code }); }

/** Inspect without following aliases; recheck the snapshot before each mutation.
 * This is a filesystem precondition, not isolation from another local OS actor.
 */
export async function guardFileWrite(target, expected) {
  return inspectFilePath(target, expected);
}

async function inspectFilePath(target, expected) {
  target = path.resolve(target);
  // An absent leaf snapshot must still name this exact target.
  if (expected !== undefined && expected?.target !== target) fail('FILE_WRITE_TARGET_CHANGED');
  const parsed = path.parse(target);
  const parts = target.slice(parsed.root.length).split(path.sep).filter(Boolean);
  const ancestors = [];
  let cursor = parsed.root, leaf = null, missing = false, deepestExisting = null;
  for (let index = -1; index < parts.length; index++) {
    if (index >= 0) cursor = path.join(cursor, parts[index]);
    const last = index === parts.length - 1;
    let info;
    try { info = await lstat(cursor, { bigint: true }); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      missing = true;
      break;
    }
    if (info.isSymbolicLink()) fail('FILE_WRITE_ALIAS');
    if (last) {
      if (!info.isFile()) fail('FILE_WRITE_NOT_REGULAR');
      if (info.nlink !== 1n) fail('FILE_WRITE_HARDLINK');
      leaf = info;
    } else {
      if (!info.isDirectory()) fail('FILE_WRITE_PARENT_NOT_DIRECTORY');
      ancestors.push({ path: cursor, info });
    }
    deepestExisting = cursor;
  }
  // One full canonical path verifies the complete ancestor chain. Resolving
  // each ancestor separately can require unrelated directory permissions that
  // the caller does not have, even when this exact descendant is authorized.
  // Never ignore canonicalization errors, and never canonicalize a missing leaf.
  if (!deepestExisting) fail('FILE_WRITE_PARENT_NOT_DIRECTORY');
  const canonical = await realpath(deepestExisting);
  if (key(canonical) !== key(deepestExisting)) fail('FILE_WRITE_ALIAS');
  if (expected !== undefined) {
    if ((expected.leaf === null) !== (leaf === null) || (leaf !== null && !sameFile(expected.leaf, leaf))) fail('FILE_WRITE_TARGET_CHANGED');
    for (const before of expected.ancestors) {
      const now = ancestors.find(item => key(item.path) === key(before.path));
      if (!now || !sameIdentity(before.info, now.info)) fail('FILE_WRITE_TARGET_CHANGED');
    }
  }
  return { target, leaf: missing ? null : leaf, ancestors };
}

// Host config is control-plane input. Resolve caller-selected strings only
// to a finite set of canonical, owner-profile config files. Filesystem sinks
// receive paths from this allowlist, never the caller's original path string.
const MAX_HOST_CONFIG_BYTES = 8 * 1024 * 1024;
const PROFILE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function sameCanonicalPath(requested,candidate){
  return key(requested)===key(candidate);
}

async function inspectDirectoryPath(target){
  const resolved=path.resolve(target),parsed=path.parse(resolved);
  let cursor=parsed.root;
  for(const part of resolved.slice(parsed.root.length).split(path.sep).filter(Boolean)){
    cursor=path.join(cursor,part);
    const info=await lstat(cursor,{bigint:true});
    if(info.isSymbolicLink()||!info.isDirectory())fail('HOST_CONFIG_PATH_UNTRUSTED');
  }
  const canonical=await realpath(resolved);
  if(key(canonical)!==key(resolved))fail('HOST_CONFIG_PATH_UNTRUSTED');
  return canonical;
}

async function ownerProfileConfigPaths(){
  let home;
  try{home=path.resolve(os.userInfo().homedir);}catch{fail('HOST_CONFIG_OWNER_HOME_UNAVAILABLE');}
  const root=process.platform==='win32'
    ?path.join(home,'AppData','Local','ChatGPTRemoteCommander','instances')
    :path.join(home,'.local','state','chatgpt-remote-commander','profiles');
  let canonicalRoot;
  try{canonicalRoot=await inspectDirectoryPath(root);}
  catch(error){if(error?.code==='ENOENT')return [];throw error;}
  const entries=await readdir(canonicalRoot,{withFileTypes:true});
  const paths=[];
  for(const entry of entries){
    if(!entry.isDirectory()||!PROFILE_ID.test(entry.name))continue;
    const directory=path.join(canonicalRoot,entry.name);
    try{
      const info=await lstat(directory,{bigint:true});
      if(info.isDirectory()&&!info.isSymbolicLink())paths.push(path.join(directory,'config.json'));
    }catch(error){if(error?.code!=='ENOENT')throw error;}
  }
  return paths;
}

function selectAllowedHostConfigPath(requested,candidates){
  if(typeof requested!=='string'||!path.isAbsolute(requested))fail('HOST_CONFIG_PATH_UNTRUSTED');
  const index=candidates.findIndex(candidate=>sameCanonicalPath(requested,candidate));
  if(index<0)fail('HOST_CONFIG_PATH_UNTRUSTED');
  return candidates[index];
}

// Owner-launched processes may select an alternate JSON config in their own
// home or a private user-owned test/runtime directory. Enumerate every existing
// path component from OS-derived roots; never pass a caller's string to a
// filesystem sink. The normal checks still pin the regular file descriptor.
const ABSENT_OWNER_CONFIG=Symbol('ABSENT_OWNER_CONFIG');
async function ownerSelectedConfigFromDisk(requested,{optionalMissing=false,extension='.json'}={}){
  if(typeof requested!=='string'||!path.isAbsolute(requested)
    ||requested.length>4096||!['.json','.yaml'].includes(extension)
    ||path.extname(requested).toLowerCase()!==extension)
    fail('HOST_CONFIG_PATH_UNTRUSTED');
  const target=path.resolve(requested);
  let home;
  try{home=path.resolve(os.userInfo().homedir);}catch{fail('HOST_CONFIG_OWNER_HOME_UNAVAILABLE');}
  const uid=process.getuid?.();
  const tempRoot=path.resolve(os.tmpdir());
  const roots=process.platform==='win32'
    ?(key(tempRoot)===key(home)?[home]:[tempRoot,home])
    :[home,'/tmp','/var/tmp',...(Number.isSafeInteger(uid)&&uid>0?[path.join('/run/user',String(uid))]:[])];
  for(const root of roots){
    const relative=path.relative(root,target);
    if(!relative||relative==='..'||relative.startsWith('..'+path.sep)
      ||path.isAbsolute(relative))continue;
    const components=relative.split(path.sep).filter(Boolean);
    if(components.length===0||components.length>32)continue;
    let cursor;
    try{cursor=await inspectDirectoryPath(root);}
    catch(error){if(error?.code==='ENOENT')continue;throw error;}
    // An OS-approved root is not automatically an owner-private root.
    // Shared system temp roots are admitted only through the private first
    // descendant below; home and per-UID runtime roots must be owner-writable
    // and neither group- nor other-writable before selecting any descendants.
    if(process.platform!=='win32'&&root!=='/tmp'&&root!=='/var/tmp'){
      const st=await lstat(cursor,{bigint:true});
      if(st.uid!==BigInt(uid)||(st.mode&0o022n)!==0n)
        fail('HOST_CONFIG_PATH_UNTRUSTED');
    }
    for(let i=0;i<components.length;i++){
      const entries=await readdir(cursor,{withFileTypes:true});
      const requestedComponent=components[i];
      const entry=entries.find(e=>process.platform==='win32'
        ?e.name.toLowerCase()===requestedComponent.toLowerCase()
        :e.name===requestedComponent);
      if(!entry){
        if(optionalMissing&&i===components.length-1
          &&(!['/tmp','/var/tmp'].includes(root)||components.length>1))
          return ABSENT_OWNER_CONFIG;
        // Once a matching canonical root has been inspected, absence is
        // final. Re-enumerating the same path through a broader overlapping
        // home root can misclassify the already verified private temp root.
        return null;
      }
      if(entry.isSymbolicLink())fail('HOST_CONFIG_PATH_UNTRUSTED');
      cursor=path.join(cursor,entry.name);
      const info=await lstat(cursor,{bigint:true});
      if(info.isSymbolicLink())fail('HOST_CONFIG_PATH_UNTRUSTED');
      if(i+1<components.length&&!info.isDirectory())fail('HOST_CONFIG_PATH_UNTRUSTED');
      if(i+1===components.length&&(!info.isFile()||info.nlink!==1n))
        fail('HOST_CONFIG_PATH_UNTRUSTED');
      // No owner-selected Host config may pass through a group/world-writable
      // directory or a non-owner file, including directories nested under an
      // otherwise private /tmp child. Hold the same contract for the leaf.
      if(process.platform!=='win32'&&
        (info.uid!==BigInt(uid)||(info.mode&0o022n)!==0n))
        fail(i+1===components.length
          ?'HOST_CONFIG_PERMISSIONS_UNTRUSTED'
          :'HOST_CONFIG_PATH_UNTRUSTED');
      // A Windows alternate config is accepted only beneath a verified
      // owner-private first directory. Never repair or widen its existing DACL.
      if(process.platform==='win32'&&i===0){
        if(!info.isDirectory())fail('HOST_CONFIG_PATH_UNTRUSTED');
        try{await ensureWindowsMonitorDirectories([cursor],{create:false});}
        catch{fail('HOST_CONFIG_PATH_UNTRUSTED');}
      }
      if((root==='/tmp'||root==='/var/tmp')&&i===0
        &&(!info.isDirectory()||info.uid!==BigInt(uid)
          ||(info.mode&0o077n)!==0n))fail('HOST_CONFIG_PATH_UNTRUSTED');
    }
    if(key(cursor)!==key(target))fail('HOST_CONFIG_PATH_UNTRUSTED');
    return cursor;
  }
  return null;
}

async function readHostConfigPath(authorizedPath, { optional = false, maximumBytes=MAX_HOST_CONFIG_BYTES, requirePosixOwnerPrivate=false } = {}) {
  const assertOwnerPrivate = info => {
    if(requirePosixOwnerPrivate && process.platform!=='win32'
      && (info.uid!==BigInt(process.getuid()) || (info.mode&0o022n)!==0n))
      fail('HOST_CONFIG_PERMISSIONS_UNTRUSTED');
  };
  const configPath=path.resolve(authorizedPath);
  const inspect=async expected=>{
    try{return await inspectFilePath(configPath,expected);}
    catch{fail('HOST_CONFIG_PATH_UNTRUSTED');}
  };
  const snapshot=await inspect();
  if(!snapshot.leaf){if(optional)return null;fail('HOST_CONFIG_NOT_FOUND');}
  assertOwnerPrivate(snapshot.leaf);
  if(snapshot.leaf.size>BigInt(maximumBytes))fail('HOST_CONFIG_TOO_LARGE');
  let handle;
  try{
    handle=await open(configPath,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
    const opened=await handle.stat({bigint:true});
    assertOwnerPrivate(opened);
    if(!opened.isFile()||opened.nlink!==1n||!sameFile(snapshot.leaf,opened))fail('HOST_CONFIG_CHANGED');
    await inspect(snapshot);
    const bytes=Buffer.alloc(Number(opened.size)+1);let offset=0;
    while(offset<bytes.length){
      const {bytesRead}=await handle.read(bytes,offset,bytes.length-offset,offset);
      if(!bytesRead)break;offset+=bytesRead;
    }
    const after=await handle.stat({bigint:true});
    assertOwnerPrivate(after);
    if(!after.isFile()||after.nlink!==1n||!sameFile(opened,after)||BigInt(offset)!==opened.size)
      fail('HOST_CONFIG_CHANGED');
    await inspect(snapshot);
    return {configPath,configRaw:bytes.subarray(0,offset).toString('utf8')};
  }catch(error){
    if(typeof error?.code==='string'&&error.code.startsWith('HOST_CONFIG_'))throw error;
    fail('HOST_CONFIG_READ_FAILED');
  }finally{if(handle)await handle.close();}
}

// Tunnel YAML is a separate owner-selected input, never a Host JSON config.
// Only discovered canonical .yaml files inside owner-scoped roots may be read.
export async function readBoundOwnerTunnelProfile({explicitProfilePath}={}){
  const authorized=await ownerSelectedConfigFromDisk(explicitProfilePath,
    {extension:'.yaml'});
  if(!authorized)fail('TUNNEL_PROFILE_UNTRUSTED');
  return readHostConfigPath(authorized,{maximumBytes:64*1024,requirePosixOwnerPrivate:true});
}

export async function readBoundHostConfiguration({explicitConfigPath,defaultConfigPath,localConfigPath,optionalExplicit=false}){
  if(typeof defaultConfigPath!=='string'||!path.isAbsolute(defaultConfigPath))
    fail('HOST_CONFIG_PATH_UNTRUSTED');
  if(localConfigPath!==undefined&&(typeof localConfigPath!=='string'||!path.isAbsolute(localConfigPath)))
    fail('HOST_CONFIG_PATH_UNTRUSTED');
  const baseCandidates=[path.resolve(defaultConfigPath),
    ...(localConfigPath?[path.resolve(localConfigPath)]:[])];
  if(explicitConfigPath){
    const baseIndex=baseCandidates.findIndex(candidate=>sameCanonicalPath(explicitConfigPath,candidate));
    if(baseIndex>=0)return readHostConfigPath(baseCandidates[baseIndex],{optional:optionalExplicit});
    // POSIX registered profiles live under the native owner's home and
    // must pass the same ancestry checks as any other explicitly selected
    // config. An entry discovered in the profile registry is not evidence
    // that its parent directories have trusted ownership and permissions.
    // Preserve the existing Windows profile selection and DACL contract.
    const approved=process.platform==='win32'
      ?(await ownerProfileConfigPaths()).find(candidate=>sameCanonicalPath(explicitConfigPath,candidate))
      :undefined;
    const authorized=approved??await ownerSelectedConfigFromDisk(explicitConfigPath,
      {optionalMissing:optionalExplicit});
    if(authorized===ABSENT_OWNER_CONFIG)return null;
    if(!authorized)fail('HOST_CONFIG_PATH_UNTRUSTED');
    return readHostConfigPath(authorized,{
      optional:optionalExplicit,requirePosixOwnerPrivate:true
    });
  }
  const local=localConfigPath?await readHostConfigPath(path.resolve(localConfigPath),{optional:true}):null;
  return local??await readHostConfigPath(path.resolve(defaultConfigPath));
}
