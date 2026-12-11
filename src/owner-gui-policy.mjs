// Owner-authored local configuration may enable observe-only desktop delegation.
// A Full Power profile alone never authorizes this bridge.
import fs from 'node:fs';
import path from 'node:path';
import { ensureWindowsMonitorDirectories } from './browser-companion-windows-private.mjs';

const fail = code => { throw new Error('OWNER_GUI_POLICY_' + code); };
const sameFile = (a,b) => a.dev===b.dev && a.ino===b.ino &&
  a.mode===b.mode && a.uid===b.uid && a.gid===b.gid &&
  a.nlink===b.nlink && a.size===b.size &&
  a.mtimeNs===b.mtimeNs && a.ctimeNs===b.ctimeNs;

function requirePrivateUnixAuth(file, leaf) {
  const uid=BigInt(process.getuid()), parent=path.dirname(file);
  const parsed=path.parse(parent);
  const parts=parent.slice(parsed.root.length).split(path.sep).filter(Boolean);
  if(parts.length>64) fail('AUTH_PATH_UNTRUSTED');
  let cursor=parsed.root;
  for(const component of [...parts,null]) {
    const st=fs.lstatSync(cursor,{bigint:true});
    const sticky=st.uid===0n && (cursor==='/tmp'||cursor==='/var/tmp') &&
      (st.mode&0o1000n)!==0n;
    if(!st.isDirectory()||st.isSymbolicLink()||
      (st.uid!==uid && st.uid!==0n)||
      ((st.mode&0o022n)!==0n && !sticky)) fail('AUTH_PATH_UNTRUSTED');
    if(component===null) {
      if(st.uid!==uid || (st.mode&0o077n)!==0n) fail('AUTH_ACCESS_UNTRUSTED');
    } else cursor=path.join(cursor,component);
  }
  if(leaf.uid!==uid||(leaf.mode&0o077n)!==0n) fail('AUTH_ACCESS_UNTRUSTED');
}

export async function mergeExplicitOwnerGuiPolicy(active, local) {
  if (!active || typeof active !== 'object' || Array.isArray(active) ||
      !local || typeof local !== 'object' || Array.isArray(local))
    fail('CONFIG_REQUIRED');
  if (!Object.hasOwn(local, 'ownerGuiDelegation')) return {config: active, merged: false};
  const requested = local.ownerGuiDelegation;
  if (!requested || typeof requested !== 'object' || Array.isArray(requested))
    fail('INVALID');
  const fields = Object.keys(requested);
  if (fields.some(k => !['enabled', 'port', 'authFile'].includes(k)) ||
      typeof requested.enabled !== 'boolean')
    fail('UNRECOGNIZED_SETTING');
  if (requested.enabled === false) {
    if (fields.length !== 1) fail('DISABLE_EXTRA_FIELDS');
    return {config: {...active, ownerGuiDelegation: {enabled: false}}, merged: true};
  }
  if (active.powerMode?.guiControl?.enabled !== true) fail('CORE_GUI_DISABLED');
  if (!Number.isSafeInteger(requested.port) || requested.port < 1024 || requested.port > 65535)
    fail('INVALID_PORT');
  const file = requested.authFile;
  if(typeof file!=='string'||file.length>4096||file.includes('\0')||
    !path.isAbsolute(file)||file!==path.resolve(file)||
    file.startsWith('\\\\')||file.startsWith('//')) fail('INVALID_AUTH_PATH');
  try {
    const before=fs.lstatSync(file,{bigint:true});
    if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||
      before.size<64n||before.size>128n) fail('AUTH_NOT_REGULAR');
    const actual=fs.realpathSync.native(file);
    if(process.platform==='win32' ?
      actual.toLowerCase()!==file.toLowerCase() : actual!==file)
      fail('AUTH_PATH_UNTRUSTED');
    if(process.platform==='win32') {
      // Reuse the native SID/DACL and NTFS/ReFS proof; POSIX mode is not
      // authoritative on Windows. Do not create or modify any ACL.
      await ensureWindowsMonitorDirectories([path.dirname(file)],{
        create:false,ownerFiles:[file]
      });
    } else {
      requirePrivateUnixAuth(file,before);
    }
    const after=fs.lstatSync(file,{bigint:true});
    if(!sameFile(before,after)) fail('AUTH_CHANGED');
  } catch (error) {
    if(error?.message?.startsWith('OWNER_GUI_POLICY_')) throw error;
    fail('AUTH_ACCESS_UNTRUSTED');
  }
  return {
    config: {...active, ownerGuiDelegation: {enabled: true, port: requested.port, authFile: file}},
    merged: true
  };
}
