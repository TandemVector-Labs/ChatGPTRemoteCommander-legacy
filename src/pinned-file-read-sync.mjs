import fs from 'node:fs';

import path from 'node:path';

// A pinned leaf is not safe if its caller-selected parent is an alias, or
// can be replaced by another local account before the overlay is created.
// This checks ancestry before opening and again after reading. The native
// owner approval path remains a separate authorization requirement.
function sameTrustedDirectory(left,right) {
  return left.isDirectory()&&right.isDirectory()&&!left.isSymbolicLink()
    &&!right.isSymbolicLink()&&left.dev===right.dev&&left.ino===right.ino
    &&left.uid===right.uid&&left.gid===right.gid&&left.mode===right.mode;
}
function pinnedConfigParents(file, errorCode) {
  const deny=()=>{throw Object.assign(new Error(errorCode),{code:errorCode});};
  if(typeof file!=='string'||!path.isAbsolute(file)||file.length>4096
    ||file.includes('\0'))deny();
  const resolved=path.resolve(file),parsed=path.parse(resolved);
  // Never authorize one normalized path and later open the caller's raw
  // alias/../ path. Require a byte-for-byte normalized absolute spelling.
  if(file!==resolved)deny();
  const fragments=resolved.slice(parsed.root.length).split(path.sep).filter(Boolean);
  if(!fragments.length||fragments.length>64)deny();
  const chain=[];
  const owner=process.platform==='win32'?null:BigInt(process.getuid());
  let cursor=parsed.root;
  for(const component of fragments){
    const st=fs.lstatSync(cursor,{bigint:true});
    if(!st.isDirectory()||st.isSymbolicLink())deny();
    if(owner!==null){
      // /tmp and /var/tmp are sticky system directories; descendants must
      // still be controlled by the process owner and non-shared-writable.
      const stickyRoot=st.uid===0n&&(cursor==='/tmp'||cursor==='/var/tmp')
        &&(st.mode&0o1000n)!==0n;
      if(st.uid!==owner&&st.uid!==0n)deny();
      if((st.mode&0o022n)!==0n&&!stickyRoot)deny();
    }
    chain.push({cursor,st});
    cursor=path.join(cursor,component);
  }
  const canonical=fs.realpathSync.native(resolved);
  const norm=s=>process.platform==='win32'?s.toLowerCase():s;
  if(norm(canonical)!==norm(resolved))deny();
  const leaf=fs.lstatSync(resolved,{bigint:true});
  if(owner!==null&&(leaf.uid!==owner||(leaf.mode&0o022n)!==0n))deny();
  return chain;
}
function recheckPinnedConfigParents(file, before, errorCode) {
  const deny=()=>{throw Object.assign(new Error(errorCode),{code:errorCode});};
  const after=pinnedConfigParents(file,errorCode);
  if(before.length!==after.length
    ||before.some((entry,i)=>entry.cursor!==after[i].cursor
      ||!sameTrustedDirectory(entry.st,after[i].st)))deny();
}

function sameSnapshot(left, right) {
  return left.dev === right.dev && left.ino === right.ino
    && left.mode === right.mode && left.uid === right.uid && left.gid === right.gid
    && left.nlink === right.nlink && left.size === right.size
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

/** Read only the ordinary file that passed the caller's metadata checks. */
export function readPinnedFileSync(file, maximum, expected, errorCode = 'PINNED_FILE_CHANGED') {
  const reject = () => { throw Object.assign(new Error(errorCode), { code: errorCode }); };
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)
    | (fs.constants.O_NONBLOCK ?? 0);
  let fd;
  let data;
  try {
    fd = fs.openSync(file, flags);
    const opened = fs.fstatSync(fd, { bigint: true });
    if (!opened.isFile() || !Number.isSafeInteger(maximum) || maximum < 0
      || opened.size < 0n || opened.size > BigInt(maximum)) reject();
    const current = fs.lstatSync(file, { bigint: true });
    if (!current.isFile() || current.isSymbolicLink() || !sameSnapshot(opened, current)) reject();
    if (expected && !sameSnapshot(opened, expected)) reject();

    data = Buffer.alloc(Number(opened.size));
    for (let offset = 0; offset < data.length;) {
      const count = fs.readSync(fd, data, offset, data.length - offset, offset);
      if (count === 0) reject();
      offset += count;
    }
    if (!sameSnapshot(opened, fs.fstatSync(fd, { bigint: true }))
      || !sameSnapshot(opened, fs.lstatSync(file, { bigint: true }))) reject();
    const result = data;
    data = undefined;
    return result;
  } finally {
    data?.fill(0);
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// Local migration/reconfiguration inputs are not trusted merely because
// a CLI path was supplied. Bind the read to the inspected ordinary file.
// This limits the input and rejects leaf aliases; it does not authenticate
// an owner or substitute for the calling operation's authorization.
export function readPinnedConfigInputSync(file,errorCode='CONFIG_INPUT_UNTRUSTED') {
  const maximum=8*1024*1024;
  try {
    const parents=pinnedConfigParents(file,errorCode);
    const before=fs.lstatSync(file,{bigint:true});
    if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||
      before.size<2n||before.size>BigInt(maximum))throw Error(errorCode);
    const bytes=readPinnedFileSync(file,maximum,before,errorCode);
    recheckPinnedConfigParents(file,parents,errorCode);
    return bytes;
  }catch{
    throw Object.assign(new Error(errorCode),{code:errorCode});
  }
}
