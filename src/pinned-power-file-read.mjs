// Power Mode reads must use bytes from exactly the file whose inode was checked.
// No path-based read after metadata validation; no privilege or capability changes.
import path from 'node:path';
import {constants} from 'node:fs';
import {lstat,open,realpath} from 'node:fs/promises';

const changed=()=>Object.assign(new Error('POWER_FILE_CHANGED'),{code:'POWER_FILE_CHANGED'});
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino
  &&a.mode===b.mode&&a.uid===b.uid&&a.gid===b.gid&&a.nlink===b.nlink
  &&a.size===b.size&&a.mtimeMs===b.mtimeMs
  &&a.ctimeMs===b.ctimeMs&&a.birthtimeMs===b.birthtimeMs;

// Windows can present a real NTFS 8.3 parent alias (e.g. ADMINI~1) while
// realpath expands it to the long spelling. Only permit that spelling
// difference after verifying every literal parent is a real directory.
// Never treat a symlink/junction as a harmless Windows alias.
async function literalParentsAreDirectories(file,lstatFile){
  let current=path.dirname(path.resolve(file));
  for(let depth=0;depth<128;depth++){
    const info=await lstatFile(current);
    if(!info.isDirectory()||info.isSymbolicLink())return false;
    const next=path.dirname(current);
    if(next===current)return true;
    current=next;
  }
  return false;
}

/** Read a bounded regular file from one checked descriptor, not a second pathname open.
 * Filesystem dependencies are injectable only in isolated unit tests; tool dispatch
 * calls this routine without custom dependencies. */
export async function readPinnedPowerFile(file,maximum,{lstatFile=lstat,openFile=open,
  realpathFile=realpath,expectedStat}={}){
  if(typeof file!=='string'||!path.isAbsolute(file)
    ||!Number.isSafeInteger(maximum)||maximum<0)throw changed();
  let handle,buffer;
  try{
    // Pin the bytes first. Metadata must validate this opened file, never
    // authorize a later pathname re-open that could select another inode.
    handle=await openFile(file,constants.O_RDONLY|
      (constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
    const opened=await handle.stat();
    if(!opened.isFile()||opened.size>maximum||opened.size<0
      ||(expectedStat&&!same(opened,expectedStat)))throw changed();
    const before=await lstatFile(file);
    if(!before.isFile()||before.isSymbolicLink()
      ||!same(opened,before))throw changed();
    buffer=Buffer.alloc(opened.size);
    let offset=0;
    while(offset<buffer.length){
      const {bytesRead}=await handle.read(buffer,offset,buffer.length-offset,offset);
      if(bytesRead<=0)throw changed();
      offset+=bytesRead;
    }
    const after=await handle.stat();
    const current=await lstatFile(file);
    const canonical=await realpathFile(file);
    const requested=path.resolve(file);
    const literalMatch=process.platform==='win32'
      ?path.resolve(canonical).toLowerCase()===requested.toLowerCase()
      :path.resolve(canonical)===requested;
    const hasShortName=process.platform==='win32' &&
      requested.split(path.sep).some(segment=>/~[1-9]\d*(?:\.|$)/i.test(segment));
    const canonicalMatch=literalMatch || (hasShortName &&
      await literalParentsAreDirectories(requested,lstatFile) &&
      same(await lstatFile(canonical),after));
    if(!after.isFile()||!current.isFile()||current.isSymbolicLink()
      ||!same(before,opened)||!same(opened,after)
      ||!same(after,current)||!canonicalMatch)throw changed();
    const result=buffer;
    buffer=undefined;
    return result;
  }catch(error){
    buffer?.fill(0);
    if(error?.code==='POWER_FILE_CHANGED')throw error;
    if(error?.code==='ENOENT'||error?.code==='ELOOP'||error?.code==='ENOTDIR')
      throw changed();
    throw error;
  }finally{await handle?.close();}
}
