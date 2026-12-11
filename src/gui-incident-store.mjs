// Private fail-closed evidence of a GUI input that may have reached the native desktop.
// No typed text, coordinates, window titles, screenshot or chat contents are stored.
// An unresolved record has NO automatic expiry or reset-on-restart path.
import path from 'node:path';
import os from 'node:os';
import {randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import fs from 'node:fs/promises';

const SCHEMA='rc-gui-pending-input-v1';
const INPUT_TOOLS=new Set([
  'gui_mouse_move','gui_mouse_delta','gui_mouse_scroll','gui_mouse_click',
  'gui_mouse_drag','gui_type_text','gui_key_press','gui_focus_window'
]);
const fail=(code)=>Object.assign(new Error(code),{guiCode:code});
// The updater's established native-owner model is the authority for private
// state paths: ambient HOME/LOCALAPPDATA/XDG_STATE_HOME may confirm a default,
// but cannot choose another file containing an unresolved native input.
export function nativeGuiIncidentFile(){
  const home=os.userInfo().homedir;
  if(typeof home!=='string'||!path.isAbsolute(home)
    ||path.relative(home,os.homedir())!=='')
    throw fail('GUI_INCIDENT_OWNER_HOME_MISMATCH');
  const base=process.platform==='win32'
    ?path.join(home,'AppData','Local')
    :path.join(home,'.local','state');
  const selected=process.platform==='win32'
    ?process.env.LOCALAPPDATA:process.env.XDG_STATE_HOME;
  if(selected!==undefined&&(typeof selected!=='string'
    ||!path.isAbsolute(selected)||path.relative(base,selected)!==''))
    throw fail('GUI_INCIDENT_OWNER_STATE_MISMATCH');
  return path.join(base,'chatgpt-remote-commander','gui-pending-native-input-v1.json');
}
export function createGuiInputIncidentStore({file,now=()=>new Date().toISOString(),id=()=>randomUUID()}={}){
  if(file===undefined){
    try{file=nativeGuiIncidentFile();}
    catch(error){
      if(!String(error?.guiCode??'').startsWith('GUI_INCIDENT_OWNER_'))throw error;
      // Reuse the controller's existing incidentStore.pending() fail-closed
      // branch: deny all native GUI input, but do not prevent Core startup.
      const unavailable=async()=>{throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');};
      return Object.freeze({pending:unavailable,begin:unavailable,resolve:unavailable});
    }
  }
  if(typeof file!=='string'||!path.isAbsolute(file))throw fail('GUI_INCIDENT_PATH_INVALID');
  const folder=path.dirname(file);
  const writerFence=file+'.writer-guard';
  async function pendingUnfenced(){
    let fd,record;
    const flags=constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0);
    const regular=st=>st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n
      &&st.size>=1n&&st.size<=2048n;
    const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size
      &&a.mode===b.mode&&a.nlink===b.nlink&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
    try{
      // Open first and validate the descriptor against the literal path.
      // Absence is allowed only before admission, never after an open succeeds.
      try{fd=await fs.open(file,flags);}
      catch(e){
        if(e.code==='ENOENT'){
          try{await fs.lstat(file);}
          catch(probe){if(probe.code==='ENOENT')return null;}
        }
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      }
      const opened=await fd.stat({bigint:true}),before=await fs.lstat(file,{bigint:true});
      if(!regular(opened)||!regular(before)||!same(opened,before))
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      const bytes=Buffer.alloc(Number(opened.size));
      let count=0;
      while(count<bytes.length){
        const {bytesRead}=await fd.read(bytes,count,bytes.length-count,count);
        if(bytesRead<=0)throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
        count+=bytesRead;
      }
      const after=await fd.stat({bigint:true}),current=await fs.lstat(file,{bigint:true});
      if(!regular(after)||!regular(current)||!same(opened,after)||!same(after,current))
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      record=JSON.parse(bytes.toString('utf8'));
    }catch{throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');}
    finally{if(fd)await fd.close();}
    if(record?.schema!==SCHEMA||record.status!=='PENDING_NATIVE_EFFECT'||
      !INPUT_TOOLS.has(record.tool)||typeof record.id!=='string'||
      !/^[a-zA-Z0-9-]{8,128}$/.test(record.id)||
      typeof record.startedUtc!=='string'||record.startedUtc.length>48)
      throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
    return {id:record.id,tool:record.tool,startedUtc:record.startedUtc};
  }
  // Only one process may transition the incident generation at a time.
  // Nonrecursive mkdir is an atomic cross-process claim; if one store is
  // resolving A, another resolve/begin must FAIL CLOSED, not delete B
  // after validating A under a stale read.
  //
  // A crash may leave this guard present. Never auto-expire or steal it:
  // native input stays blocked until separately authorized owner recovery.
  async function withWriterFence(work){
    let acquired=false;
    try{
      await fs.mkdir(folder,{recursive:true,mode:0o700});
      const dir=await fs.lstat(folder);
      if(!dir.isDirectory()||dir.isSymbolicLink())
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      await fs.mkdir(writerFence,{mode:0o700});
      acquired=true;
      const lock=await fs.lstat(writerFence);
      if(!lock.isDirectory()||lock.isSymbolicLink())
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      return await work();
    }catch(error){
      if(error?.guiCode)throw error;
      throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
    }finally{
      if(acquired){
        // Only a process that successfully created this guard removes it.
        // Another legitimate store never takes ownership of an existing
        // guard. A cleanup failure is an input-denying error.
        try{await fs.rmdir(writerFence);}
        catch{throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');}
      }
    }
  }
  async function pending(){
    // Read the incident under the same cross-process generation fence as
    // begin/resolve. A separate fence check leaves a TOCTOU gap.
    return withWriterFence(pendingUnfenced);
  }
  async function begin(tool){
    if(!INPUT_TOOLS.has(tool))throw fail('GUI_INCIDENT_TOOL_INVALID');
    return withWriterFence(async()=>{
      const prior=await pendingUnfenced();
      if(prior)throw fail('GUI_INCIDENT_UNRESOLVED');
      const record={schema:SCHEMA,status:'PENDING_NATIVE_EFFECT',tool,id:id(),startedUtc:now()};
      let fd;
      try{
        fd=await fs.open(file,'wx',0o600);
        await fd.writeFile(JSON.stringify(record)+'\n','utf8');
        await fd.sync();
      }catch(error){
        if(error?.guiCode)throw error;
        throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');
      }finally{
        if(fd)await fd.close();
      }
      return {id:record.id,tool:record.tool};
    });
  }
  async function resolve(handle){
    if(!handle||typeof handle.id!=='string')throw fail('GUI_INCIDENT_HANDLE_INVALID');
    return withWriterFence(async()=>{
      const prior=await pendingUnfenced();
      if(!prior||prior.id!==handle.id||prior.tool!==handle.tool)
        throw fail('GUI_INCIDENT_RESOLUTION_MISMATCH');
      try{await fs.unlink(file);}
      catch{throw fail('GUI_INCIDENT_STORAGE_UNAVAILABLE');}
    });
  }
  return {pending,begin,resolve};
}
