// V1-09: read-only Linux procfs owner attestation for a literal IPv4-loopback Ollama listener.
// A PID/UID/socket proof does not attest executable provenance or protect against same-user compromise.
import fs from 'node:fs';
import path from 'node:path';
import { normalizeOllamaEndpoint } from './local-ai-provider.mjs';

const LISTEN='0A';
const LOCAL='0100007F';
const MAX_PROC_BYTES=256*1024;
const MAX_PROCESSES=20000;
const PID_RE=/^[1-9][0-9]{0,8}$/;

function parseSocketRows(text, portHex) {
  if(typeof text!=='string'||Buffer.byteLength(text)>MAX_PROC_BYTES) return [];
  const matches=[];
  for(const line of text.split(/\r?\n/).slice(1)) {
    const c=line.trim().split(/\s+/);
    if(c.length<12 || c[1].toUpperCase()!==LOCAL+':'+portHex || c[3].toUpperCase()!==LISTEN) continue;
    // Index 7 is uid because tx_queue:rx_queue and tr:tm->when each use one token.
    const actualUid=Number(c[7]);
    const inode=c[9];
    if(!Number.isSafeInteger(actualUid) || actualUid<0 || !/^\d+$/.test(inode)) return [];
    matches.push({uid:actualUid,inode});
  }
  return matches;
}
function ownerUid(status) {
  if(typeof status!=='string'||status.length>65536) return null;
  const match=status.match(/^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$/m);
  if(!match) return null;
  const uids=match.slice(1).map(Number);
  return uids.every(x=>Number.isSafeInteger(x)&&x===uids[0])?uids[0]:null;
}
export function createLinuxOllamaOwnerAttestor({
  filesystem=fs,platform=process.platform,currentUid=()=>process.getuid?.(),
  procRoot='/proc',clock=Date.now
}={}) {
  return async function attestProvider({endpoint,authorization}={}) {
    const denied={verified:false,reason:'OWNER_PROCESS_NOT_ATTESTED'};
    if(platform!=='linux' || procRoot!=='/proc' && !path.posix.isAbsolute(procRoot)) return denied;
    let base;
    try { base=normalizeOllamaEndpoint(endpoint); } catch { return denied; }
    const url=new URL(base);
    if(url.hostname!=='127.0.0.1' || !url.port) return denied;
    const uid=Number(String(authorization?.ownerOsPrincipalId??'').match(/^uid:(\d+)$/)?.[1]);
    if(!Number.isSafeInteger(uid)||uid<0||uid!==currentUid()
      || typeof authorization?.hostId!=='string'||!authorization.hostId) return denied;
    try {
      const portHex=Number(url.port).toString(16).padStart(4,'0').toUpperCase();
      const sockets=parseSocketRows(filesystem.readFileSync(path.posix.join(procRoot,'net/tcp'),'utf8'),portHex);
      if(sockets.length!==1 || sockets[0].uid!==uid) return denied;
      const inode=sockets[0].inode;
      const procDirs=filesystem.readdirSync(procRoot).filter(x=>PID_RE.test(x));
      if(procDirs.length>MAX_PROCESSES) return denied;
      const owners=[];
      for(const pidStr of procDirs) {
        const baseDir=path.posix.join(procRoot,pidStr);
        try {
          const stat=filesystem.statSync(baseDir);
          if(stat.uid!==uid) continue;
          const executable=filesystem.readlinkSync(path.posix.join(baseDir,'exe'));
          if(path.posix.basename(executable)!=='ollama' || executable.includes(' (deleted)')) continue;
          if(ownerUid(filesystem.readFileSync(path.posix.join(baseDir,'status'),'utf8'))!==uid) continue;
          const fds=filesystem.readdirSync(path.posix.join(baseDir,'fd'));
          if(fds.length>4096) continue;
          const match=fds.some(fd=>{
            if(!/^\d+$/.test(fd)) return false;
            try { return filesystem.readlinkSync(path.posix.join(baseDir,'fd',fd))==='socket:['+inode+']'; }
            catch { return false; }
          });
          if(match) owners.push(Number(pidStr));
        } catch { /* Some processes are concurrently exiting or inaccessible. Fail closed. */ }
      }
      if(owners.length!==1) return denied;
      // Revalidate socket after resolving the candidate (one-way PID/socket evidence).
      const current=parseSocketRows(filesystem.readFileSync(path.posix.join(procRoot,'net/tcp'),'utf8'),portHex);
      if(current.length!==1||current[0].uid!==uid||current[0].inode!==inode) return denied;
      return {verified:true,scope:'OWNER_PROVIDER',endpoint:base,hostId:authorization.hostId,
        osPrincipalId:authorization.ownerOsPrincipalId,pid:owners[0],observedAtMs:clock()};
    } catch { return denied; }
  };
}
