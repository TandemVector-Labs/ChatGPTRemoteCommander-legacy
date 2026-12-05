// Native v0.12 per-owner Tunnel liveness supervisor.
// No privileged MCP grants. Each unit owns only its own child and credentials.
import { readPinnedFileSync } from './pinned-file-read-sync.mjs';
import { nativeTunnelChildEnvironment } from './tunnel-child-environment.mjs';
export { nativeTunnelChildEnvironment } from './tunnel-child-environment.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {spawn,execFile} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const base='/usr/lib/chatgpt-remote-commander';
const MAX_BODY=16384;
const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_AGE=86400000;
// Six failed 30-second Polls are sufficient after a verified HTTPS WAN route.
// Shared/isolated staged progression, per-profile 15-minute restart cooldown
// and current-Tunnel successful-peer proof remain unchanged.
const STALE=180000;
const FRESH=120000;
const COOLDOWN=900000;
const STAGE=120000;

export function parseNativeHealthPort(text){
  const match=String(text).match(/^[ \t]*listen_addr:[ \t]*['"]?127\.0\.0\.1:(\d{4,5})(?:['"]|[ \t\r\n]|$)/m);
  const port=Number(match?.[1]);
  return Number.isInteger(port)&&port>=1024&&port<=65535?port:null;
}

export function parseNativeLastPoll(payload){
  if(payload?.component!=='control-plane')return null;
  const stamp=payload?.details?.last_success;
  if(typeof stamp!=='string'||!(/^\d{4}-\d\d-\d\dT/.test(stamp)))return null;
  const ms=Date.parse(stamp);
  return Number.isSafeInteger(ms)&&ms>0?ms:null;
}

// A never-connected child needs positive evidence of failed polls, not merely
// absent metrics, a local ready response, or a startup timestamp.
export function parseNativePollObservation(payload,now=Date.now()){
  const last=parseNativeLastPoll(payload);
  if(last!==null)return {last,never:false};
  const d=payload?.details;
  const stamp=d?.last_success;
  if(payload?.component!=='control-plane'||payload?.status!=='degraded'
    ||!d||!(stamp===undefined||stamp===null||stamp===''||stamp==='0001-01-01T00:00:00Z')
    ||!Number.isSafeInteger(d.consecutive_failures)||d.consecutive_failures<2
    ||typeof d.last_attempt!=='string'||!Number.isSafeInteger(now))return null;
  const attempt=Date.parse(d.last_attempt);
  if(!Number.isSafeInteger(attempt)||attempt<=0||attempt>now||now-attempt>FRESH)return null;
  return {last:null,never:true};
}

export function chooseNativeRecovery({now,startedAt,ownLast,ownNever=false,profile,peers,marker,previous}){
  if(!Number.isSafeInteger(now)||!Number.isSafeInteger(startedAt)
    ||now-startedAt<STALE)return false;
  const cold=ownNever===true&&ownLast===null;
  if(!cold&&(!Number.isSafeInteger(ownLast)||now-ownLast<STALE
    ||now-ownLast>MAX_AGE||ownLast>now))return false;
  // A real successful Poll after the previous same-owner recovery proves a
  // separate incident. Keep the failed-recovery cooldown otherwise.
  const sameOwnerNewIncident=PROFILE.test(profile??'')&&marker?.profile===profile
    &&Number.isSafeInteger(previous)&&previous===marker.at
    &&Number.isSafeInteger(ownLast)&&ownLast>previous;
  if(Number.isSafeInteger(previous)&&(previous>now
    ||(now-previous<COOLDOWN&&!sameOwnerNewIncident)))return false;
  if(!Array.isArray(peers)||peers.length>20)return false;
  const profiles=new Set();
  let fresh=0,stale=0,freshPeer=null;
  for(const p of peers){
    if(!PROFILE.test(p?.profile??'')||profiles.has(p.profile)
      ||(profile!==undefined&&p.profile===profile))return false;
    profiles.add(p.profile);
    if(p.never===true&&p.last===null){stale++;continue;}
    if(!Number.isSafeInteger(p.last)||p.last>now)return false;
    const age=now-p.last;
    if(age>=0&&age<=FRESH){fresh++;freshPeer=p;}
    else if(age>=STALE&&age<=MAX_AGE)stale++;
    else return false;
  }
  const hasMarker=marker!==null&&marker!==undefined;
  if(hasMarker){
    if(!Number.isSafeInteger(marker.at)||marker.at>now
      ||typeof marker.profile!=='string'||!PROFILE.test(marker.profile)
      ||now-marker.at<STAGE)return false;
  }
  // Re-elect only the same owner after a new, independently proven outage;
  // peer observations, stage delay and verified WAN still apply.
  if(sameOwnerNewIncident)return true;
  // A failed first attempt may retry ONLY its own selected profile after
  // the existing cooldown, with complete peer observations and verified WAN.
  // Never rotate to another owner merely because the previous attempt failed.
  if(hasMarker&&PROFILE.test(profile??'')&&marker.profile===profile
    &&previous===marker.at&&now-marker.at>=COOLDOWN)return true;
  if(fresh===0&&stale===peers.length){
    // A failed recovery must never cascade into other owners.
    return !hasMarker||(now-marker.at>=COOLDOWN
      &&ownLast>marker.at&&peers.every(p=>p.last>marker.at));
  }
  if(fresh===1&&stale===peers.length-1){
    return hasMarker&&marker.profile===freshPeer.profile
      &&freshPeer.last>marker.at;
  }
  // Two independently successful peer polls justify isolated recovery.
  return fresh>=2&&fresh+stale===peers.length;
}

function trustedDir(dir){
  const st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==process.getuid()
    ||(st.mode&0o077)!==0)throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED');
}
function nativeStateDir(){
  // Validate existing ancestors before any mkdir. A symlinked HOME, .local or
  // state ancestor must not redirect owner watchdog files to another root.
  const home=os.homedir();
  if(!path.isAbsolute(home)||path.resolve(home)!==home)
    throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED');
  let cursor=path.parse(home).root;
  const components=home.slice(cursor.length).split(path.sep).filter(Boolean);
  for(const name of components){
    cursor=path.join(cursor,name);
    const st=fs.lstatSync(cursor);
    if(!st.isDirectory()||st.isSymbolicLink())
      throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED');
  }
  for(const name of ['.local','state','chatgpt-remote-commander','native-tunnel-watchdog']){
    cursor=path.join(cursor,name);
    try{fs.mkdirSync(cursor,{mode:0o700});}
    catch(e){if(e.code!=='EEXIST')throw e;}
    const st=fs.lstatSync(cursor);
    if(!st.isDirectory()||st.isSymbolicLink())
      throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED');
  }
  trustedDir(cursor);
  return cursor;
}
function readState(dir){
  try{
    const file=path.join(dir,'state.json'),st=fs.lstatSync(file,{bigint:true});
    if(!st.isFile()||st.isSymbolicLink()||st.uid!==BigInt(process.getuid())
      ||(st.mode&0o077n)!==0n)throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED');
    const data=JSON.parse(readPinnedFileSync(file,1024*1024,st,'NATIVE_TUNNEL_WATCHDOG_STATE_UNTRUSTED').toString('utf8'));
    if(data?.schema!==1||typeof data.restarts!=='object'
      ||Array.isArray(data.restarts))throw Error('NATIVE_TUNNEL_WATCHDOG_STATE_CORRUPT');
    return data;
  }catch(e){
    if(e.code==='ENOENT')return {schema:1,marker:null,restarts:{}};
    throw e;
  }
}
function writeState(dir,value){
  const temp=path.join(dir,'state-'+process.pid+'.new');
  const fd=fs.openSync(temp,'wx',0o600);
  try{fs.writeFileSync(fd,JSON.stringify(value)+'\n');fs.fsyncSync(fd);}
  finally{fs.closeSync(fd);}
  fs.renameSync(temp,path.join(dir,'state.json'));
}
async function boundedJson(url){
  const response=await fetch(url,{signal:AbortSignal.timeout(2500),redirect:'error'});
  // A degraded local health endpoint can return 503 with diagnostic JSON.
  if(![200,503].includes(response.status)||!response.body)return null;
  const reader=response.body.getReader();
  const chunks=[];let bytes=0;
  try{
    while(true){
      const {value,done}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>MAX_BODY){await reader.cancel();return null;}
      chunks.push(value);
    }
  }finally{reader.releaseLock();}
  try{return JSON.parse(Buffer.concat(chunks,bytes).toString('utf8'));}
  catch{return null;}
}
export async function nativePollObservation(port){
  if(!Number.isInteger(port)||port<1024||port>65535)return null;
  try{return parseNativePollObservation(await boundedJson(
    'http://127.0.0.1:'+port+'/health/control-plane'));}
  catch{return null;}
}
export function parseNativeControlPlaneOrigin(text){
  const match=String(text).match(/^\s*control_plane:\s*\n\s*base_url:\s*['\"]?([^\s'\"]+)/m);
  if(!match)return null;
  try{
    const url=new URL(match[1]);
    if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash
      ||!url.hostname||url.hostname==='localhost'||url.hostname.endsWith('.local')
      ||url.hostname.startsWith('127.')||url.hostname==='::1')return null;
    return url.origin;
  }catch{return null;}
}
function verifiedNetwork(origin,profileText=''){
  if(typeof origin!=='string')return Promise.resolve(false);
  const env=nativeTunnelChildEnvironment(null,process.env,profileText);
  return new Promise(resolve=>{
    // curl receives the same minimal environment boundary as Tunnel. Proxy
    // values survive only when the pinned owner profile explicitly uses env:NAME.
    // The verified control-plane credential is never passed to this probe.
    execFile('/usr/bin/curl',[
      '--silent','--show-error','--proto','=https','--tlsv1.2',
      '--connect-timeout','3','--max-time','8','--max-redirs','0',
      '--output','/dev/null','--write-out','%{http_code} %{ssl_verify_result}',
      origin+'/v1/models'
    ],{encoding:'utf8',timeout:9500,maxBuffer:128,env},
    (error,stdout)=>resolve(!error&&stdout.trim()==='401 0'));
  });
}
function profileTextFromFile(file){
  const st=fs.lstatSync(file,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink()||st.uid!==BigInt(process.getuid()))return null;
  return readPinnedFileSync(file,1024*1024,st,'NATIVE_TUNNEL_CONFIG_CHANGED').toString('utf8');
}
function portFromFile(file){
  const text=profileTextFromFile(file);
  return text===null?null:parseNativeHealthPort(text);
}
function acquireLock(dir){
  const lock=path.join(dir,'guard.lock');
  try{fs.mkdirSync(lock,{mode:0o700});}
  catch(e){
    if(e.code!=='EEXIST')throw e;
    // Stale guard from an interrupted process is recovered only after
    // its owner PID no longer exists and a conservative five-minute grace.
    try{
      const info=JSON.parse(fs.readFileSync(path.join(lock,'owner.json'),'utf8'));
      const age=Date.now()-info.at;
      if(!Number.isSafeInteger(info.pid)||info.pid<2||age<300000)return null;
      try{process.kill(info.pid,0);return null;}
      catch(err){if(err.code!=='ESRCH')return null;}
      fs.unlinkSync(path.join(lock,'owner.json'));
      fs.rmdirSync(lock);
      fs.mkdirSync(lock,{mode:0o700});
    }catch{return null;}
  }
  fs.writeFileSync(path.join(lock,'owner.json'),JSON.stringify({
    pid:process.pid,at:Date.now()
  }),{mode:0o600,flag:'wx'});
  return ()=>{
    fs.unlinkSync(path.join(lock,'owner.json'));
    fs.rmdirSync(lock);
  };
}

function ownerTunnelConfigDirectory(home=os.homedir()){
  const ownerHome=path.resolve(home);
  const root=path.resolve(ownerHome,'.config','tunnel-client');
  if(!root.startsWith(ownerHome+path.sep))
    throw Error('NATIVE_TUNNEL_CONFIG_DIRECTORY_UNTRUSTED');
  return root;
}

export async function nativeRecoveryCheck({
  profile,ownPort,startedAt,now=Date.now()
}){
  if(!PROFILE.test(profile??''))return false;
  const configDir=ownerTunnelConfigDirectory();
  const dir=nativeStateDir();
  const unlock=acquireLock(dir);
  if(!unlock)return false;
  try{
    const own=await nativePollObservation(ownPort);
    if(!own||now-startedAt<STALE||(!own.never&&now-own.last<STALE))return false;
    const peers=[];
    for(const name of fs.readdirSync(configDir).sort()){
      if(!name.endsWith('.yaml'))continue;
      const id=name.slice(0,-5);
      if(!PROFILE.test(id)||id===profile)continue;
      const candidate=path.resolve(configDir,id+'.yaml');
      if(!candidate.startsWith(configDir+path.sep))return false;
      const port=portFromFile(candidate);
      if(!port||port===ownPort)return false;
      const observation=await nativePollObservation(port);
      if(!observation)return false; // incomplete evidence cannot kill a live child
      peers.push({profile:id,...observation});
    }
    const state=readState(dir);
    // Peer polls can complete while the bounded health reads are in flight.
    // Evaluate freshness against the actual observation completion time,
    // not the earlier check-entry timestamp.
    const observedAt=Date.now();
    if(!chooseNativeRecovery({now:observedAt,startedAt,ownLast:own.last,ownNever:own.never,profile,peers,
      marker:state.marker,previous:state.restarts[profile]}))return false;
    const configFile=path.resolve(configDir,profile+'.yaml');
    if(!configFile.startsWith(configDir+path.sep))return false;
    const config=profileTextFromFile(configFile);
    if(config===null||!(await verifiedNetwork(parseNativeControlPlaneOrigin(config),config)))return false;
    // Do not recycle a child that recovered while checking the WAN.
    const recheck=await nativePollObservation(ownPort);
    if(!recheck||recheck.last!==own.last||recheck.never!==own.never)return false;
    const at=Date.now();
    state.marker={profile,at};
    state.restarts[profile]=at;
    writeState(dir,state);
    return true;
  }finally{unlock();}
}

export async function runNativeSupervisor(profile,credentialDirectory){
  if(!PROFILE.test(profile)||typeof credentialDirectory!=='string')
    throw Error('NATIVE_TUNNEL_PROFILE_INVALID');
  const configDir=ownerTunnelConfigDirectory();
  const file=path.resolve(configDir,profile+'.yaml');
  if(!file.startsWith(configDir+path.sep))
    throw Error('NATIVE_TUNNEL_PROFILE_INVALID');
  const profileText=profileTextFromFile(file);
  const port=profileText===null?null:parseNativeHealthPort(profileText);
  if(!port)throw Error('NATIVE_TUNNEL_HEALTH_PORT_MISSING');
  const uid=process.getuid?.();
  if(!Number.isSafeInteger(uid)||uid<1)throw Error('NATIVE_TUNNEL_CREDENTIAL_INVALID');
  const credentialDir=path.resolve(credentialDirectory);
  const userCredentialRoot=path.resolve('/run/user',String(uid),'systemd','units');
  const systemCredentialRoot=path.resolve('/run/credentials');
  if(!credentialDir.startsWith(userCredentialRoot+path.sep)
    &&!credentialDir.startsWith(systemCredentialRoot+path.sep))
    throw Error('NATIVE_TUNNEL_CREDENTIAL_INVALID');
  const secret=path.resolve(credentialDir,'api-key');
  if(!secret.startsWith(credentialDir+path.sep))
    throw Error('NATIVE_TUNNEL_CREDENTIAL_INVALID');
  const st=fs.lstatSync(secret,{bigint:true});
  if(!st.isFile()||st.isSymbolicLink())throw Error('NATIVE_TUNNEL_CREDENTIAL_INVALID');
  const apiKey=readPinnedFileSync(secret,65536,st,'NATIVE_TUNNEL_CREDENTIAL_INVALID').toString('utf8').trim();
  if(!apiKey)throw Error('NATIVE_TUNNEL_CREDENTIAL_EMPTY');
  const env=nativeTunnelChildEnvironment(apiKey,process.env,profileText);
  const child=spawn(path.join(base,'tunnel','tunnel-client'),[
    'run','--profile',profile,'--profile-dir',configDir,'--log.file','stdout'
  ],{env,stdio:'inherit'});
  // Do not retain the credential value in the environment of the supervisor.
  let stopping=false,checking=false;
  const stop=()=>{stopping=true;child.kill('SIGTERM');};
  process.on('SIGTERM',stop);
  process.on('SIGINT',stop);
  const startedAt=Date.now();
  const timer=setInterval(async()=>{
    if(checking||stopping||child.exitCode!==null||child.killed)return;
    checking=true;
    try{
      if(await nativeRecoveryCheck({profile,ownPort:port,startedAt})){
        process.stderr.write('NATIVE_TUNNEL_STALE_STAGED_RESTART profile='+profile+'\n');
        child.kill('SIGTERM');
        setTimeout(()=>child.kill('SIGKILL'),4000).unref();
      }
    }catch(e){
      process.stderr.write('NATIVE_TUNNEL_WATCHDOG_DEFERRED '+String(e.code||e.message).slice(0,100)+'\n');
    }finally{checking=false;}
  },30000);
  await new Promise(resolve=>{
    child.once('error',()=>resolve());
    child.once('exit',()=>resolve());
  });
  clearInterval(timer);
  return stopping?0:75; // systemd Restart=on-failure preserves per-owner unit only
}

if(process.argv[1]===fileURLToPath(import.meta.url)){
  runNativeSupervisor(process.argv[2],process.env.CREDENTIALS_DIRECTORY)
    .then(code=>{process.exitCode=code;})
    .catch(e=>{
      process.stderr.write('NATIVE_TUNNEL_SUPERVISOR_ERROR '+String(e.code||e.message).slice(0,100)+'\n');
      process.exitCode=78;
    });
}
