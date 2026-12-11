import { WINDOWS_SYSTEM_ROOT } from './platform.mjs';

// Minimal environment boundary for the networked Tunnel child.
// Ambient process credentials are never forwarded unless the pinned owner
// profile explicitly names them as env:NAME values.
const POSIX_RUNTIME_KEYS=Object.freeze([
  'HOME','USER','LOGNAME','LANG','LC_ALL','XDG_RUNTIME_DIR'
]);
const WINDOWS_RUNTIME_KEYS=Object.freeze([
  'TEMP','TMP','USERPROFILE',
  'APPDATA','LOCALAPPDATA','HOMEDRIVE','HOMEPATH','USERNAME','USERDOMAIN',
  'LOGONSERVER','PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS'
]);
const IMMUTABLE_RUNTIME_KEYS=new Set([...POSIX_RUNTIME_KEYS,...WINDOWS_RUNTIME_KEYS,'SYSTEMROOT','WINDIR']);
// The pinned Tunnel child is spawned shell:false. Never inherit a caller's
// command interpreter or executable-extension search policy, including from
// explicit case-variant env:NAME profile references.
const FORBIDDEN_KEYS=new Set([
  'PATH','COMSPEC','PATHEXT','OPENAI_API_KEY','CONTROL_PLANE_API_KEY',
  'NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_V8_COVERAGE',
  'LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT','LD_DEBUG',
  'DYLD_INSERT_LIBRARIES','DYLD_LIBRARY_PATH','DYLD_FRAMEWORK_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH','BASH_ENV','ENV','PYTHONPATH','PYTHONHOME',
  'PERL5OPT','RUBYOPT'
]);
const validValue=value=>typeof value==='string'&&value.length<=4096&&!value.includes('\0');

function readSourceValue(source,name,caseInsensitive){
  if(!source||typeof source!=='object')return undefined;
  if(Object.hasOwn(source,name))return source[name];
  if(!caseInsensitive)return undefined;
  const key=Object.keys(source).find(candidate=>candidate.toUpperCase()===name.toUpperCase());
  return key===undefined?undefined:source[key];
}

function stripYamlComment(line){
  let quote=null,escaped=false;
  for(let i=0;i<line.length;i++){
    const c=line[i];
    if(quote==='"'){
      if(escaped){escaped=false;continue;}
      if(c==='\\'){escaped=true;continue;}
      if(c==='"')quote=null;
    }else if(quote==="'"){
      if(c==="'"){
        if(line[i+1]==="'"){i++;continue;}
        quote=null;
      }
    }else{
      if(c==='"'||c==="'"){quote=c;continue;}
      if(c==='#'&&(i===0||/\s/.test(line[i-1])))return line.slice(0,i);
    }
  }
  return line;
}

export function profileEnvironmentReferences(profileText){
  const names=new Set();
  for(const raw of String(profileText??'').split(/\r?\n/)){
    const line=stripYamlComment(raw);
    for(const match of line.matchAll(/:\s*['"]?env:([A-Za-z_][A-Za-z0-9_]*)['"]?(?=\s*(?:[,}]|$))/g))
      names.add(match[1]);
  }
  return names;
}

export function nativeTunnelChildEnvironment(apiKey,source=process.env,profileText='',platform=process.platform){
  if(apiKey!==null&&apiKey!==undefined&&(typeof apiKey!=='string'||!apiKey.trim()))
    throw Error('NATIVE_TUNNEL_CREDENTIAL_EMPTY');
  const windows=platform==='win32';
  const env={};
  const keys=windows?WINDOWS_RUNTIME_KEYS:POSIX_RUNTIME_KEYS;
  for(const name of keys){
    const value=readSourceValue(source,name,windows);
    if(validValue(value))env[name]=value;
  }
  if(windows){
    // Never derive executable search roots from the ambient SystemRoot/WINDIR
    // values. Match the repository-wide pinned Windows system root policy.
    const root=WINDOWS_SYSTEM_ROOT;
    env.SYSTEMROOT=root;
    env.WINDIR=root;
    env.PATH=`${root}\\System32;${root};${root}\\System32\\Wbem`;
  }else{
    env.PATH='/usr/bin:/bin:/usr/sbin:/sbin';
  }
  for(const name of profileEnvironmentReferences(profileText)){
    const normalized=name.toUpperCase();
    if(FORBIDDEN_KEYS.has(normalized)||IMMUTABLE_RUNTIME_KEYS.has(normalized))continue;
    const value=readSourceValue(source,name,windows);
    if(validValue(value))env[windows?normalized:name]=value;
  }
  if(typeof apiKey==='string')env.CONTROL_PLANE_API_KEY=apiKey;
  return env;
}
