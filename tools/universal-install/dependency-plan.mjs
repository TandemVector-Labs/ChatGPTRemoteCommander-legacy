// Read-only preflight for the single native installer. Never installs packages.
import fs from 'node:fs';
import os from 'node:os';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {windowsNativePowerShell} from './signed-native-provenance.mjs';
import {readPinnedFileSync} from '../../src/pinned-file-read-sync.mjs';
import {githubApiRateLimitMs} from './managed-updates.mjs';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const schema='rc-native-dependency-plan-v1';
const check=(v,code)=>{if(!v)throw Object.assign(Error(code),{code});};
const json=(base,rel)=>JSON.parse(fs.readFileSync(path.join(base,rel),'utf8'));
const idPattern=/^[a-z][a-z0-9-]{1,63}$/;
const versionPattern=/^[0-9]+\.[0-9]+\.[0-9]+(?:-dev\.[0-9]+)?$/;
const hashPattern=/^[0-9a-f]{64}$/;
export function orderDependencies(nodes){
 check(Array.isArray(nodes)&&nodes.length>0&&nodes.length<=100,'DEPENDENCY_GRAPH_INVALID');
 const byId=new Map();
 for(const n of nodes){
  check(n&&idPattern.test(n.id)&&!byId.has(n.id)&&Array.isArray(n.requires)
   &&new Set(n.requires).size===n.requires.length,'DEPENDENCY_NODE_INVALID');
  byId.set(n.id,n);
 }
 const ordered=[],seen=new Set(),visiting=new Set();
 function visit(id){
  check(byId.has(id),'DEPENDENCY_UNKNOWN');
  check(!visiting.has(id),'DEPENDENCY_CYCLE');
  if(seen.has(id))return;
  visiting.add(id);
  for(const dep of byId.get(id).requires)visit(dep);
  visiting.delete(id);seen.add(id);ordered.push(byId.get(id));
 }
 for(const id of byId.keys())visit(id);
 return ordered;
}
export function dependencyGraph({base=root,platform,architecture='x64'}={}){
 check(['linux','windows'].includes(platform)&&['x64','arm64'].includes(architecture),'DEPENDENCY_PLATFORM_UNSUPPORTED');
 const c=json(base,'installer/universal-install-contract.json'),d=c.dependencyManagement;
 check(d?.schema===schema&&d.policy==='latest-compatible-qualified'
  &&d.effectsAuthority===c.nativeInstallAuthority
  &&d.automaticOsUpgrade===false&&d.liveEffectAccepted===false
  &&d.completeDependencyClosureAccepted===false
  &&d.sharedInfrastructurePolicy?.scope==='system-wide'
  &&d.sharedInfrastructurePolicy?.target==='latest-compatible-qualified'
  &&d.sharedInfrastructurePolicy?.actualEffectsAccepted===false
  &&d.sharedInfrastructurePolicy?.unrelatedOsUpgrade===false
  &&d.sharedInfrastructurePolicy?.requiresNativeConsent===true
  &&d.sharedInfrastructurePolicy?.allowDowngrade===false
  &&d.sharedInfrastructurePolicy?.refreshTrustedCatalogBeforeApply===true
  &&d.sharedInfrastructurePolicy?.verifyMachineScopeAfterApply===true
  &&Array.isArray(d.linuxPackages)&&Array.isArray(c.commonComponents)
  &&d.componentRequires&&Object.keys(d.componentRequires).sort().join()===c.commonComponents.slice().sort().join(),
 'DEPENDENCY_CONTRACT_INVALID');
 const pkg=json(base,'package.json'),gui=json(base,'packaging/unified/package.json');
 check(versionPattern.test(pkg.version)&&versionPattern.test(gui.devDependencies?.electron)
  &&versionPattern.test(d.linuxNodeVersion),'DEPENDENCY_VERSION_INVALID');
 const nodes=[];
 const add=(id,requires,mode,targetVersion,extra={})=>nodes.push({id,requires,mode,targetVersion,
  scope:mode==='os-package'||mode==='inbox-runtime'||mode==='machine-tool'?'system-wide':'package-private',...extra});
 const linux=platform==='linux';
 if(linux){
  for(const row of d.linuxPackages){
   check(/^[a-z0-9][a-z0-9+.-]{0,63}$/.test(row.package)&&typeof row.required==='boolean'
    &&(row.minimum===undefined||/^[0-9]+(?:\.[0-9]+){1,2}$/.test(row.minimum)),'DEPENDENCY_OS_PACKAGE_INVALID');
   add(row.id,row.requires,'os-package',null,{package:row.package,minimum:row.minimum??null,required:row.required});
  }
 }else{
  add('os-powershell',[],'inbox-runtime','5.1',{required:true});
  add('os-pwsh7',['os-powershell'],'machine-tool','7.6.6');
  add('os-git',['os-powershell'],'machine-tool',null);
  add('os-nodejs',['os-powershell'],'machine-tool',d.linuxNodeVersion);
 }
 // Node distributions can carry npm themselves. Do not prescribe a conflicting
 // distro npm package when a qualified machine Node provider includes npm.
 add('os-npm',['os-nodejs'],'machine-tool',null);
 const infrastructure=linux?d.linuxSystemInfrastructure:d.windowsSystemInfrastructure;
 check(Array.isArray(infrastructure)&&infrastructure.length>0,'DEPENDENCY_INFRASTRUCTURE_INVALID');
 const baseDeps=linux?d.linuxPackages.filter(x=>x.required).map(x=>x.id):['os-powershell'];
 const software=d.requiredSoftware,policy=d.requiredSoftwarePolicy;
 check(Array.isArray(software)&&software.length===27&&new Set(software.map(r=>r.id)).size===27
  &&new Set(software.map(r=>r.name)).size===27&&policy?.scope==='system-wide'
  &&policy.target==='latest-compatible-qualified'&&policy.deduplicateProviderEffects===true
  &&policy.allApplicableCapabilitiesRequired===true&&policy.activationSeparate===true
  &&policy.inventoryAndEffectsAccepted===false,'DEPENDENCY_REQUIRED_SOFTWARE_INVALID');
 for(const item of software){
  check(idPattern.test(item.id)&&idPattern.test(item.provider)
   &&typeof item.name==='string'&&item.name.length>0&&item.name.length<=80
   &&Array.isArray(item.requires)&&Array.isArray(item.platforms)&&item.platforms.length>0
   &&new Set(item.platforms).size===item.platforms.length&&item.platforms.every(p=>['linux','windows'].includes(p)),
   'DEPENDENCY_REQUIRED_SOFTWARE_ROW_INVALID');
  check(item.id==='os-dotnet-desktop'?item.platforms.join()==='windows'
   :item.platforms.slice().sort().join()==='linux,windows','DEPENDENCY_REQUIRED_SOFTWARE_PLATFORM_INVALID');
  if(!item.platforms.includes(platform))continue;
  const existing=nodes.find(n=>n.id===item.id);
  if(existing){
   check(existing.scope==='system-wide','DEPENDENCY_REQUIRED_SOFTWARE_SCOPE_INVALID');
   existing.requires=[...new Set([...existing.requires,...item.requires])];
   Object.assign(existing,{softwareName:item.name,provider:item.provider,requiredSoftware:true});
  }else{
   // No unsupported package-manager ID, executable or download is assumed.
   // Shared capability aliases retain a provider ID; resolution/effects remain unqualified.
   add(item.id,[...new Set([...baseDeps,...item.requires])],'unqualified-external',null,
    {scope:'system-wide',softwareName:item.name,provider:item.provider,requiredSoftware:true});
  }
 }
 const applicable=software.filter(r=>r.platforms.includes(platform)).map(r=>r.id);
 add('system-infrastructure',[...new Set([...infrastructure,...applicable])],'policy-group',null,{scope:'system-wide'});
 add('electron-runtime',baseDeps,'bundled',gui.devDependencies.electron);
 if(linux)add('node-runtime',baseDeps,'bundled',d.linuxNodeVersion);
 add('core-runtime',[linux?'node-runtime':'electron-runtime','system-infrastructure'],'component',pkg.version);
 const platformKey=platform+'-'+(architecture==='x64'?'amd64':architecture);
 for(const dep of ['tunnel-client','cua-driver']){
  const pin=json(base,'tools/'+dep+'-pin.json'),asset=pin.assets?.[platformKey];
  check(versionPattern.test(pin.version)&&asset&&hashPattern.test(asset.sha256)
   &&hashPattern.test(asset.binarySha256)
   &&(dep!=='tunnel-client'||hashPattern.test(asset.cloudflaredSha256)), 'DEPENDENCY_PIN_INVALID');
  const requires=['core-runtime'];
  if(dep==='cua-driver'&&linux)requires.push('os-libx11','os-libxi','os-libxkbcommon');
  add(dep,requires,'pinned-asset',pin.version,{asset:asset.file,sha256:asset.sha256,
   delivery:dep==='tunnel-client'&&linux&&architecture==='x64'?'native-deb-bundled':'native-delivery-not-yet-accepted'});
 }
 const browser=json(base,'installer/products.json').products.find(x=>x.id==='browser')?.platforms?.[platform];
 check(browser&&versionPattern.test(browser.version)&&hashPattern.test(browser.sha256),'DEPENDENCY_BROWSER_PIN_INVALID');
 add('browser-runtime',['core-runtime'],'conditional-artifact',browser.version,{sha256:browser.sha256});
 add('local-ai-runtime',['core-runtime','os-llama-server','os-llama-cli','os-ollama'],'unqualified-external',null);
 for(const id of c.commonComponents){
  const requires=[...d.componentRequires[id]];
  if(id==='gui-same-owner'&&linux)requires.push('os-python3-pil','os-python3-gi','os-gir-gdkpixbuf','os-xdotool','os-x11-utils');
  if(id==='core')requires.push('tunnel-client');
  add(id,requires,'component',pkg.version);
 }
 return orderDependencies(nodes);
}
function defaultRun(binary,args){
 const r=spawnSync(binary,args,{encoding:'utf8',timeout:5000,maxBuffer:128*1024,
  windowsHide:true,env:{...process.env,LC_ALL:'C',LANG:'C'}});
 return {code:r.status,stdout:r.stdout??'',stderr:r.stderr??'',unavailable:!!r.error||!!r.signal||r.status===null};
}
export function observeOsPackage(node,run=defaultRun,architecture=process.arch){
 const name=node.package;
 check(node.mode==='os-package'&&/^[a-z0-9][a-z0-9+.-]{0,63}$/.test(name),'DEPENDENCY_OS_PACKAGE_INVALID');
 const nativeArchitecture=architecture==='x64'?'amd64':architecture==='arm64'?'arm64':null;
 check(nativeArchitecture,'DEPENDENCY_PLATFORM_UNSUPPORTED');
 // Debian permits simultaneous native and foreign instances. Inspect every
 // exact package record, then consider only the requested architecture or
 // Architecture: all. A foreign installation cannot satisfy native readiness.
 const installed=run('/usr/bin/dpkg-query',['-W','-f=${Package}|${Architecture}|${Status}|${Version}\n',name]);
 const absent=/^(?:unknown|deinstall|purge) ok not-installed$/;
 if(installed.unavailable||![0,1].includes(installed.code)
  ||installed.code===1&&(!/no packages found matching/.test(installed.stderr??'')
   ||(installed.stdout??'').trim()))return {state:'INVENTORY_UNAVAILABLE'};
 let version=null;
 if(installed.code===0){
  const seen=new Set(),eligible=[];
  for(const row of (installed.stdout??'').trimEnd().split('\n')){
   const parts=row.split('|');
   if(parts.length!==4||parts[0]!==name
    ||(!/^[a-z0-9][a-z0-9-]{0,31}$/.test(parts[1])
      &&!(parts[1]===''&&absent.test(parts[2])&&!parts[3]))
    ||!parts[2]||seen.has(parts[1]))return {state:'INVENTORY_UNAVAILABLE'};
   seen.add(parts[1]);
   if(parts[1]===nativeArchitecture||parts[1]==='all')eligible.push(parts);
  }
  if(eligible.length>1)return {state:'INVENTORY_UNAVAILABLE'};
  if(eligible.length===1){
   const [,arch,status,v]=eligible[0];
   if(absent.test(status)&&!v)version=null;
   else if(status!=='install ok installed'||!v)return {state:'REPAIR_REQUIRED'};
   else version=v;
  }
 }
 const candidate=run('/usr/bin/apt-cache',['policy',name+':'+nativeArchitecture]);
 const matches=candidate.code===0&&!candidate.unavailable
  ?[...(candidate.stdout??'').matchAll(/^\s*Candidate:\s*(\S+)\s*$/gm)]:[];
 if(matches.length>1)return {state:'INVENTORY_UNAVAILABLE'};
 const match=matches[0];
 const target=match&&match[1]!=='(none)'?match[1]:null;
 const versionOk=v=>typeof v==='string'&&v.length<=128&&/^[A-Za-z0-9.+:~_-]+$/.test(v);
 if(version!==null&&!versionOk(version)||target!==null&&!versionOk(target))
  return {state:'INVENTORY_UNAVAILABLE'};
 const cmp=(a,op,b)=>{
  const x=run('/usr/bin/dpkg',['--compare-versions',a,op,b]);
  return !x.unavailable&&[0,1].includes(x.code)?x.code===0:null;
 };
 const minimum=node.minimum;
 if(minimum&&target){
  const ok=cmp(target,'ge',minimum);
  if(ok!==true)return {state:'QUALIFIED_TARGET_UNAVAILABLE',installedVersion:version,candidateVersion:target};
 }
 const qualified=version&&minimum?cmp(version,'ge',minimum):version!==null;
 if(qualified===null)return {state:'INVENTORY_UNAVAILABLE'};
 if(!version)return {state:target?'MISSING':'QUALIFIED_TARGET_UNAVAILABLE',installedVersion:null,candidateVersion:target};
 if(!target)return {state:qualified?'INSTALLED_TARGET_UNRESOLVED':'QUALIFIED_TARGET_UNAVAILABLE',installedVersion:version,candidateVersion:null};
 const upgrade=cmp(version,'lt',target);
 if(upgrade===null)return {state:'INVENTORY_UNAVAILABLE'};
 if(!qualified&&!upgrade)return {state:'QUALIFIED_TARGET_UNAVAILABLE',installedVersion:version,candidateVersion:target};
 return {state:upgrade?'UPDATE_AVAILABLE':'CURRENT_OR_NEWER',installedVersion:version,candidateVersion:target,
  candidateSource:'local-apt-cache-not-refreshed'};
}
// Fixed system paths only. Check both the directory containing the public
// executable and the resolved target. These are inventory hints, NOT an
// executable provenance check; never execute the discovered program.
const linuxLocations=Object.freeze({
 "os-nodejs": [
  "/usr/local/bin/node",
  "/usr/bin/node"
 ],
 "os-npm": [
  "/usr/local/bin/npm",
  "/usr/bin/npm"
 ],
 "os-npx": [
  "/usr/local/bin/npx",
  "/usr/bin/npx"
 ],
 "os-git": [
  "/usr/local/bin/git",
  "/usr/bin/git"
 ],
 "os-pwsh7": [
  "/usr/local/bin/pwsh",
  "/usr/bin/pwsh"
 ],
 "os-python3": [
  "/usr/local/bin/python3",
  "/usr/bin/python3"
 ],
 "os-gh": [
  "/usr/local/bin/gh",
  "/usr/bin/gh"
 ],
 "os-rg": [
  "/usr/local/bin/rg",
  "/usr/bin/rg"
 ],
 "os-uv": [
  "/usr/local/bin/uv",
  "/usr/bin/uv"
 ],
 "os-uvx": [
  "/usr/local/bin/uvx",
  "/usr/bin/uvx"
 ],
 "os-tunnel-client": [
  "/usr/local/bin/tunnel-client",
  "/usr/bin/tunnel-client"
 ],
 "os-cloudflared": [
  "/usr/local/bin/cloudflared",
  "/usr/bin/cloudflared"
 ],
 "syncthing": [
  "/usr/local/bin/syncthing",
  "/usr/bin/syncthing"
 ],
 "os-cua-driver": [
  "/usr/local/bin/cua-driver",
  "/usr/bin/cua-driver"
 ],
 "os-beszel": [
  "/usr/local/bin/beszel",
  "/usr/bin/beszel"
 ],
 "os-beszel-agent": [
  "/usr/local/bin/beszel-agent",
  "/usr/bin/beszel-agent"
 ],
 "os-llama-server": [
  "/usr/local/bin/llama-server",
  "/usr/bin/llama-server"
 ],
 "os-llama-cli": [
  "/usr/local/bin/llama-cli",
  "/usr/bin/llama-cli"
 ],
 "os-tailscale": [
  "/usr/local/bin/tailscale",
  "/usr/bin/tailscale"
 ],
 "os-ollama": [
  "/usr/local/bin/ollama",
  "/usr/bin/ollama"
 ],
 "os-codex": [
  "/usr/local/bin/codex",
  "/usr/bin/codex"
 ]
});
const systemDirectory=(p,io)=>{
 for(let cur=path.posix.dirname(p);;cur=path.posix.dirname(cur)){
  const st=io.lstatSync(cur);
  if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o022)!==0)return false;
  if(cur==='/')return true;
 }
};
export function probeLinuxMachinePath(p,io=fs){
 // This function is not a general filesystem reader.
 check(Object.values(linuxLocations).flat().includes(p),'DEPENDENCY_MACHINE_PATH_INVALID');
 try{
  const entry=io.lstatSync(p);
  if(entry.uid!==0||(!entry.isSymbolicLink()&&!entry.isFile())||!systemDirectory(p,io))
   return {state:'UNRESOLVED'};
  const resolved=io.realpathSync(p);
  if(!/^\/(?:usr|opt)\//.test(resolved)||!systemDirectory(resolved,io))
   return {state:'UNRESOLVED'};
  const st=io.lstatSync(resolved);
  if(!st.isFile()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o022)!==0||!(st.mode&0o111))
   return {state:'UNRESOLVED'};
  return {state:'OBSERVED',resolved};
 }catch(e){
  // ENOENT on the public entry means it was absent. A dangling link, missing
  // parent of a resolved target, or denied inspection is not absence.
  if(e?.code==='ENOENT'){
   try{io.lstatSync(p);}catch(inner){if(inner?.code==='ENOENT')return {state:'ABSENT'};}
  }
  return {state:'UNRESOLVED'};
 }
}
export function observeLinuxMachineTool(node,inspect=probeLinuxMachinePath){
 const locations=linuxLocations[node.id];
 check(Array.isArray(locations),'DEPENDENCY_MACHINE_TOOL_INVALID');
 const rows=locations.map(p=>inspect(p));
 if(rows.some(r=>!r||!['ABSENT','OBSERVED','UNRESOLVED'].includes(r.state)||r.state==='OBSERVED'&&typeof r.resolved!=='string'))
  return {state:'INVENTORY_UNAVAILABLE'};
 if(rows.some(r=>r.state==='UNRESOLVED'))return {state:'INVENTORY_REQUIRED',machineLocationObserved:false,machineInventoryConflict:true};
 const targets=[...new Set(rows.filter(r=>r.state==='OBSERVED').map(r=>r.resolved))];
 if(targets.length>1)return {state:'INVENTORY_REQUIRED',machineLocationObserved:true,machineInventoryConflict:true,providerCount:targets.length,provenanceVerified:false};
 if(targets.length===0)return {state:'INVENTORY_REQUIRED',machineLocationObserved:false};
 const p=targets[0];
 const patterns={
  'os-nodejs':/\/node-v(\d+\.\d+\.\d+)-linux-(?:x64|arm64)\/bin\/node$/,
  'os-npm':/\/npm-v(\d+\.\d+\.\d+)\/bin\/npm-cli\.js$/,
  'syncthing':/\/syncthing-linux-(?:amd64|arm64)-v(\d+\.\d+\.\d+)\/syncthing$/
 };
 const hint=patterns[node.id]?.exec(p)?.[1]??null;
 return {state:'INSTALLED_TARGET_UNRESOLVED',machineLocationObserved:true,providerCount:1,
  observedVersionHint:hint,versionHintSource:hint?'machine-path-label-unverified':null,
  provenanceVerified:false,candidateSource:'requires-fresh-qualified-provider'};
}
// Inspect only fixed machine-install locations. File metadata is inventory,
// not provenance or proof that the upstream target is current. No external
// binary or installer is executed and alternate locations remain unresolved.
export function observeWindowsMachineTool(node,run=defaultRun){
 const locations={
  'os-pwsh7':'PowerShell\\7\\pwsh.exe',
  'os-git':'Git\\cmd\\git.exe',
  'os-nodejs':'nodejs\\node.exe',
  'os-npm':'nodejs\\node_modules\\npm\\package.json'
 };
 check(Object.hasOwn(locations,node.id),'DEPENDENCY_MACHINE_TOOL_INVALID');
 const p=locations[node.id];
 const script=[
  "$ErrorActionPreference='Stop'",
  "$root=[Environment]::GetFolderPath('ProgramFiles')",
  "if(-not $root){throw 'PROGRAM_FILES_UNAVAILABLE'}",
  "$p=Join-Path $root '"+p+"'",
  "if(-not (Test-Path -LiteralPath $p -PathType Leaf)){[Console]::Write('UNRESOLVED');exit 0}",
  "$item=Get-Item -LiteralPath $p -ErrorAction Stop",
  "if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'MACHINE_TOOL_REPARSE_POINT'}",
  node.id==='os-npm'
   ? "if($item.Length -gt 262144){throw 'MACHINE_TOOL_METADATA_TOO_LARGE'}; $v=(Get-Content -LiteralPath $p -Raw | ConvertFrom-Json).version"
   : "$v=$item.VersionInfo.ProductVersion",
  "[Console]::Write([string]$v)"
 ].join(';');
 const r=run(windowsNativePowerShell(),['-NoLogo','-NoProfile','-NonInteractive','-Command',script]);
 if(r.unavailable||r.code!==0)return {state:'INVENTORY_UNAVAILABLE'};
 const v=r.stdout.trim();
 if(v==='UNRESOLVED')return {state:'INVENTORY_REQUIRED',machineLocationObserved:false};
 if(!/^\d+\.\d+\.\d+(?:[.\-+][A-Za-z0-9.\-+]+)?$/.test(v)||v.length>80)
  return {state:'INVENTORY_REQUIRED',machineLocationObserved:true};
 return {state:'INSTALLED_TARGET_UNRESOLVED',installedVersion:v,machineLocationObserved:true,
  provenanceVerified:false,candidateSource:'requires-fresh-qualified-provider'};
}
// Framework-specific marker inventory. Directory names are hints only.
const dotnetFrameworks=Object.freeze({
 'os-dotnet-sdk':{dir:'sdk',marker:'dotnet.dll'},
 'os-dotnet-runtime':{dir:'shared/Microsoft.NETCore.App',marker:'Microsoft.NETCore.App.deps.json'},
 'os-aspnet-runtime':{dir:'shared/Microsoft.AspNetCore.App',marker:'Microsoft.AspNetCore.App.deps.json'},
 'os-dotnet-desktop':{dir:'shared/Microsoft.WindowsDesktop.App',marker:'Microsoft.WindowsDesktop.App.deps.json'}
});
const stableVersion=/^\d+\.\d+\.\d+$/;
export function observeLinuxDotnet(node,io=fs){
 const spec=dotnetFrameworks[node.id];
 check(spec&&node.id!=='os-dotnet-desktop','DEPENDENCY_MACHINE_TOOL_INVALID');
 const found=new Set();let unresolved=false;
 for(const base of ['/usr/share/dotnet','/usr/lib/dotnet','/usr/local/share/dotnet','/opt/dotnet']){
  const dir=path.posix.join(base,spec.dir);
  try{
   const st=io.lstatSync(dir);
   if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o022)!==0||!systemDirectory(dir,io)){unresolved=true;continue;}
   const names=io.readdirSync(dir);
   if(names.length>128){unresolved=true;continue;}
   for(const v of names){
    if(!stableVersion.test(v)||v.length>32)continue;
    const marker=path.posix.join(dir,v,spec.marker);
    try{
     if(!systemDirectory(marker,io)){unresolved=true;continue;}
     const m=io.lstatSync(marker);
     if(m.isFile()&&!m.isSymbolicLink()&&m.uid===0&&(m.mode&0o022)===0&&m.size>0)found.add(v);
     else unresolved=true;
    }catch{unresolved=true;}
   }
  }catch(e){if(e?.code!=='ENOENT')unresolved=true;}
 }
 const versions=[...found].sort();
 return {state:unresolved?'INVENTORY_REQUIRED':versions.length?'INSTALLED_TARGET_UNRESOLVED':'INVENTORY_REQUIRED',
  observedVersionHints:versions,machineLocationObserved:versions.length>0,provenanceVerified:false,
  incompleteInventory:unresolved||versions.length===0};
}
// Fixed Program Files candidates: custom locations are still unresolved.
// Run one native metadata probe, never the tools being inventoried.
const windowsCandidates=Object.freeze({
 'os-npx':'nodejs/npx.cmd',
 'os-python3':'Python/python.exe',
 'os-python-venv':'Python/Lib/venv/__init__.py',
 'os-gh':'GitHub CLI/gh.exe',
 'os-rg':'ripgrep/rg.exe',
 'os-uv':'uv/uv.exe',
 'os-uvx':'uv/uvx.exe',
 'os-tunnel-client':'OpenAI/Tunnel Client/tunnel-client.exe',
 'os-cloudflared':'cloudflared/cloudflared.exe',
 'syncthing':'Syncthing/syncthing.exe',
 'os-cua-driver':'Cua Driver/cua-driver.exe',
 'os-beszel':'Beszel/beszel.exe',
 'os-beszel-agent':'Beszel Agent/beszel-agent.exe',
 'os-llama-server':'llama.cpp/llama-server.exe',
 'os-llama-cli':'llama.cpp/llama-cli.exe',
 'os-tailscale':'Tailscale/tailscale.exe',
 'os-ollama':'Ollama/ollama.exe',
 'os-codex':'nodejs/node_modules/@openai/codex/package.json'
});
// Recognize the existing machine-wide portable binary location. This is
// inventory only: neither the path nor the presence of a file grants trust.
const windowsPortableCandidates=Object.freeze({
 'os-gh':'RCGlobalTools/bin/gh.exe',
 'os-rg':'RCGlobalTools/bin/rg.exe',
 'os-uv':'RCGlobalTools/bin/uv.exe',
 'os-uvx':'RCGlobalTools/bin/uvx.exe'
});
export function observeWindowsAdditionalTools(run=defaultRun){
 const spec=JSON.stringify({files:Object.fromEntries(Object.entries(windowsCandidates).map(([id,primary])=>[id,[primary,...(windowsPortableCandidates[id]?[windowsPortableCandidates[id]]:[])]])),frameworks:dotnetFrameworks});
 const script=[
  "$ErrorActionPreference='Stop'",
  "$spec=ConvertFrom-Json '"+spec+"'",
  "$root=[Environment]::GetFolderPath('ProgramFiles')",
  "if(-not $root){throw 'PROGRAM_FILES_UNAVAILABLE'}",
  "function SafePath([string]$p){$cur=$p;while($cur){$i=Get-Item -LiteralPath $cur -ErrorAction Stop;if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){return $false};$parent=Split-Path -Parent $cur;if(-not $parent -or $parent -eq $cur){break};$cur=$parent};return $true}",
  "$out=@{}",
  "foreach($r in $spec.files.PSObject.Properties){$count=0;$bad=$false;foreach($relative in $r.Value){try{$p=Join-Path $root $relative;if(Test-Path -LiteralPath $p){$item=Get-Item -LiteralPath $p -ErrorAction Stop;if(-not $item.PSIsContainer -and (SafePath $p)){$count++}else{$bad=$true}}}catch{$bad=$true}};$out[$r.Name]=@{seen=($count -gt 0);unresolved=($bad -or $count -gt 1);versions=@();providerCount=$count}}",
  "foreach($r in $spec.frameworks.PSObject.Properties){$versions=@();$bad=$false;try{$dir=Join-Path (Join-Path $root 'dotnet') $r.Value.dir;if(Test-Path -LiteralPath $dir -PathType Container){if(-not (SafePath $dir)){$bad=$true}else{$entries=@(Get-ChildItem -LiteralPath $dir -Directory | Select-Object -First 129);if($entries.Count -gt 128){$bad=$true}else{foreach($e in $entries){if($e.Name -match '^\\d+\\.\\d+\\.\\d+$' -and $e.Name.Length -le 32){$p=Join-Path $e.FullName $r.Value.marker;if((Test-Path -LiteralPath $p -PathType Leaf) -and (SafePath $p)){$versions+= $e.Name}else{$bad=$true}}}}}}}catch{$bad=$true};$out[$r.Name]=@{seen=($versions.Count -gt 0);unresolved=$bad;versions=@($versions)}}",
  "[Console]::Write((ConvertTo-Json -InputObject $out -Depth 4 -Compress))"
 ].join(';');
 const r=run(windowsNativePowerShell(),['-NoLogo','-NoProfile','-NonInteractive','-Command',script]);
 let parsed;
 try{if(r.unavailable||r.code!==0||r.stdout.length>128*1024)throw Error();parsed=JSON.parse(r.stdout);}catch{return {};}
 const result={};
 for(const id of [...Object.keys(windowsCandidates),...Object.keys(dotnetFrameworks)]){
  const v=parsed?.[id];
  if(!v||typeof v.seen!=='boolean'||typeof v.unresolved!=='boolean'||!Array.isArray(v.versions)
    ||v.versions.length>128||v.versions.some(x=>typeof x!=='string'||x.length>32||!stableVersion.test(x)))continue;
  const isFile=Object.hasOwn(windowsCandidates,id);
  if(isFile&&(!Number.isInteger(v.providerCount)||v.providerCount<0||v.providerCount>(windowsPortableCandidates[id]?2:1)||v.seen!==(v.providerCount>0)||v.providerCount>1&&!v.unresolved))continue;
  result[id]={state:v.unresolved?'INVENTORY_REQUIRED':v.seen?'INSTALLED_TARGET_UNRESOLVED':'INVENTORY_REQUIRED',
   ...(isFile?{providerCount:v.providerCount,machineInventoryConflict:v.unresolved}:{}),
   machineLocationObserved:v.seen,observedVersionHints:[...new Set(v.versions)].sort(),
   incompleteInventory:true,provenanceVerified:false};
 }
 return result;
}
// One group per provider, while retaining individual capability checks.
// This is an effect-planning boundary: no URL, command, package name or
// authorization is inferred from observed PATH entries or version metadata.
export function groupRequiredProviders(ordered){
 check(Array.isArray(ordered)&&ordered.length>0&&ordered.length<=100,'DEPENDENCY_PROVIDER_GRAPH_INVALID');
 const nodes=new Map();
 for(const n of ordered){
  check(n&&idPattern.test(n.id)&&!nodes.has(n.id)&&Array.isArray(n.requires)
   &&typeof n.readyForNextStage==='boolean','DEPENDENCY_PROVIDER_NODE_INVALID');
  nodes.set(n.id,n);
 }
 const groups=new Map();
 for(const n of ordered.filter(n=>n.requiredSoftware)){
  check(idPattern.test(n.provider)&&n.scope==='system-wide','DEPENDENCY_PROVIDER_ID_INVALID');
  if(!groups.has(n.provider))groups.set(n.provider,{id:n.provider,requires:new Set(),externalPrerequisites:new Set(),capabilities:[]});
  const g=groups.get(n.provider);
  g.capabilities.push(n);
  for(const id of n.requires){
   const dep=nodes.get(id);
   check(dep,'DEPENDENCY_PROVIDER_UNKNOWN_PREREQUISITE');
   if(dep.requiredSoftware){
    if(dep.provider!==n.provider)g.requires.add(dep.provider);
   }else g.externalPrerequisites.add(id);
  }
 }
 check(groups.size>0,'DEPENDENCY_PROVIDER_GRAPH_INVALID');
 const providers=orderDependencies([...groups.values()].map(g=>({id:g.id,requires:[...g.requires]})));
 const plan=providers.map(g=>{
  const group=groups.get(g.id);
  const capabilities=group.capabilities.map(n=>({id:n.id,name:n.softwareName,state:n.state,
   ready:n.readyForNextStage,requires:[...n.requires]}));
  const externalPrerequisites=[...group.externalPrerequisites];
  return {provider:g.id,requiresProviders:g.requires,externalPrerequisites,
   blockedExternalPrerequisites:externalPrerequisites.filter(id=>!nodes.get(id).readyForNextStage),
   capabilityOrder:capabilities.map(n=>n.id),capabilities,
   allCapabilitiesReady:capabilities.every(n=>n.ready),
   // Even apparently current capabilities need a fresh catalog and exact
   // artifact qualification. One provider may legitimately require multiple
   // distinct artifacts (e.g. .NET SDK and Desktop Runtime).
   nextAction:'QUALIFY_FRESH_PROVIDER_TARGETS',
   artifactCount:null,executionAuthorized:false};
 });
 return {schema:'rc-native-provider-plan-v1',providerCount:plan.length,
  capabilityCount:plan.reduce((sum,g)=>sum+g.capabilities.length,0),
  changesApplied:false,artifactDeduplicationAccepted:false,ordered:plan};
}

// Fixed, public upstream metadata sources. No credentials, caller-supplied
// endpoints, redirects, downloaded scripts, or package effects.
const releaseRepos=Object.freeze({
 powershell:'PowerShell/PowerShell',
 'github-cli':'cli/cli',
 ripgrep:'BurntSushi/ripgrep',
 'astral-uv':'astral-sh/uv',
 syncthing:'syncthing/syncthing',
 'beszel-hub':'henrygd/beszel',
 'beszel-agent':'henrygd/beszel',
 'llama-cpp':'ggml-org/llama.cpp',
 tailscale:'tailscale/tailscale',
 ollama:'ollama/ollama'
});
const plainVersion=/^(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})\.(0|[1-9]\d{0,7})$/;
function comparePlain(a,b){
 const aa=a.split('.').map(Number),bb=b.split('.').map(Number);
 for(let i=0;i<3;i++)if(aa[i]!==bb[i])return aa[i]-bb[i];
 return 0;
}
const officialNodeIndex='https://nodejs.org/dist/index.json';
const officialPythonIndex='https://www.python.org/api/v2/downloads/release/';
const officialGitTags='https://api.github.com/repos/git/git/tags?per_page=100';
const officialDotnetIndex='https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json';
const officialCodexIndex='https://registry.npmjs.org/@openai%2fcodex/latest';
const maxMetadataBytes=4*1024*1024;
async function readReleaseBody(url,fetcher,{accept='application/json',limit=maxMetadataBytes}={}){
 const response=await fetcher(url,{
  redirect:'error',cache:'no-store',credentials:'omit',
  headers:{Accept:accept,'User-Agent':'Remote-Commander-Dependency-Discovery'},
  signal:AbortSignal.timeout(10000)
 });
 if(!response?.ok||response.redirected||response.url!==url||!response.body)
  throw Error('DEPENDENCY_CATALOG_HTTP_REJECTED');
 const contentLength=response.headers?.get('content-length');
 if(contentLength!==null&&contentLength!==undefined&&
   (!/^\d+$/.test(contentLength)||Number(contentLength)>limit))
  throw Error('DEPENDENCY_CATALOG_TOO_LARGE');
 const chunks=[];let size=0;
 for await(const chunk of response.body){
  size+=chunk.byteLength;
  if(size>limit)throw Error('DEPENDENCY_CATALOG_TOO_LARGE');
  chunks.push(Buffer.from(chunk));
 }
 return Buffer.concat(chunks).toString('utf8');
}
async function readReleaseMetadata(url,fetcher){return JSON.parse(await readReleaseBody(url,fetcher));}
function nodeCandidate(value,platform,architecture){
 check(Array.isArray(value)&&value.length<=10000,'DEPENDENCY_NODE_CATALOG_INVALID');
 const file=platform==='linux'?'linux-'+architecture:'win-'+architecture+'-msi';
 const rows=value.filter(r=>r&&typeof r.version==='string'&&r.version.startsWith('v')
  &&plainVersion.test(r.version.slice(1))&&typeof r.lts==='string'&&r.lts.length>0&&r.lts.length<=80
  &&typeof r.npm==='string'&&plainVersion.test(r.npm)&&Array.isArray(r.files)&&
   (r.files.includes(file)||(platform==='windows'&&architecture==='arm64'&&r.files.includes('win-arm64-zip')))
  &&Number(r.version.split('.')[0].slice(1))>=22);
 rows.sort((a,b)=>comparePlain(b.version.slice(1),a.version.slice(1)));
 check(rows.length>0,'DEPENDENCY_NODE_CATALOG_NO_TARGET');
 const row=rows[0],version=row.version.slice(1),asset=platform==='linux'
  ?'node-v'+version+'-linux-'+architecture+'.tar.xz'
  :'node-v'+version+'-'+architecture+'.msi';
 return {version,bundledNpmVersion:row.npm,assetName:asset,
  versionPolicy:'highest-listed-lts-with-platform-asset',assetDigest:null};
}
function dotnetCandidate(value){
 const rows=value?.['releases-index'];
 check(Array.isArray(rows)&&rows.length<=100,'DEPENDENCY_DOTNET_CATALOG_INVALID');
 const accepted=rows.filter(r=>r&&r['release-type']==='lts'&&['active','maintenance'].includes(r['support-phase'])
  &&plainVersion.test(r['latest-release'])&&plainVersion.test(r['latest-sdk'])
  &&/^\d{1,3}\.\d{1,3}$/.test(r['channel-version'])
  &&r['latest-release'].startsWith(r['channel-version']+'.')
  &&r['latest-sdk'].startsWith(r['channel-version']+'.'));
 accepted.sort((a,b)=>comparePlain(b['latest-release'],a['latest-release']));
 check(accepted.length>0,'DEPENDENCY_DOTNET_CATALOG_NO_TARGET');
 const row=accepted[0];
 return {version:row['latest-release'],sdkVersion:row['latest-sdk'],channel:row['channel-version'],
  versionPolicy:'highest-supported-lts-channel',assetDigest:null};
}
function githubCandidate(value,provider){
 check(value&&value.draft===false&&value.prerelease===false&&typeof value.tag_name==='string','DEPENDENCY_RELEASE_NOT_STABLE');
 const tag=value.tag_name,version=tag.startsWith('v')?tag.slice(1):tag;
 check(provider==='llama-cpp'?(/^b[1-9]\d{0,8}$/.test(tag)||plainVersion.test(version)):
  provider==='git'?/^\d{1,8}\.\d{1,8}\.\d{1,8}\.windows\.[1-9]\d{0,7}$/.test(version):
  plainVersion.test(version),'DEPENDENCY_RELEASE_TAG_INVALID');
 // Upstream release identity is distinct from an exact OS artifact.
 return {version:provider==='llama-cpp'&&tag.startsWith('b')?tag:version,releaseTag:tag,
  versionPolicy:'upstream-latest-full-release',assetDigest:null};
}
function pythonCandidate(value){
 check(Array.isArray(value)&&value.length<=5000,'DEPENDENCY_PYTHON_CATALOG_INVALID');
 const rows=value.filter(r=>r&&r.is_published===true&&r.pre_release===false&&r.version===3
  &&typeof r.name==='string'&&r.name.startsWith('Python ')&&plainVersion.test(r.name.slice(7))
  &&r.name.startsWith('Python 3.'));
 rows.sort((a,b)=>comparePlain(b.name.slice(7),a.name.slice(7)));
 check(rows.length>0,'DEPENDENCY_PYTHON_CATALOG_NO_TARGET');
 const releaseId=/^https:\/\/www\.python\.org\/api\/v2\/downloads\/release\/([1-9]\d{0,7})\/$/.exec(rows[0].resource_uri??'')?.[1]??null;
 return {version:rows[0].name.slice(7),releaseId,versionPolicy:'highest-listed-published-python3-release',
  assetDigest:null};
}
function gitSourceCandidate(value){
 check(Array.isArray(value)&&value.length<=100,'DEPENDENCY_GIT_TAGS_INVALID');
 const tags=value.filter(r=>r&&typeof r.name==='string'&&r.name.startsWith('v')&&plainVersion.test(r.name.slice(1)))
  .map(r=>r.name.slice(1)).sort((a,b)=>comparePlain(b,a));
 check(tags.length>0,'DEPENDENCY_GIT_TAGS_NO_TARGET');
 return {version:tags[0],releaseTag:'v'+tags[0],
  versionPolicy:'highest-stable-tag-in-first-upstream-page',assetDigest:null};
}
function codexCandidate(value){
 check(value?.name==='@openai/codex'&&plainVersion.test(value.version)&&
  typeof value.dist?.integrity==='string'&&/^sha512-[A-Za-z0-9+/]{86}==$/.test(value.dist.integrity),
  'DEPENDENCY_CODEX_CATALOG_INVALID');
 return {version:value.version,registryIntegrity:value.dist.integrity,
  versionPolicy:'registry-latest-stable-tag',assetDigest:null};
}
// Artifact discovery binds names, architecture, digest and source identity.
// A reported digest is NOT independently authenticated or verified bytes.
function expectedGithubAsset(provider,version,platform,architecture){
 const linux=platform==='linux',a=architecture==='x64'?'amd64':'arm64';
 const rust=architecture==='x64'?'x86_64':'aarch64';
 const ext=linux?'tar.gz':'zip';
 switch(provider){
  case 'powershell':return linux?'powershell-'+version+'-linux-'+architecture+'.tar.gz'
   :'PowerShell-'+version+'-win-'+architecture+'.zip';
  case 'github-cli':return 'gh_'+version+'_'+platform+'_'+a+(linux?'.tar.gz':'.zip');
  case 'ripgrep':return 'ripgrep-'+version+'-'+rust+(linux?'-unknown-linux-gnu.tar.gz':'-pc-windows-msvc.zip');
  case 'astral-uv':return 'uv-'+rust+(linux?'-unknown-linux-gnu.tar.gz':'-pc-windows-msvc.zip');
  case 'syncthing':return 'syncthing-'+platform+'-'+a+'-v'+version+'.'+ext;
  case 'beszel-hub':return 'beszel_'+platform+'_'+a+'.'+ext;
  case 'beszel-agent':return 'beszel-agent_'+platform+'_'+a+'.'+ext;
  case 'ollama':return 'ollama-'+platform+'-'+a+(linux?'.tar.zst':'.zip');
  case 'llama-cpp':return /^b[1-9]\d{0,8}$/.test(version)?'llama-'+version+'-bin-'+(linux?'ubuntu-'+architecture+'.tar.gz':'win-cpu-'+architecture+'.zip'):null;
  case 'git':return linux?null:'Git-'+version.split('.windows.')[0]+'-'+(architecture==='x64'?'64-bit':'arm64')+'.exe';
  default:return null;
 }
}
export function selectGithubArtifact({value,provider,platform,architecture,version,tag,repo}){
 check(['linux','windows'].includes(platform)&&['x64','arm64'].includes(architecture),'DEPENDENCY_PLATFORM_UNSUPPORTED');
 const expectedRepo=provider==='git'&&platform==='windows'?'git-for-windows/git':releaseRepos[provider];
 check(expectedRepo&&repo===expectedRepo&&value?.tag_name===tag
  &&githubCandidate(value,provider).version===version,'DEPENDENCY_ASSET_RELEASE_IDENTITY_INVALID');
 const name=expectedGithubAsset(provider,version,platform,architecture);
 return exactGithubAsset(value,repo,tag,name);
}
function exactGithubAsset(value,repo,tag,name){
 if(!name||!Array.isArray(value.assets)||value.assets.length>1000)return null;
 const matches=value.assets.filter(a=>a?.name===name);
 if(matches.length!==1)return null;
 const asset=matches[0];
 const url='https://github.com/'+repo+'/releases/download/'+encodeURIComponent(tag)+'/'+encodeURIComponent(name);
 if(asset.state!=='uploaded'||asset.browser_download_url!==url||
  !/^sha256:[a-f0-9]{64}$/.test(asset.digest??'')||
  !Number.isSafeInteger(asset.size)||asset.size<=0||asset.size>16*1024*1024*1024||
  !Number.isSafeInteger(asset.id)||asset.id<=0)return null;
 return {name,url,digestAlgorithm:'sha256',digest:asset.digest.slice(7),size:asset.size,
  upstreamAssetId:asset.id,identitySource:'github-release-asset-metadata',
  artifactBytesVerified:false,independentProvenanceVerified:false,executionAuthorized:false};
}

// ggml.org publishes stable semver releases with a small nightly-tag.txt
// asset pointing to the exact build of that same commit. Resolve only that
// publisher-selected build; never fall back to an arbitrary newer nightly.
export async function resolveLlamaStableArtifact({value,candidate,platform,architecture,fetcher=globalThis.fetch,request=url=>readReleaseMetadata(url,fetcher)}){
 checkTarget(platform,architecture);
 const repo='ggml-org/llama.cpp',api='https://api.github.com/repos/'+repo;
 check(value?.draft===false&&value?.prerelease===false&&/^v\d{1,8}\.\d{1,8}\.\d{1,8}$/.test(value.tag_name)&&
  candidate?.releaseTag===value.tag_name&&candidate.version===value.tag_name.slice(1),'DEPENDENCY_LLAMA_STABLE_INVALID');
 const pointer=exactGithubAsset(value,repo,value.tag_name,'nightly-tag.txt');
 check(pointer&&pointer.size<=32,'DEPENDENCY_LLAMA_POINTER_INVALID');
 // The public GitHub release asset normally redirects to its own asset CDN.
 // Only this tiny, digest-bound pointer permits one explicitly checked redirect.
 const options={redirect:'manual',cache:'no-store',credentials:'omit',headers:{Accept:'text/plain','User-Agent':'Remote-Commander-Dependency-Discovery'},signal:AbortSignal.timeout(10000)};
 let response=await fetcher(pointer.url,options),expectedUrl=pointer.url;
 if([301,302,303,307,308].includes(response.status)){
  const location=response.headers?.get('location');
  check(typeof location==='string'&&location.length<=8192,'DEPENDENCY_LLAMA_POINTER_REDIRECT_INVALID');
  const destination=new URL(location,pointer.url);
  check(destination.protocol==='https:'&&['release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(destination.hostname)&&
   !destination.username&&!destination.password&&!destination.port&&!destination.hash,'DEPENDENCY_LLAMA_POINTER_REDIRECT_INVALID');
  expectedUrl=destination.href;
  response=await fetcher(expectedUrl,{...options,redirect:'error'});
 }
 check(response?.ok&&!response.redirected&&response.url===expectedUrl&&response.body,'DEPENDENCY_LLAMA_POINTER_HTTP_REJECTED');
 const chunks=[];let size=0;
 for await(const chunk of response.body){size+=chunk.byteLength;check(size<=pointer.size,'DEPENDENCY_LLAMA_POINTER_SIZE');chunks.push(Buffer.from(chunk));}
 const body=Buffer.concat(chunks);
 check(size===pointer.size&&createHash('sha256').update(body).digest('hex')===pointer.digest,'DEPENDENCY_LLAMA_POINTER_DIGEST');
 const tag=body.toString('utf8').trim();
 check(/^b[1-9]\d{0,8}$/.test(tag),'DEPENDENCY_LLAMA_BUILD_TAG_INVALID');
 const [nightly,stableCommit,nightlyCommit]=await Promise.all([
  request(api+'/releases/tags/'+tag),request(api+'/commits/'+value.tag_name),request(api+'/commits/'+tag)]);
 check(nightly?.draft===false&&nightly?.prerelease===true&&nightly.tag_name===tag&&
  /^[a-f0-9]{40}$/.test(stableCommit?.sha??'')&&stableCommit.sha===nightlyCommit?.sha,
  'DEPENDENCY_LLAMA_BUILD_COMMIT_MISMATCH');
 const artifact=exactGithubAsset(nightly,repo,tag,expectedGithubAsset('llama-cpp',tag,platform,architecture));
 check(artifact,'DEPENDENCY_LLAMA_BUILD_ASSET_UNAVAILABLE');
 return {...artifact,delivery:'runtime-archive',stableReleaseTag:value.tag_name,buildTag:tag,
  upstreamCommit:stableCommit.sha,pointerDigest: pointer.digest,pointerAssetId:pointer.upstreamAssetId};
}

export function exactNodeChecksum(body,assetName){
 check(typeof body==='string'&&Buffer.byteLength(body)<=65536&&
  /^node-v\d{1,8}\.\d{1,8}\.\d{1,8}-(?:linux-(?:x64|arm64)\.tar\.xz|(?:x64|arm64)\.msi)$/.test(assetName),
  'DEPENDENCY_NODE_CHECKSUM_INVALID');
 const rows=body.split(/\r?\n/).map(line=>/^([a-f0-9]{64})  ([A-Za-z0-9._-]+)$/.exec(line))
  .filter(row=>row&&row[2]===assetName);
 check(rows.length===1,'DEPENDENCY_NODE_CHECKSUM_NOT_UNIQUE');
 return rows[0][1];
}
async function nodeArtifact(candidate,fetcher){
 const base='https://nodejs.org/dist/v'+candidate.version+'/';
 const manifest=base+'SHASUMS256.txt';
 const body=await readReleaseBody(manifest,fetcher,{accept:'text/plain',limit:65536});
 return {name:candidate.assetName,url:base+candidate.assetName,
  digestAlgorithm:'sha256',digest:exactNodeChecksum(body,candidate.assetName),
  identitySource:'official-unsigned-checksum-metadata',checksumSource:manifest,
  signatureSource:base+'SHASUMS256.txt.asc',
  artifactBytesVerified:false,independentProvenanceVerified:false,executionAuthorized:false};
}
function sourcePinnedArtifact(base,provider,platform,architecture){
 const key=platform+'-'+(architecture==='x64'?'amd64':architecture);
 const pin=json(base,'tools/'+(provider==='openai-tunnel-bundle'?'tunnel-client':'cua-driver')+'-pin.json');
 const a=pin.assets?.[key];
 check(a&&hashPattern.test(a.sha256)&&hashPattern.test(a.binarySha256)
  &&typeof a.file==='string'&&/^[A-Za-z0-9._-]+$/.test(a.file),'DEPENDENCY_PIN_INVALID');
 return {name:a.file,digestAlgorithm:'sha256',digest:a.sha256,
  binaryDigest:a.binarySha256,...(a.cloudflaredSha256?{cloudflaredDigest:a.cloudflaredSha256}:{}),
  identitySource:'source-pinned-contract',upstreamCommit:pin.upstreamCommit,
  artifactBytesVerified:false,independentProvenanceVerified:false,executionAuthorized:false};
}
// Resolve complete artifact sets atomically: a missing member leaves the
// provider's artifact set unresolved, never partially installation-ready.
const identityFlags=()=>({artifactBytesVerified:false,independentProvenanceVerified:false,executionAuthorized:false});
const sha512Hex=/^[a-f0-9]{128}$/;
const validSRI=v=>typeof v==='string'&&/^sha512-[A-Za-z0-9+/]{86}==$/.test(v)&&
 Buffer.from(v.slice(7),'base64').toString('base64')===v.slice(7);
const checkTarget=(platform,architecture)=>check(['linux','windows'].includes(platform)&&['x64','arm64'].includes(architecture),'DEPENDENCY_PLATFORM_UNSUPPORTED');
export function selectDotnetArtifacts({value,candidate,platform,architecture}){
 checkTarget(platform,architecture);
 check(plainVersion.test(candidate.version)&&plainVersion.test(candidate.sdkVersion)&&
  /^\d{1,3}\.\d{1,3}$/.test(candidate.channel)&&candidate.version.startsWith(candidate.channel+'.')&&
  candidate.sdkVersion.startsWith(candidate.channel+'.'),'DEPENDENCY_DOTNET_TARGET_INVALID');
 check(value?.['channel-version']===candidate.channel&&Array.isArray(value.releases)&&value.releases.length<=1000,
  'DEPENDENCY_DOTNET_DETAIL_INVALID');
 const rows=value.releases.filter(r=>r?.['release-version']===candidate.version);
 check(rows.length===1,'DEPENDENCY_DOTNET_RELEASE_NOT_UNIQUE');
 const r=rows[0],rid=(platform==='linux'?'linux':'win')+'-'+architecture,ext=platform==='linux'?'tar.gz':'exe';
 const specs=[
  ['os-dotnet-sdk','sdk','dotnet-sdk','Sdk',candidate.sdkVersion],
  ['os-dotnet-runtime','runtime','dotnet-runtime','Runtime',candidate.version],
  ['os-aspnet-runtime','aspnetcore-runtime','aspnetcore-runtime','aspnetcore/Runtime',candidate.version]
 ];
 if(platform==='windows')specs.push(['os-dotnet-desktop','windowsdesktop','windowsdesktop-runtime','WindowsDesktop',candidate.version]);
 return specs.map(([capability,key,prefix,dir,version])=>{
  const component=r[key];
  check(component?.version===version&&Array.isArray(component.files)&&component.files.length<=1000,
   'DEPENDENCY_DOTNET_COMPONENT_INVALID');
  const label=prefix+'-'+rid+'.'+ext,name=prefix+'-'+version+'-'+rid+'.'+ext;
  const url='https://builds.dotnet.microsoft.com/dotnet/'+dir+'/'+version+'/'+name;
  const hits=component.files.filter(a=>a?.name===label&&a.rid===rid);
  check(hits.length===1&&hits[0].url===url&&sha512Hex.test(hits[0].hash??''),'DEPENDENCY_DOTNET_ASSET_INVALID');
  return {name,url,digestAlgorithm:'sha512',digest:hits[0].hash,version,capability,
   delivery:platform==='linux'?'runtime-archive':'native-installer',identitySource:'official-dotnet-release-metadata',...identityFlags()};
 });
}
export function selectPythonArtifact({value,candidate,platform,architecture}){
 checkTarget(platform,architecture);
 check(plainVersion.test(candidate.version)&&candidate.version.startsWith('3.')&&/^[1-9]\d{0,7}$/.test(candidate.releaseId??''),
  'DEPENDENCY_PYTHON_TARGET_INVALID');
 check(Array.isArray(value)&&value.length<=500,'DEPENDENCY_PYTHON_FILES_INVALID');
 const linux=platform==='linux',v=candidate.version;
 const name=linux?'Python-'+v+'.tar.xz':'python-'+v+'-'+(architecture==='x64'?'amd64':'arm64')+'.exe';
 const url='https://www.python.org/ftp/python/'+v+'/'+name;
 const release='https://www.python.org/api/v2/downloads/release/'+candidate.releaseId+'/';
 const rows=value.filter(x=>x?.url===url&&x.release===release);
 check(rows.length===1,'DEPENDENCY_PYTHON_ASSET_NOT_UNIQUE');
 const a=rows[0];
 check(a.is_source===linux&&hashPattern.test(a.sha256_sum??'')&&Number.isSafeInteger(a.filesize)&&a.filesize>0&&a.filesize<=1024*1024*1024,
  'DEPENDENCY_PYTHON_ASSET_INVALID');
 return {name,url,digestAlgorithm:'sha256',digest:a.sha256_sum,size:a.filesize,
  delivery:linux?'source-build-required':'native-installer',identitySource:'official-python-release-file-metadata',
  ...(a.sigstore_bundle_file===url+'.sigstore'?{signatureSource:a.sigstore_bundle_file}:{}),...identityFlags()};
}
export function selectCodexArtifacts({wrapper,native,candidate,platform,architecture}){
 checkTarget(platform,architecture);
 const v=candidate.version,os=platform==='windows'?'win32':'linux',suffix=os+'-'+architecture;
 check(plainVersion.test(v),'DEPENDENCY_CODEX_TARGET_INVALID');
 const nativeVersion=v+'-'+suffix,alias='@openai/codex-'+suffix;
 check(wrapper?.name==='@openai/codex'&&wrapper.version===v&&wrapper.optionalDependencies?.[alias]==='npm:@openai/codex@'+nativeVersion,
  'DEPENDENCY_CODEX_ALIAS_INVALID');
 check(native?.name==='@openai/codex'&&native.version===nativeVersion&&Array.isArray(native.os)&&native.os.length===1&&native.os[0]===os
  &&Array.isArray(native.cpu)&&native.cpu.length===1&&native.cpu[0]===architecture,'DEPENDENCY_CODEX_NATIVE_INVALID');
 return [[wrapper,v,'wrapper'],[native,nativeVersion,'native']].map(([pkg,version,role])=>{
  const name='codex-'+version+'.tgz',url='https://registry.npmjs.org/@openai/codex/-/'+name;
  check(pkg.dist?.tarball===url&&validSRI(pkg.dist.integrity),'DEPENDENCY_CODEX_ASSET_INVALID');
  const attestation='https://registry.npmjs.org/-/npm/v1/attestations/@openai%2fcodex@'+version;
  return {name,url,digestAlgorithm:'sha512',digest:Buffer.from(pkg.dist.integrity.slice(7),'base64').toString('hex'),
   registryIntegrity:pkg.dist.integrity,version,role,delivery:'npm-package',identitySource:'npm-registry-version-metadata',
   ...(pkg.dist.attestations?.url===attestation?{attestationSource:attestation}:{}),...identityFlags()};
 });
}
export function exactSourceChecksum(body,name){
 check(typeof body==='string'&&Buffer.byteLength(body)<=512*1024&&/^git-\d{1,8}\.\d{1,8}\.\d{1,8}\.tar\.xz$/.test(name),
  'DEPENDENCY_GIT_CHECKSUM_INVALID');
 const rows=body.split(/\r?\n/).map(line=>/^([a-f0-9]{64})  ([A-Za-z0-9._-]+)$/.exec(line)).filter(m=>m&&m[2]===name);
 check(rows.length===1,'DEPENDENCY_GIT_CHECKSUM_NOT_UNIQUE');
 return rows[0][1];
}
async function additionalProviderArtifacts({provider,candidate,metadata,platform,architecture,fetcher,request}){
 if(provider==='dotnet'){
  const url='https://builds.dotnet.microsoft.com/dotnet/release-metadata/'+candidate.channel+'/releases.json';
  return selectDotnetArtifacts({value:await request(url),candidate,platform,architecture});
 }
 if(provider==='python'){
  check(/^[1-9]\d{0,7}$/.test(candidate.releaseId??''),'DEPENDENCY_PYTHON_TARGET_INVALID');
  const url='https://www.python.org/api/v2/downloads/release_file/?release='+candidate.releaseId;
  return [selectPythonArtifact({value:await request(url),candidate,platform,architecture})];
 }
 if(provider==='codex-cli'){
  const suffix=(platform==='windows'?'win32':'linux')+'-'+architecture;
  const url='https://registry.npmjs.org/@openai%2fcodex/'+candidate.version+'-'+suffix;
  return selectCodexArtifacts({wrapper:metadata,native:await request(url),candidate,platform,architecture});
 }
 if(provider==='git'&&platform==='linux'){
  const base='https://www.kernel.org/pub/software/scm/git/',name='git-'+candidate.version+'.tar.xz';
  const checksum=base+'sha256sums.asc';
  const body=await readReleaseBody(checksum,fetcher,{accept:'text/plain',limit:512*1024});
  return [{name,url:base+name,digestAlgorithm:'sha256',digest:exactSourceChecksum(body,name),
   delivery:'source-build-required',checksumSource:checksum,identitySource:'unverified-kernelorg-signed-checksum-metadata',...identityFlags()}];
 }
 if(provider==='tailscale'){
  const a=architecture==='x64'?'amd64':'arm64',name=platform==='linux'
   ?'tailscale_'+candidate.version+'_'+a+'.tgz':'tailscale-setup-'+candidate.version+'-'+a+'.msi';
  const url='https://pkgs.tailscale.com/stable/'+name,checksum=url+'.sha256';
  const digest=(await readReleaseBody(checksum,fetcher,{accept:'text/plain',limit:256})).trim();
  check(hashPattern.test(digest),'DEPENDENCY_TAILSCALE_CHECKSUM_INVALID');
  return [{name,url,digestAlgorithm:'sha256',digest,delivery:platform==='linux'?'runtime-archive':'native-installer',
   checksumSource:checksum,identitySource:'official-unsigned-checksum-metadata',...identityFlags()}];
 }
 return [];
}
export async function discoverProviderTargets({base=root,platform,architecture='x64',fetcher=globalThis.fetch,githubQuota=null,now=Date.now}={}){
 const graph=dependencyGraph({base,platform,architecture});
 const providers=[...new Set(graph.filter(n=>n.requiredSoftware).map(n=>n.provider))];
 const requests=new Map();
 // GitHub's public API quota is shared across the upstream repositories.
 // Serialize complete API metadata reads; reuse the updater's established
 // rate-limit parser. A quota denial stops this scan's remaining GitHub API
 // reads (not unrelated vendors); never retry early or substitute credentials.
 let githubTail=Promise.resolve(),githubRetryAt=null,githubBackoffStateUnavailable=false;
 function quotaUnavailable(){
  githubBackoffStateUnavailable=true;
  return Object.assign(Error('DEPENDENCY_GITHUB_BACKOFF_UNAVAILABLE'),{code:'DEPENDENCY_GITHUB_BACKOFF_UNAVAILABLE'});
 }
 function limited(){return Object.assign(Error('DEPENDENCY_GITHUB_RATE_LIMITED'),{code:'DEPENDENCY_GITHUB_RATE_LIMITED'});}
 function rememberLimit(at,delay){
  const until=at+delay;
  githubRetryAt=new Date(until).toISOString();
  if(githubQuota){try{githubQuota.write(until,at);}catch{throw quotaUnavailable();}}
 }
 function request(url){
  if(!requests.has(url)){
   const isGithub=new URL(url).origin==='https://api.github.com';
   const read=()=>readReleaseMetadata(url,fetcher);
   if(!isGithub)requests.set(url,read());
   else{
    const queued=githubTail.then(async()=>{
     if(githubBackoffStateUnavailable)throw quotaUnavailable();
     if(githubRetryAt!==null)throw limited();
     if(githubQuota){
      let until;
      try{until=githubQuota.read(now());}catch{throw quotaUnavailable();}
      if(until!==null){githubRetryAt=new Date(until).toISOString();throw limited();}
     }
     return readReleaseMetadata(url,async(input,options)=>{
      const response=await fetcher(input,options);
      const at=now(),delay=githubApiRateLimitMs(response,{now:at});
      if(delay!==null){rememberLimit(at,delay);throw limited();}
      // A successful last request also consumes the quota.
      if(response?.ok&&response.headers?.get?.('x-ratelimit-remaining')==='0'){
       const wait=githubApiRateLimitMs({status:403,headers:response.headers},{now:at});
       if(wait!==null)rememberLimit(at,wait);
      }
      return response;
     });
    });
    githubTail=queued.catch(()=>{});
    requests.set(url,queued);
   }
  }
  return requests.get(url);
 }
 const rows=new Array(providers.length);
 let next=0;
 const sourceFor=provider=>{
  if(provider==='nodejs')return {url:officialNodeIndex,select:v=>nodeCandidate(v,platform,architecture)};
  if(provider==='python')return {url:officialPythonIndex,select:pythonCandidate};
  if(provider==='git'&&platform==='linux')return {url:officialGitTags,select:gitSourceCandidate};
  if(provider==='dotnet')return {url:officialDotnetIndex,select:dotnetCandidate};
  if(provider==='codex-cli')return {url:officialCodexIndex,select:codexCandidate};
  const repo=provider==='git'&&platform==='windows'?'git-for-windows/git':releaseRepos[provider];
  if(repo)return {repo,url:'https://api.github.com/repos/'+repo+'/releases/latest',select:v=>githubCandidate(v,provider)};
  return null;
 };
 async function worker(){
  for(;;){
   const i=next++;
   if(i>=providers.length)return;
   const provider=providers[i],source=sourceFor(provider);
   const common={provider,platform,architecture,compatibilityQualified:false,
    provenanceVerified:false,executionAuthorized:false};
   if(!source){
    const pin=provider==='openai-tunnel-bundle'?'tunnel-client':provider==='cua-driver'?'cua-driver':null;
    const pinned=pin&&json(base,'tools/'+pin+'-pin.json');
    rows[i]={...common,status:pin?'SOURCE_PIN_ONLY':'RELEASE_SOURCE_UNQUALIFIED',
     version:pin?pinned.version:null,source:pin?'source-pinned-contract':null,
     artifact:pin?sourcePinnedArtifact(base,provider,platform,architecture):null};
    rows[i].artifacts=rows[i].artifact?[rows[i].artifact]:[];
    continue;
   }
   try{
    const metadata=await request(source.url),v=source.select(metadata);
    let artifact=null,artifacts=[];
    try{
     if(provider==='nodejs')artifact=await nodeArtifact(v,fetcher);
     else if(source.repo)artifact=selectGithubArtifact({value:metadata,provider,platform,architecture,
      version:v.version,tag:v.releaseTag,repo:source.repo});
     if(artifact)artifacts=[artifact];
     else if(provider==='llama-cpp'&&/^v\d+\.\d+\.\d+$/.test(v.releaseTag??''))artifacts=[await resolveLlamaStableArtifact({value:metadata,candidate:v,platform,architecture,fetcher,request})];
     else artifacts=await additionalProviderArtifacts({provider,candidate:v,metadata,platform,architecture,fetcher,request});
     if(artifacts.length===1)artifact=artifacts[0];
    }catch{ /* Keep a valid release candidate, without a qualified artifact identity. */ }
    rows[i]={...common,...v,status:'DISCOVERED_NOT_QUALIFIED',source:source.url,artifact,artifacts};
   }catch(error){
    rows[i]={...common,status:error?.code==='DEPENDENCY_GITHUB_RATE_LIMITED'?'CATALOG_RATE_LIMITED':error?.code==='DEPENDENCY_GITHUB_BACKOFF_UNAVAILABLE'?'CATALOG_BACKOFF_UNAVAILABLE':'CATALOG_UNAVAILABLE_OR_INVALID',source:source.url,version:null,artifact:null,artifacts:[]};
   }
  }
 }
 await Promise.all(Array.from({length:Math.min(4,providers.length)},worker));
 return {schema:'rc-native-provider-target-discovery-v1',platform,architecture,
  targetPolicy:'latest-compatible-qualified',observedAt:new Date().toISOString(),
  discovered:rows.filter(r=>r.status==='DISCOVERED_NOT_QUALIFIED').length,
  providerCount:rows.length,artifactIdentities:rows.filter(r=>r.artifacts?.length).length,
  artifactCount:rows.reduce((sum,r)=>sum+(r.artifacts?.length??0),0),
  sourceBuildProviders:rows.filter(r=>r.artifacts?.some(a=>a.delivery==='source-build-required')).map(r=>r.provider),
  allTargetsQualified:false,changesApplied:false,
  githubRetryAt,githubBackoffStateUnavailable,installationAuthorized:false,ordered:rows};
}

// Native APT is the solver for the OS-owned part of the dependency graph.
// Never attempt to resolve provider-managed Node/Python/Git via distro aliases.
// This is a read-only, cached-catalog feasibility probe, NOT an effect plan.
export function resolveNativeOsPrerequisites({base=root,platform,architecture='x64',run=defaultRun}={}){
 const graph=dependencyGraph({base,platform,architecture});
 const scope='declared-os-owned-prerequisites';
 const receipt=(state,extra={})=>Object.freeze({
  schema:'rc-native-os-resolution-v1',platform,architecture,scope,state,
  catalogFreshnessVerified:false,independentProvenanceVerified:false,
  installationAuthorized:false,changesApplied:false,completeDependencyClosureAccepted:false,
  ...extra});
 if(platform!=='linux')return receipt('NOT_QUALIFIED',{backend:null,packages:[]});
 const required=new Set(graph.flatMap(n=>n.requires));
 const packages=[...new Set(graph.filter(n=>n.mode==='os-package'&&!n.provider
   &&(n.required===true||required.has(n.id))).map(n=>n.package))].sort();
 check(packages.length>0&&packages.every(n=>/^[a-z0-9][a-z0-9+.-]{0,63}$/.test(n)),
  'DEPENDENCY_OS_RESOLUTION_INVALID');
 const args=['--simulate','--no-remove','--no-install-recommends','install','--',...packages];
 const r=run('/usr/bin/apt-get',args);
 const details={backend:'apt-get',packages,simulated:true};
 if(!r||r.unavailable||!Number.isInteger(r.code))return receipt('SOLVER_UNAVAILABLE',details);
 if(r.code!==0||/^(?:Remv|Purg)\s/m.test(r.stdout??''))
  return receipt('SOLVER_REJECTED',{...details,exitCode:r.code});
 return receipt('SOLVER_FEASIBLE',{...details,exitCode:0});
}

export function createDependencyPlan({base=root,platform,architecture='x64',run=defaultRun,observe,inspectLinuxPath=probeLinuxMachinePath,inspectLinuxDotnet=observeLinuxDotnet}={}){
 const graph=dependencyGraph({base,platform,architecture});
 const windowsExtra=!observe&&platform==='windows'?observeWindowsAdditionalTools(run):{};
 const evidence=observe??(node=>{
  if(node.mode==='os-package'){
   const packageEvidence=observeOsPackage(node,run,architecture);
   if(platform==='linux'&&node.id==='os-nodejs'){
    const machine=observeLinuxMachineTool(node,inspectLinuxPath);
    if(machine.machineLocationObserved||machine.machineInventoryConflict||machine.state==='INVENTORY_UNAVAILABLE')
     return {...machine,packageEvidence};
   }
   return packageEvidence;
  }
  if(node.mode==='machine-tool')return platform==='windows'?observeWindowsMachineTool(node,run):observeLinuxMachineTool(node,inspectLinuxPath);
  if(platform==='linux'&&Object.hasOwn(linuxLocations,node.id)){
   const machine=observeLinuxMachineTool(node,inspectLinuxPath);
   return machine.machineLocationObserved||machine.machineInventoryConflict||machine.state==='INVENTORY_UNAVAILABLE'?machine:{...machine,state:'QUALIFIED_TARGET_UNAVAILABLE'};
  }
  if(platform==='linux'&&Object.hasOwn(dotnetFrameworks,node.id))return inspectLinuxDotnet(node);
  if(platform==='windows'&&node.requiredSoftware&&Object.hasOwn(windowsExtra,node.id))return windowsExtra[node.id];
  if(platform==='linux'&&node.id==='os-python-venv'){
   const receipt=observeOsPackage({mode:'os-package',package:'python3-venv'},run,architecture);
   return {state:'INVENTORY_REQUIRED',packageEvidence:receipt,provenanceVerified:false};
  }
  if(node.mode==='inbox-runtime'){
   const r=run(windowsNativePowerShell(),['-NoLogo','-NoProfile','-NonInteractive','-Command',
    '[Console]::Write($PSVersionTable.PSVersion.ToString())']);
   const m=r.code===0&&!r.unavailable?r.stdout.trim().match(/^(\d+)\.(\d+)(?:\.\d+){0,2}$/):null;
   return m?{state:Number(m[1])===5&&Number(m[2])>=1||Number(m[1])>5?'CURRENT_OR_NEWER':'REPAIR_REQUIRED',
    installedVersion:r.stdout.trim()}:{state:'INVENTORY_UNAVAILABLE'};
  }
  return {state:node.mode==='unqualified-external'?'QUALIFIED_TARGET_UNAVAILABLE':'INVENTORY_REQUIRED'};
 });
 const result=[];
 for(const node of graph){
  const o=node.mode==='policy-group'
   ?{state:node.requires.every(id=>result.find(x=>x.id===id)?.readyForNextStage)?'CURRENT_OR_NEWER':'INVENTORY_REQUIRED'}
   :evidence(node);
  check(o&&['INVENTORY_UNAVAILABLE','INVENTORY_REQUIRED','REPAIR_REQUIRED','QUALIFIED_TARGET_UNAVAILABLE','MISSING','UPDATE_AVAILABLE','CURRENT_OR_NEWER','INSTALLED_TARGET_UNRESOLVED'].includes(o.state),'DEPENDENCY_OBSERVATION_INVALID');
  const blockedBy=node.requires.filter(id=>!result.find(x=>x.id===id)?.readyForNextStage);
  result.push({...node,...o,blockedBy,readyForNextStage:blockedBy.length===0&&o.state==='CURRENT_OR_NEWER'});
 }
 return {schema,platform,architecture,scope:'declared-direct-prerequisites',completeDependencyClosureAccepted:false,
  targetPolicy:'latest-compatible-qualified',sharedInfrastructureScope:'system-wide',
  systemWideEffectsAccepted:false,changesApplied:false,installationAuthorized:false,
  requiredSoftware:{total:27,applicable:result.filter(x=>x.requiredSoftware).length,
   ready:result.filter(x=>x.requiredSoftware&&x.readyForNextStage).length,
   notApplicable:platform==='linux'?[{id:'os-dotnet-desktop',name:'.NET Desktop Runtime',reason:'WINDOWS_ONLY_FRAMEWORK'}]:[]},
  providerPlan:groupRequiredProviders(result),
  allDeclaredReady:result.every(x=>x.readyForNextStage),ordered:result};
}

// Verify bytes of one locally staged dependency; publisher trust is separate.
export function verifyStagedDependencyArtifact({artifact,filePath}={}){
 const limit=16n*1024n*1024n*1024n;
 const fail=code=>{throw Object.assign(Error(code),{code});};
 const algorithm=artifact?.digestAlgorithm;
 const pattern=algorithm==='sha256'?/^[a-f0-9]{64}$/:algorithm==='sha512'?/^[a-f0-9]{128}$/:null;
 if(!artifact||typeof artifact.name!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/.test(artifact.name)||
  !pattern||typeof artifact.digest!=='string'||!pattern.test(artifact.digest)||
  (Object.hasOwn(artifact,'size')&&(!Number.isSafeInteger(artifact.size)||artifact.size<=0||BigInt(artifact.size)>limit)))
  fail('DEPENDENCY_ARTIFACT_IDENTITY_INVALID');
 if(typeof filePath!=='string'||!path.isAbsolute(filePath)||path.normalize(filePath)!==filePath||path.basename(filePath)!==artifact.name)
  fail('DEPENDENCY_ARTIFACT_PATH_INVALID');
 const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.mode===b.mode&&a.nlink===b.nlink&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
 let fd,buffer;
 try{
  const canonicalFile=fs.realpathSync.native(filePath);
  if(canonicalFile!==filePath)fail('DEPENDENCY_ARTIFACT_FILE_UNSAFE');
  fd=fs.openSync(canonicalFile,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0));
  const before=fs.lstatSync(canonicalFile,{bigint:true});
  if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||before.size<=0n||before.size>limit)
   fail('DEPENDENCY_ARTIFACT_FILE_UNSAFE');
  if(Object.hasOwn(artifact,'size')&&before.size!==BigInt(artifact.size))fail('DEPENDENCY_ARTIFACT_SIZE_MISMATCH');
  if(!same(before,fs.fstatSync(fd,{bigint:true})))fail('DEPENDENCY_ARTIFACT_CHANGED');
  const hash=createHash(algorithm);buffer=Buffer.alloc(64*1024);
  let remaining=Number(before.size);
  while(remaining>0){
   const n=fs.readSync(fd,buffer,0,Math.min(remaining,buffer.length),null);
   if(n===0)fail('DEPENDENCY_ARTIFACT_CHANGED');
   hash.update(buffer.subarray(0,n));remaining-=n;
  }
  if(!same(before,fs.fstatSync(fd,{bigint:true}))||!same(before,fs.lstatSync(canonicalFile,{bigint:true}))||fs.realpathSync.native(filePath)!==canonicalFile)
   fail('DEPENDENCY_ARTIFACT_CHANGED');
  if(hash.digest('hex')!==artifact.digest)fail('DEPENDENCY_ARTIFACT_DIGEST_MISMATCH');
  return Object.freeze({name:artifact.name,digestAlgorithm:algorithm,digest:artifact.digest,bytes:Number(before.size),
   artifactBytesVerified:true,independentProvenanceVerified:false,executionAuthorized:false});
 }catch(error){
  if(typeof error?.code==='string'&&/^DEPENDENCY_ARTIFACT_[A-Z_]+$/.test(error.code))throw error;
  fail('DEPENDENCY_ARTIFACT_READ_FAILED');
 }finally{if(buffer)buffer.fill(0);if(fd!==undefined)fs.closeSync(fd);}
}

// Read-only verification of a declared provider set; no publisher or install authority.
export function verifyStagedProviderArtifacts({base=root,target,stagingDirectory,platform,architecture='x64'}={}){
 const graph=dependencyGraph({base,platform,architecture});
 const provider=target?.provider,artifacts=target?.artifacts;
 check(typeof provider==='string'&&graph.some(n=>n.requiredSoftware&&n.provider===provider)&&
  target.platform===platform&&target.architecture===architecture&&
  ['DISCOVERED_NOT_QUALIFIED','SOURCE_PIN_ONLY'].includes(target.status)&&
  typeof target.version==='string'&&target.version.length>0&&target.version.length<=80&&
  target.compatibilityQualified===false&&target.provenanceVerified===false&&target.executionAuthorized===false,
  'DEPENDENCY_SET_TARGET_INVALID');
 const expected=provider==='dotnet'?(platform==='windows'?4:3):provider==='codex-cli'?2:1;
 check(Array.isArray(artifacts)&&artifacts.length===expected&&artifacts.every(a=>a&&typeof a.name==='string'&&
  /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/.test(a.name))&&new Set(artifacts.map(a=>a.name.toLowerCase())).size===expected,
  'DEPENDENCY_SET_MEMBERS_INVALID');
 if(provider==='dotnet'){
  const rid=(platform==='windows'?'win':'linux')+'-'+architecture,ext=platform==='windows'?'exe':'tar.gz';
  const specs=[['os-dotnet-sdk','dotnet-sdk',target.sdkVersion],['os-dotnet-runtime','dotnet-runtime',target.version],
   ['os-aspnet-runtime','aspnetcore-runtime',target.version]];
  if(platform==='windows')specs.push(['os-dotnet-desktop','windowsdesktop-runtime',target.version]);
  check(specs.every(([capability,prefix,version])=>plainVersion.test(version??'')&&artifacts.filter(a=>a.capability===capability&&
   a.version===version&&a.name===prefix+'-'+version+'-'+rid+'.'+ext&&a.digestAlgorithm==='sha512').length===1),
   'DEPENDENCY_SET_MEMBERS_INVALID');
 }
 if(provider==='codex-cli'){
  const suffix=(platform==='windows'?'win32':'linux')+'-'+architecture;
  check(plainVersion.test(target.version)&&[['wrapper',target.version],['native',target.version+'-'+suffix]].every(([role,version])=>
   artifacts.filter(a=>a.role===role&&a.version===version&&a.name==='codex-'+version+'.tgz'&&a.digestAlgorithm==='sha512').length===1),
   'DEPENDENCY_SET_MEMBERS_INVALID');
 }
 check(typeof stagingDirectory==='string'&&path.isAbsolute(stagingDirectory)&&path.normalize(stagingDirectory)===stagingDirectory,
  'DEPENDENCY_SET_PATH_INVALID');
 const limit=16n*1024n*1024n*1024n;
 const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.mode===b.mode&&a.nlink===b.nlink&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
 const names=new Set(artifacts.map(a=>a.name));
 let canonicalDirectory;
 function exactDirectory(){
  const handle=fs.opendirSync(canonicalDirectory);let count=0;
  try{for(let entry;(entry=handle.readSync())!==null;){
   check(++count<=expected&&entry.isFile()&&names.has(entry.name),'DEPENDENCY_SET_DIRECTORY_MISMATCH');
  }}finally{handle.closeSync();}
  check(count===expected,'DEPENDENCY_SET_DIRECTORY_MISMATCH');
 }
 try{
  canonicalDirectory=fs.realpathSync.native(stagingDirectory);
  check(canonicalDirectory===stagingDirectory,'DEPENDENCY_SET_PATH_INVALID');
  const before=fs.lstatSync(canonicalDirectory,{bigint:true});
  check(before.isDirectory()&&!before.isSymbolicLink(),'DEPENDENCY_SET_PATH_INVALID');
  exactDirectory();let total=0n;
  const members=artifacts.map(artifact=>{
   const candidate=path.join(canonicalDirectory,artifact.name);
   const filePath=fs.realpathSync.native(candidate);
   check(filePath===candidate,'DEPENDENCY_SET_MEMBER_UNSAFE');
   const stat=fs.lstatSync(filePath,{bigint:true});
   check(stat.isFile()&&!stat.isSymbolicLink()&&stat.nlink===1n&&stat.size>0n,'DEPENDENCY_SET_MEMBER_UNSAFE');
   total+=stat.size;check(total<=limit,'DEPENDENCY_SET_SIZE_LIMIT');
   return {artifact,filePath,stat};
  });
  const receipts=members.map(({artifact,filePath,stat})=>{
   const receipt=verifyStagedDependencyArtifact({artifact,filePath});
   check(BigInt(receipt.bytes)===stat.size,'DEPENDENCY_SET_CHANGED');return receipt;
  });
  exactDirectory();
  check(same(before,fs.lstatSync(canonicalDirectory,{bigint:true}))&&fs.realpathSync.native(stagingDirectory)===canonicalDirectory&&
   members.every(m=>same(m.stat,fs.lstatSync(m.filePath,{bigint:true}))&&fs.realpathSync.native(m.filePath)===m.filePath),'DEPENDENCY_SET_CHANGED');
  return Object.freeze({schema:'rc-staged-provider-byte-verification-v1',provider,platform,architecture,version:target.version,
   declaredArtifactsVerified:true,artifactCount:expected,bytes:Number(total),artifacts:Object.freeze(receipts),
   independentProvenanceVerified:false,compatibilityQualified:false,executionAuthorized:false,changesApplied:false});
 }catch(error){
  if(typeof error?.code==='string'&&/^DEPENDENCY_(?:SET|ARTIFACT)_[A-Z_]+$/.test(error.code))throw error;
  throw Object.assign(Error('DEPENDENCY_SET_READ_FAILED'),{code:'DEPENDENCY_SET_READ_FAILED'});
 }
}

// Candidate trust pin from the official Node.js release-keys repository.
// Rotate by reviewed source change, never by accepting a caller's keyring digest.
const nodeReleaseKeyring=Object.freeze(json(root,'tools/node-release-keyring.json'));
check(/^[a-f0-9]{40}$/.test(nodeReleaseKeyring.commit)&&hashPattern.test(nodeReleaseKeyring.sha256),'DEPENDENCY_NODE_KEYRING_PIN_INVALID');
// Shared bounded, descriptor-bound reader for small native installer evidence.
// A local caller explicitly selects the file; these checks establish integrity
// of the read, not authorization or publisher trust.
export function readBoundedNativeEvidence(file,limit,{minimum=1}={}){
 check(Number.isSafeInteger(limit)&&limit>0&&limit<=2*1024*1024&&
  Number.isSafeInteger(minimum)&&minimum>=1&&minimum<=limit,'DEPENDENCY_NODE_EVIDENCE_UNSAFE');
 check(typeof file==='string'&&path.isAbsolute(file)&&path.normalize(file)===file,
  'DEPENDENCY_NODE_EVIDENCE_PATH_INVALID');
 const canonicalFile=fs.realpathSync.native(file);
 check(canonicalFile===file,'DEPENDENCY_NODE_EVIDENCE_UNSAFE');
 const first=fs.lstatSync(canonicalFile,{bigint:true});
 check(first.isFile()&&!first.isSymbolicLink()&&first.nlink===1n&&first.size>=BigInt(minimum)&&first.size<=BigInt(limit),'DEPENDENCY_NODE_EVIDENCE_UNSAFE');
 const data=readPinnedFileSync(canonicalFile,limit,first,'DEPENDENCY_NODE_EVIDENCE_CHANGED');
 check(fs.realpathSync.native(file)===canonicalFile,'DEPENDENCY_NODE_EVIDENCE_CHANGED');
 return data;
}
// Linux verification host can verify signed checksums for any of the four
// target platforms. This is evidence only, not a native install or a release grant.
export function verifyNodeVendorProvenance({target,stagingDirectory,signaturePath,keyringPath}={}){
 check(process.platform==='linux','DEPENDENCY_NODE_VERIFIER_HOST_UNSUPPORTED');
 const {platform,architecture,version}=target??{};
 checkTarget(platform,architecture);
 check(target.provider==='nodejs'&&plainVersion.test(version)&&target.artifacts?.length===1,'DEPENDENCY_NODE_TARGET_INVALID');
 const asset=target.artifacts[0],name='node-v'+version+'-'+(platform==='linux'?'linux-'+architecture+'.tar.xz':architecture+'.msi');
 check(asset.name===name&&asset.digestAlgorithm==='sha256'&&hashPattern.test(asset.digest),'DEPENDENCY_NODE_TARGET_INVALID');
 const keyring=readBoundedNativeEvidence(keyringPath,2*1024*1024);
 check(createHash('sha256').update(keyring).digest('hex')===nodeReleaseKeyring.sha256,'DEPENDENCY_NODE_KEYRING_PIN_MISMATCH');
 const signed=readBoundedNativeEvidence(signaturePath,128*1024);
 const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-gpgv-'));
 try{
  const key=path.join(scratch,'pubring.kbx');
  fs.writeFileSync(key,keyring,{flag:'wx',mode:0o600});
  const result=spawnSync('/usr/bin/gpgv',['--homedir',scratch,'--keyring',key,'--output','-'],{
   input:signed,encoding:'utf8',timeout:15000,maxBuffer:128*1024,windowsHide:true});
  check(!result.error&&result.status===0&&typeof result.stdout==='string','DEPENDENCY_NODE_SIGNATURE_INVALID');
  check(exactNodeChecksum(result.stdout,name)===asset.digest,'DEPENDENCY_NODE_SIGNED_DIGEST_MISMATCH');
  const receipt=verifyStagedProviderArtifacts({target,stagingDirectory,platform,architecture});
  return Object.freeze({...receipt,schema:'rc-node-vendor-proof-v1',vendorSignatureVerified:true,
   keyringCommit:nodeReleaseKeyring.commit,keyringSha256:nodeReleaseKeyring.sha256,
   signedChecksumDigest:asset.digest,independentProvenanceVerified:true,
   compatibilityQualified:false,executionAuthorized:false,changesApplied:false});
 }finally{fs.rmSync(scratch,{recursive:true,force:true});}
}
