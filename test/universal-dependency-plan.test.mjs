import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {orderDependencies,dependencyGraph,createDependencyPlan,observeOsPackage,observeWindowsMachineTool,observeLinuxMachineTool,probeLinuxMachinePath,observeLinuxDotnet,observeWindowsAdditionalTools,groupRequiredProviders,discoverProviderTargets,selectGithubArtifact,resolveLlamaStableArtifact,exactNodeChecksum,selectDotnetArtifacts,selectPythonArtifact,selectCodexArtifacts,exactSourceChecksum,verifyStagedDependencyArtifact,verifyStagedProviderArtifacts,readBoundedNativeEvidence,resolveNativeOsPrerequisites,verifyNodeVendorProvenance} from '../tools/universal-install/dependency-plan.mjs';
import {publicGitHubBackoffStore} from '../tools/universal-install/managed-updates.mjs';
const root=path.resolve(import.meta.dirname,'..');
const read=f=>fs.readFileSync(path.join(root,f),'utf8');
test('GNOME native GUI depends on a declared GdkPixbuf typelib even with no APT recommends',()=>{
 const graph=dependencyGraph({platform:'linux'});
 const gir=graph.find(n=>n.id==='os-gir-gdkpixbuf');
 assert.equal(gir?.package,'gir1.2-gdkpixbuf-2.0');
 assert.deepEqual(gir.requires,['os-python3-gi']);
 assert.ok(graph.find(n=>n.id==='gui-same-owner')?.requires.includes(gir.id));
});
test('dependency graph rejects cycles, unknowns and duplicate ids',()=>{
 assert.throws(()=>orderDependencies([{id:'aa',requires:['bb']},{id:'bb',requires:['aa']}]),/DEPENDENCY_CYCLE/);
 assert.throws(()=>orderDependencies([{id:'aa',requires:['bb']}]),/DEPENDENCY_UNKNOWN/);
 assert.throws(()=>orderDependencies([{id:'aa',requires:[]},{id:'aa',requires:[]}]),/DEPENDENCY_NODE_INVALID/);
});
for(const platform of ['linux','windows'])for(const architecture of ['x64','arm64']){
 test('native dependency plan is ordered and version-pinned: '+platform+' '+architecture,()=>{
  const plan=createDependencyPlan({platform,architecture,observe:n=>({state:n.id==='core-runtime'?'MISSING':'CURRENT_OR_NEWER'})});
  const order=plan.ordered.map(n=>n.id);
  for(const n of plan.ordered)for(const dep of n.requires)assert.ok(order.indexOf(dep)<order.indexOf(n.id),n.id);
  assert.equal(plan.changesApplied,false);assert.equal(plan.installationAuthorized,false);
  assert.equal(plan.completeDependencyClosureAccepted,false);
  assert.equal(plan.ordered.find(n=>n.id==='tunnel-client').targetVersion,JSON.parse(read('tools/tunnel-client-pin.json')).version);
  assert.ok(plan.ordered.find(n=>n.id==='core').blockedBy.includes('core-runtime'));
  assert.ok(plan.ordered.find(n=>n.id==='transfer-mesh').blockedBy.includes('core'));
  assert.ok(!plan.allDeclaredReady);
  assert.equal(dependencyGraph({platform,architecture}).filter(n=>n.id==='core').length,1);
 });
}
const node={mode:'os-package',package:'curl',minimum:'7.68'};
function mock(installed,candidate){
 const calls=[];
 const run=(cmd,args)=>{
  calls.push([cmd,args]);
  if(cmd==='/usr/bin/dpkg-query')return installed===null?{code:1,stdout:'',stderr:'no packages found matching curl'}:{code:0,stdout:args.at(-1)+'|all|install ok installed|'+installed+'\n'};
  if(cmd==='/usr/bin/apt-cache')return {code:0,stdout:'  Candidate: '+(candidate??'(none)')+'\n'};
  assert.equal(cmd,'/usr/bin/dpkg');assert.equal(args[0],'--compare-versions');
  const a=Number(args[1]),b=Number(args[3]);
  return {code:(args[2]==='ge'?a>=b:a<b)?0:1,stdout:''};
 };
 return {run,calls};
}
for(const [installed,candidate,state] of [[null,'8.0','MISSING'],['7.60','8.0','UPDATE_AVAILABLE'],['9.0','8.0','CURRENT_OR_NEWER'],['7.0','7.1','QUALIFIED_TARGET_UNAVAILABLE'],['8.0',null,'INSTALLED_TARGET_UNRESOLVED']]){
 test('read-only APT inventory: '+state,()=>{
  const m=mock(installed,candidate);
  assert.equal(observeOsPackage(node,m.run).state,state);
  assert.ok(m.calls.every(([cmd])=>['/usr/bin/dpkg-query','/usr/bin/apt-cache','/usr/bin/dpkg'].includes(cmd)));
  assert.equal(m.calls[0][1][1],'-f=${Package}|${Architecture}|${Status}|${Version}\n');
 });
}
test('partial dpkg records and failed probes do not count as installed',()=>{
 assert.equal(observeOsPackage(node,()=>({code:0,stdout:'curl|all|deinstall ok config-files|8.0\n'})).state,'REPAIR_REQUIRED');
 assert.equal(observeOsPackage(node,()=>({code:1,stdout:'',stderr:'database failure'})).state,'INVENTORY_UNAVAILABLE');
 assert.equal(observeOsPackage(node,()=>({code:null,unavailable:true})).state,'INVENTORY_UNAVAILABLE');
});
test('native CLI exposes read-only plan and packager embeds contract',()=>{
 const c=JSON.parse(read('installer/universal-install-contract.json'));
 for(const f of [c.dependencyManagement.planner,'installer/universal-install-contract.json','installer/products.json','tools/tunnel-client-pin.json','tools/cua-driver-pin.json']){
  assert.ok(c.requiredEmbeddedCoreFiles.includes(f),f);
  assert.ok(c.requiredSourceFiles.includes(f),f);
 }
 assert.match(read('packaging/unified/prepare.mjs'),/dependencyGraph\(/);
 const nodeVersion=read('tools/build-native-linux-package.sh').match(/^NODE_VERSION=([0-9]+(?:\.[0-9]+){2})$/m);
 assert.equal(nodeVersion?.[1],c.dependencyManagement.linuxNodeVersion);
 if(!['linux','win32'].includes(process.platform)||!['x64','arm64'].includes(process.arch))return;
 const r=spawnSync(process.execPath,[path.join(root,c.nativeInstallAuthority),'--dependency-plan'],{encoding:'utf8',timeout:60000});
 assert.equal(r.status,0,r.stderr);
 const p=JSON.parse(r.stdout);
 assert.equal(p.schema,c.dependencyManagement.schema);
 assert.equal(p.changesApplied,false);
 assert.equal(p.installationAuthorized,false);
});

test('system-wide infrastructure precedes the private runtime and never grants installation',()=>{
 for(const platform of ['linux','windows']){
  const p=createDependencyPlan({platform,observe:n=>({state:n.id==='os-git'?'UPDATE_AVAILABLE':'CURRENT_OR_NEWER'})});
  const group=p.ordered.find(n=>n.id==='system-infrastructure');
  assert.equal(group.scope,'system-wide');
  assert.ok(group.blockedBy.includes('os-git'));
  assert.ok(p.ordered.find(n=>n.id==='core-runtime').blockedBy.includes(group.id));
  assert.equal(p.ordered.find(n=>n.id==='electron-runtime').scope,'package-private');
  assert.equal(p.sharedInfrastructureScope,'system-wide');
  assert.equal(p.systemWideEffectsAccepted,false);
 }
});
test('machine inventory does not execute discovered executables or claim freshness',()=>{
 if(process.platform!=='win32')return;
 const calls=[];
 const r=observeWindowsMachineTool({id:'os-nodejs'},(cmd,args)=>{
  calls.push({cmd,args});
  return {code:0,stdout:'22.23.4'};
 });
 assert.equal(calls.length,1);
 assert.match(calls[0].cmd,/WindowsPowerShell/i);
 assert.match(calls[0].args.at(-1),/Get-Item/);
 assert.equal(r.state,'INSTALLED_TARGET_UNRESOLVED');
 assert.equal(r.provenanceVerified,false);
});

test('system provider outside dpkg is observed without executing it or claiming version provenance',()=>{
 const inspect=p=>p==='/usr/local/bin/node'?{state:'OBSERVED',resolved:'/opt/node-v26.13.1-linux-x64/bin/node'}:{state:'ABSENT'};
 const r=observeLinuxMachineTool({id:'os-nodejs'},inspect);
 assert.equal(r.state,'INSTALLED_TARGET_UNRESOLVED');
 assert.equal(r.observedVersionHint,'26.13.1');
 assert.equal(r.installedVersion,undefined);
 assert.equal(r.provenanceVerified,false);
 const p=createDependencyPlan({platform:'linux',inspectLinuxPath:inspect,run:mock(null,'8.0').run});
 const n=p.ordered.find(x=>x.id==='os-nodejs');
 assert.equal(n.state,'INSTALLED_TARGET_UNRESOLVED');
 assert.ok(n.packageEvidence);
 assert.equal(n.readyForNextStage,false);
});
test('machine providers deduplicate identical targets and block conflicting paths',()=>{
 const same=()=>({state:'OBSERVED',resolved:'/opt/node-v26.13.1-linux-x64/bin/node'});
 assert.equal(observeLinuxMachineTool({id:'os-nodejs'},same).providerCount,1);
 const conflict=observeLinuxMachineTool({id:'os-nodejs'},p=>({state:'OBSERVED',resolved:p}));
 assert.equal(conflict.machineInventoryConflict,true);
 assert.equal(conflict.state,'INVENTORY_REQUIRED');
 assert.equal(observeLinuxMachineTool({id:'os-nodejs'},()=>({state:'UNRESOLVED'})).machineInventoryConflict,true);
});
test('fixed path inventory refuses user-writable or non-system resolved paths',()=>{
 const dir=(uid=0,mode=0o755)=>({uid,mode,isDirectory:()=>true,isFile:()=>false,isSymbolicLink:()=>false});
 const link={uid:0,mode:0o777,isDirectory:()=>false,isFile:()=>false,isSymbolicLink:()=>true};
 const file={uid:0,mode:0o755,isDirectory:()=>false,isFile:()=>true,isSymbolicLink:()=>false};
 const publicPath='/usr/local/bin/node',target='/opt/node-v26.13.1-linux-x64/bin/node';
 const io={lstatSync:p=>p===publicPath?link:p===target?file:dir(),realpathSync:()=>target};
 assert.equal(probeLinuxMachinePath(publicPath,io).state,'OBSERVED');
 assert.equal(probeLinuxMachinePath(publicPath,{...io,realpathSync:()=>'/home/some-user/node'}).state,'UNRESOLVED');
 assert.equal(probeLinuxMachinePath(publicPath,{...io,lstatSync:p=>p==='/opt'?dir(0,0o777):io.lstatSync(p)}).state,'UNRESOLVED');
 assert.equal(probeLinuxMachinePath(publicPath,{...io,lstatSync:p=>p===target?{...file,uid:1000}:io.lstatSync(p)}).state,'UNRESOLVED');
 assert.throws(()=>probeLinuxMachinePath('/tmp/node',io),/DEPENDENCY_MACHINE_PATH_INVALID/);
});
test('dpkg unknown not-installed record is missing rather than damaged',()=>{
 const m=mock(null,'8.0');
 const r=observeOsPackage(node,(cmd,args)=>cmd==='/usr/bin/dpkg-query'?{code:0,stdout:'curl||unknown ok not-installed|\n'}:m.run(cmd,args));
 assert.equal(r.state,'MISSING');
});

test('all 27 owner-required software capabilities are present once, with explicit platform applicability',()=>{
 const expected=["Node.js","npm","npx","Git","PowerShell","Python","Python venv","GitHub CLI (gh)","ripgrep (rg)","uv","uvx","OpenAI Tunnel Client","Cloudflared","Syncthing","Cua Driver","Beszel","Beszel Agent","llama.cpp","llama-server","llama-cli","Tailscale",".NET SDK",".NET Runtime",".NET Desktop Runtime","ASP.NET Core Runtime","Ollama","Codex CLI"];
 const c=JSON.parse(read('installer/universal-install-contract.json')).dependencyManagement;
 assert.deepEqual(c.requiredSoftware.map(x=>x.name),expected);
 for(const platform of ['linux','windows'])for(const architecture of ['x64','arm64']){
  const p=createDependencyPlan({platform,architecture,observe:n=>({state:n.id==='os-uv'?'MISSING':'CURRENT_OR_NEWER'})});
  const required=p.ordered.filter(n=>n.requiredSoftware);
  assert.equal(p.requiredSoftware.total,27);
  assert.equal(required.length,platform==='linux'?26:27);
  assert.equal(new Set(required.map(x=>x.softwareName)).size,required.length);
  assert.ok(required.every(n=>n.scope==='system-wide'));
  const group=p.ordered.find(n=>n.id==='system-infrastructure');
  assert.ok(required.every(n=>group.requires.includes(n.id)));
  assert.ok(group.blockedBy.includes('os-uv'));
  assert.ok(group.blockedBy.includes('os-uvx'));
  assert.equal(p.requiredSoftware.notApplicable.length,platform==='linux'?1:0);
  assert.equal(p.changesApplied,false);
  assert.equal(p.installationAuthorized,false);
 }
});
test('shared software providers and dependency order prevent redundant effects in the declared plan',()=>{
 for(const platform of ['linux','windows']){
  const graph=dependencyGraph({platform});
  const lookup=id=>graph.find(n=>n.id===id);
  for(const [a,b] of [['os-nodejs','os-npm'],['os-npm','os-npx'],['os-python3','os-python-venv'],['os-uv','os-uvx'],['os-tunnel-client','os-cloudflared'],['os-llama-cpp','os-llama-server'],['os-llama-cpp','os-llama-cli'],['os-dotnet-sdk','os-dotnet-runtime'],['os-dotnet-runtime','os-aspnet-runtime'],['os-npm','os-codex']]){
   assert.ok(graph.indexOf(lookup(a))<graph.indexOf(lookup(b)),a+' before '+b);
   assert.ok(lookup(b).requires.includes(a));
  }
  for(const [a,b] of [['os-nodejs','os-npm'],['os-npm','os-npx'],['os-python3','os-python-venv'],['os-uv','os-uvx'],['os-tunnel-client','os-cloudflared'],['os-llama-cpp','os-llama-server'],['os-llama-cpp','os-llama-cli'],['os-dotnet-sdk','os-dotnet-runtime'],['os-dotnet-sdk','os-aspnet-runtime']])
   assert.equal(lookup(a).provider,lookup(b).provider);
  assert.equal(lookup('os-codex').mode,'unqualified-external');
 }
});

test('Linux binary candidates cover the expanded inventory without running discovered programs',()=>{
 const seen=[];
 const p=createDependencyPlan({platform:'linux',run:mock(null,'8.0').run,
  inspectLinuxPath:file=>{seen.push(file);return {state:'OBSERVED',resolved:'/opt/tools/'+file.split('/').at(-1)};},
  inspectLinuxDotnet:()=>({state:'INVENTORY_REQUIRED'})});
 for(const id of ['os-npx','os-gh','os-rg','os-uv','os-uvx','os-tunnel-client','os-cloudflared','os-cua-driver','os-beszel','os-beszel-agent','os-llama-server','os-llama-cli','os-tailscale','os-ollama','os-codex']){
  const n=p.ordered.find(x=>x.id===id);
  assert.equal(n.state,'INSTALLED_TARGET_UNRESOLVED',id);
  assert.equal(n.provenanceVerified,false);
  assert.equal(n.readyForNextStage,false);
 }
 assert.ok(seen.includes('/usr/local/bin/uvx'));
 assert.ok(seen.every(x=>/^\/usr\/(?:local\/)?bin\//.test(x)));
});
test('framework inventory requires a framework-specific marker and does not execute dotnet',()=>{
 const absent=()=>{throw Object.assign(Error('missing'),{code:'ENOENT'});};
 const dir='/usr/share/dotnet/shared/Microsoft.NETCore.App';
 const marker=dir+'/10.0.2/Microsoft.NETCore.App.deps.json';
 const io={lstatSync:p=>p===marker?{uid:0,mode:0o644,size:12,isFile:()=>true,isSymbolicLink:()=>false}:
  (p===dir||marker.startsWith(p+'/')||p==='/')?{uid:0,mode:0o755,isDirectory:()=>true,isSymbolicLink:()=>false}:absent(),
  readdirSync:p=>p===dir?['10.0.2','10.0.3-preview.1']:absent()};
 const r=observeLinuxDotnet({id:'os-dotnet-runtime'},io);
 assert.deepEqual(r.observedVersionHints,['10.0.2']);
 assert.equal(r.state,'INSTALLED_TARGET_UNRESOLVED');
 assert.equal(r.provenanceVerified,false);
 assert.equal(observeLinuxDotnet({id:'os-dotnet-sdk'},io).state,'INVENTORY_REQUIRED');
});
test('Windows batched metadata refuses malformed replies and keeps framework versions unqualified',()=>{
 if(process.platform!=='win32')return;
 let calls=0;
 const r=observeWindowsAdditionalTools((cmd,args)=>{
  calls++;assert.match(cmd,/WindowsPowerShell/i);
  assert.match(args.at(-1),/Microsoft.WindowsDesktop.App/);
  assert.match(args.at(-1),/ReparsePoint/);
  return {code:0,stdout:JSON.stringify({'os-dotnet-desktop':{seen:true,unresolved:false,versions:['10.0.2']},'os-uv':{seen:true,unresolved:false,versions:['invalid'],providerCount:1}})};
 });
 assert.equal(calls,1);
 assert.equal(r['os-dotnet-desktop'].state,'INSTALLED_TARGET_UNRESOLVED');
 assert.equal(r['os-dotnet-desktop'].provenanceVerified,false);
 assert.equal(r['os-uv'],undefined);
 assert.deepEqual(observeWindowsAdditionalTools(()=>({code:1,stdout:''})),{});
});

test('provider plan groups all required capabilities once without implying one artifact per provider',()=>{
 for(const platform of ['linux','windows']){
  const p=createDependencyPlan({platform,observe:n=>({state:n.id==='os-uv'?'MISSING':'CURRENT_OR_NEWER'})});
  const plan=p.providerPlan;
  assert.equal(plan.providerCount,17);
  assert.equal(plan.capabilityCount,platform==='linux'?26:27);
  assert.equal(new Set(plan.ordered.map(g=>g.provider)).size,17);
  const ids=plan.ordered.flatMap(g=>g.capabilityOrder);
  assert.equal(ids.length,new Set(ids).size);
  assert.deepEqual(ids.slice().sort(),p.ordered.filter(n=>n.requiredSoftware).map(n=>n.id).sort());
  const byId=id=>plan.ordered.find(g=>g.provider===id);
  assert.deepEqual(byId('nodejs').capabilityOrder,['os-nodejs','os-npm','os-npx']);
  assert.deepEqual(byId('astral-uv').capabilityOrder,['os-uv','os-uvx']);
  assert.equal(byId('astral-uv').allCapabilitiesReady,false);
  assert.deepEqual(byId('codex-cli').requiresProviders,['nodejs']);
  assert.deepEqual(byId('github-cli').requiresProviders,['git']);
  assert.ok(byId('dotnet').capabilityOrder.includes('os-dotnet-sdk'));
  assert.equal(byId('dotnet').artifactCount,null);
  for(const g of plan.ordered){
   for(const dep of g.requiresProviders)assert.ok(plan.ordered.indexOf(byId(dep))<plan.ordered.indexOf(g));
   assert.equal(g.executionAuthorized,false);
   assert.equal(g.nextAction,'QUALIFY_FRESH_PROVIDER_TARGETS');
  }
  assert.equal(plan.changesApplied,false);
  assert.equal(plan.artifactDeduplicationAccepted,false);
 }
});
test('provider grouping fails closed when contracting an acyclic capability graph creates a provider cycle',()=>{
 const row=(id,provider,requires)=>({id,provider,requires,requiredSoftware:true,scope:'system-wide',readyForNextStage:false,state:'MISSING'});
 assert.throws(()=>groupRequiredProviders([row('aa','one',[]),row('bb','two',['aa']),row('cc','one',['bb'])]),/DEPENDENCY_CYCLE/);
 assert.throws(()=>groupRequiredProviders([row('aa','one',['zz'])]),/DEPENDENCY_PROVIDER_UNKNOWN_PREREQUISITE/);
});
test('provider grouping preserves external prerequisite blockers',()=>{
 const p=createDependencyPlan({platform:'linux',observe:n=>({state:n.id==='os-curl'?'MISSING':'CURRENT_OR_NEWER'})});
 const node=p.providerPlan.ordered.find(g=>g.provider==='github-cli');
 assert.ok(node.externalPrerequisites.includes('os-curl'));
 assert.ok(node.blockedExternalPrerequisites.includes('os-curl'));
 assert.equal(node.allCapabilitiesReady,false);
});

// Match the parsed HTTPS origin, not a substring of an attacker-controlled URL.
function catalogHost(url,host){
 try{
  const parsed=new URL(url);
  return parsed.protocol==='https:'&&parsed.hostname===host&&!parsed.username&&!parsed.password;
 }catch{return false;}
}
function catalogFixture(url,body){
 return {ok:true,redirected:false,url,headers:{get:()=>null},body:(async function*(){yield Buffer.from(JSON.stringify(body));})()};
}
test('fresh target discovery is bounded, deduplicated and never qualifies metadata as an artifact',async()=>{
 const calls=[],options=[];
 const p=await discoverProviderTargets({platform:'linux',architecture:'x64',fetcher:async(url,opt)=>{
  calls.push(url);options.push(opt);
  let body={draft:false,prerelease:false,tag_name:'v1.2.3'};
  if(catalogHost(url,'nodejs.org'))body=[
   {version:'v27.0.0',lts:false,npm:'12.0.0',files:['linux-x64']},
   {version:'v26.1.0',lts:'LTS',npm:'11.1.0',files:['linux-arm64']},
   {version:'v24.10.0',lts:'LTS',npm:'11.0.0',files:['linux-x64']},
   {version:'v24.9.0',lts:'LTS',npm:'10.0.0',files:['linux-x64']}];
  if(catalogHost(url,'www.python.org'))body=[{name:'Python 3.15.0',version:3,is_published:true,pre_release:true},{name:'Python 3.14.10',version:3,is_published:true,pre_release:false},{name:'Python 3.14.9',version:3,is_published:true,pre_release:false}];
  if(url.includes('/git/git/tags'))body=[{name:'v2.99.0-rc1'},{name:'v2.56.1'},{name:'v2.56.0'}];
  if(catalogHost(url,'builds.dotnet.microsoft.com'))body={'releases-index':[
   {'release-type':'sts','support-phase':'active','channel-version':'11.0','latest-release':'11.0.1','latest-sdk':'11.0.101'},
   {'release-type':'lts','support-phase':'eol','channel-version':'8.0','latest-release':'8.0.99','latest-sdk':'8.0.999'},
   {'release-type':'lts','support-phase':'active','channel-version':'10.0','latest-release':'10.0.2','latest-sdk':'10.0.102'}]};
  if(catalogHost(url,'registry.npmjs.org'))body={name:'@openai/codex',version:'1.2.3',dist:{integrity:'sha512-'+Buffer.alloc(64).toString('base64')}};
  if(url.includes('llama.cpp'))body={draft:false,prerelease:false,tag_name:'b1234'};
  return catalogFixture(url,body);
 }});
 assert.equal(p.providerCount,17);
 assert.equal(p.discovered,15);
 assert.equal(calls.filter(u=>u.includes('henrygd/beszel')).length,1);
 assert.ok(options.every(o=>o.redirect==='error'&&o.credentials==='omit'&&o.cache==='no-store'));
 const byId=id=>p.ordered.find(r=>r.provider===id);
 assert.equal(byId('nodejs').version,'24.10.0');
 assert.equal(byId('nodejs').assetName,'node-v24.10.0-linux-x64.tar.xz');
 assert.equal(byId('dotnet').version,'10.0.2');
 assert.equal(byId('dotnet').sdkVersion,'10.0.102');
 assert.equal(byId('llama-cpp').version,'b1234');
 assert.equal(byId('git').version,'2.56.1');
 assert.equal(byId('git').versionPolicy,'highest-stable-tag-in-first-upstream-page');
 assert.equal(byId('python').version,'3.14.10');
 assert.equal(byId('tailscale').version,'1.2.3');
 assert.equal(byId('openai-tunnel-bundle').status,'SOURCE_PIN_ONLY');
 assert.ok(p.ordered.every(r=>!r.executionAuthorized&&!r.compatibilityQualified&&!r.provenanceVerified));
 assert.equal(p.allTargetsQualified,false);assert.equal(p.installationAuthorized,false);
});
test('release discovery rejects redirects, prereleases, invalid metadata and oversized bodies',async()=>{
 const p=await discoverProviderTargets({platform:'windows',architecture:'arm64',fetcher:async(url)=>{
  if(catalogHost(url,'nodejs.org'))return {...catalogFixture(url,[]),redirected:true};
  if(catalogHost(url,'builds.dotnet.microsoft.com'))return {...catalogFixture(url,{}),headers:{get:()=>String(5*1024*1024)}};
  if(catalogHost(url,'registry.npmjs.org'))return catalogFixture(url,{name:'other',version:'1.0.0'});
  if(url.includes('llama.cpp'))return catalogFixture(url,{draft:false,prerelease:false,tag_name:'b1234'});
  return catalogFixture(url,{draft:false,prerelease:true,tag_name:'v1.2.3'});
 }});
 assert.equal(p.discovered,1);
 assert.equal(p.ordered.find(r=>r.provider==='nodejs').status,'CATALOG_UNAVAILABLE_OR_INVALID');
 assert.equal(p.ordered.find(r=>r.provider==='dotnet').status,'CATALOG_UNAVAILABLE_OR_INVALID');
 assert.equal(p.ordered.find(r=>r.provider==='codex-cli').status,'CATALOG_UNAVAILABLE_OR_INVALID');
 assert.ok(p.ordered.every(r=>Array.isArray(r.artifacts)));
 assert.deepEqual(p.ordered.find(r=>r.provider==='codex-cli').artifacts,[]);
 assert.equal(p.ordered.find(r=>r.provider==='codex-cli').artifact,null);
 assert.ok(p.ordered.every(r=>!r.executionAuthorized));
});

test('llama semver release is accepted without dropping historical build tag support',async()=>{
 const p=await discoverProviderTargets({platform:'linux',fetcher:async(url)=>catalogFixture(url,
  {draft:false,prerelease:false,tag_name:'v1.1.0'})});
 assert.equal(p.ordered.find(r=>r.provider==='llama-cpp').version,'1.1.0');
 assert.equal(p.ordered.find(r=>r.provider==='llama-cpp').compatibilityQualified,false);
});

test('exact release asset selection binds name, release, OS architecture, URL and SHA256',()=>{
 const name='gh_2.106.0_linux_amd64.tar.gz',url='https://github.com/cli/cli/releases/download/v2.106.0/'+name;
 const good={name,state:'uploaded',browser_download_url:url,digest:'sha256:'+'a'.repeat(64),size:2000,id:42};
 const value={draft:false,prerelease:false,tag_name:'v2.106.0',assets:[good]};
 const args={value,provider:'github-cli',platform:'linux',architecture:'x64',version:'2.106.0',tag:'v2.106.0',repo:'cli/cli'};
 const r=selectGithubArtifact(args);
 assert.equal(r.name,name);assert.equal(r.digest,'a'.repeat(64));
 assert.equal(r.artifactBytesVerified,false);assert.equal(r.independentProvenanceVerified,false);
 for(const bad of [{...good,browser_download_url:'https://example.com/'+name},{...good,digest:null},{...good,state:'new'},{...good,size:0}]){
  assert.equal(selectGithubArtifact({...args,value:{...value,assets:[bad]}}),null);
 }
 assert.equal(selectGithubArtifact({...args,architecture:'arm64'}),null);
 assert.equal(selectGithubArtifact({...args,value:{...value,assets:[good,good]}}),null);
 assert.throws(()=>selectGithubArtifact({...args,repo:'other/cli'}),/DEPENDENCY_ASSET_RELEASE_IDENTITY_INVALID/);
});
test('Node exact checksum metadata rejects missing or duplicate matches',()=>{
 const name='node-v26.13.1-linux-x64.tar.xz',line='a'.repeat(64)+'  '+name;
 assert.equal(exactNodeChecksum(line+'\n',name),'a'.repeat(64));
 assert.throws(()=>exactNodeChecksum(line+'\n'+line,name),/DEPENDENCY_NODE_CHECKSUM_NOT_UNIQUE/);
 assert.throws(()=>exactNodeChecksum(line,name.replace('x64','arm64')),/DEPENDENCY_NODE_CHECKSUM_NOT_UNIQUE/);
 assert.throws(()=>exactNodeChecksum(line,'../'+name),/DEPENDENCY_NODE_CHECKSUM_INVALID/);
});
test('live discovery contract preserves source pins and checksum metadata without execution authority',async()=>{
 const p=await discoverProviderTargets({platform:'linux',fetcher:async(url)=>{
  if(url.endsWith('/SHASUMS256.txt'))return {ok:true,redirected:false,url,headers:{get:()=>null},body:(async function*(){yield Buffer.from('b'.repeat(64)+'  node-v26.13.1-linux-x64.tar.xz\n');})()};
  return catalogFixture(url,catalogHost(url,'nodejs.org')?[{version:'v26.13.1',lts:'LTS',npm:'11.20.0',files:['linux-x64']}]:{});
 }});
 const node=p.ordered.find(r=>r.provider==='nodejs');
 assert.equal(node.artifact.digest,'b'.repeat(64));
 assert.equal(node.artifact.independentProvenanceVerified,false);
 assert.equal(node.artifact.executionAuthorized,false);
 assert.equal(p.artifactIdentities,3);
 assert.equal(p.ordered.find(r=>r.provider==='openai-tunnel-bundle').artifact.cloudflaredDigest.length,64);
 assert.equal(p.installationAuthorized,false);
});

test('dotnet binds all applicable SDK and framework artifacts to exact release metadata',()=>{
 const candidate={version:'10.0.15',sdkVersion:'10.0.404',channel:'10.0'};
 for(const platform of ['linux','windows'])for(const architecture of ['x64','arm64']){
  const rid=(platform==='linux'?'linux':'win')+'-'+architecture,ext=platform==='linux'?'tar.gz':'exe';
  const rows=[['sdk','dotnet-sdk','Sdk',candidate.sdkVersion],['runtime','dotnet-runtime','Runtime',candidate.version],
   ['aspnetcore-runtime','aspnetcore-runtime','aspnetcore/Runtime',candidate.version],['windowsdesktop','windowsdesktop-runtime','WindowsDesktop',candidate.version]];
  const release={'release-version':candidate.version};
  for(const [key,prefix,dir,version] of rows){
   release[key]={version,files:[{rid,name:prefix+'-'+rid+'.'+ext,
    url:'https://builds.dotnet.microsoft.com/dotnet/'+dir+'/'+version+'/'+prefix+'-'+version+'-'+rid+'.'+ext,hash:'a'.repeat(128)}]};
  }
  const value={'channel-version':'10.0',releases:[release]},args={value,candidate,platform,architecture};
  const a=selectDotnetArtifacts(args);
  assert.equal(a.length,platform==='linux'?3:4);
  assert.equal(new Set(a.map(x=>x.capability)).size,a.length);
  assert.ok(a.every(x=>x.digestAlgorithm==='sha512'&&!x.executionAuthorized&&!x.independentProvenanceVerified));
  const bad=structuredClone(value);bad.releases[0].runtime.files[0].url='https://example.com/file';
  assert.throws(()=>selectDotnetArtifacts({...args,value:bad}),/DEPENDENCY_DOTNET_ASSET_INVALID/);
  const missing=structuredClone(value);delete missing.releases[0].runtime;
  assert.throws(()=>selectDotnetArtifacts({...args,value:missing}),/DEPENDENCY_DOTNET_COMPONENT_INVALID/);
 }
});
test('python source archives are not installers and Windows artifact identity is architecture-specific',()=>{
 const candidate={version:'3.15.2',releaseId:'1170'},release='https://www.python.org/api/v2/downloads/release/1170/';
 for(const [platform,architecture,name] of [['linux','x64','Python-3.15.2.tar.xz'],['windows','x64','python-3.15.2-amd64.exe'],['windows','arm64','python-3.15.2-arm64.exe']]){
  const url='https://www.python.org/ftp/python/3.15.2/'+name;
  const a={url,release,is_source:platform==='linux',sha256_sum:'a'.repeat(64),filesize:123,sigstore_bundle_file:url+'.sigstore'};
  const args={value:[a],candidate,platform,architecture},r=selectPythonArtifact(args);
  assert.equal(r.name,name);assert.equal(r.delivery,platform==='linux'?'source-build-required':'native-installer');
  assert.equal(r.executionAuthorized,false);
  assert.throws(()=>selectPythonArtifact({...args,value:[a,a]}),/DEPENDENCY_PYTHON_ASSET_NOT_UNIQUE/);
 }
});
test('codex requires both exact wrapper and platform-native alias with matching SRI',()=>{
 const v='0.172.0',nativeVersion=v+'-win32-arm64',integrity='sha512-'+Buffer.alloc(64).toString('base64');
 const pkg=version=>({name:'@openai/codex',version,dist:{tarball:'https://registry.npmjs.org/@openai/codex/-/codex-'+version+'.tgz',integrity}});
 const wrapper={...pkg(v),optionalDependencies:{'@openai/codex-win32-arm64':'npm:@openai/codex@'+nativeVersion}};
 const native={...pkg(nativeVersion),os:['win32'],cpu:['arm64']};
 const args={wrapper,native,candidate:{version:v},platform:'windows',architecture:'arm64'};
 const a=selectCodexArtifacts(args);
 assert.deepEqual(a.map(x=>x.role),['wrapper','native']);
 assert.ok(a.every(x=>x.digest.length===128&&!x.executionAuthorized));
 assert.throws(()=>selectCodexArtifacts({...args,native:{...native,cpu:['x64']}}),/DEPENDENCY_CODEX_NATIVE_INVALID/);
 assert.throws(()=>selectCodexArtifacts({...args,wrapper:{...wrapper,optionalDependencies:{}}}),/DEPENDENCY_CODEX_ALIAS_INVALID/);
 assert.throws(()=>selectCodexArtifacts({...args,native:{...native,dist:{...native.dist,tarball:'https://example.com/f.tgz'}}}),/DEPENDENCY_CODEX_ASSET_INVALID/);
});
test('git exact source checksums are unique and never imply signed-manifest verification',()=>{
 const name='git-2.56.1.tar.xz',line='a'.repeat(64)+'  '+name;
 assert.equal(exactSourceChecksum(line,name),'a'.repeat(64));
 assert.throws(()=>exactSourceChecksum(line+'\n'+line,name),/DEPENDENCY_GIT_CHECKSUM_NOT_UNIQUE/);
 assert.throws(()=>exactSourceChecksum(line,'../'+name),/DEPENDENCY_GIT_CHECKSUM_INVALID/);
});

test('signed Ubuntu installer CI uses the same Noble runner as its package repositories',()=>{
 const y=read('.github/workflows/unified-installer-pilot.yml');
 assert.match(y,/os: \[ubuntu-24\.04, windows-latest\]/);
 assert.doesNotMatch(y,/os: \[ubuntu-latest, windows-latest\]/);
 assert.match(y,/test "\$\{VERSION_ID:-\}" = 24\.04/);
 assert.match(y,/test "\$\{VERSION_CODENAME:-\}" = noble/);
 assert.match(y,/\/etc\/apt\/sources\.list\.d\/ubuntu\.sources/);
 assert.match(y,/grep -Eq '\^Suites:\.\*noble'/);
 assert.match(y,/Signed-By: \/usr\/share\/keyrings\/ubuntu-archive-keyring\.gpg/);
 assert.match(y,/APT::Update::Error-Mode=any/);
 assert.doesNotMatch(y,/rc012-official-ubuntu\.sources/);
});

for(const algorithm of ['sha256','sha512'])test('staged dependency verifies exact '+algorithm+' bytes without authorizing effects',()=>{
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-bytes-'));
 try{
  const file=path.join(dir,'fixture.tgz'),bytes=Buffer.alloc(131073,42);
  fs.writeFileSync(file,bytes,{flag:'wx',mode:0o600});
  const digest=createHash(algorithm).update(bytes).digest('hex');
  const a={name:'fixture.tgz',digestAlgorithm:algorithm,digest,size:bytes.length};
  const receipt=verifyStagedDependencyArtifact({artifact:a,filePath:file});
  assert.deepEqual(receipt,{name:a.name,digestAlgorithm:algorithm,digest,bytes:bytes.length,artifactBytesVerified:true,independentProvenanceVerified:false,executionAuthorized:false});
  assert.ok(Object.isFrozen(receipt));
  const {size,...withoutSize}=a;
  assert.equal(verifyStagedDependencyArtifact({artifact:withoutSize,filePath:file}).bytes,size);
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:{...a,size:size+1},filePath:file}),/DEPENDENCY_ARTIFACT_SIZE_MISMATCH/);
  fs.writeFileSync(file,Buffer.alloc(bytes.length,43));
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_DIGEST_MISMATCH/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('staged dependency denies invalid metadata and noncanonical or wrong-name paths',()=>{
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-bytes-'));
 try{
  const file=path.join(dir,'fixture.tgz'),a={name:'fixture.tgz',digestAlgorithm:'sha256',digest:'a'.repeat(64)};
  for(const artifact of [{...a,name:'../fixture.tgz'},{...a,digestAlgorithm:'md5'},{...a,digest:'a'},{...a,size:0},{...a,size:16*1024**3+1}])
   assert.throws(()=>verifyStagedDependencyArtifact({artifact,filePath:file}),/DEPENDENCY_ARTIFACT_IDENTITY_INVALID/);
  for(const filePath of ['fixture.tgz',dir+path.sep+'.'+path.sep+'fixture.tgz',path.join(dir,'wrong.tgz')])
   assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath}),/DEPENDENCY_ARTIFACT_PATH_INVALID/);
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_READ_FAILED/);
  fs.writeFileSync(file,'');
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_FILE_UNSAFE/);
  fs.unlinkSync(file);fs.mkdirSync(file);
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_FILE_UNSAFE/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('staged dependency denies hardlinked files and symlink aliases',{skip:process.platform==='win32'},()=>{
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-bytes-'));
 try{
  const file=path.join(dir,'fixture.tgz'),a={name:'fixture.tgz',digestAlgorithm:'sha256',digest:'a'.repeat(64)};
  fs.writeFileSync(file,'content');
  const alias=path.join(dir,'alias.tgz');fs.linkSync(file,alias);
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_FILE_UNSAFE/);
  fs.unlinkSync(alias);fs.unlinkSync(file);fs.writeFileSync(alias,'content');fs.symlinkSync(alias,file);
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_FILE_UNSAFE/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('staged digest/evidence readers reject alias ancestors before reading bytes',{skip:process.platform==='win32'},()=>{
 const rootDir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-root-'));
 const dir=path.join(rootDir,'actual'),alias=path.join(rootDir,'alias');
 try{
  fs.mkdirSync(dir);
  const bytes=Buffer.from('canonical descriptor-bound bytes');
  const file=path.join(dir,'fixture.tgz');
  fs.writeFileSync(file,bytes);
  fs.symlinkSync(dir,alias,'dir');
  const candidate=path.join(alias,'fixture.tgz');
  const artifact={name:'fixture.tgz',digestAlgorithm:'sha256',digest:createHash('sha256').update(bytes).digest('hex')};
  assert.throws(()=>verifyStagedDependencyArtifact({artifact,filePath:candidate}),/DEPENDENCY_ARTIFACT_FILE_UNSAFE/);
  assert.throws(()=>readBoundedNativeEvidence(candidate,4096),/DEPENDENCY_NODE_EVIDENCE_UNSAFE/);
  assert.equal(verifyStagedDependencyArtifact({artifact,filePath:file}).bytes,bytes.length);
  assert.deepEqual(readBoundedNativeEvidence(file,4096),bytes);
 }finally{fs.rmSync(rootDir,{recursive:true,force:true});}
});
test('staged dependency rejects a file changed during the hash read',t=>{
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-bytes-'));
 try{
  const file=path.join(dir,'fixture.tgz'),bytes=Buffer.alloc(131073,42);
  fs.writeFileSync(file,bytes);
  const a={name:'fixture.tgz',digestAlgorithm:'sha256',digest:createHash('sha256').update(bytes).digest('hex')};
  const read=fs.readSync;let changed=false;
  t.mock.method(fs,'readSync',(...args)=>{
   const n=read(...args);
   if(!changed){changed=true;fs.writeFileSync(file,bytes);fs.utimesSync(file,0,0);}
   return n;
  });
  assert.throws(()=>verifyStagedDependencyArtifact({artifact:a,filePath:file}),/DEPENDENCY_ARTIFACT_CHANGED/);
  assert.equal(changed,true);
 }finally{t.mock.restoreAll();fs.rmSync(dir,{recursive:true,force:true});}
});

function stagedProviderFixture(provider='codex-cli',platform='linux',architecture='x64'){
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'rc-dep-set-'));
 const version='1.2.3',sdkVersion='1.2.4',suffix=(platform==='windows'?'win32':'linux')+'-'+architecture;
 const rid=(platform==='windows'?'win':'linux')+'-'+architecture,ext=platform==='windows'?'exe':'tar.gz';
 const specs=provider==='codex-cli'?[{name:'codex-'+version+'.tgz',version,role:'wrapper'},
  {name:'codex-'+version+'-'+suffix+'.tgz',version:version+'-'+suffix,role:'native'}]:provider==='dotnet'?
  [['os-dotnet-sdk','dotnet-sdk',sdkVersion],['os-dotnet-runtime','dotnet-runtime',version],['os-aspnet-runtime','aspnetcore-runtime',version],
   ...(platform==='windows'?[['os-dotnet-desktop','windowsdesktop-runtime',version]]:[])].map(([capability,prefix,v])=>({capability,name:prefix+'-'+v+'-'+rid+'.'+ext,version:v})):
  [{name:'fixture.tgz'}];
 const artifacts=specs.map((a,i)=>{
  const bytes=Buffer.alloc(131073,i+1),digestAlgorithm=provider==='nodejs'?'sha256':'sha512';
  fs.writeFileSync(path.join(dir,a.name),bytes,{flag:'wx',mode:0o600});
  return {...a,digestAlgorithm,digest:createHash(digestAlgorithm).update(bytes).digest('hex'),size:bytes.length};
 });
 return {dir,target:{provider,platform,architecture,version,sdkVersion,status:'DISCOVERED_NOT_QUALIFIED',
  compatibilityQualified:false,provenanceVerified:false,executionAuthorized:false,artifacts},platform,architecture};
}
for(const [provider,platform,count] of [['nodejs','linux',1],['codex-cli','linux',2],['dotnet','linux',3],['dotnet','windows',4]])
 test('staged provider set verifies all declared '+provider+' '+platform+' members without effects',()=>{
  const f=stagedProviderFixture(provider,platform);
  try{
   const r=verifyStagedProviderArtifacts({...f,stagingDirectory:f.dir});
   assert.equal(r.artifactCount,count);assert.equal(r.bytes,count*131073);assert.equal(r.declaredArtifactsVerified,true);
   assert.equal(r.independentProvenanceVerified,false);assert.equal(r.compatibilityQualified,false);assert.equal(r.executionAuthorized,false);
   assert.ok(Object.isFrozen(r)&&Object.isFrozen(r.artifacts)&&r.artifacts.every(Object.isFrozen));
  }finally{fs.rmSync(f.dir,{recursive:true,force:true});}
 });
test('staged provider set rejects partial, duplicate, wrong-role and wrong-platform declarations',()=>{
 const f=stagedProviderFixture();
 try{
  const [a,b]=f.target.artifacts,run=target=>verifyStagedProviderArtifacts({...f,target,stagingDirectory:f.dir});
  for(const artifacts of [[a],[a,a],[a,{...b,role:'wrapper'}],[a,{...b,name:'../outside.tgz'}]])
   assert.throws(()=>run({...f.target,artifacts}),/DEPENDENCY_SET_MEMBERS_INVALID/);
  assert.throws(()=>run({...f.target,architecture:'arm64'}),/DEPENDENCY_SET_TARGET_INVALID/);
  assert.throws(()=>run({...f.target,executionAuthorized:true}),/DEPENDENCY_SET_TARGET_INVALID/);
 }finally{fs.rmSync(f.dir,{recursive:true,force:true});}
});
test('staged provider rejects symlink/junction alias to its declared staging root',{skip:process.platform==='win32'},()=>{
 const f=stagedProviderFixture(),alias=f.dir+'-alias';
 try{
  fs.symlinkSync(f.dir,alias,'dir');
  assert.throws(()=>verifyStagedProviderArtifacts({...f,stagingDirectory:alias}),/DEPENDENCY_SET_PATH_INVALID/);
  assert.equal(verifyStagedProviderArtifacts({...f,stagingDirectory:f.dir}).artifactCount,2);
 }finally{fs.rmSync(alias,{force:true});fs.rmSync(f.dir,{recursive:true,force:true});}
});
test('staged provider set rejects extra, absent and corrupt members',()=>{
 const f=stagedProviderFixture(),run=()=>verifyStagedProviderArtifacts({...f,stagingDirectory:f.dir});
 try{
  const extra=path.join(f.dir,'extra.tgz');fs.writeFileSync(extra,'extra');
  assert.throws(run,/DEPENDENCY_SET_DIRECTORY_MISMATCH/);fs.unlinkSync(extra);
  const file=path.join(f.dir,f.target.artifacts[1].name);fs.writeFileSync(file,Buffer.alloc(131073,99));
  assert.throws(run,/DEPENDENCY_ARTIFACT_DIGEST_MISMATCH/);fs.unlinkSync(file);
  assert.throws(run,/DEPENDENCY_SET_DIRECTORY_MISMATCH/);
 }finally{fs.rmSync(f.dir,{recursive:true,force:true});}
});
test('staged provider set rejects mutation of a previously verified member during later hashing',t=>{
 const f=stagedProviderFixture(),first=path.join(f.dir,f.target.artifacts[0].name);
 const second=fs.statSync(path.join(f.dir,f.target.artifacts[1].name),{bigint:true});
 try{
  const read=fs.readSync;let changed=false;
  t.mock.method(fs,'readSync',(...args)=>{
   const n=read(...args),st=fs.fstatSync(args[0],{bigint:true});
   if(!changed&&st.dev===second.dev&&st.ino===second.ino){changed=true;fs.utimesSync(first,0,0);}return n;
  });
  assert.throws(()=>verifyStagedProviderArtifacts({...f,stagingDirectory:f.dir}),/DEPENDENCY_SET_CHANGED/);assert.equal(changed,true);
 }finally{t.mock.restoreAll();fs.rmSync(f.dir,{recursive:true,force:true});}
});


test('native APT solver consumes only declared OS-owned prerequisites, once, without effects',()=>{
 const calls=[];
 const opts={platform:'linux',run:(cmd,args)=>{calls.push({cmd,args});return {code:0,stdout:'0 upgraded, 0 newly installed, 0 to remove'};}};
 const first=resolveNativeOsPrerequisites(opts),second=resolveNativeOsPrerequisites(opts);
 assert.deepEqual(first,second);
 assert.equal(first.state,'SOLVER_FEASIBLE');
 assert.equal(first.installationAuthorized,false);
 assert.equal(first.changesApplied,false);
 assert.equal(first.catalogFreshnessVerified,false);
 assert.equal(first.completeDependencyClosureAccepted,false);
 assert.equal(calls.length,2);
 assert.deepEqual(calls[0],calls[1]);
 assert.equal(calls[0].cmd,'/usr/bin/apt-get');
 assert.deepEqual(calls[0].args.slice(0,5),['--simulate','--no-remove','--no-install-recommends','install','--']);
 for(const name of ['libc6','ca-certificates','gpgv','curl','libx11-6','python3-gi'])assert.ok(first.packages.includes(name),name);
 for(const name of ['nodejs','npm','git','python3'])assert.ok(!first.packages.includes(name),name);
 assert.equal(new Set(first.packages).size,first.packages.length);
});

test('native APT solver failure, removal proposal, unavailable runner and unqualified Windows fail closed',()=>{
 const resolve=run=>resolveNativeOsPrerequisites({platform:'linux',run});
 assert.equal(resolve(()=>({code:100,stdout:''})).state,'SOLVER_REJECTED');
 assert.equal(resolve(()=>({code:0,stdout:'Remv curl [8.0]\n'})).state,'SOLVER_REJECTED');
 assert.equal(resolve(()=>({code:null,unavailable:true})).state,'SOLVER_UNAVAILABLE');
 const w=resolveNativeOsPrerequisites({platform:'windows',run:()=>assert.fail('no Windows provider qualified yet')});
 assert.equal(w.state,'NOT_QUALIFIED');
 assert.equal(w.installationAuthorized,false);
});

test('native dependency CLI includes the native solver receipt without authorizing install',()=>{
 if(!['linux','win32'].includes(process.platform)||!['x64','arm64'].includes(process.arch))return;
 const cli=JSON.parse(read('installer/universal-install-contract.json')).nativeInstallAuthority;
 const r=spawnSync(process.execPath,[path.join(root,cli),'--dependency-plan'],{encoding:'utf8',timeout:90000});
 assert.equal(r.status,0,r.stderr);
 const p=JSON.parse(r.stdout),s=p.nativeOsResolution;
 assert.equal(s.schema,'rc-native-os-resolution-v1');
 assert.equal(s.changesApplied,false);
 assert.equal(s.installationAuthorized,false);
 assert.equal(s.completeDependencyClosureAccepted,false);
 assert.equal(p.installationAuthorized,false);
});

test('native dpkg inventory selects only the requested architecture or all, never a foreign package',()=>{
 const pkg={mode:'os-package',package:'libc6',minimum:'2.31'};
 const observe=(rows,architecture='x64',target='2.43')=>{
  const calls=[];
  const m=mock('2.43',target);
  const result=observeOsPackage(pkg,(cmd,args)=>{
   calls.push([cmd,args]);
   if(cmd==='/usr/bin/dpkg-query')return {code:0,stdout:rows.join('\n')+'\n'};
   return m.run(cmd,args);
  },architecture);
  return {result,calls};
 };
 const native='libc6|amd64|install ok installed|2.43';
 const foreign='libc6|i386|install ok installed|9.99';
 const arm='libc6|arm64|install ok installed|2.42';
 const universal='libc6|all|install ok installed|2.43';
 const a=observe([foreign,native]);
 assert.equal(a.result.state,'CURRENT_OR_NEWER');
 assert.equal(a.result.installedVersion,'2.43');
 assert.deepEqual(a.calls.find(([cmd])=>cmd==='/usr/bin/apt-cache')[1],['policy','libc6:amd64']);
 assert.equal(observe([foreign]).result.state,'MISSING');
 assert.equal(observe([universal]).result.state,'CURRENT_OR_NEWER');
 const b=observe([native,arm],'arm64');
 assert.equal(b.result.installedVersion,'2.42');
 assert.equal(b.result.state,'UPDATE_AVAILABLE');
 assert.deepEqual(b.calls.find(([cmd])=>cmd==='/usr/bin/apt-cache')[1],['policy','libc6:arm64']);
 for(const rows of [[native,native],[native,universal],[native,'unexpected|i386|install ok installed|2.43'],[native,'malformed']])
  assert.equal(observe(rows).result.state,'INVENTORY_UNAVAILABLE');
});

test('llama stable release uses only its digest-bound same-commit upstream build for every platform',async()=>{
 const repo='ggml-org/llama.cpp',api='https://api.github.com/repos/'+repo,stable='v1.1.0',tag='b12774',commit='a'.repeat(40);
 const body=Buffer.from(tag+'\n'),digest=createHash('sha256').update(body).digest('hex');
 const asset=(release,name,size,hash,id)=>({name,state:'uploaded',browser_download_url:'https://github.com/'+repo+'/releases/download/'+release+'/'+name,digest:'sha256:'+hash,size,id});
 const pointer=asset(stable,'nightly-tag.txt',body.length,digest,1);
 const value={draft:false,prerelease:false,tag_name:stable,assets:[pointer]};
 const builds=['llama-'+tag+'-bin-ubuntu-x64.tar.gz','llama-'+tag+'-bin-ubuntu-arm64.tar.gz','llama-'+tag+'-bin-win-cpu-x64.zip','llama-'+tag+'-bin-win-cpu-arm64.zip'];
 const nightly={draft:false,prerelease:true,tag_name:tag,assets:builds.map((n,i)=>asset(tag,n,100,'b'.repeat(64),i+2))};
 const candidate={version:'1.1.0',releaseTag:stable};
 const request=async url=>url===api+'/releases/tags/'+tag?nightly:{sha:commit};
 const fetcher=async(url,opts)=>{assert.equal(url,pointer.browser_download_url);assert.equal(opts.credentials,'omit');return {ok:true,url,redirected:false,status:200,headers:{get:()=>null},body:(async function*(){yield body;})()};};
 for(const [i,[platform,architecture]] of [['linux','x64'],['linux','arm64'],['windows','x64'],['windows','arm64']].entries()){
  const r=await resolveLlamaStableArtifact({value,candidate,platform,architecture,request,fetcher});
  assert.equal(r.name,builds[i]);assert.equal(r.buildTag,tag);assert.equal(r.stableReleaseTag,stable);
  assert.equal(r.upstreamCommit,commit);assert.equal(r.executionAuthorized,false);assert.equal(r.independentProvenanceVerified,false);
 }
 const args={value,candidate,platform:'linux',architecture:'x64',request,fetcher};
 await assert.rejects(()=>resolveLlamaStableArtifact({...args,request:async url=>url.endsWith('/commits/'+tag)?{sha:'c'.repeat(40)}:request(url)}),/DEPENDENCY_LLAMA_BUILD_COMMIT_MISMATCH/);
 await assert.rejects(()=>resolveLlamaStableArtifact({...args,value:{...value,assets:[pointer,pointer]}}),/DEPENDENCY_LLAMA_POINTER_INVALID/);
 await assert.rejects(()=>resolveLlamaStableArtifact({...args,value:{...value,assets:[{...pointer,digest:'sha256:'+'d'.repeat(64)}]}}),/DEPENDENCY_LLAMA_POINTER_DIGEST/);
 await assert.rejects(()=>resolveLlamaStableArtifact({...args,fetcher:async()=>({status:302,headers:{get:()=> 'https://example.com/pointer'}})}),/DEPENDENCY_LLAMA_POINTER_REDIRECT_INVALID/);
 const cdn='https://release-assets.githubusercontent.com/pointer';
 const redirected=await resolveLlamaStableArtifact({...args,fetcher:async(url,opts)=>url===pointer.browser_download_url?
  {status:302,headers:{get:()=>cdn}}:{ok:true,url,status:200,redirected:false,body:(async function*(){yield body;})()}});
 assert.equal(redirected.name,builds[0]);
 await assert.rejects(()=>resolveLlamaStableArtifact({...args,request:async url=>url===api+'/releases/tags/'+tag?{...nightly,assets:[]}:request(url)}),/DEPENDENCY_LLAMA_BUILD_ASSET_UNAVAILABLE/);
});

test('provider discovery stops queued GitHub requests on rate limit, but continues independent catalogs',async()=>{
 const calls=[];
 const p=await discoverProviderTargets({platform:'linux',fetcher:async(url,opt)=>{
  calls.push(url);
  if(new URL(url).origin==='https://api.github.com'){
   return {status:403,ok:false,headers:{get:k=>k==='x-ratelimit-remaining'?'0':k==='x-ratelimit-reset'?String(Math.floor(Date.now()/1000)+600):null}};
  }
  if(catalogHost(url,'registry.npmjs.org'))return catalogFixture(url,{name:'@openai/codex',version:'1.2.3',dist:{integrity:'sha512-'+Buffer.alloc(64).toString('base64')}});
  return catalogFixture(url,{});
 }});
 assert.equal(calls.filter(u=>u.startsWith('https://api.github.com/')).length,1);
 assert.ok(calls.some(u=>catalogHost(u,'registry.npmjs.org')));
 assert.equal(p.ordered.find(r=>r.provider==='codex-cli').status,'DISCOVERED_NOT_QUALIFIED');
 assert.ok(p.ordered.filter(r=>r.status==='CATALOG_RATE_LIMITED').length>1);
 assert.ok(Date.parse(p.githubRetryAt)>Date.now());
 assert.equal(p.installationAuthorized,false);
});
test('provider discovery serializes GitHub metadata body consumption and stops after successful final quota request',async()=>{
 let active=0,peak=0,githubCalls=0;
 const p=await discoverProviderTargets({platform:'linux',fetcher:async(url)=>{
  if(!url.startsWith('https://api.github.com/'))return catalogFixture(url,{});
  githubCalls++;active++;peak=Math.max(peak,active);
  const body=url.includes('/git/git/tags')?[{name:'v2.56.1'}]:{draft:false,prerelease:false,tag_name:'v1.2.3'};
  const n=githubCalls;
  return {ok:true,status:200,url,redirected:false,headers:{get:k=>k==='x-ratelimit-remaining'?(n===2?'0':'1'):k==='x-ratelimit-reset'?String(Math.floor(Date.now()/1000)+600):null},body:(async function*(){try{await new Promise(r=>setImmediate(r));yield Buffer.from(JSON.stringify(body));}finally{active--;}})()};
 }});
 assert.equal(githubCalls,2);assert.equal(peak,1);assert.ok(p.githubRetryAt);
 assert.ok(p.ordered.some(r=>r.status==='DISCOVERED_NOT_QUALIFIED'));
 assert.ok(p.ordered.some(r=>r.status==='CATALOG_RATE_LIMITED'));
 assert.equal(p.allTargetsQualified,false);
});

test('discovery reuses durable updater quota state across separate invocations without contacting GitHub early',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-dependency-quota-'));
 try{
  const file=path.join(dir,'public-github-api-backoff.json');
  let time=1800000000000,calls=0,other=0;
  const run=()=>discoverProviderTargets({platform:'linux',now:()=>time,githubQuota:publicGitHubBackoffStore({file}),fetcher:async url=>{
   if(new URL(url).origin==='https://api.github.com'){
    calls++;
    return {status:429,ok:false,headers:{get:k=>k==='retry-after'?'120':null}};
   }
   other++;return catalogFixture(url,{});
  }});
  const a=await run();
  assert.equal(calls,1);assert.equal(Date.parse(a.githubRetryAt),time+120000);
  assert.equal(publicGitHubBackoffStore({file}).read(time),time+120000);
  time+=60000;const b=await run();
  assert.equal(calls,1);assert.equal(a.githubRetryAt,b.githubRetryAt);
  assert.ok(other>0);assert.equal(b.installationAuthorized,false);
  time+=60001;await run();assert.equal(calls,2);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('untrusted quota state blocks GitHub without blocking other vendor catalogs',async()=>{
 let github=0,other=0;
 const p=await discoverProviderTargets({platform:'linux',githubQuota:{read(){throw Error('untrusted');}},fetcher:async url=>{
  if(new URL(url).origin==='https://api.github.com')github++;else other++;
  return catalogFixture(url,{});
 }});
 assert.equal(github,0);assert.ok(other>0);
 assert.equal(p.githubBackoffStateUnavailable,true);
 assert.ok(p.ordered.some(x=>x.status==='CATALOG_BACKOFF_UNAVAILABLE'));
 assert.equal(p.installationAuthorized,false);
});

test('Node vendor verifier rejects wrong target and unpinned keyring without invoking GPG',{skip:process.platform!=='linux'},()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-node-vendor-test-'));
 try{
  const keyringPath=path.join(dir,'untrusted.kbx'),signaturePath=path.join(dir,'SHASUMS256.txt.asc');
  fs.writeFileSync(keyringPath,'not the official keyring');fs.writeFileSync(signaturePath,'unsigned');
  const target={provider:'nodejs',platform:'linux',architecture:'x64',version:'26.13.1',
   artifacts:[{name:'node-v26.13.1-linux-x64.tar.xz',digestAlgorithm:'sha256',digest:'a'.repeat(64)}]};
  assert.throws(()=>verifyNodeVendorProvenance({target:{...target,provider:'git'},stagingDirectory:dir,signaturePath,keyringPath}),/DEPENDENCY_NODE_TARGET_INVALID/);
  assert.throws(()=>verifyNodeVendorProvenance({target,stagingDirectory:dir,signaturePath,keyringPath}),/DEPENDENCY_NODE_KEYRING_PIN_MISMATCH/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('Windows ARM64 Node index ZIP marker is only a candidate hint; exact MSI checksum is mandatory',async()=>{
 const version='26.13.1',asset='node-v'+version+'-arm64.msi',digest='a'.repeat(64);
 const run=body=>discoverProviderTargets({platform:'windows',architecture:'arm64',fetcher:async url=>{
  if(url.endsWith('/SHASUMS256.txt'))return {ok:true,redirected:false,url,headers:{get:()=>null},body:(async function*(){yield Buffer.from(body);})()};
  return catalogFixture(url,catalogHost(url,'nodejs.org')?[{version:'v'+version,lts:'Lithium',npm:'11.20.0',files:['win-arm64-zip']}]:{});
 }});
 const good=(await run(digest+'  '+asset+'\n')).ordered.find(r=>r.provider==='nodejs');
 assert.equal(good.version,version);assert.equal(good.artifacts.length,1);assert.equal(good.artifact.name,asset);
 assert.equal(good.artifact.digest,digest);assert.equal(good.artifact.independentProvenanceVerified,false);
 assert.equal(good.executionAuthorized,false);
 const absent=(await run(digest+'  node-v'+version+'-win-arm64.zip\n')).ordered.find(r=>r.provider==='nodejs');
 assert.equal(absent.artifacts.length,0);assert.equal(absent.executionAuthorized,false);
});

test('Windows portable machine inventory recognizes existing fixed paths and refuses duplicates without granting provenance',()=>{
 if(process.platform!=='win32')return;
 const r=observeWindowsAdditionalTools((cmd,args)=>{
  const source=args.at(-1);
  for(const n of ['gh','rg','uv','uvx'])assert.ok(source.includes('RCGlobalTools/bin/'+n+'.exe'));
  assert.match(source,/providerCount/);
  assert.match(source,/ReparsePoint/);
  return {code:0,stdout:JSON.stringify({
   'os-uv':{seen:true,unresolved:false,versions:[],providerCount:1},
   'os-uvx':{seen:true,unresolved:true,versions:[],providerCount:2},
   'os-rg':{seen:true,unresolved:false,versions:[],providerCount:2},
   'os-gh':{seen:false,unresolved:true,versions:[],providerCount:0}
  })};
 });
 assert.equal(r['os-uv'].state,'INSTALLED_TARGET_UNRESOLVED');
 assert.equal(r['os-uv'].provenanceVerified,false);
 assert.equal(r['os-uvx'].state,'INVENTORY_REQUIRED');
 assert.equal(r['os-uvx'].machineInventoryConflict,true);
 assert.equal(r['os-uvx'].providerCount,2);
 assert.equal(r['os-rg'],undefined);
 assert.equal(r['os-gh'].machineInventoryConflict,true);
});

test('catalog fixture origin classification rejects substring, credential and scheme confusion',()=>{
 assert.equal(catalogHost('https://nodejs.org/dist/index.json','nodejs.org'),true);
 for(const invalid of [
  'http://nodejs.org/dist/index.json',
  'https://nodejs.org.evil.invalid/dist/index.json',
  'https://nodejs.org@evil.invalid/dist/index.json',
  'https://evil.invalid/x/nodejs.org',
  'not a url'
 ]) assert.equal(catalogHost(invalid,'nodejs.org'),false,invalid);
});
