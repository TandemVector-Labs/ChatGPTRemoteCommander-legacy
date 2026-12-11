import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import catalogContract from './workspace-catalog.cjs';
import buildIdentity from './native-build-identity.cjs';
import {dependencyGraph} from '../../tools/universal-install/dependency-plan.mjs';

const dir=path.dirname(fileURLToPath(import.meta.url));
const repo=path.resolve(dir,'../..');
const stage=path.join(dir,'.stage');
// One native installer family (NSIS/DEB), one cross-OS contract and one
// disposable source-transaction QA helper; never create a second live install.
const unifiedContract=JSON.parse(fs.readFileSync(
  path.join(repo,'installer/universal-install-contract.json'),'utf8'));
// Release metadata determines the train. A new version must not need a
// developer to edit JavaScript release-selection logic.
const declaredVersion=JSON.parse(fs.readFileSync(
  path.join(repo,'package.json'),'utf8')).version;
const declaredTrain=/^((?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\./
  .exec(declaredVersion)?.[1];
if(unifiedContract.schema!=='rc-unified-installer-v1' ||
   unifiedContract.product!=='ChatGPTRemoteCommander' ||
   unifiedContract.sourceTrain!==declaredTrain ||
   unifiedContract.nativeCandidateRoot!=='packaging/unified' ||
   unifiedContract.qaTransactionHelper!=='tools/universal-install/engine.mjs' ||
   unifiedContract.nativeInstallAuthority!=='tools/universal-install/native-cli.mjs' ||
   unifiedContract.nativeTransactionalEngine?.entrypoint!==unifiedContract.nativeInstallAuthority ||
   unifiedContract.nativeTransactionalEngine?.commonCoordinator!=='tools/universal-install/native-transaction.mjs' ||
   unifiedContract.nativeTransactionalEngine?.journal!=='tools/universal-install/native-journal.mjs' ||
   unifiedContract.nativeTransactionalEngine?.osAdapter!=='tools/universal-install/native-os-adapters.mjs' ||
   unifiedContract.nativeTransactionalEngine?.manifestGenerator!=='tools/universal-install/native-manifest.mjs' ||
   unifiedContract.nativeTransactionalEngine?.provenanceModule!=='packaging/unified/owner-pinned-provenance.mjs' ||
   unifiedContract.nativeTransactionalEngine?.initialInstallNeedsHistoricalPackage!==false ||
   unifiedContract.nativeTransactionalEngine?.ownerIndependentProvenanceRequired!==true ||
   unifiedContract.nativeTransactionalEngine?.coreCutoverAllowed!==false ||
   unifiedContract.nativeTransactionalEngine?.initialInstallIsLiveOwnerHostAccepted!==false ||
   !Array.isArray(unifiedContract.requiredEmbeddedCoreFiles) ||
   unifiedContract.requiredEmbeddedCoreFiles.length<5 ||
   unifiedContract.presentation?.crossOsVisualParityAccepted!==false)
  throw Error('UNIFIED_CANDIDATE_CONTRACT_INVALID');
for(const platform of ['linux','windows'])for(const architecture of ['x64','arm64'])
  dependencyGraph({base:repo,platform,architecture});
const core=path.join(stage,'core');
const runGit=(args)=>execFileSync('git',args,{
  cwd:repo,encoding:'utf8',env:{...process.env,GIT_NO_LAZY_FETCH:'1'},timeout:20000
}).trim();
const head=runGit(['rev-parse','HEAD']);
const tree=runGit(['rev-parse','HEAD^{tree}']);
if(!/^[0-9a-f]{40}$/.test(head)||!/^[0-9a-f]{40}$/.test(tree))
  throw Error('UNIFIED_GIT_SOURCE_INVALID');
const touched=runGit(['status','--porcelain=v1','--','src','tools','assets','vendor','extensions','config.json','package.json']);
if(touched)throw Error('UNIFIED_SOURCE_UNCOMMITTED: '+touched.slice(0,300));
const versionIdentityDirty=runGit(['status','--porcelain=v1','--',
  'docs/release-train-0.12.json','packaging/unified/package.json',
  'packaging/unified/package-lock.json','packaging/unified/native-build-identity.cjs',
  'installer/products.json','installer/universal-install-contract.json']);
if(versionIdentityDirty)throw Error('UNIFIED_VERSION_IDENTITY_UNCOMMITTED');
// Reject invalid release identity before modifying the derived stage.
const build=buildIdentity.inspectNativeBuildIdentity(repo);
if(fs.existsSync(core)){
  const marker=path.join(core,'source-manifest.json');
  if(!fs.existsSync(marker)||![1,2].includes(JSON.parse(fs.readFileSync(marker,'utf8')).schema))
    throw Error('UNIFIED_STAGE_UNKNOWN_CONTENT_REFUSED');
  fs.rmSync(core,{recursive:true,force:true});
}
fs.mkdirSync(core,{recursive:true});
const tar=path.join(stage,'committed-core.tar');
if(fs.existsSync(tar))throw Error('UNIFIED_ARCHIVE_PREEXISTS');
try{
  execFileSync('git',['-c','core.autocrlf=false','archive','--format=tar','--output',tar,head,
    'src','tools','vendor','assets','config.json','package.json',
    'installer/universal-install-contract.json','installer/products.json',
    'packaging/unified/owner-pinned-provenance.mjs',
    'packaging/unified/migration-preflight.mjs',
    // Preflight must be self-contained in the exact source-pinned native Core.
    'packaging/unified/package.json',
    'packaging/unified/owner-dpapi-profile-recovery.ps1',
    'packaging/unified/owner-systemd-creds-profile-recovery.sh'],{
      cwd:repo,timeout:30000,env:{...process.env,GIT_NO_LAZY_FETCH:'1'}
    });
  execFileSync('tar',['-xf',tar,'-C',core],{timeout:30000});
}finally{if(fs.existsSync(tar))fs.rmSync(tar);}
const entries=[];
function walk(root, rel=''){
  for(const e of fs.readdirSync(path.join(root,rel),{withFileTypes:true})){
    const current=rel?rel+'/'+e.name:e.name;
    if(e.isSymbolicLink())throw Error('UNIFIED_SOURCE_SYMLINK '+current);
    if(e.isDirectory()){
      const at=path.join(root,current);
      fs.chmodSync(at,fs.lstatSync(at).mode&~0o022);
      walk(root,current);
    }
    else if(e.isFile())entries.push(current);
    else throw Error('UNIFIED_SOURCE_SPECIAL '+current);
  }
}
walk(core);
entries.sort();
// The product installer contains runtime code, not source QA entrypoints.
// This pruning changes only the derived, disposable build directory; the
// canonical source and its Git provenance remain intact.
const developmentOnly=entries.filter(rel=>!buildIdentity.isPackagedRuntimeFile(rel));
for(const rel of developmentOnly){
  const at=path.join(core,rel),st=fs.lstatSync(at);
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)
    throw Error('NATIVE_BUILD_RESOURCE_UNTRUSTED');
  fs.unlinkSync(at);
}
if(developmentOnly.length){
  const retained=entries.filter(rel=>buildIdentity.isPackagedRuntimeFile(rel));
  entries.length=0;
  entries.push(...retained);
}
// The SOURCE archive owns file bytes. Normalize derived staging permissions
// before Electron / native dpkg packaging, independent of host umask.
for(const rel of entries){
  const at=path.join(core,rel),mode=fs.lstatSync(at).mode;
  fs.chmodSync(at,mode&~0o022);
}
fs.chmodSync(core,fs.lstatSync(core).mode&~0o022);
const required=['src/server-v0.3.mjs','package.json','config.json'];
if(!required.every(p=>entries.includes(p)) ||
   !unifiedContract.requiredEmbeddedCoreFiles.every(p=>entries.includes(p)) ||
   new Set(unifiedContract.requiredEmbeddedCoreFiles).size!==unifiedContract.requiredEmbeddedCoreFiles.length ||
   entries.length<10)
  throw Error('UNIFIED_SOURCE_INCOMPLETE');
const hash=p=>createHash('sha256').update(fs.readFileSync(path.join(core,p))).digest('hex');
const pkg=JSON.parse(fs.readFileSync(path.join(core,'package.json'),'utf8'));
const runtimeVersionText=fs.readFileSync(path.join(core,'src/runtime-version.mjs'),'utf8');
const runtimeVersion=runtimeVersionText.match(/^export const CORE_VERSION='([^'\r\n]+)';$/m)?.[1];
if(runtimeVersion!==pkg.version||pkg.version!==build.version)
  throw Error('UNIFIED_RUNTIME_HEALTH_VERSION_MISMATCH');
const manifest={schema:2,head,tree,count:entries.length,
  files:Object.fromEntries(entries.map(p=>[p,hash(p)])),
  packaging:'unified-pilot-no-promotion',
  ...(build.buildIntent===buildIdentity.STABLE_INTENT?{buildIntent:build.buildIntent}:{})};
fs.writeFileSync(path.join(core,'source-manifest.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});
fs.chmodSync(path.join(core,'source-manifest.json'),0o644);
console.log('UNIFIED_SOURCE_PREPARED',JSON.stringify({head,tree,count:entries.length,version:pkg.version,buildIntent:build.buildIntent}));

// Same catalog consumed by native Control Centers; stage only committed bytes.
// This is a GUI resource, not another Core authority or install permission.
const catalogRaw=execFileSync('git',['show',head+':installer/products.json'],{
  cwd:repo,timeout:20000,maxBuffer:16384,env:{...process.env,GIT_NO_LAZY_FETCH:'1'}
});
const catalogDoc=JSON.parse(catalogRaw.toString('utf8'));
catalogContract.projectAddons(catalogDoc,'linux');
catalogContract.projectAddons(catalogDoc,'win32');
const catalogDir=path.join(stage,'catalog');
if(!fs.existsSync(catalogDir))fs.mkdirSync(catalogDir);
const catalogStat=fs.lstatSync(catalogDir);
if(!catalogStat.isDirectory()||catalogStat.isSymbolicLink())throw Error('WORKSPACE_CATALOG_STAGE_UNSAFE');
const catalogFile=path.join(catalogDir,'products.json');
const catalogReceipt=path.join(catalogDir,'source.json');
for(const target of [catalogFile,catalogReceipt]){
  if(fs.existsSync(target)){
    const st=fs.lstatSync(target);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)throw Error('WORKSPACE_CATALOG_STAGE_UNSAFE');
  }
}
const catalogHash=createHash('sha256').update(catalogRaw).digest('hex');
for(const [target,bytes] of [[catalogFile,catalogRaw],[catalogReceipt,JSON.stringify({head,tree,sha256:catalogHash})+'\n']]){
  const pending=target+'.pending';
  fs.writeFileSync(pending,bytes,{flag:'wx'});
  fs.renameSync(pending,target);
}
console.log('WORKSPACE_CATALOG_PREPARED',JSON.stringify({head,sha256:catalogHash,readOnly:true}));

// The companion is an OPTIONAL signed-installer resource, never part of the
// authoritative public Core archive or its scope/capability manifest.
const companionRoot=path.join(stage,'companion');
const companionMarker=path.join(companionRoot,'source-manifest.json');
const companionPath=path.join(companionRoot,'extensions','chatgpt-companion');
const companionTar=path.join(stage,'companion-source.tar');
if(fs.existsSync(companionRoot)){
  if(fs.lstatSync(companionRoot).isSymbolicLink()
    ||!fs.existsSync(companionMarker)
    ||JSON.parse(fs.readFileSync(companionMarker,'utf8')).kind!=='COMMANDER_OPTIONAL_BROWSER_COMPANION')
    throw Error('OPTIONAL_COMPANION_STAGE_UNKNOWN_CONTENT_REFUSED');
  fs.rmSync(companionRoot,{recursive:true,force:true});
}
if(fs.existsSync(companionTar))throw Error('OPTIONAL_COMPANION_ARCHIVE_PREEXISTS');
const extensionTree=runGit(['ls-tree','-r',head,'--','extensions/chatgpt-companion']);
const listed=extensionTree.split('\n').filter(Boolean);
if(listed.length<7||listed.length>20||listed.some(line=>!/^10064[04] blob [0-9a-f]{40}\textensions\/chatgpt-companion\/[A-Za-z0-9._-]+$/.test(line)))
  throw Error('OPTIONAL_COMPANION_GIT_TREE_UNSAFE');
fs.mkdirSync(companionRoot,{recursive:true});
try{
  execFileSync('git',['-c','core.autocrlf=false','archive','--format=tar',
    '--output',companionTar,head,'extensions/chatgpt-companion'],{
    cwd:repo,timeout:30000,env:{...process.env,GIT_NO_LAZY_FETCH:'1'}
  });
  execFileSync('tar',['-xf',companionTar,'-C',companionRoot],{timeout:30000});
}finally{if(fs.existsSync(companionTar))fs.rmSync(companionTar);}
const companionFiles=[];
function companionWalk(at,rel=''){
  for(const e of fs.readdirSync(path.join(at,rel),{withFileTypes:true})){
    const name=rel?rel+'/'+e.name:e.name;
    if(e.isSymbolicLink()||!e.isFile())throw Error('OPTIONAL_COMPANION_FILE_TYPE_DENIED '+name);
    companionFiles.push(name);
  }
}
companionWalk(companionPath);
const requiredCompanion=[
  'manifest.json','background.js','content.js','protocol.js',
  'popup.html','popup.js','popup.css','README.md'
];
if(companionFiles.length!==listed.length||
   !requiredCompanion.every(f=>companionFiles.includes(f))||
   companionFiles.length!==requiredCompanion.length)
  throw Error('OPTIONAL_COMPANION_SOURCE_INCOMPLETE');
const companionManifest={
  schema:1,kind:'COMMANDER_OPTIONAL_BROWSER_COMPANION',head,tree,
  count:companionFiles.length,
  files:Object.fromEntries(companionFiles.sort().map(f=>[
    'extensions/chatgpt-companion/'+f,
    createHash('sha256').update(fs.readFileSync(path.join(companionPath,f))).digest('hex')
  ]))
};
fs.writeFileSync(companionMarker,JSON.stringify(companionManifest,null,2)+'\n',{flag:'wx'});
console.log('OPTIONAL_COMPANION_STAGED',JSON.stringify({
  head,count:companionFiles.length,scope:'unprivileged-browser-only',
  insideCore:false
}));
