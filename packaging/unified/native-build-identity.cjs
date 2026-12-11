'use strict';
// A single native build identity across Core, GUI and release metadata.
// Version numbers live in release data; the engine does not encode a train,
// developer, machine or prerelease sequence in its control flow.
const fs=require('node:fs');
const path=require('node:path');
const STABLE_INTENT='stable-version-no-promote';
const SEMVER=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-dev\.([1-9]\d*))?$/;
const deny=()=>{throw Error('NATIVE_BUILD_IDENTITY_DENIED');};

function parseVersion(raw){
  if(typeof raw!=='string')return null;
  const m=SEMVER.exec(raw);
  if(!m)return null;
  const parts=m.slice(1,4).map(Number);
  const dev=m[4]===undefined?null:Number(m[4]);
  if(!parts.every(Number.isSafeInteger)||
    (dev!==null&&!Number.isSafeInteger(dev)))return null;
  return Object.freeze({raw,major:parts[0],minor:parts[1],
    patch:parts[2],development:dev!==null,sequence:dev});
}

function verifyBuildIdentity({
  coreVersion,guiVersion,lockVersion,lockRootVersion,runtimeVersion,train
}={}){
  const candidate=parseVersion(coreVersion);
  const prerelease=parseVersion(train?.targetPrerelease);
  const firstStable=parseVersion(train?.firstStable);
  if(!candidate||!prerelease||!firstStable
    ||prerelease.development||firstStable.development
    ||firstStable.major!==prerelease.major
    ||firstStable.minor!==prerelease.minor
    ||firstStable.patch<=prerelease.patch
    ||train?.train!==prerelease.major+'.'+prerelease.minor
    ||[guiVersion,lockVersion,lockRootVersion,runtimeVersion,
      train?.sourceVersion].some(v=>v!==coreVersion)
    ||train?.schema!=='rc-suite-release-train-v1'
    ||train.channel!=='development'
    ||train.status!=='INTEGRATION_CANDIDATE_NOT_FINAL'
    ||train.isStable!==false
    ||train.publishApproved!==false
    ||train.autoupdateApproved!==false
    ||train.installedPromotionApproved!==false
    ||train.releaseTag!==null)
    deny();
  const stable=!candidate.development
    &&coreVersion===firstStable.raw;
  const development=candidate.development
    &&candidate.major===prerelease.major
    &&candidate.minor===prerelease.minor
    &&candidate.patch===prerelease.patch;
  if((!stable&&!development)
    ||(stable?train.nativeBuildIntent!==STABLE_INTENT
      :Object.hasOwn(train,'nativeBuildIntent')))
    deny();
  return Object.freeze({
    version:coreVersion,
    buildIntent:stable?STABLE_INTENT:'development-no-promote',
    publicationApproved:false,installationApproved:false
  });
}

function inspectNativeBuildIdentity(root){
  const read=p=>JSON.parse(fs.readFileSync(path.join(root,p),'utf8'));
  const core=read('package.json'),gui=read('packaging/unified/package.json');
  const lock=read('packaging/unified/package-lock.json');
  const version=parseVersion(core.version);
  if(!version)deny();
  const trainFile='docs/release-train-'+version.major+'.'+version.minor+'.json';
  const runtime=fs.readFileSync(path.join(root,'src/runtime-version.mjs'),'utf8')
    .match(/^export const CORE_VERSION='([^'\r\n]+)';$/m)?.[1];
  return verifyBuildIdentity({
    coreVersion:core.version,guiVersion:gui.version,
    lockVersion:lock.version,lockRootVersion:lock.packages?.['']?.version,
    runtimeVersion:runtime,train:read(trainFile)
  });
}

// Product installer payloads include executable dependencies and signed
// resource material, never test executables or manual QA entrypoints.
// This is an archive policy, not a feature flag or a host permission.
function isPackagedRuntimeFile(relativePath){
  if(typeof relativePath!=='string'||relativePath.length<1
    ||relativePath.includes('\\')||relativePath.startsWith('/')
    ||relativePath.split('/').some(v=>!v||v==='.'||v==='..'))
    deny();
  if(!relativePath.startsWith('tools/'))return true;
  return !(
    /^tools\/qa-[A-Za-z0-9._-]+\.(?:mjs|js|cjs|sh|ps1)$/.test(relativePath)
    ||/(?:^|\/)test\.(?:mjs|js|cjs)$/.test(relativePath)
    ||/\.test\.(?:mjs|js|cjs)$/.test(relativePath)
    ||/(?:^|\/)test-[A-Za-z0-9._-]+\.py$/.test(relativePath)
  );
}

module.exports={
  verifyBuildIdentity,inspectNativeBuildIdentity,isPackagedRuntimeFile,
  STABLE_INTENT
};
