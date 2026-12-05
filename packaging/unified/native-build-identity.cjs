'use strict';
// Version identity for building only. Never an install or publication grant.
const fs=require('node:fs');
const path=require('node:path');
const DEV=/^0\.12\.0-dev\.[1-9][0-9]*$/;
const STABLE_INTENT='stable-version-no-promote';
function verifyBuildIdentity({coreVersion,guiVersion,lockVersion,lockRootVersion,runtimeVersion,train}={}){
  const stable=coreVersion==='0.12.1';
  if(typeof coreVersion!=='string'||((!DEV.test(coreVersion)||coreVersion.trim()!==coreVersion)&&!stable)
    ||[guiVersion,lockVersion,lockRootVersion,runtimeVersion,train?.sourceVersion].some(v=>v!==coreVersion)
    ||train?.schema!=='rc-suite-release-train-v1'||train.train!=='0.12'
    ||train.targetPrerelease!=='0.12.0'||train.firstStable!=='0.12.1'
    ||train.channel!=='development'||train.status!=='INTEGRATION_CANDIDATE_NOT_FINAL'
    ||train.isStable!==false||train.publishApproved!==false
    ||train.autoupdateApproved!==false||train.installedPromotionApproved!==false||train.releaseTag!==null
    ||(stable?train.nativeBuildIntent!==STABLE_INTENT:Object.hasOwn(train,'nativeBuildIntent')))
    throw Error('RC012_NATIVE_BUILD_IDENTITY_DENIED');
  return Object.freeze({version:coreVersion,buildIntent:stable?STABLE_INTENT:'development-no-promote',
    publicationApproved:false,installationApproved:false});
}
function inspectNativeBuildIdentity(root){
  const read=p=>JSON.parse(fs.readFileSync(path.join(root,p),'utf8'));
  const core=read('package.json'),gui=read('packaging/unified/package.json');
  const lock=read('packaging/unified/package-lock.json');
  const runtime=fs.readFileSync(path.join(root,'src/runtime-version.mjs'),'utf8')
    .match(/^export const CORE_VERSION='([^'\r\n]+)';$/m)?.[1];
  return verifyBuildIdentity({coreVersion:core.version,guiVersion:gui.version,
    lockVersion:lock.version,lockRootVersion:lock.packages?.['']?.version,
    runtimeVersion:runtime,train:read('docs/release-train-0.12.json')});
}
module.exports={verifyBuildIdentity,inspectNativeBuildIdentity,STABLE_INTENT};
