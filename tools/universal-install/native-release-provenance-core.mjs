// Read-only evidence gate for the first native release. This is deliberately
// not a publisher, a tag creator, an installer or an owner approval.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {inspectNativeReleaseInventory} from './native-release-inventory.mjs';
import {verifySignedNativeRelease,createOwnerPrivateNativeScratch} from './signed-native-provenance.mjs';

const VERSION='0.12.1';
const TAG='v'+VERSION;
const deny=()=>{throw Error('RC012_NATIVE_RELEASE_PAIR_PROVENANCE_DENIED');};

export async function verifyTaggedNativePair({version,tag,expectedCommit,directory}={}, {run}={}){
 if(version!==VERSION||tag!==TAG||typeof expectedCommit!=='string'||
   expectedCommit.length!==40||!/^[a-f0-9]{40}$/.test(expectedCommit)||
   typeof directory!=='string'||!path.isAbsolute(directory))deny();
 const inventory=await inspectNativeReleaseInventory({version,directory});
 const root=fs.realpathSync.native(directory);
 const scratch=createOwnerPrivateNativeScratch('rc012-release-pair-');
 const created=[];
 try{
  fs.chmodSync(scratch,0o700);
  const receipts=[];
  for(const asset of inventory.assets){
   const windows=asset.name.endsWith('-Windows-x64.exe');
   const platform=windows?'windows':'linux';
   const candidatePath=path.join(root,asset.name);
   const manifestPath=path.join(scratch,platform+'.json');
   const sha256=asset.digest.slice('sha256:'.length);
   fs.writeFileSync(manifestPath,JSON.stringify({schema:1,sourceHead:expectedCommit,
     platform:windows?'win32':'linux',candidate:{sha256,bytes:asset.size}}),
     {flag:'wx',mode:0o600});
   created.push(manifestPath);
   const proof=verifySignedNativeRelease({manifestPath,candidatePath,expectedCommit,
     platform,expectedReleaseTag:tag},{run});
   if(proof.signedCandidateVerified!==true||proof.sourceHead!==expectedCommit||
     proof.sourceRef!=='refs/tags/'+tag||proof.candidateSha256!==sha256)deny();
   receipts.push({name:asset.name,platform,bytes:asset.size,sha256,proof});
  }
  // Both independent verifications must describe the same intact final pair.
  // This is a byte readback, not a guarantee of later publisher-side isolation.
  const final=await inspectNativeReleaseInventory({version,directory});
  if(JSON.stringify(final)!==JSON.stringify(inventory))deny();
  return {schema:'rc012-native-release-pair-provenance-v1',version,tag,
   sourceHead:expectedCommit,sourceRef:'refs/tags/'+tag,assets:receipts,
   provenanceVerified:true,publicationApproved:false,installationApproved:false,
   liveCoreChanged:false,tagResolutionVerified:false};
 }finally{
  for(const file of created)fs.unlinkSync(file);
  fs.rmdirSync(scratch);
 }
}

