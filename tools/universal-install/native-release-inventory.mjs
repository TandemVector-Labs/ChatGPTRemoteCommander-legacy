// File inventory only: no release approval, signing, installation or publishing.
import fs from 'node:fs';
import path from 'node:path';
import {hashBoundNativeCandidate} from './signed-native-provenance.mjs';
import {fileURLToPath} from 'node:url';
import {nativeV012ReleaseAssetSet,nativeV012DevCandidateAssetSet} from './release-admission-0.12.mjs';

const deny=()=>{throw Error('RC012_NATIVE_RELEASE_INVENTORY_DENIED');};
export async function inspectNativeReleaseInventory({version,directory,channel='stable'}={}){
 const pattern=channel==='stable'?/^0\.12\.(?:0|[1-9][0-9]*)$/:
   channel==='development'?/^0\.12\.0-dev\.[1-9][0-9]*$/:null;
 if(!pattern||typeof version!=='string'||!pattern.test(version)
    ||typeof directory!=='string'||!path.isAbsolute(directory))deny();
 // A final-leaf lstat does not reject symlink/junction ancestors.
 const canonical=fs.realpathSync.native(directory);
 const expected=path.normalize(directory);
 if(process.platform==='win32'
      ?canonical.toLowerCase()!==expected.toLowerCase()
      :canonical!==expected)deny();
 // Bind the inventory to one canonical staging directory and a stable
 // membership epoch. An attacker must not insert/delete/rename assets after
 // the initial readdir snapshot while their separately hashed bytes pass.
 const root=fs.lstatSync(canonical,{bigint:true});
 if(!root.isDirectory()||root.isSymbolicLink()
    ||(process.platform!=='win32'
      &&(root.uid!==BigInt(process.getuid())||(root.mode&0o022n)!==0n)))deny();
 const recheckRoot=()=>{
  const latest=fs.lstatSync(canonical,{bigint:true});
  if(!latest.isDirectory()||latest.isSymbolicLink()
     ||latest.dev!==root.dev||latest.ino!==root.ino
     ||latest.mode!==root.mode||latest.mtimeNs!==root.mtimeNs||latest.ctimeNs!==root.ctimeNs
     ||(process.platform!=='win32'
       &&(latest.uid!==root.uid||(latest.mode&0o022n)!==0n))
     ||fs.realpathSync.native(directory)!==canonical)deny();
 };
 const entries=fs.readdirSync(canonical,{withFileTypes:true});
 recheckRoot();
 const names=['Remote-Commander-Unified-'+version+'-Windows-x64.exe',
              'Remote-Commander-Unified-'+version+'-Linux-amd64.deb'];
 if(entries.length!==names.length||entries.some(e=>!e.isFile()||e.isSymbolicLink()||!names.includes(e.name)))deny();
 const assets=[];
 for(const name of names){
  recheckRoot();
  // Operate on the resolved file identity, not the untrusted candidate path.
  // Canonical root and exact asset basename must remain unchanged.
  const candidate=path.join(canonical,name);
  const filename=fs.realpathSync.native(candidate);
  if(filename!==candidate||path.dirname(filename)!==canonical)deny();
  // Descriptor-bound and nonblocking: never hash a raced FIFO or symlink.
  // Preserve the organization staging root and asset membership checks.
  try{
   const pinned=hashBoundNativeCandidate(filename);
   recheckRoot();
   assets.push({name,state:'uploaded',size:Number(pinned.snapshot.size),digest:'sha256:'+pinned.sha256});
  }catch{deny();}
 }
 // A second exact-membership snapshot closes the gap between enumeration
 // and descriptor-bound hashing, including coarse-timestamp filesystems.
 const finalEntries=fs.readdirSync(canonical,{withFileTypes:true});
 if(finalEntries.length!==names.length||finalEntries.some(e=>
    !e.isFile()||e.isSymbolicLink()||!names.includes(e.name)))deny();
 recheckRoot();
 const release={tag_name:'v'+version,assets,
   ...(channel==='development'?{channel,draft:true,prerelease:true}:{})};
 const validate=channel==='development'?nativeV012DevCandidateAssetSet:nativeV012ReleaseAssetSet;
 if(!validate(release))deny();
 return {schema:'rc012-native-release-inventory-v1',version,...release,
   inventoryOnly:true,publicationApproved:false,provenanceVerified:false};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{
  const dev=process.argv.length===5&&process.argv[4]==='--development';
  const checksums=process.argv.length===5&&process.argv[4]==='--checksums';
  if(process.argv.length!==4&&!dev&&!checksums)deny();
  const result=await inspectNativeReleaseInventory({version:process.argv[2],directory:process.argv[3],
    channel:dev?'development':'stable'});
  // Inventory and checksums are evidence only, not provenance or publication approval.
  // Emit the manifest to stdout so it need not enter the strict two-package staging root.
  if(checksums){
   const lines=result.assets.slice().sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)
     .map(asset=>asset.digest.slice('sha256:'.length)+'  '+asset.name+'\n');
   process.stdout.write(lines.join(''));
  }else process.stdout.write(JSON.stringify(result)+'\n');
 }catch(e){console.error('RC012_NATIVE_RELEASE_INVENTORY_DENIED');process.exitCode=2;}
}
