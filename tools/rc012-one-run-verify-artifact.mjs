// RC012: verify an immutable, Git-produced candidate source archive.
// Read-only proof of handoff; does NOT assert full CI, installer or release admission.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';

const SHA=/^[a-f0-9]{40}$/;
const DIGEST=/^[a-f0-9]{64}$/;
const REPO='GOD13emad/ChatGPTRemoteCommander';
const MAX_BYTES=150*1024*1024;
const MAX_ENTRIES=50000;
const die=code=>{throw Object.assign(new Error(code),{code});};

function text(buf,from,len){
  const value=buf.subarray(from,from+len);
  const end=value.indexOf(0);
  return value.subarray(0,end<0?value.length:end).toString('utf8');
}
function octal(buf,at,length){
  const s=text(buf,at,length).trim();
  if(!/^[0-7]{1,14}$/.test(s))die('TAR_OCTAL_INVALID');
  const value=parseInt(s,8);
  if(!Number.isSafeInteger(value))die('TAR_OCTAL_INVALID');
  return value;
}
function pax(buf){
  const result=new Map();
  let i=0;
  while(i<buf.length){
    const space=buf.indexOf(0x20,i);
    if(space<0||space-i>8)die('TAR_PAX_INVALID');
    const count=Number(buf.toString('ascii',i,space));
    if(!Number.isSafeInteger(count)||count<=0||i+count>buf.length)die('TAR_PAX_INVALID');
    const record=buf.subarray(space+1,i+count).toString('utf8');
    if(!record.endsWith('\n')||!record.includes('='))die('TAR_PAX_INVALID');
    const eq=record.indexOf('=');
    result.set(record.slice(0,eq),record.slice(eq+1,-1));
    i+=count;
  }
  return result;
}

export function inspectGitTar(archive){
  if(!Buffer.isBuffer(archive)||archive.length===0||archive.length>MAX_BYTES||
    archive.length%512!==0)die('SOURCE_TAR_SIZE_INVALID');
  let offset=0,local=null,comment=null,fileCount=0;
  const seen=new Set();
  while(offset+512<=archive.length){
    const h=archive.subarray(offset,offset+512);
    if(h.every(b=>b===0)){
      if(!archive.subarray(offset).every(b=>b===0))die('TAR_TRAILING_CONTENT');
      if(!comment||fileCount===0||local)die('TAR_INCOMPLETE');
      return {commit:comment,fileCount};
    }
    const expected=octal(h,148,8);
    let sum=0;
    for(let i=0;i<512;i++)sum+=i>=148&&i<156?32:h[i];
    if(sum!==expected)die('TAR_HEADER_CHECKSUM_INVALID');
    const size=octal(h,124,12);
    const next=offset+512+Math.ceil(size/512)*512;
    if(next>archive.length)die('TAR_TRUNCATED');
    const type=String.fromCharCode(h[156]||48);
    const payload=archive.subarray(offset+512,offset+512+size);
    if(type==='g'){
      const records=pax(payload);
      if([...records.keys()].some(key=>key!=='comment'))
        die('TAR_GLOBAL_OVERRIDE_FORBIDDEN');
      if(records.has('comment')){
        const value=records.get('comment');
        if(!SHA.test(value)||comment)die('TAR_COMMIT_AMBIGUOUS');
        comment=value;
      }
    }else if(type==='x'){
      if(local||size>1024*1024)die('TAR_PAX_INVALID');
      local=pax(payload);
      if([...local.keys()].some(key=>key!=='path'))
        die('TAR_PAX_OVERRIDE_FORBIDDEN');
    }else if(type==='0'||type==='5'){
      const prefix=text(h,345,155);
      let name=(prefix?prefix+'/':'')+text(h,0,100);
      if(local?.has('path'))name=local.get('path');
      local=null;
      const normalized=name.replace(/\/$/,'');
      if(!normalized||/[\u0000-\u001f\u007f]/.test(normalized)||
        name.startsWith('/')||name.includes('\\')||
        /^[a-zA-Z]:/.test(name)||normalized.split('/').some(s=>!s||s==='.'||s==='..')||
        normalized.split('/').includes('.git'))die('TAR_UNSAFE_MEMBER_PATH');
      if(seen.has(normalized))die('TAR_DUPLICATE_MEMBER');
      seen.add(normalized);
      if(type==='5'&&size!==0)die('TAR_DIRECTORY_WITH_DATA');
      fileCount++;
      if(fileCount>MAX_ENTRIES)die('TAR_ENTRY_BUDGET_EXCEEDED');
    }else{
      // Do not extract symlinks, hardlinks, devices or unknown headers.
      die('TAR_UNSAFE_MEMBER_TYPE');
    }
    offset=next;
  }
  die('TAR_MISSING_END');
}

export function verifySourceRecord(record,archiveBytes,bundleBytes=null){
  if(!record||record.schema!=='rc012-one-run-preview/v1'||
    record.repository!==REPO||record.state!=='CANDIDATE_PREPARED'||
    record.mode!=='NO_PROMOTE'||record.releaseAllowed!==false||
    record.remoteWritesAllowed!==false||record.failureCode!==null||
    !SHA.test(record.baseSha??''))die('SOURCE_MANIFEST_SCOPE_INVALID');
  if(!record.candidate||!SHA.test(record.candidate.commit??'')||
    !SHA.test(record.candidate.tree??'')||
    !DIGEST.test(record.candidate.archiveSha256??'')||
    record.candidate.name!=='candidate-source.tar'||
    record.candidate.acceptance!=='SOURCE_PREVIEW_ONLY'||
    record.candidate.archiveBytes!==archiveBytes.length)die('SOURCE_MANIFEST_ARTIFACT_INVALID');
  if(!Array.isArray(record.prs)||record.prs.length<1||record.prs.length>12||
    record.prs.some(p=>!Number.isInteger(p.number)||!SHA.test(p.sha??'')||
      !['MERGE','SKIP_TREE_EQUIVALENT','SKIP_ANCESTOR'].includes(p.action)||
      !SHA.test(p.tree??'')))die('SOURCE_MANIFEST_PINS_INVALID');
  if(!record.gates||Object.values(record.gates).some(v=>v!=='NOT_RUN'))
    die('SOURCE_MANIFEST_GATE_FORGERY');
  const delta=record.candidate.deltaBundle;
  const needsBundle=record.prs.some(p=>p.action==='MERGE');
  if(needsBundle!==Boolean(delta))die('SOURCE_DELTA_BUNDLE_REQUIRED');
  if(delta){
    if(delta.name!=='candidate-delta.bundle'||!DIGEST.test(delta.sha256??'')||
      !Number.isInteger(delta.bytes)||delta.bytes<=0||delta.bytes>32*1024*1024||
      !Buffer.isBuffer(bundleBytes)||bundleBytes.length!==delta.bytes)
      die('SOURCE_DELTA_BUNDLE_MANIFEST_INVALID');
    if(createHash('sha256').update(bundleBytes).digest('hex')!==delta.sha256)
      die('SOURCE_DELTA_BUNDLE_SHA256_MISMATCH');
  }else if(bundleBytes!==null)die('SOURCE_UNEXPECTED_DELTA_BUNDLE');
  const digest=createHash('sha256').update(archiveBytes).digest('hex');
  if(digest!==record.candidate.archiveSha256)die('SOURCE_ARCHIVE_SHA256_MISMATCH');
  const inspected=inspectGitTar(archiveBytes);
  if(inspected.commit!==record.candidate.commit)die('SOURCE_TAR_COMMIT_IDENTITY_MISMATCH');
  return Object.freeze({schema:'rc012-one-run-proof/v1',
    state:'SOURCE_VERIFIED_ONLY',releaseAllowed:false,
    sourceCommit:record.candidate.commit,sourceTree:record.candidate.tree,
    sha256:digest,bytes:archiveBytes.length,memberCount:inspected.fileCount,
    deltaBundle:delta?{name:'candidate-delta.bundle',sha256:delta.sha256,bytes:delta.bytes}:null,
    baseSha:record.baseSha,prPins:record.prs.map(p=>({number:p.number,sha:p.sha})), 
    windowsCI:'NOT_RUN',linuxCI:'NOT_RUN',installer:'NOT_RUN',
    security:'NOT_RUN',review:'NOT_RUN'});
}

// Read a single pinned, regular filesystem object through one descriptor.
// A path-level stat/read pair can race with a changed artifact filename.
function readArtifact(name,maxBytes){
  const flags=fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW??0) | (fs.constants.O_NONBLOCK??0);
  const fd=fs.openSync(name,flags);
  try{
    const before=fs.fstatSync(fd);
    if(!before.isFile()||before.nlink!==1||!Number.isSafeInteger(before.size)||
      before.size<1||before.size>maxBytes)die('SOURCE_ARTIFACT_SIZE_OR_TYPE_DENIED');
    const data=Buffer.alloc(before.size);
    let offset=0;
    while(offset<data.length){
      const size=fs.readSync(fd,data,offset,data.length-offset,offset);
      if(size<=0)die('SOURCE_ARTIFACT_TRUNCATED');
      offset+=size;
    }
    const after=fs.fstatSync(fd);
    if(after.size!==before.size||after.dev!==before.dev||after.ino!==before.ino)
      die('SOURCE_ARTIFACT_CHANGED');
    return data;
  }finally{fs.closeSync(fd);}
}

export function verifyCurrentDirectory(){
  // All artifact names are fixed by the trusted workflow, never by PR inputs.
  const cwd=process.cwd();
  const archive=readArtifact(path.join(cwd,'candidate-source.tar'),MAX_BYTES);
  const record=JSON.parse(readArtifact(
    path.join(cwd,'integration-manifest.json'),1024*1024).toString('utf8'));
  const delta=record.candidate?.deltaBundle
    ?readArtifact(path.join(cwd,'candidate-delta.bundle'),32*1024*1024):null;
  const verified=verifySourceRecord(record,archive,delta);
  fs.writeFileSync(path.join(cwd,'candidate-proof.json'),
    JSON.stringify(verified,null,2)+'\n',{flag:'wx',mode:0o600});
  process.stdout.write('RC012_SOURCE_VERIFIED_ONLY '+verified.sourceTree+' members='+
    verified.memberCount+'\n');
  return verified;
}
