import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { ensureWindowsMonitorDirectories } from '../src/browser-companion-windows-private.mjs';
import { writeWindowsOwnerPolicyStage } from '../src/windows-owner-policy-stage.mjs';
import { mergeExplicitOwnerRunnerPolicy } from '../src/project-runner-config.mjs';
import { mergeExplicitOwnerGuiPolicy } from '../src/owner-gui-policy.mjs';
import { readPinnedConfigInputSync, readPinnedFileSync } from '../src/pinned-file-read-sync.mjs';

function parse(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i], value = argv[++i];
    if (value === undefined) throw new Error('PRIMARY_POLICY_MERGE_ARGUMENT');
    if (key === '--active') out.active = value;
    else if (key === '--local') out.local = value;
    else if (key === '--output') out.output = value;
    else throw new Error('PRIMARY_POLICY_MERGE_ARGUMENT');
  }
  for (const key of ['active','local','output']) if (!out[key]) throw new Error('PRIMARY_POLICY_MERGE_REQUIRED_' + key.toUpperCase());
  return out;
}
// Retain at most one failed atomic stage per output. A failed operation may
// preserve its private stage for owner-only recovery, but later retries must
// fail BEFORE another O_EXCL allocation rather than grow disk usage without bound.
// This is a serial-owner-writer admission check, not hostile same-UID isolation.
function rejectRetainedStage(file,parent) {
  const prefix='.'+path.basename(file)+'.tmp-';
  try {
    if(fs.readdirSync(parent).some(name=>name.startsWith(prefix))) outputDeny();
  } catch { outputDeny(); }
}
// An overlay is owner control-plane output, not an arbitrary caller-selected
// file. Require an existing, canonical private directory; never mkdir through
// an untrusted path, follow an alias, or overwrite a nonregular/hardlinked file.
const MAX_OVERLAY_BYTES=8*1024*1024;
const OUTPUT_NAME=/^owner-policy-effective-([A-Za-z0-9][A-Za-z0-9._-]{0,63})\.json$/;
function outputDeny(){throw Object.assign(new Error('PRIMARY_POLICY_OUTPUT_UNTRUSTED'),
  {code:'PRIMARY_POLICY_OUTPUT_UNTRUSTED'});}
function outputName(file) {
  if(typeof file!=='string'||file.length>4096||!path.isAbsolute(file)
    ||file!==path.resolve(file))outputDeny();
  if(process.platform==='win32'&&!/^[A-Za-z]:[\\/]/.test(file))outputDeny();
  const match=OUTPUT_NAME.exec(path.basename(file));
  if(!match||match[1].includes('..'))outputDeny();
}
function sameOutputNode(a,b) {
  return a?.dev===b?.dev&&a?.ino===b?.ino&&a?.mode===b?.mode
    &&a?.uid===b?.uid&&a?.gid===b?.gid&&a?.nlink===b?.nlink
    &&a?.size===b?.size&&a?.mtimeNs===b?.mtimeNs&&a?.ctimeNs===b?.ctimeNs;
}
function inspectOutput(file) {
  outputName(file);
  const parent=path.dirname(file),parsed=path.parse(parent);
  const parts=parent.slice(parsed.root.length).split(path.sep).filter(Boolean);
  if(parts.length>64)outputDeny();
  const owner=process.platform==='win32'?null:BigInt(process.getuid());
  let cursor=parsed.root;
  const parents=[];
  for(const part of [...parts,null]) {
    const st=fs.lstatSync(cursor,{bigint:true});
    if(!st.isDirectory()||st.isSymbolicLink())outputDeny();
    if(owner!==null){
      const stickyRoot=st.uid===0n&&(cursor==='/tmp'||cursor==='/var/tmp')
        &&(st.mode&0o1000n)!==0n;
      if(st.uid!==owner&&st.uid!==0n)outputDeny();
      if((st.mode&0o022n)!==0n&&!stickyRoot)outputDeny();
    }
    parents.push({path:cursor,stat:st});
    if(part!==null)cursor=path.join(cursor,part);
  }
  const actual=fs.realpathSync.native(parent);
  const equal=(a,b)=>process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;
  if(!equal(actual,parent))outputDeny();
  const last=parents.at(-1).stat;
  if(owner!==null&&(last.uid!==owner||(last.mode&0o077n)!==0n))
    outputDeny();
  const dest=fs.lstatSync(file,{bigint:true,throwIfNoEntry:false});
  if(dest){
    if(!dest.isFile()||dest.isSymbolicLink()||dest.nlink!==1n
      ||dest.size>BigInt(MAX_OVERLAY_BYTES))outputDeny();
    if(owner!==null&&(dest.uid!==owner||(dest.mode&0o077n)!==0n))
      outputDeny();
  }
  return {parent,parents,dest};
}
function verifyOutputSnapshot(file,prior){
  const next=inspectOutput(file);
  if(next.parents.length!==prior.parents.length
    ||next.parents.some((x,i)=>x.path!==prior.parents[i].path
      ||x.stat.dev!==prior.parents[i].stat.dev
      ||x.stat.ino!==prior.parents[i].stat.ino
      ||x.stat.mode!==prior.parents[i].stat.mode
      ||x.stat.uid!==prior.parents[i].stat.uid))outputDeny();
  if(Boolean(next.dest)!==Boolean(prior.dest)
    ||(prior.dest&&!sameOutputNode(prior.dest,next.dest)))outputDeny();
}
async function atomicWrite(file,text){
  const bytes=Buffer.from(text,'utf8');
  if(bytes.length<2||bytes.length>MAX_OVERLAY_BYTES)outputDeny();
  const before=inspectOutput(file);
  rejectRetainedStage(file,before.parent);
  if(process.platform==='win32'){
    try{await ensureWindowsMonitorDirectories([before.parent],{
      create:false,ownerFiles:before.dest?[file]:[]
    });}catch{outputDeny();}
  }
  const temp=path.join(before.parent,'.'+path.basename(file)+'.tmp-'+randomUUID());
  let fd,created;
  try{
    if(process.platform==='win32'){
      // Windows process tokens can choose a group as default file owner,
      // which the native exact-user ACL verifier correctly refuses.
      // Create/write in one native CREATE_NEW handle with explicit user SID.
      writeWindowsOwnerPolicyStage(temp,bytes);
      fd=fs.openSync(temp,fs.constants.O_RDONLY
        |(fs.constants.O_NOFOLLOW??0));
      created=fs.fstatSync(fd,{bigint:true});
      if(!created.isFile()||created.nlink!==1n
        ||created.size!==BigInt(bytes.length))outputDeny();
      fs.closeSync(fd);fd=undefined;
    }else{
      fd=fs.openSync(temp,fs.constants.O_WRONLY|fs.constants.O_CREAT
        |fs.constants.O_EXCL|(fs.constants.O_NOFOLLOW??0),0o600);
      created=fs.fstatSync(fd,{bigint:true});
      if(!created.isFile()||created.nlink!==1n)outputDeny();
      for(let offset=0;offset<bytes.length;){
        const n=fs.writeSync(fd,bytes,offset,bytes.length-offset,null);
        if(!Number.isSafeInteger(n)||n<=0)outputDeny();
        offset+=n;
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);fd=undefined;
    }
    verifyOutputSnapshot(file,before);
    const staged=fs.lstatSync(temp,{bigint:true});
    if(!staged.isFile()||staged.isSymbolicLink()||staged.nlink!==1n
      ||staged.dev!==created.dev||staged.ino!==created.ino
      ||staged.size!==BigInt(bytes.length))outputDeny();
    if(process.platform==='win32'){
      try{await ensureWindowsMonitorDirectories([before.parent],{
        create:false,ownerFiles:[temp]
      });}catch{outputDeny();}
    }
    verifyOutputSnapshot(file,before);
    fs.renameSync(temp,file);
    const published=fs.lstatSync(file,{bigint:true});
    if(!published.isFile()||published.isSymbolicLink()
      ||published.dev!==created.dev||published.ino!==created.ino
      ||published.nlink!==1n||published.size!==BigInt(bytes.length)
      ||createHash('sha256').update(readPinnedFileSync(
        file,MAX_OVERLAY_BYTES,published,'PRIMARY_POLICY_OUTPUT_UNTRUSTED'
      )).digest('hex')!==createHash('sha256').update(bytes).digest('hex'))
      outputDeny();
  }finally{
    if(fd!==undefined)try{fs.closeSync(fd);}catch{}
    // The successful atomic rename consumes the stage. On any failure, retain
    // an owner-private stage for explicit owner-bound recovery rather than
    // lstat(path) then unlink(path): the name could change between those calls.
    // The stage is bounded by MAX_OVERLAY_BYTES and created O_EXCL with mode 0600.
    // Never delete a possibly substituted object based on a stale inode check.
  }
}
const args = parse(process.argv.slice(2));
const readPolicyInput = (file, role) => JSON.parse(
  readPinnedConfigInputSync(file, 'PRIMARY_POLICY_' + role + '_UNTRUSTED').toString('utf8')
);
const active = readPolicyInput(args.active, 'ACTIVE');
const local = readPolicyInput(args.local, 'LOCAL');
const result = mergeExplicitOwnerRunnerPolicy(active, local);
const ownerGui = await mergeExplicitOwnerGuiPolicy(result.config, local);
const outputText = JSON.stringify(ownerGui.config, null, 2) + '\n';
await atomicWrite(args.output, outputText);
console.log(JSON.stringify({
  ok: true,
  merged: result.merged || ownerGui.merged,
  status: ownerGui.merged ? 'EXPLICIT_OWNER_GUI_POLICY' : result.status,
  output: path.resolve(args.output),
  configSha256: createHash('sha256').update(outputText).digest('hex')
}));
