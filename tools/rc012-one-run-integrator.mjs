// RC012 one-run integration preview. SOURCE-ONLY, NO_PROMOTE, NO_REMOTE_WRITES.
// The caller supplies immutable PR heads. All merges happen inside disposable CI checkout.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const REPO='GOD13emad/ChatGPTRemoteCommander';
const SHA=/^[a-f0-9]{40}$/;
const MAX_PRS=12;
const fail=code=>{throw Object.assign(new Error(code),{code});};

export function parsePinnedPRs(raw){
  if(typeof raw!=='string'||raw.length>1400)fail('PIN_INPUT_INVALID');
  const parts=raw.split(',').map(s=>s.trim());
  if(parts.length<1||parts.length>MAX_PRS||parts.some(s=>!s))fail('PIN_COUNT_INVALID');
  const numbers=new Set();
  return parts.map(part=>{
    const match=/^([1-9][0-9]{0,5})@([a-f0-9]{40})$/.exec(part);
    if(!match)fail('PIN_FORMAT_INVALID');
    const number=Number(match[1]);
    if(numbers.has(number))fail('PIN_DUPLICATE_PR');
    numbers.add(number);
    return Object.freeze({number,sha:match[2]});
  });
}

export function admitPinnedPR(pr,pin,repo=REPO){
  if(!pr||pr.number!==pin.number||pr.state!=='open'||pr.head?.sha!==pin.sha
    ||pr.head?.repo?.full_name!==repo||pr.base?.repo?.full_name!==repo)
    fail('PINNED_PR_CHANGED_OR_UNTRUSTED');
  return Object.freeze({number:pin.number,sha:pin.sha,baseSha:pr.base.sha});
}

export function decideMerge({ancestor,currentTree,proposedTree}){
  if(ancestor===true)return 'SKIP_ANCESTOR';
  if(!SHA.test(currentTree)||!SHA.test(proposedTree))fail('TREE_PROOF_INVALID');
  return currentTree===proposedTree?'SKIP_TREE_EQUIVALENT':'MERGE';
}

function invoke(binary,args,{cwd=process.cwd(),allow=[0],timeout=180000}={}){
  const r=spawnSync(binary,args,{cwd,encoding:'utf8',timeout,maxBuffer:4*1024*1024,
    windowsHide:true,env:process.env});
  if(r.error||!allow.includes(r.status))fail('COMMAND_FAILED_'+binary.replace(/[^A-Za-z]/g,'').toUpperCase());
  return {code:r.status,stdout:r.stdout.trim()};
}
const git=(...args)=>invoke('git',args).stdout;
const gh=(...args)=>invoke('gh',args).stdout;

function attestRunner(){
  if(process.env.RC012_ONE_RUN_NOPROMOTE!=='1'||process.env.GITHUB_REPOSITORY!==REPO)
    fail('AUTHORIZED_PREVIEW_SCOPE_REQUIRED');
  const base=process.env.RC012_BASE_SHA;
  if(!SHA.test(base??''))fail('BASE_SHA_INVALID');
  const pins=parsePinnedPRs(process.env.RC012_PR_PINS);
  const expectedTemp=process.env.RUNNER_TEMP;
  if(!expectedTemp||!path.isAbsolute(expectedTemp))
    fail('RUNNER_TEMP_REQUIRED');
  // Never derive an output file path from untrusted workflow inputs.
  // The trusted runner's OS temporary directory is the only allocation root;
  // mkdtemp atomically creates an unpredictable owner-private directory.
  const temporary=fs.realpathSync.native(os.tmpdir());
  // Compare only path spellings; never perform filesystem I/O on env-derived paths.
  if(temporary!==path.resolve(expectedTemp))fail('RUNNER_TEMP_MISMATCH');
  const repoRoot=fs.realpathSync.native(git('rev-parse','--show-toplevel'));
  if(repoRoot.toLowerCase()!==fs.realpathSync.native(process.cwd()).toLowerCase())
    fail('WORKTREE_ROOT_REQUIRED');
  const relative=path.relative(repoRoot,temporary);
  if(!relative||(!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative)))
    fail('OUTPUT_MUST_BE_OUTSIDE_REPO');
  if(git('status','--porcelain','--untracked-files=normal'))fail('WORKTREE_NOT_CLEAN');
  const runId=process.env.GITHUB_RUN_ID||'local';
  const attempt=process.env.GITHUB_RUN_ATTEMPT||'1';
  if(!/^[a-zA-Z0-9]{1,30}$/.test(runId)||!/^[1-9][0-9]{0,4}$/.test(attempt))
    fail('RUN_ID_INVALID');
  const output=fs.mkdtempSync(path.join(temporary,'rc012-one-run-'));
  fs.chmodSync(output,0o700);
  return {base,pins,output};
}

function writeReport(report,output){
  fs.writeFileSync(path.join(output,'integration-manifest.json'),
    JSON.stringify(report,null,2)+'\n',{flag:'w',mode:0o600});
  const entries=report.prs.map(p=>'- PR #'+p.number+' '+p.action+' '+p.sha).join('\n');
  const summary=[
    '# RC012 source-only integration preview',
    'Status: **'+report.state+'**; **NoPromote** (not release or production acceptance).',
    'Repository: '+report.repository,
    'Base: '+report.baseSha,
    'Candidate commit: '+(report.candidate?.commit??'NOT_BUILT'),
    'Candidate tree: '+(report.candidate?.tree??'NOT_BUILT'),
    'Blocking reason: '+(report.failureCode??'NONE'),
    'Candidate source TAR SHA-256: '+(report.candidate?.archiveSha256??'NOT_BUILT'),
    'Source PR decisions:',entries||'None',
    'CI / CodeQL / R157 / installer / independent review / fleet install: **NOT_RUN**.',
    'No remote branch update, merge, signature or release was performed.'
  ].join('\n\n');
  fs.writeFileSync(path.join(output,'final-report.md'),summary+'\n',{flag:'w',mode:0o600});
}

function sha256File(file){
  const fd=fs.openSync(file,'r');
  const hash=createHash('sha256'); const buffer=Buffer.allocUnsafe(1024*1024);
  try{
    let count;
    while((count=fs.readSync(fd,buffer,0,buffer.length,null))>0)
      hash.update(buffer.subarray(0,count));
  }finally{fs.closeSync(fd);}
  return hash.digest('hex');
}

// Keep the source archive below the same hard bound as the downstream verifier.
// Check bytes before writing each chunk. On timeout, early termination, or any
// failed write, remove the incomplete TAR before returning a blocked result.
export async function writeBoundedGitArchive({cwd,output,maxBytes=150*1024*1024,
    bundleRevisions=null}){
  const isBundle=Array.isArray(bundleRevisions);
  const prefix=isBundle?'SOURCE_DELTA_BUNDLE':'SOURCE_ARCHIVE';
  const ceiling=isBundle?32*1024*1024:150*1024*1024;
  if(isBundle&&(bundleRevisions.length<2||bundleRevisions[0]!=='HEAD'||
    bundleRevisions.slice(1).some(ref=>!/^\^[a-f0-9]{40}$/.test(ref))))
    fail('SOURCE_DELTA_BUNDLE_REVISIONS_INVALID');
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>ceiling)
    fail(prefix+'_BUDGET_INVALID');
  const fd=fs.openSync(output,'wx',0o600);
  let child,timer,done=false,tooLarge=false,timedOut=false,count=0;
  try{
    child=spawn('git',isBundle?['bundle','create','-',...bundleRevisions]:
      ['archive','--format=tar','HEAD'],{
      cwd,env:process.env,windowsHide:true,stdio:['ignore','pipe','pipe']});
    const finished=new Promise(resolve=>{
      child.once('error',()=>resolve({code:null,error:true}));
      child.once('close',(code,signal)=>resolve({code,signal}));
    });
    child.stderr.resume();
    timer=setTimeout(()=>{timedOut=true;child.kill('SIGKILL');},120000);
    for await(const chunk of child.stdout){
      if(count+chunk.length>maxBytes){
        tooLarge=true;
        child.kill('SIGKILL');
        break;
      }
      let pos=0;
      while(pos<chunk.length){
        const n=fs.writeSync(fd,chunk,pos,chunk.length-pos);
        if(n<=0)fail(prefix+'_WRITE_FAILED');
        pos+=n;
      }
      count+=chunk.length;
    }
    const result=await finished;
    if(tooLarge)fail(prefix+'_EXCEEDS_BUDGET');
    if(timedOut)fail(prefix+'_TIMED_OUT');
    if(result.error||result.code!==0)fail(prefix+'_GIT_FAILED');
    if(count<=0||(!isBundle&&count%512!==0))fail(prefix+'_INVALID');
    done=true;
    return count;
  }finally{
    if(timer)clearTimeout(timer);
    if(!done&&child&&!child.killed)child.kill('SIGKILL');
    fs.closeSync(fd);
    if(!done)fs.rmSync(output,{force:true});
  }
}

export async function runPreview(){
  const {base,pins,output}=attestRunner();
  const report={schema:'rc012-one-run-preview/v1',repository:REPO,
    state:'RUNNING',mode:'NO_PROMOTE',releaseAllowed:false,remoteWritesAllowed:false,
    baseSha:base,prs:[],candidate:null,failureCode:null,gates:{
      windowsCI:'NOT_RUN',linuxCI:'NOT_RUN',codeQL:'NOT_RUN',r157:'NOT_RUN',
      nativeInstaller:'NOT_RUN',releaseProvenance:'NOT_RUN',
      codeOwnerReview:'NOT_RUN',fleetAcceptance:'NOT_RUN'}};
  writeReport(report,output);
  try{
    if(git('rev-parse','HEAD')!==base)fail('CHECKOUT_BASE_SHA_MISMATCH');
    if(git('cat-file','-t',base)!=='commit')fail('BASE_NOT_COMMIT');
    for(const pin of pins){
      const pr=JSON.parse(gh('api','repos/'+REPO+'/pulls/'+pin.number));
      admitPinnedPR(pr,pin);
      const ref='refs/remotes/rc012-one-run/pr'+pin.number;
      git('fetch','--no-tags','--no-write-fetch-head','origin',
        '+refs/pull/'+pin.number+'/head:'+ref);
      if(git('rev-parse',ref)!==pin.sha)fail('FETCHED_PR_SHA_CHANGED');
      const currentTree=git('rev-parse','HEAD^{tree}');
      const ancestor=invoke('git',['merge-base','--is-ancestor',ref,'HEAD'],{allow:[0,1]}).code===0;
      let action='SKIP_ANCESTOR',proposedTree=currentTree;
      if(!ancestor){
        const merge=invoke('git',['merge-tree','--write-tree','HEAD',ref],{allow:[0,1]});
        if(merge.code!==0)fail('MERGE_CONFLICT_AT_PR_'+pin.number);
        proposedTree=merge.stdout.split(/\r?\n/,1)[0].trim();
        action=decideMerge({ancestor,currentTree,proposedTree});
        if(action==='MERGE'){
          git('-c','user.name=RC012 NoPromote Preview','-c',
            'user.email=rc012-nopromote@users.noreply.github.com','merge',
            '--no-ff','--no-edit','--no-gpg-sign',ref);
          if(git('rev-parse','HEAD^{tree}')!==proposedTree)
            fail('MERGE_TREE_IDENTITY_MISMATCH');
        }
      }
      report.prs.push({number:pin.number,sha:pin.sha,action,
        tree:git('rev-parse','HEAD^{tree}')});
      writeReport(report,output);
    }
    invoke('git',['diff','--check',base,'HEAD']);
    const commit=git('rev-parse','HEAD');
    const tree=git('rev-parse','HEAD^{tree}');
    const archive=path.join(output,'candidate-source.tar');
    const size=await writeBoundedGitArchive({cwd:process.cwd(),output:archive});
    // The incremental bundle contains only merge objects not already present
    // in the exact pinned base and PR parents; bound its output while writing.
    let deltaBundle=null;
    if(report.prs.some(p=>p.action==='MERGE')){
      const bundle=path.join(output,'candidate-delta.bundle');
      const revisions=['HEAD','^'+base,...pins.map(p=>'^'+p.sha)];
      const bytes=await writeBoundedGitArchive({cwd:process.cwd(),
        output:bundle,maxBytes:32*1024*1024,bundleRevisions:revisions});
      invoke('git',['bundle','verify',bundle]);
      deltaBundle={name:'candidate-delta.bundle',bytes,
        sha256:sha256File(bundle)};
    }
    report.candidate={commit,tree,archiveBytes:size,
      archiveSha256:sha256File(archive),name:'candidate-source.tar',
      deltaBundle,acceptance:'SOURCE_PREVIEW_ONLY'};
    report.state='CANDIDATE_PREPARED';
    writeReport(report,output);
    process.stdout.write('RC012_ONE_RUN_CANDIDATE_PREPARED sha='+commit+' tree='+tree+'\n');
    return report;
  }catch(e){
    // Uploading on failure is allowed for JSON/Markdown diagnostics ONLY.
    // These known scratch paths must never retain a rejected source payload.
    for(const name of ['candidate-source.tar','candidate-delta.bundle']){
      try{fs.rmSync(path.join(output,name),{force:true});}
      catch{report.failureCode='SOURCE_BLOCKED_CLEANUP_UNVERIFIED';}
    }
    report.state='BLOCKED';
    report.failureCode=report.failureCode??String(e?.code??'UNCLASSIFIED_ERROR')
      .replace(/[^A-Z0-9_]/g,'').slice(0,100);
    writeReport(report,output);
    process.stderr.write('RC012_ONE_RUN_BLOCKED '+report.failureCode+'\n');
    process.exitCode=2;
    return report;
  }
}

if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  await runPreview();
