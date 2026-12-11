// Restore exact source identity on each hosted OS from pinned public Git objects
// and the bounded same-run Git delta bundle. No credentials, push or live install.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const SHA=/^[a-f0-9]{40}$/;
const repo='GOD13emad/ChatGPTRemoteCommander';
const deny=code=>{throw Object.assign(new Error(code),{code});};
function git(cwd,...args){
  const res=spawnSync('git',args,{cwd,encoding:'utf8',timeout:180000,
    windowsHide:true,maxBuffer:2*1024*1024});
  if(res.error||res.status!==0)deny('GIT_SOURCE_RECOVERY_FAILED');
  return res.stdout.trim();
}
export function admitProof(proof){
  if(!proof||proof.schema!=='rc012-one-run-proof/v1'||
    proof.state!=='SOURCE_VERIFIED_ONLY'||proof.releaseAllowed!==false||
    !SHA.test(proof.baseSha??'')||!SHA.test(proof.sourceCommit??'')||
    !SHA.test(proof.sourceTree??'')||!Array.isArray(proof.prPins)||
    proof.prPins.length<1||proof.prPins.length>12||
    proof.prPins.some(p=>!Number.isInteger(p.number)||p.number<1||p.number>999999||
      !SHA.test(p.sha??'')))deny('RECOVERY_PROOF_NOT_ADMITTED');
  if(new Set(proof.prPins.map(p=>p.number)).size!==proof.prPins.length)
    deny('RECOVERY_DUPLICATE_PR_PINS');
  if(proof.deltaBundle!==null&&
    (proof.deltaBundle?.name!=='candidate-delta.bundle'||
      !/^[a-f0-9]{64}$/.test(proof.deltaBundle.sha256??'')))
    deny('RECOVERY_BUNDLE_NOT_ADMITTED');
  return proof;
}

export function recoverCurrentDirectory(){
  if(process.env.RC012_ONE_RUN_NOPROMOTE!=='1'||
    process.env.GITHUB_REPOSITORY!==repo)
    deny('RECOVERY_NOPROMOTE_SCOPE_REQUIRED');
  const input=fs.realpathSync.native(process.cwd());
  if(path.basename(input)!=='handoff')deny('RECOVERY_CWD_NOT_HANDOFF');
  const proof=admitProof(JSON.parse(fs.readFileSync(
    path.join(input,'candidate-proof.json'),'utf8')));
  const root=path.dirname(input);
  const target=path.join(root,'candidate-source');
  if(fs.existsSync(target))deny('RECOVERY_TARGET_ALREADY_EXISTS');
  fs.mkdirSync(target,{mode:0o700});
  git(target,'init','-q');
  git(target,'config','core.autocrlf','false');
  // A stalled remote must fail promptly rather than leave an unattended
  // index-pack / remote-https child after the shell's outer timeout.
  git(target,'config','http.lowSpeedLimit','1024');
  git(target,'config','http.lowSpeedTime','40');
  git(target,'remote','add','origin',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander.git');
  git(target,'fetch','--no-tags','--filter=blob:none','origin',proof.baseSha);
  if(git(target,'rev-parse','FETCH_HEAD')!==proof.baseSha)
    deny('RECOVERY_BASE_REF_CHANGED');
  for(const pin of proof.prPins){
    const ref='refs/pull/'+pin.number+'/head';
    git(target,'fetch','--no-tags','--filter=blob:none','origin',ref);
    if(git(target,'rev-parse','FETCH_HEAD')!==pin.sha)
      deny('RECOVERY_PINNED_PR_CHANGED_'+pin.number);
  }
  if(proof.deltaBundle){
    git(target,'bundle','verify',path.join(input,'candidate-delta.bundle'));
    git(target,'fetch','--no-tags',path.join(input,'candidate-delta.bundle'),'HEAD');
  }
  const exact=proof.deltaBundle?git(target,'rev-parse','FETCH_HEAD'):proof.baseSha;
  if(exact!==proof.sourceCommit)deny('RECOVERY_CANDIDATE_COMMIT_MISMATCH');
  git(target,'checkout','--detach',proof.sourceCommit);
  const tree=git(target,'rev-parse','HEAD^{tree}');
  if(tree!==proof.sourceTree)deny('RECOVERY_CANDIDATE_TREE_MISMATCH');
  if(git(target,'status','--porcelain','--untracked-files=normal'))
    deny('RECOVERY_WORKTREE_NOT_CLEAN');
  // Source TAR SHA-256 was already verified byte-for-byte in the prior
  // handoff step. The Git bundle, exact commit and tree are independently
  // pinned here. Do NOT equate platform-dependent git-archive TAR framing
  // with Git source identity: native Core output parity is the next gate.
  // Avoid a redundant full-archive hydrate on the Windows runner.
  const result={schema:'rc012-crossos-source-proof/v1',state:'EXACT_TREE_RESTORED',
    candidateCommit:proof.sourceCommit,candidateTree:tree,
    sourceArchiveSha256:proof.sha256,sourceDeltaSha256:proof.deltaBundle?.sha256??null,
    sourceIdentity:'PINNED_GIT_COMMIT_AND_TREE',nativeCoreParity:'NOT_RUN',
    signed:false,releaseAllowed:false,installed:false,
    ci:'NOT_RUN',installer:'NOT_RUN',codeQL:'NOT_RUN',review:'NOT_RUN'};
  fs.writeFileSync(path.join(input,'recovered-source.json'),
    JSON.stringify(result,null,2)+'\n',{flag:'wx',mode:0o600});
  process.stdout.write('RC012_EXACT_SOURCE_RESTORED sha='+proof.sourceCommit+
    ' tree='+tree+'\n');
  return result;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{recoverCurrentDirectory();}
  catch(e){process.stderr.write('RC012_SOURCE_RECOVERY_BLOCKED '+
    String(e?.code??'SOURCE_RECOVERY_FAILED')+'\n');process.exitCode=2;}
}
