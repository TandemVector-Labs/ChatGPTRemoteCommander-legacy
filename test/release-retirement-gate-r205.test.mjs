import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync,spawnSync} from 'node:child_process';
import {inspectRetirement} from '../tools/release-retirement-inspection-r205.mjs';
import {makeOwnerPrivateTestTemp} from './helpers/owner-private-temp.mjs';

function git(root,...a){return execFileSync('git',['-C',root,...a],{encoding:'utf8',timeout:10000}).trim()}
function repo(dir,version){
  fs.mkdirSync(dir,{recursive:true});
  git(dir,'init','-q');
  git(dir,'-c','user.email=qa@example.invalid','-c','user.name=QA','remote','add','origin','https://github.com/GOD13emad/ChatGPTRemoteCommander.git');
  fs.writeFileSync(path.join(dir,'package.json'),JSON.stringify({name:'fixture',version})+'\n');
  git(dir,'add','package.json');
  git(dir,'-c','user.email=qa@example.invalid','-c','user.name=QA','commit','-qm','R205 fixture');
  return git(dir,'rev-parse','HEAD');
}
async function fixture(){
  const stateRoot=await makeOwnerPrivateTestTemp('rc-r205-retire-');
  const releaseRoot=path.join(stateRoot,'releases'), routeRoot=path.join(stateRoot,'routing');
  fs.mkdirSync(releaseRoot);fs.mkdirSync(routeRoot);
  const installDir=path.join(stateRoot,'installed-core');
  const activeHead=repo(installDir,'0.10.20');
  const raw=path.join(releaseRoot,'candidate-under-test');
  const candidateHead=repo(raw,'0.10.19');
  const candidate=path.join(releaseRoot,'v0.10.19-'+candidateHead.slice(0,12));
  fs.renameSync(raw,candidate);
  const route={schema:1,profile:'default',generation:2,active:{port:48831,commit:activeHead,projectDir:installDir},previous:null};
  const routePath=path.join(routeRoot,'default.json');
  fs.writeFileSync(routePath,JSON.stringify(route));
  const approvalPath=path.join(stateRoot,'maintenance','release-retirement',path.basename(candidate)+'.json');
  fs.mkdirSync(path.dirname(approvalPath),{recursive:true,mode:0o700});
  const time=new Date('2026-10-12T12:00:00Z');
  const approve={
    schema:1,kind:'CORE_RETIREMENT_ACCEPTED',candidateHead,activeHead,candidateName:path.basename(candidate),
    ownerUser:os.userInfo().username,rollbackVerified:true,browserLoginPreserved:true,soakAccepted:true,
    explicitRetirementAccepted:true,acceptedUtc:'2026-10-12T11:00:00Z',expiresUtc:'2026-10-12T14:00:00Z'
  };
  const read=(o={})=>{
    // An isolated server-install canary redirects only Git network fetches
    // through GIT_CONFIG_GLOBAL to its SHA-pinned offline mirror. Keep that
    // CI transport rewrite out of this synthetic origin-identity fixture:
    // production inspectRetirement still checks the effective Git origin.
    const globalConfig=process.env.GIT_CONFIG_GLOBAL;
    try {
      delete process.env.GIT_CONFIG_GLOBAL;
      return inspectRetirement({stateRoot,releaseRoot,candidate,installDir,now:time,...o});
    } finally {
      if(globalConfig===undefined)delete process.env.GIT_CONFIG_GLOBAL;
      else process.env.GIT_CONFIG_GLOBAL=globalConfig;
    }
  };
  const cleanup=()=>{const nativeParent=fs.realpathSync.native(process.platform==='win32'
    ?os.userInfo().homedir:os.tmpdir());const prefix=path.join(nativeParent,'rc-r205-retire-');assert.ok(stateRoot.startsWith(prefix));fs.rmSync(stateRoot,{recursive:true,force:true});};
  return {stateRoot,releaseRoot,candidate,installDir,activeHead,candidateHead,routePath,route,approve,approvalPath,read,cleanup};
}
function check(title,change,expected){
  test('R205 '+title,async t=>{
    const f=await fixture();t.after(f.cleanup);
    change(f);
    const result=f.read();
    assert.equal(result.status,'DEFER');
    assert.ok(result.reason.includes(expected),JSON.stringify(result));
    assert.ok(fs.existsSync(path.join(f.candidate,'package.json')),'read-only guard must not remove any release');
  });
}
test('R205 synthetic origin is not rewritten by the CI-only offline source mirror',async t=>{
  const f=await fixture();t.after(f.cleanup);
  const config=path.join(f.stateRoot,'ci-offline-git-rewrite.config');
  fs.writeFileSync(config,
    '[url "file:///synthetic-offline-source.git"]\n\tinsteadOf = https://github.com/GOD13emad/ChatGPTRemoteCommander.git\n');
  fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
  const inherited=process.env.GIT_CONFIG_GLOBAL;
  try {
    process.env.GIT_CONFIG_GLOBAL=config;
    assert.equal(f.read().status,'ALLOW','fixture must validate recorded canonical origin without CI fetch rewrite');
    assert.equal(process.env.GIT_CONFIG_GLOBAL,config,'CI mirror setting must be restored after verification');
    git(f.candidate,'remote','set-url','origin','https://example.invalid/other.git');
    const denied=f.read();
    assert.equal(denied.status,'DEFER');
    assert.ok(denied.reason.includes('UNKNOWN_GIT_ORIGIN'),'noncanonical origin still denied');
  } finally {
    if(inherited===undefined)delete process.env.GIT_CONFIG_GLOBAL;
    else process.env.GIT_CONFIG_GLOBAL=inherited;
  }
});

check('refuses missing post-acceptance proof',()=>{},'POST_ACCEPTANCE_APPROVAL_MISSING');
test('R205 refuses active git SHA even if an approval exists',async t=>{
 const f=await fixture();t.after(f.cleanup);fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 const result=f.read({installDir:f.candidate});
 assert.equal(result.status,'DEFER');
 assert.ok(result.reason.includes('CANDIDATE_EQUALS_ACTIVE_HEAD'));
});
check('refuses active route references',f=>{f.route.active.projectDir=f.candidate;fs.writeFileSync(f.routePath,JSON.stringify(f.route));fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'REFERENCED_BY_CURRENT_OR_PREVIOUS_ROUTE');
check('refuses previous route references',f=>{f.route.previous={projectDir:f.candidate};fs.writeFileSync(f.routePath,JSON.stringify(f.route));fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'REFERENCED_BY_CURRENT_OR_PREVIOUS_ROUTE');
check('refuses corrupt route',f=>{fs.writeFileSync(f.routePath,'{corrupt');fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'ROUTE_OR_RETAINED_EVIDENCE_UNVERIFIED');
check('refuses protected retained backend',f=>{fs.writeFileSync(path.join(f.stateRoot,'retained-backends.json'),JSON.stringify({schema:1,items:[{projectDir:f.candidate}]}));fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'REFERENCED_BY_RETAINED_BACKEND');
check('refuses local modifications in candidate',f=>{fs.appendFileSync(path.join(f.candidate,'package.json'),' ');fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'RELEASE_TREE_HAS_LOCAL_DATA_OR_CHANGES');
check('refuses ignored runtime or personal files hidden by Git status',f=>{
 // Git versions may omit the optional .git/info directory in fresh fixtures.
 // Create only the fixture metadata directory; do not relax retirement checks.
 fs.mkdirSync(path.join(f.candidate,'.git','info'),{recursive:true});
 fs.appendFileSync(path.join(f.candidate,'.git','info','exclude'),'\nprivate-state\n');
 fs.writeFileSync(path.join(f.candidate,'private-state'),'DO_NOT_DELETE');
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
},'RELEASE_HAS_IGNORED_OR_RUNTIME_DATA');
check('refuses invalid git origin',f=>{git(f.candidate,'remote','set-url','origin','https://example.invalid/other.git');fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'UNKNOWN_GIT_ORIGIN');
check('refuses stale approval',f=>{f.approve.expiresUtc='2026-10-10T00:00:00Z';fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'STALE_OR_INVALID_APPROVAL_WINDOW');
test('R226 refuses post-acceptance tickets valid longer than 24 hours',async t=>{
 const f=await fixture();t.after(f.cleanup);
 f.approve.acceptedUtc='2026-10-12T11:00:00Z';
 f.approve.expiresUtc='2026-10-13T11:00:01Z';
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 const result=f.read();
 assert.equal(result.status,'DEFER',JSON.stringify(result));
 assert.ok(result.reason.includes('STALE_OR_INVALID_APPROVAL_WINDOW'));
 assert.ok(fs.existsSync(f.candidate),'guard may never delete');
});
test('R226 accepts 24-hour-or-shorter owner approval when all other gates pass',async t=>{
 const f=await fixture();t.after(f.cleanup);
 f.approve.acceptedUtc='2026-10-12T11:00:00Z';
 f.approve.expiresUtc='2026-10-13T11:00:00Z';
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 const result=f.read();
 assert.equal(result.status,'ALLOW',JSON.stringify(result));
 assert.equal(result.retiredAfterAcceptance,true);
});
test('R226 refuses reversed acceptance time windows',async t=>{
 const f=await fixture();t.after(f.cleanup);
 f.approve.acceptedUtc='2026-10-12T12:00:00Z';
 f.approve.expiresUtc='2026-10-12T11:59:59Z';
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 const result=f.read();
 assert.equal(result.status,'DEFER',JSON.stringify(result));
 assert.ok(result.reason.includes('STALE_OR_INVALID_APPROVAL_WINDOW'));
});

check('refuses wrong owner approval',f=>{f.approve.ownerUser='other-user';fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'APPROVAL_CONTRACT_OR_COMMIT_MISMATCH');
check('refuses unaccepted Browser login',f=>{f.approve.browserLoginPreserved=false;fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});},'APPROVAL_CONTRACT_OR_COMMIT_MISMATCH');
test('R205 refuses unrecognized folder names even under release root',async t=>{
 const f=await fixture();t.after(f.cleanup);
 const unknown=path.join(f.releaseRoot,'unrecognized-personal-project');
 fs.mkdirSync(unknown);
 const result=f.read({candidate:unknown});
 assert.equal(result.status,'DEFER');
 assert.ok(result.reason.includes('UNKNOWN_FOLDER_NAME'),JSON.stringify(result));
 assert.ok(fs.existsSync(unknown));
});
test('R205 allows only exact clean retired git release after tested rollback, owner/login acceptance and soak',async t=>{
 const f=await fixture();t.after(f.cleanup);fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 const result=f.read();
 assert.equal(result.status,'ALLOW',JSON.stringify(result));
 assert.equal(result.candidateHead,f.candidateHead);
 assert.equal(result.activeHead,f.activeHead);
 assert.ok(fs.existsSync(path.join(f.candidate,'package.json')),'helper never deletes anything');
});
test('R205 prevents symlink release candidates on Linux',async t=>{
 if(process.platform==='win32')return t.skip('Windows symlink creation requires developer privilege');
 const f=await fixture();t.after(f.cleanup);fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 fs.symlinkSync(path.join(f.installDir,'package.json'),path.join(f.candidate,'user-data-link'));
 const result=f.read();
 assert.equal(result.status,'DEFER');
 assert.ok(result.reason.includes('LINK_OR_UNBOUNDED_RELEASE_CONTENT'),JSON.stringify(result));
});

test('R205 refuses hard-linked approval evidence without retiring a release',async t=>{
 const f=await fixture();t.after(f.cleanup);
 const external=path.join(f.stateRoot,'approval-copy.json');
 fs.writeFileSync(external,JSON.stringify(f.approve),{mode:0o600});
 fs.linkSync(external,f.approvalPath);
 const result=f.read();
 assert.equal(result.status,'DEFER',JSON.stringify(result));
 assert.ok(result.reason.includes('RETIREMENT_APPROVAL_UNVERIFIED'));
 assert.ok(fs.existsSync(f.candidate));
});
test('R205 refuses writable POSIX approval evidence and replaceable ancestors',async t=>{
 if(process.platform==='win32')return t.skip('POSIX mode contract');
 const f=await fixture();t.after(f.cleanup);
 const parent=path.dirname(f.approvalPath),maintenance=path.dirname(parent);
 fs.chmodSync(maintenance,0o700);fs.chmodSync(parent,0o700);
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 assert.equal(f.read().status,'ALLOW');
 for(const [target,mode,restore] of [[f.approvalPath,0o660,0o600],[f.approvalPath,0o666,0o600],
   [parent,0o770,0o700],[maintenance,0o777,0o700]]){
  fs.chmodSync(target,mode);
  try{
   const result=f.read();
   assert.equal(result.status,'DEFER',JSON.stringify(result));
   assert.ok(result.reason.includes('RETIREMENT_APPROVAL_UNVERIFIED'));
   assert.ok(fs.existsSync(f.candidate));
  }finally{fs.chmodSync(target,restore);}
 }
 assert.equal(f.read().status,'ALLOW');
});

test('R205 Windows QA approvals use a native owner-private home rather than ambient temp',async t=>{
 if(process.platform!=='win32')return t.skip('Windows fixture policy');
 const f=await fixture();t.after(f.cleanup);
 const ownerHome=fs.realpathSync.native(os.userInfo().homedir);
 assert.equal(path.dirname(f.stateRoot).toLowerCase(),ownerHome.toLowerCase(),
   'Windows positive QA fixture must not inherit runner temp alias');
 fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
 assert.equal(f.read().status,'ALLOW');
});
test('R205 CLI invalid arguments fail closed without modifying any release',()=>{
 const proc=spawnSync(process.execPath,[fileURLToPath(new URL('../tools/release-retirement-gate-r205.mjs',import.meta.url)),'--candidate'],{encoding:'utf8'});
 assert.equal(proc.status,3);
 assert.deepEqual(JSON.parse(proc.stdout),{status:'DEFER',reason:['R205_GUARD_INTERNAL_ERROR']});
});

test('R205 CLI accepts exact owner-proof and denies on approval removal',async t=>{
  const f=await fixture();
  t.after(f.cleanup);
  const now=Date.now();
  f.approve.acceptedUtc=new Date(now-60000).toISOString();
  f.approve.expiresUtc=new Date(now+3600000).toISOString();
  fs.writeFileSync(f.approvalPath,JSON.stringify(f.approve),{mode:0o600});
  const cli=fileURLToPath(new URL('../tools/release-retirement-gate-r205.mjs',import.meta.url));
  const args=['--state-root',f.stateRoot,'--release-root',f.releaseRoot,
    '--candidate',f.candidate,'--install-dir',f.installDir];
  const env={...process.env};
  delete env.GIT_CONFIG_GLOBAL;
  const accepted=spawnSync(process.execPath,[cli,...args],{encoding:'utf8',env});
  assert.equal(accepted.status,0,accepted.stdout+accepted.stderr);
  assert.equal(JSON.parse(accepted.stdout).status,'ALLOW');
  assert.ok(fs.existsSync(path.join(f.candidate,'package.json')));
  fs.unlinkSync(f.approvalPath);
  const denied=spawnSync(process.execPath,[cli,...args],{encoding:'utf8',env});
  assert.equal(denied.status,3,denied.stderr);
  assert.ok(JSON.parse(denied.stdout).reason.includes('POST_ACCEPTANCE_APPROVAL_MISSING'));
  assert.ok(fs.existsSync(path.join(f.candidate,'package.json')));
});