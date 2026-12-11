import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {assertCompleteAuditHistory,historyMatchProvenance,isVerifiedSyntheticNotionBearer} from '../tools/security-audit-history.mjs';

const commit='7b28ae4ffbfc3094c70647fd1ad8c4c491ba7bf5';
const earlierFixtureCommit='7602330376070ca3681838e49bf7f932179a04d9';
const file='test/notion-mcp-engine.test.mjs';
const synthetic='Bearer '+'FIXTURE_PRIVATE_ACCESS';
const history='commit '+commit+'\nAuthor: fixture-only\n' +
  'diff --git a/'+file+' b/'+file+'\n' +
  '+assert.equal(mock.Authorization,'+JSON.stringify(synthetic)+');\n';

test('audit permits only the exact known historical fake-vault OAuth assertion',()=>{
  const offset=history.indexOf(synthetic);
  assert.ok(offset>0);
  const provenance=historyMatchProvenance(history,offset);
  assert.deepEqual(provenance,{commit,file});
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,provenance),true);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:earlierFixtureCommit,file}),true);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:earlierFixtureCommit,file:'src/notion-mcp-engine.mjs'}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal','Bearer '+'OTHER_UNKNOWN_CREDENTIAL_0987654321',{commit:earlierFixtureCommit,file}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit,file:'src/notion-mcp-engine.mjs'}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:'0'.repeat(40),file}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal','Bearer '+'REAL_TOKEN_1234567890123456',provenance),false);
  assert.equal(isVerifiedSyntheticNotionBearer('GitHub token',synthetic,provenance),false);
});
test('historical provenance never promotes a commit-message match to a changed file',()=>{
  const source='commit '+commit+'\n    '+synthetic+'\n';
  const index=source.indexOf(synthetic);
  assert.equal(historyMatchProvenance(source,index).file,'(commit metadata)');
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,historyMatchProvenance(source,index)),false);
});
test('reject malformed provenance offsets',()=>{
  assert.throws(()=>historyMatchProvenance('',-1),/HISTORY_PROVENANCE_INPUT_INVALID/);
  assert.throws(()=>historyMatchProvenance('',5),/HISTORY_PROVENANCE_INPUT_INVALID/);
});

test('full-history preflight refuses shallow or incomplete history before scanning',()=>{
  const answers=(...values)=>()=>values.shift();
  assert.doesNotThrow(()=>assertCompleteAuditHistory(answers('false\n','')));
  assert.throws(()=>assertCompleteAuditHistory(answers('true\n')),/SECURITY_AUDIT_SHALLOW_HISTORY/);
  assert.throws(()=>assertCompleteAuditHistory(answers('false\n','?'+'a'.repeat(40)+'\n?'+'b'.repeat(64)+'\n')),
    /SECURITY_AUDIT_HISTORY_INCOMPLETE missing=2/);
  assert.throws(()=>assertCompleteAuditHistory(answers('false\n','unexpected output\n')),
    /SECURITY_AUDIT_HISTORY_PROBE_INVALID/);
  assert.throws(()=>assertCompleteAuditHistory(answers('unexpected\n')),/SECURITY_AUDIT_HISTORY_PROBE_INVALID/);
  assert.throws(()=>assertCompleteAuditHistory(()=>{throw Error('GIT_PROBE_FAILED');}),/GIT_PROBE_FAILED/);
});
test('full-history preflight uses one read-only inventory and never requests remote objects',()=>{
  const calls=[];
  assertCompleteAuditHistory(args=>{calls.push(args);return calls.length===1?'false\r\n':'';});
  assert.deepEqual(calls,[
    ['rev-parse','--is-shallow-repository'],
    ['rev-list','--objects','--quiet','--missing=print','--all']
  ]);
});

test('real local Git fixtures distinguish complete, shallow and partial history',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-audit-history-'));
  const env={...process.env,GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'};
  function git(cwd,args){
    const r=spawnSync('git',['-C',cwd,...args],{encoding:'utf8',env,windowsHide:true,timeout:15000});
    assert.ifError(r.error);
    assert.equal(r.status,0,'local Git fixture failed: '+args[0]);
    return r.stdout;
  }
  try{
    const origin=path.join(root,'origin');
    fs.mkdirSync(origin);
    git(origin,['init','-q']);
    git(origin,['config','uploadpack.allowFilter','true']);
    for(let n=1;n<=2;n++){
      fs.writeFileSync(path.join(origin,'fixture.txt'),'synthetic fixture '+n+'\n');
      git(origin,['add','fixture.txt']);
      git(origin,['-c','user.name=RC QA','-c','user.email=rc-qa@invalid.example',
        '-c','commit.gpgsign=false','-c','core.hooksPath='+path.join(root,'absent-hooks'),
        'commit','-qm','fixture '+n]);
    }
    const url=pathToFileURL(origin).href;
    assert.doesNotThrow(()=>assertCompleteAuditHistory(args=>git(origin,args)));
    git(root,['clone','-q','--no-local','--depth=1',url,'shallow']);
    const shallow=path.join(root,'shallow');
    const exact=git(shallow,['rev-parse','HEAD']).trim();
    assert.throws(()=>assertCompleteAuditHistory(args=>git(shallow,args)),/SECURITY_AUDIT_SHALLOW_HISTORY/);
    git(shallow,['fetch','--unshallow','--no-tags','origin',exact]);
    assert.equal(git(shallow,['rev-parse','HEAD']).trim(),exact);
    assert.doesNotThrow(()=>assertCompleteAuditHistory(args=>git(shallow,args)));
    git(root,['clone','-q','--no-local','--no-checkout','--filter=blob:none',url,'partial']);
    assert.throws(()=>assertCompleteAuditHistory(args=>git(path.join(root,'partial'),args)),
      /SECURITY_AUDIT_HISTORY_INCOMPLETE missing=2/);
  }finally{
    fs.rmSync(root,{recursive:true,force:true});
    assert.equal(fs.existsSync(root),false);
  }
});


test('Linux installer and updater preserve exact shallow candidate provenance without live activation',
  {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-history-callers-'));
  const env={...process.env,GIT_TERMINAL_PROMPT:'0',GIT_NO_LAZY_FETCH:'1'};
  const read=p=>fs.readFileSync(path.resolve(import.meta.dirname,'..',p),'utf8').replace(/\r\n/g,'\n');
  const extract=(source,start,end)=>{
    assert.equal(source.split(start).length,2);
    const i=source.indexOf(start),j=source.indexOf(end,i+start.length);
    assert.ok(j>i);return source.slice(i,j);
  };
  const install=extract(read('install.sh'),'install_source() {','node_version_patched() {');
  const updater=read('auto-update-linux.sh');
  assert.match(updater,/run_gate "\$STAGE_DIR" audit npm run audit:staged -- "\$COMMIT"/);
  assert.doesNotMatch(updater,/prepare_stage_history\(\)/);
  function run(program,args,cwd,expected=0){
    const r=spawnSync(program,args,{cwd,env,encoding:'utf8',timeout:30000,windowsHide:true});
    assert.ifError(r.error);assert.equal(r.status,expected,program+' fixture: '+r.stderr.slice(-500));
    return r.stdout.trim();
  }
  const git=(cwd,args)=>run('git',args,cwd);
  const check=(repo,sha)=>{
    assert.equal(git(repo,['rev-parse','HEAD']),sha);
    assert.equal(git(repo,['rev-parse','--is-shallow-repository']),'true');
    assert.throws(()=>assertCompleteAuditHistory(args=>git(repo,args)),/SECURITY_AUDIT_SHALLOW_HISTORY/);
  };
  try{
    const origin=path.join(root,'origin');fs.mkdirSync(origin);git(origin,['init','-q']);
    for(let n=1;n<=2;n++){
      fs.writeFileSync(path.join(origin,'fixture.txt'),'local fixture '+n+'\n');
      git(origin,['add','fixture.txt']);git(origin,['-c','user.name=RC QA',
        '-c','user.email=rc-qa@invalid.example','-c','commit.gpgsign=false',
        '-c','core.hooksPath='+path.join(root,'absent-hooks'),'commit','-qm','fixture '+n]);
    }
    const sha=git(origin,['rev-parse','HEAD']),url=pathToFileURL(origin).href;
    const fresh=path.join(root,'fresh'),existing=path.join(root,'existing'),candidate=path.join(root,'candidate'),nested=path.join(root,'nested'),shallowDonor=path.join(root,'shallow-donor');
    // Execute the local installer fixture from a private file, not through a
    // dynamically assembled bash -c command line.
    const driver=path.join(root,'installer-fixture.sh');
    fs.writeFileSync(driver,'set -euo pipefail\n'+install+
      '\nINSTALL_DIR="$1"; REPO_URL="$2"; SOURCE_REF=HEAD; EXPECTED_COMMIT="$3"; install_source\n',
      {encoding:'utf8',mode:0o600,flag:'wx'});
    assert.equal(fs.statSync(driver).mode&0o777,0o600);
    const callInstall=(target,remoteUrl=url)=>run('bash',[driver,target,remoteUrl,sha],root);
    callInstall(fresh);check(fresh,sha);
    for(const dir of [existing,candidate])git(root,['clone','-q','--no-local','--depth=1',url,dir]);
    callInstall(existing);check(existing,sha);
    git(root,['clone','-q','--no-local','--depth=1',url,shallowDonor]);
    callInstall(nested,pathToFileURL(shallowDonor).href);check(nested,sha);
    check(candidate,sha);
    // Explicit owner-independent, offline stage HEAD remains immutable.
    fs.renameSync(origin,origin+'-offline');
    check(candidate,sha);
  }finally{fs.rmSync(root,{recursive:true,force:true});assert.equal(fs.existsSync(root),false);}
});

test('pinned staged audit accepts a shallow immutable source but never claims historical acceptance',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-audit-staged-'));
  const env={...process.env,GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0'};
  function git(cwd,args){
    const r=spawnSync('git',['-C',cwd,...args],{encoding:'utf8',env,timeout:15000});
    assert.ifError(r.error);assert.equal(r.status,0,r.stderr.slice(-300));return r.stdout.trim();
  }
  function audit(cwd,...args){
    return spawnSync(process.execPath,['test/security-audit.mjs',...args],{cwd,env,encoding:'utf8',timeout:15000});
  }
  try{
    const origin=path.join(root,'origin');fs.mkdirSync(origin);
    fs.mkdirSync(path.join(origin,'test'));fs.mkdirSync(path.join(origin,'tools'));
    const repo=path.resolve(import.meta.dirname,'..');
    for(const file of ['test/security-audit.mjs','tools/security-audit-history.mjs']){
      fs.copyFileSync(path.join(repo,file),path.join(origin,file));
    }
    fs.writeFileSync(path.join(origin,'.gitignore'),
      'config.local.json\n.env\nconnections.local.json\ncredentials/\ndownloads/\n');
    git(origin,['init','-q']);git(origin,['add','.']);
    git(origin,['-c','user.name=RC QA','-c','user.email=rc-qa@invalid.example',
      '-c','commit.gpgsign=false','commit','-qm','staged fixture']);
    const sha=git(origin,['rev-parse','HEAD']);
    const staged=path.join(root,'staged');
    git(root,['clone','-q','--no-local','--depth=1',pathToFileURL(origin).href,staged]);
    const full=audit(staged);
    assert.notEqual(full.status,0);
    assert.match(full.stderr,/SECURITY_AUDIT_SHALLOW_HISTORY/);
    const pinned=audit(staged,'--staged-current-only',sha);
    assert.equal(pinned.status,0,pinned.stderr);
    assert.match(pinned.stdout,/SECURITY_AUDIT_STAGED_CURRENT_PASS/);
    assert.match(pinned.stdout,/SECURITY_AUDIT_HISTORY_NOT_RUN/);
    assert.doesNotMatch(pinned.stdout,/^SECURITY_AUDIT_PASS$/m);
    const different=audit(staged,'--staged-current-only','f'.repeat(40));
    assert.notEqual(different.status,0);
    assert.match(different.stderr,/SECURITY_AUDIT_PINNED_HEAD_MISMATCH/);
    fs.appendFileSync(path.join(staged,'test/security-audit.mjs'),'\n// modified fixture');
    const dirty=audit(staged,'--staged-current-only',sha);
    assert.notEqual(dirty.status,0);
    assert.match(dirty.stderr,/SECURITY_AUDIT_STAGED_SOURCE_DIRTY/);
  }finally{fs.rmSync(root,{recursive:true,force:true});assert.equal(fs.existsSync(root),false);}
});
