import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {nativeLifecycleSpec,admittedDisposableHost,inspectUnifiedNativeSource}
  from '../tools/universal-install/native-smoke.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const call=(args,{env=process.env}={})=>spawnSync(process.execPath,[
  path.join(root,'tools/universal-install/native-smoke.mjs'),...args],{
  cwd:root,env,encoding:'utf8',timeout:12000,windowsHide:true});
const sha=spawnSync('git',['-C',root,'rev-parse','HEAD'],{
  encoding:'utf8',windowsHide:true}).stdout.trim();
test('one exact source version maps to NSIS and DEB native install/upgrade/rollback scripts',()=>{
  const {version}=inspectUnifiedNativeSource();
  const l=nativeLifecycleSpec('linux',version),w=nativeLifecycleSpec('win32',version);
  assert.equal(l.runner,'bash');assert.equal(l.format,'DEB');
  assert.equal(w.runner,'pwsh');assert.equal(w.format,'NSIS');
  assert.ok(l.artifact.includes(version));
  assert.ok(w.artifact.includes(version));
  assert.notEqual(l.script,w.script);
  assert.throws(()=>nativeLifecycleSpec('darwin',version),{code:'RC012_NATIVE_PLATFORM_UNSUPPORTED'});
  assert.throws(()=>nativeLifecycleSpec('win32','0.12.0-dev.1;rm'),{code:'RC012_NATIVE_VERSION_INVALID'});
});
test('one cross-platform CLI plans but refuses native changes on any real owner host',()=>{
  const r=call(['--plan','--expected-commit',sha]);
  assert.equal(r.status,0,r.stderr);
  const v=JSON.parse(r.stdout);
  assert.equal(v.status,'RC012_UNIVERSAL_NATIVE_QA_PLAN_READY');
  assert.equal(v.liveInstallApproved,false);
  assert.equal(v.ownerGrantIssued,false);
  assert.equal(v.qaOnly,true);
  // This is a NEGATIVE *owner-host* fixture. Hosted CI itself must be able
  // to run the native smoke, so do not inherit its approval environment.
  const ownerEnv={...process.env,CI:'false',GITHUB_ACTIONS:'false',
    RUNNER_ENVIRONMENT:'local'};
  const denied=call(['--run','--expected-commit',sha],{env:ownerEnv});
  assert.equal(denied.status,2,denied.stdout);
  assert.equal(JSON.parse(denied.stderr).reason,'RC012_NATIVE_HOSTED_RUNNER_ONLY');
});
test('commit/profile/platform mismatches fail closed; synthetic CI variables cannot confer auth',()=>{
  assert.equal(call(['--plan','--expected-commit','0'.repeat(40)]).status,2);
  assert.equal(call(['--plan']).status,2);
  const spec=nativeLifecycleSpec(process.platform==='win32'?'win32':'linux','0.12.0-dev.9');
  assert.equal(admittedDisposableHost({spec,env:{CI:'true',GITHUB_ACTIONS:'true',
    RUNNER_ENVIRONMENT:'github-hosted',RUNNER_OS:spec.ghOs,
    GITHUB_WORKSPACE:root,RUNNER_TEMP:root}}),false);
  assert.equal(admittedDisposableHost({spec,env:{}}),false);
});

test('Linux same-family rollback uses fully successful attested dev.88 rather than the current native component',()=>{
  const workflow=fs.readFileSync(path.join(root,'.github/workflows/unified-installer-pilot.yml'),'utf8');
  const shell=fs.readFileSync(path.join(root,'test/unified-native-upgrade-smoke.sh'),'utf8');
  const oldHash='9bcc854bec62eca946ae73a7f663c8608fcd1ed824d95fbebdfa6543cc1fa93d';
  const oldCommit='17b586c0930b0051de14444696fd4de29e87ef7c';
  assert.ok(workflow.includes('46696156234'));
  assert.match(workflow,/\.conclusion=="success"/);
  assert.ok(workflow.includes(oldCommit));
  assert.ok(workflow.includes(oldHash));
  assert.match(workflow,/gh attestation verify /);
  assert.match(workflow,/--source-digest/);
  assert.match(workflow,/--signer-workflow/);
  assert.match(workflow,/--deny-self-hosted-runners/);
  assert.ok(shell.includes(oldHash));
  // Exact dev88 source and package checksum are trusted separately before
  // the public Core allowlist. Both old and candidate carry only these two
  // fixed installer documents, not arbitrary scripts or extension payloads.
  assert.ok(shell.includes('installer_files={"installer/products.json","installer/universal-install-contract.json"}'));
  assert.ok(shell.includes('or relative in installer_files:'));
  assert.ok(shell.includes('or relative=="installer":'));
  assert.ok(shell.includes('required.update(installer_files|{"installer"})'));
  assert.doesNotMatch(shell,/candidate and relative in candidate_installer_files/);
  assert.match(shell,/OLD="\$ROOT\/dist\/qa-historical\/Remote-Commander-Unified-0\.12\.0-dev\.88-Linux-amd64\.deb"/);
  assert.doesNotMatch(shell,/OLD="\$ROOT\/dist\/installer\//);
  assert.match(shell,/RC012_HISTORICAL_DEB_DIGEST_MISMATCH/);
  assert.match(shell,/RC012_NATIVE_UPGRADE_VERSION_ORDER_INVALID/);
  assert.match(shell,/verify_installed_package "\$OLD"/);
  assert.match(shell,/verify_installed_package "\$NEW"/);
  assert.doesNotMatch(shell,/test ! -e '\/opt\/Remote Commander\/remote-commander-unified'/);
  const fetch=workflow.indexOf('Fetch exact attested historical Linux DEB');
  const lifecycle=workflow.indexOf('One common native install/upgrade/rollback lifecycle');
  assert.ok(fetch>=0&&fetch<lifecycle);
});

test('historical DEB digest guard rejects changed bytes before any install and Debian requires a strict forward version',{
  skip:process.platform!=='linux'
},()=>{
  const shell=fs.readFileSync(path.join(root,'test/unified-native-upgrade-smoke.sh'),'utf8');
  const guard=shell.match(/^verify_old_digest\(\)\{\r?\n[\s\S]*?^\}/m)?.[0];
  assert.ok(guard,'exercise exact read-only guard from hosted lifecycle');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-historical-digest-'));
  const artifact=path.join(dir,'prior.deb');
  try{
    const bytes=Buffer.from('disposable checksum fixture, never installed');
    fs.writeFileSync(artifact,bytes);
    const hash=createHash('sha256').update(bytes).digest('hex');
    const run=()=>spawnSync('bash',['-s','--'],{
      input:'set -euo pipefail\n'+guard+'\nverify_old_digest\n',
      env:{...process.env,OLD:artifact,OLD_SHA256:hash},encoding:'utf8',timeout:5000
    });
    assert.equal(run().status,0);
    fs.appendFileSync(artifact,'changed');
    const rejected=run();
    assert.equal(rejected.status,3);
    assert.match(rejected.stderr,/RC012_HISTORICAL_DEB_DIGEST_MISMATCH/);
    fs.unlinkSync(artifact);
    assert.equal(run().status,3);
    const order=(a,b)=>spawnSync('dpkg',['--compare-versions',a,'gt',b],{
      encoding:'utf8',timeout:5000}).status;
    assert.equal(order('0.12.0~dev.89','0.12.0~dev.88'),0);
    assert.equal(order('0.12.0~dev.89','0.12.0~dev.89'),1);
    assert.equal(order('0.12.0~dev.88','0.12.0~dev.89'),1);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('hosted native matrix executes only the common dispatcher; Windows version is source-bound',()=>{
  const workflow=fs.readFileSync(path.join(root,'.github/workflows/unified-installer-pilot.yml'),'utf8');
  const powershell=fs.readFileSync(path.join(root,'test/unified-windows-owner-migration.ps1'),'utf8');
  const migrate=fs.readFileSync(path.join(root,'packaging/unified/owner-windows-legacy-migrate.ps1'),'utf8');
  assert.match(workflow,/node tools\/universal-install\/native-smoke\.mjs --run --expected-commit/);
  assert.doesNotMatch(workflow,/run: bash test\/unified-native-upgrade-smoke\.sh/);
  assert.doesNotMatch(workflow,/run: \.\/test\/unified-windows-owner-migration\.ps1/);
  assert.match(powershell, /RC012_WINDOWS_NATIVE_VERSION_DRIFT/);
  assert.match(powershell, /docs\/release-train-0\.12\.json/);
  assert.doesNotMatch(powershell, /\$version='0\.12\.0-dev\.[0-9]+'/);
  assert.match(migrate, /RC012_EXPLICIT_EXPECTED_VERSION_REQUIRED/);
  assert.doesNotMatch(migrate, /ExpectedVersion='0\.12\.0-dev\.[0-9]+'/);
});

test('Ubuntu 24.04 disposable server CI uses official signed HTTPS APT sources',()=>{
 const workflow=fs.readFileSync(path.join(root,'.github/workflows/server-install-canary.yml'),'utf8');
 assert.match(workflow,/runs-on: ubuntu-24\.04/);
 assert.match(workflow,/ubuntu:24\.04/);
 const expected='sed -i "s#http://archive.ubuntu.com/ubuntu#https://archive.ubuntu.com/ubuntu#g; s#http://security.ubuntu.com/ubuntu#https://security.ubuntu.com/ubuntu#g" /etc/apt/sources.list.d/ubuntu.sources';
 assert.ok(workflow.split('\n').some(line=>line.trim()===expected),'exact official HTTPS APT rewrite is required');
 assert.match(workflow,/Signed-By: \/usr\/share\/keyrings\/ubuntu-archive-keyring\.gpg/);
 assert.match(workflow,/Acquire::Retries=3/);
 assert.doesNotMatch(workflow,/--allow-unauthenticated|--no-check-certificate/);
});

test('CI minimal Ubuntu container retains TLS verification via host public CA and signed apt',()=>{
 const workflow=fs.readFileSync(path.join(root,'.github/workflows/server-install-canary.yml'),'utf8');
 assert.match(workflow,/ca_args=\(--mount/);
 assert.match(workflow,/ca-certificates\.crt,target=\/run\/rc012-ci-host-ca\.crt,readonly/);
 assert.match(workflow,/Acquire::https::CaInfo=\/run\/rc012-ci-host-ca\.crt/);
 // A per-command update option alone leaves later install and bootstrap
 // invocations without a CA on the minimal container. Require a persistent
 // container-local APT config before every HTTPS package-manager invocation.
 const caSetup=workflow.indexOf('> /etc/apt/apt.conf.d/99-rc012-ci-host-ca');
 const update=workflow.indexOf('apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=45');
 const install=workflow.indexOf('DEBIAN_FRONTEND=noninteractive apt-get');
 const bootstrap=workflow.indexOf('bash /src/server-install-linux.sh');
 assert.ok(caSetup>=0 && caSetup<update && update<install && install<bootstrap);
 assert.match(workflow,/Acquire::https::CaInfo.*rc012-ci-host-ca\.crt.*99-rc012-ci-host-ca/);
 assert.match(workflow,/apt-config dump.*Acquire::https::CaInfo/);
 assert.match(workflow,/APT::Update::Error-Mode=any/);
 assert.match(workflow,/Signed-By: \/usr\/share\/keyrings\/ubuntu-archive-keyring\.gpg/);
 assert.doesNotMatch(workflow,/target=\/etc\/ssl\/certs\/ca-certificates\.crt/);
 assert.doesNotMatch(workflow,/Acquire::https::Verify-Peer=false|allow-unauthenticated|no-check-certificate/);
});

test('Linux server canary Docker script is syntactically valid and retains exact CI identities',
 {skip:process.platform!=='linux'},()=>{
 const lines=fs.readFileSync(path.join(root,'.github/workflows/server-install-canary.yml'),'utf8').split('\n');
 const start=lines.findIndex(line=>line.trim()==='- name: Exercise Linux bootstrap in clean Ubuntu container');
 assert.ok(start>=0&&lines[start+2]?.trim()==='run: |');
 const script=[];
 for(const line of lines.slice(start+3)){
  if(line.startsWith('          '))script.push(line.slice(10));
  else if(line==='')script.push('');
  else break;
 }
 const bash=script.join('\n')+'\n';
 assert.match(bash,/\-e RC_SOURCE_REF="\$RC_SOURCE_REF"/);
 assert.match(bash,/\-e RC_EXPECTED_COMMIT="\$RC_EXPECTED_COMMIT"/);
 const result=spawnSync('/bin/bash',['-n'],{
  input:bash,encoding:'utf8',timeout:4000
 });
 assert.equal(result.status,0,result.stderr);
});

test('server canary pins offline source in each executed native bootstrap',()=>{
 const workflow=fs.readFileSync(path.join(root,'.github/workflows/server-install-canary.yml'),'utf8');
 const step=workflow.slice(workflow.indexOf('      - name: Exercise Windows Server bootstrap with Node/Git absent from PATH'));
 assert.ok(step.startsWith('      - name: Exercise Windows Server bootstrap with Node/Git absent from PATH'));
 assert.ok(step.includes('GIT_CONFIG_GLOBAL: ${{ runner.temp }}/rc012-server-canary-git-rewrite.config'));
 assert.ok(step.includes('[IO.Path]::GetFullPath($env:GIT_CONFIG_GLOBAL) -ne [IO.Path]::GetFullPath($offlineConfig)'));
 assert.ok(step.includes("SERVER_CI_PRIVATE_GIT_REWRITE_MISSING"));
 assert.ok(step.indexOf('SERVER_CI_PRIVATE_GIT_REWRITE_MISSING')<step.indexOf('& $script -SourceRef'));
 const docker=workflow.slice(workflow.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container'));
 assert.ok(docker.startsWith('      - name: Exercise Linux bootstrap in clean Ubuntu container'));
 assert.ok(docker.includes('-e REMOTE_COMMANDER_REPO_URL=file:///rc012-ci-source.git'));
 const prepare=workflow.slice(workflow.indexOf('      - name: Prepare exact offline source for private Linux server canary'),
  workflow.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container'));
 const exactRef='git --git-dir="$bare" show-ref --verify --hash refs/heads/rc012-ci-source';
 assert.ok(prepare.includes(exactRef));
 assert.ok(prepare.indexOf(exactRef)<prepare.indexOf('RC_CI_BARE_SOURCE='));
 const bootstrap=docker.indexOf('bash /src/server-install-linux.sh');
 assert.ok(bootstrap>0);
 const before=docker.slice(0,bootstrap);
 assert.ok(before.includes('test -r /rc012-ci-source.git/HEAD'));
 assert.ok(before.includes('test "$(< /rc012-ci-source.git/HEAD)" = "ref: refs/heads/rc012-ci-source"'));
 assert.ok(!before.includes('git ls-remote'),'minimal container must not need Git before bootstrap');
 assert.ok(!docker.includes('-e RC_GITHUB_API_TOKEN'),'GitHub auth must not enter Docker');
});

test('Linux offline-source preflight works before Git installation and rejects wrong mount identity',{
 skip:process.platform!=='linux'
},()=>{
 const workflow=fs.readFileSync(path.join(root,'.github/workflows/server-install-canary.yml'),'utf8');
 const docker=workflow.slice(workflow.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container'));
 const begin=docker.indexOf('              test "$REMOTE_COMMANDER_REPO_URL"');
 const bootstrap=docker.indexOf('              bash /src/server-install-linux.sh');
 const end=docker.indexOf('              # A file:// Git transport',begin);
 assert.ok(begin>=0&&end>begin&&bootstrap>end);
 const protectedGit=docker.slice(end,bootstrap);
 assert.match(protectedGit,/test ! -e \/root\/\.gitconfig/);
 assert.match(protectedGit,/echo "\[safe\]" > \/root\/\.gitconfig/);
 assert.match(protectedGit,/echo "    directory = \/rc012-ci-source\.git" >> \/root\/\.gitconfig/);
 assert.match(protectedGit,/chmod 600 \/root\/\.gitconfig/);
 assert.doesNotMatch(protectedGit,/(?:^|\n)\s*git\s+/m,
   'the disposable source mount must be trusted BEFORE Git is installed');
 assert.doesNotMatch(protectedGit,/safe\.directory\s*[:=]\s*\*/);
 const preflight=docker.slice(begin,end).replaceAll('/rc012-ci-source.git/HEAD','"$RC_TEST_HEAD"');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-no-git-'));
 const head=path.join(dir,'HEAD');
 const url='file:///rc012-ci-source.git';
 try{
  const run=value=>spawnSync('/bin/bash',['--noprofile','--norc','-s'],{
   input:'set -euo pipefail\nif command -v git >/dev/null 2>&1; then exit 99; fi\n'+preflight,
   env:{PATH:dir,REMOTE_COMMANDER_REPO_URL:value,RC_TEST_HEAD:head},
   encoding:'utf8',timeout:5000
  });
  fs.writeFileSync(head,'ref: refs/heads/rc012-ci-source\n');
  assert.equal(run(url).status,0,'valid read-only snapshot must pass without Git');
  assert.notEqual(run('https://github.com/wrong/repo.git').status,0);
  fs.writeFileSync(head,'ref: refs/heads/wrong\n');
  assert.notEqual(run(url).status,0);
  fs.unlinkSync(head);
  assert.notEqual(run(url).status,0);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('native private Core broker QA cleanup remains shell-parseable and fail-closed',()=>{
 const script=path.join(root,'tools/qa-v012-protected-broker-run-linux.sh');
 const source=fs.readFileSync(script,'utf8');
 assert.doesNotMatch(source,/\r/,'CR byte could merge two cleanup statements');
 assert.match(source,/trap cleanup EXIT/);
 assert.match(source,/RC012_CORE_BROKER_QA_SCOPE=NO_EFFECTS/);
 assert.match(source,/-E REMOTE_COMMANDER_CONFIG="\$config"/);
 const coreQA=fs.readFileSync(path.join(root,'tools/qa-v012-broker-core-no-grant-linux.mjs'),'utf8');
 assert.match(coreQA,/createOwnerPrivatePairBootstrap\(\{profileId:coreProfile,configSha256\}\)/);
 assert.doesNotMatch(coreQA,/createOwnerPrivatePairBootstrap\(\{profileId:pin\.profileId,configSha256\}\)/);
 assert.match(source,/RC012_PRODUCTION_CORE_AND_TUNNEL_UNCHANGED_NO_GRANT_QA_COMPLETE/);
 if(process.platform==='linux'){
  const parsed=spawnSync('/bin/bash',['-n',script],{encoding:'utf8',timeout:4000});
  assert.equal(parsed.status,0,parsed.stderr);
 }
});
