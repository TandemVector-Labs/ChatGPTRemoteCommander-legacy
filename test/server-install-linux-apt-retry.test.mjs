import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';

// The APT/sudo policy belongs to Linux. It is fully exercised on Ubuntu
// CI; spawning Git-for-Windows Bash in the late Windows bulk batch is neither
// an authoritative Linux package test nor a reliable 10-second readiness gate.
// Keep identical Linux assertions and timeouts, never simulate an install.
const bash='bash';
const bashAvailable=process.platform!=='win32';
const policies=[
 ['server','server-install-linux.sh','install_bootstrap_packages'],
 ['user','install.sh','install_os_packages']
];

function executePolicy(file,fn,scenario){
 const source=readFileSync(file,'utf8').replace(/\r\n?/g,'\n');
 const body=source.match(new RegExp('^'+fn+'\\(\\) \\{[\\s\\S]*?^\\}','m'))?.[0];
 assert.ok(body,'missing actual package policy '+fn);
 // Mock the complete package-manager boundary, including the LC_ALL=C
 // env wrapper. No real APT, sudo, package database or network effects.
 const harness=[
  'set -euo pipefail',
  'scenario='+scenario+'; updates=0; INSTALL_PREREQS=1',
  'need(){ [[ "$1" == apt-get ]]; }',
  'id(){ printf "0\\n"; }',
  'as_root(){ "$@"; }',
  'sleep(){ :; }',
  'env(){ [[ "$1" == LC_ALL=C ]] || return 99; shift; "$@"; }',
  'dpkg(){ [[ "$*" == --print-architecture ]] && printf "amd64\\n"; }',
  'dpkg-query(){ local p="${@: -1}"; printf "VERIFY=%s\\n" "$p" >&2; if [[ "$scenario" == post ]]; then printf "%s|amd64|install ok unpacked|1\\n" "$p"; else printf "%s|amd64|install ok installed|1\\n" "$p"; fi; }',
  'apt-get(){ printf "APT=%s\\n" "$*" >&2; case " $* " in',
  '  *" update "*) updates=$((updates+1)); [[ "$scenario" != refresh && ( "$scenario" != transient || "$updates" -ge 2 ) ]];;',
  '  *" --simulate "*) if [[ "$scenario" == remove ]]; then echo "Remv curl"; else echo "0 to remove"; fi;;',
  '  *" install -y "*) [[ "$scenario" != effect ]];;',
  '  *) return 98;; esac; }',
  body,
  'if '+fn+'; then echo POLICY_ACCEPTED; else echo POLICY_DENIED; fi'
 ].join('\n');
 const result=spawnSync(bash,['-s'],{input:harness,encoding:'utf8',timeout:10000});
 assert.equal(result.error,undefined,result.error?.message);
 assert.equal(result.status,0,result.stderr||result.stdout);
 const lines=result.stderr.split(/\r?\n/);
 const calls=lines.filter(x=>x.startsWith('APT=')).map(x=>x.slice(4));
 return {
  accepted:result.stdout.trim()==='POLICY_ACCEPTED',
  updates:calls.filter(x=>x.endsWith(' update')),
  plans:calls.filter(x=>x.includes('--simulate')),
  effects:calls.filter(x=>x.includes(' install -y ')),
  verifications:lines.filter(x=>x.startsWith('VERIFY=')),
  stderr:result.stderr
 };
}

for(const [label,file,fn] of policies){
 test(label+' APT retries transient catalog refresh, then plans/applies once', {skip:!bashAvailable},()=>{
  const r=executePolicy(file,fn,'transient');
  assert.equal(r.accepted,true);
  assert.equal(r.updates.length,2);
  assert.equal(r.plans.length,1);
  assert.equal(r.effects.length,1);
  assert.equal(r.verifications.length,12);
  for(const call of [...r.plans,...r.effects]){
   assert.match(call,/--no-remove --no-install-recommends/);
   for(const pkg of ['gpgv','libx11-6','libxi6','libxkbcommon0','libatomic1'])
    assert.ok(call.split(/\s+/).includes(pkg),pkg);
  }
 });
 test(label+' APT stops after three failed refreshes without an install', {skip:!bashAvailable},()=>{
  const r=executePolicy(file,fn,'refresh');
  assert.equal(r.accepted,false);
  assert.equal(r.updates.length,3);
  assert.equal(r.plans.length,0);
  assert.equal(r.effects.length,0);
  assert.match(r.stderr,/APT_BOOTSTRAP_CATALOG_REFRESH_FAILED/);
 });
 test(label+' APT rejects a removal plan before any package effect', {skip:!bashAvailable},()=>{
  const r=executePolicy(file,fn,'remove');
  assert.equal(r.accepted,false);
  assert.equal(r.plans.length,1);
  assert.equal(r.effects.length,0);
  assert.match(r.stderr,/APT_BOOTSTRAP_REMOVAL_REJECTED/);
 });
 test(label+' APT never retries an uncertain package effect', {skip:!bashAvailable},()=>{
  const r=executePolicy(file,fn,'effect');
  assert.equal(r.accepted,false);
  assert.equal(r.updates.length,1);
  assert.equal(r.plans.length,1);
  assert.equal(r.effects.length,1);
  assert.equal(r.verifications.length,0);
  assert.match(r.stderr,/APT_BOOTSTRAP_EFFECT_RECONCILIATION_REQUIRED/);
 });
 test(label+' APT refuses an uninstalled package postcondition', {skip:!bashAvailable},()=>{
  const r=executePolicy(file,fn,'post');
  assert.equal(r.accepted,false);
  assert.equal(r.effects.length,1);
  assert.equal(r.verifications.length,1);
  assert.match(r.stderr,/APT_BOOTSTRAP_POSTCONDITION_FAILED/);
 });
}

// Regression for an Ubuntu CDN mirror refresh in the disposable container.
// A mismatched signed Packages index may be retried; an incomplete catalog
// must never permit a package install or disable apt/digest/TLS verification.
test('Linux disposable canary retries only signed APT metadata and fails closed',()=>{
 const source=readFileSync('.github/workflows/server-install-canary.yml','utf8');
 const start=source.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container');
 assert.ok(start>0);
 const body=source.slice(start);
 assert.match(body,/catalog_ready=0/);
 assert.match(body,/for attempt in 1 2 3; do/);
 assert.match(body,/if apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=45 -o Acquire::https::CaInfo=\/run\/rc012-ci-host-ca\.crt -o APT::Update::Error-Mode=any update; then/);
 assert.match(body,/catalog_ready=1/);
 assert.match(body,/test "\$catalog_ready" = 1 \|\| \{ echo RC012_CI_SIGNED_APT_CATALOG_UNAVAILABLE/);
 assert.doesNotMatch(body,/--allow-unauthenticated|AllowInsecureRepositories|Verify-Peer=false|Verify-Host=false|GIT_SSL_NO_VERIFY/);
 assert.ok(body.indexOf('Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg') < body.indexOf('catalog_ready=0'));
 assert.ok(body.indexOf('catalog_ready=0') < body.indexOf('DEBIAN_FRONTEND=noninteractive apt-get'));
 assert.ok(body.indexOf('test "$catalog_ready" = 1') < body.indexOf('DEBIAN_FRONTEND=noninteractive apt-get'));
});

test('Docker Git safe.directory config umask is scoped, retaining unprivileged npm execution', {skip:process.platform!=='linux'},()=>{
 const workflow=readFileSync('.github/workflows/server-install-canary.yml','utf8');
 const anchor='              test ! -e /root/.gitconfig && test ! -L /root/.gitconfig';
 const begin=workflow.indexOf(anchor);
 const end=workflow.indexOf('              GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory',begin);
 assert.ok(begin>=0 && end>begin,'expected unique Docker-only protected Git config boundary');
 assert.equal(workflow.indexOf(anchor,begin+1),-1);
 const policy=workflow.slice(begin,end).replaceAll('/root/.gitconfig','"$RC_QA_POLICY_CONFIG"');
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-ci-git-umask-'));
 try{
   const output=spawnSync(bash,['-s'],{
     input:[
       'set -euo pipefail',
       'umask 022',
       policy,
       'test "$(umask)" = 0022',
       'test "$(stat -c %a "$RC_QA_POLICY_CONFIG")" = 600',
       'mkdir "$RC_QA_POLICY_DIR"',
       'test "$(stat -c %a "$RC_QA_POLICY_DIR")" = 755',
       'echo RC012_CI_GIT_UMASK_SCOPE_PASS'
     ].join('\n'),
     env:{...process.env,RC_QA_POLICY_CONFIG:path.join(tmp,'gitconfig'),RC_QA_POLICY_DIR:path.join(tmp,'public-code')},
     encoding:'utf8',timeout:10000
   });
   assert.equal(output.status,0,output.stderr||output.stdout);
   assert.match(output.stdout,/RC012_CI_GIT_UMASK_SCOPE_PASS/);
 }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});


test('host-neutral Docker canary policy keeps protected Git config scoped',()=>{
 const workflow=readFileSync('.github/workflows/server-install-canary.yml','utf8');
 assert.match(workflow,/test ! -e \/root\/\.gitconfig && test ! -L \/root\/\.gitconfig/);
 assert.match(workflow,/umask 077/);
 assert.match(workflow,/directory = \/rc012-ci-source\.git/);
 assert.match(workflow,/chmod 600 \/root\/\.gitconfig/);
 assert.match(workflow,/test "\$\(stat -c '%a' \/root\/\.gitconfig\)" = 600/);
 assert.match(workflow,/^ +\(\r?\n +# Scope 077 to the protected Git config/m);
 assert.match(workflow,/^ +\)\r?\n +test "\$\(stat -c '%a' \/root\/\.gitconfig\)" = 600/m);
 assert.ok(!workflow.includes('directory = *'),'must not authorize all Git repositories');
});

// The host's immutable SHA-verified offline source is the only trusted Git
// authority. Docker's protected /root/.gitconfig authorizes exactly that path.
test('Docker canary binds protected Git trust to host fsck and one read-only bare snapshot',()=>{
 const source=readFileSync('.github/workflows/server-install-canary.yml','utf8');
 const start=source.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container');
 assert.ok(start>0);
 const outer=source.slice(0,start),body=source.slice(start);
 assert.match(body,/-v "\$RC_CI_BARE_SOURCE:\/rc012-ci-source\.git:ro"/);
 assert.match(body,/test "\$\(< \/rc012-ci-source\.git\/HEAD\)" = "ref: refs\/heads\/rc012-ci-source"/);
 assert.match(body,/test ! -e \/root\/\.gitconfig && test ! -L \/root\/\.gitconfig/);
 assert.match(body,/directory = \/rc012-ci-source\.git/);
 assert.match(body,/chmod 600 \/root\/\.gitconfig/);
 assert.match(outer,/git --git-dir="\$bare" rev-parse HEAD/);
 assert.match(outer,/git --git-dir="\$bare" rev-list --count --all/);
 assert.match(outer,/git --git-dir="\$bare" fsck --strict --no-reflogs --no-progress/);
 assert.match(outer,/test ! -e "\$bare\/objects\/info\/alternates"/);
 assert.doesNotMatch(body,/git config --system.*safe\.directory|safe\.directory[ =]+\*/);
 assert.doesNotMatch(body,/git --git-dir=\/rc012-ci-source\.git/);
 assert.ok(body.indexOf('test -r /rc012-ci-source.git/HEAD') < body.indexOf('test ! -e /root/.gitconfig'));
 assert.ok(body.indexOf('chmod 600 /root/.gitconfig') < body.indexOf('bash /src/server-install-linux.sh'));
});

// Regression for GH-hosted Docker runner filesystems: the checkout can be
// inaccessible within Docker even when RUNNER_TEMP bind mounts are available.
// Source bytes come only from the verified exact-commit tree, never ambient
// checkout after a TOCTOU or a network repository. Missing bind source fails.
test('Linux hosted Docker stage sources only exact SHA verified installer blobs',()=>{
 const source=readFileSync('.github/workflows/server-install-canary.yml','utf8');
 const hostStart=source.indexOf('      - name: Prepare exact offline source for private Linux server canary');
 const dockerStart=source.indexOf('      - name: Exercise Linux bootstrap in clean Ubuntu container');
 assert.ok(hostStart>0 && dockerStart>hostStart);
 const host=source.slice(hostStart,dockerStart),docker=source.slice(dockerStart);
 assert.match(host,/git --git-dir="\$bare" fsck --strict --no-reflogs --no-progress/);
 assert.match(host,/stage="\$RUNNER_TEMP\/rc012-server-canary-pinned-src"/);
 assert.match(host,/install -d -m 700 "\$stage"/);
 assert.match(host,/for file in server-install-linux\.sh package\.json; do/);
 assert.match(host,/git -C "\$GITHUB_WORKSPACE" show "\$sha:\$file" > "\$stage\/\$file"/);
 assert.match(host,/test "\$\(git hash-object "\$stage\/\$file"\)" = "\$\(git -C "\$GITHUB_WORKSPACE" rev-parse "\$sha:\$file"\)"/);
 assert.match(host,/printf 'RC_CI_STAGE_SOURCE=%s\\n'/);
 assert.match(docker,/--mount "type=bind,source=\$RC_CI_STAGE_SOURCE,target=\/src,readonly"/);
 assert.doesNotMatch(docker,/-v "\$GITHUB_WORKSPACE:\/src:ro"/);
 assert.match(docker,/test -f \/src\/server-install-linux\.sh && test -r \/src\/server-install-linux\.sh/);
 assert.match(docker,/test -f \/src\/package\.json && test -r \/src\/package\.json/);
 assert.ok(docker.indexOf('test -f /src/server-install-linux.sh')<docker.indexOf('apt-get -o Acquire::Retries'));
 assert.match(docker,/-v "\$RC_CI_BARE_SOURCE:\/rc012-ci-source\.git:ro"/);
 assert.doesNotMatch(docker,/RC_GITHUB_API_TOKEN|GIT_SSL_NO_VERIFY|AllowInsecureRepositories/);
});
