import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { spawnSync, execFileSync } from 'node:child_process';
import { resolveNativePackageOutput, verifyNativePackageOutput } from '../tools/native-package-output-guard.mjs';

const root=path.resolve(import.meta.dirname,'..');
const builderPath=path.join(root,'tools/build-native-linux-package.sh');
const source=fs.readFileSync(builderPath,'utf8');
const match=source.match(/cat > "\$DEB\$PACKAGE_DIR\/native-config-preflight\.mjs" <<'PREFLIGHT'\n([\s\S]*?)\nPREFLIGHT/);

function runPreflight(config,{trusted='1',mode=0o600,profile='default',pathOverride=null}={}) {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc-native-installer-fixture-'));
  try {
    const dir=path.join(tmp,'.local','state','chatgpt-remote-commander','profiles',profile);
    fs.mkdirSync(dir,{recursive:true,mode:0o700});
    fs.chmodSync(dir,0o700);
    const file=pathOverride??path.join(dir,'config.json');
    fs.writeFileSync(file,JSON.stringify(config),{mode});
    fs.chmodSync(file,mode);
    return spawnSync(process.execPath,['--input-type=module','-'],{
      input:match[1]+'\n',encoding:'utf8',timeout:3000,
      env:{...process.env,HOME:tmp,REMOTE_COMMANDER_CONFIG:file,
        COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS:trusted},cwd:tmp
    });
  } finally {
    fs.rmSync(tmp,{recursive:true,force:true});
  }
}

const valid=(profile='default')=>({
  host:'127.0.0.1',port:47831,instance:{profile},
  runtimeState:'/home/test/.local/state/chatgpt-remote-commander/profiles/default/mcp-runtime.json',
  auditLog:'/home/test/.local/state/chatgpt-remote-commander/profiles/default/audit.jsonl'
});

test('root Linux installer never runs synthetic MCP qualification with an elevated token',()=>{
  const installer=fs.readFileSync(path.join(root,'install.sh'),'utf8');
  const block=installer.slice(installer.indexOf('validate_installation() {'),installer.indexOf('start_server() {'));
  assert.ok(block.startsWith('validate_installation() {'));
  assert.match(block,/if \[\[ "\$\(id -u\)" == 0 \]\]/);
  assert.match(block,/command -v runuser/);
  assert.match(block,/id -u nobody/);
  assert.match(block,/runuser -u nobody -- env HOME=/);
  assert.match(block,/check:qualification test:qualification audit/);
  assert.ok(block.indexOf('runuser -u nobody -- env')<block.indexOf('npm run check:qualification'));
  assert.doesNotMatch(block,/COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS=0/);
  if(process.platform==='linux'){
    const parse=spawnSync('bash',['-n',path.join(root,'install.sh')],{encoding:'utf8'});
    assert.equal(parse.status,0,parse.stderr);
  }
});

const linuxOnlyTest = process.platform === 'linux' ? test : test.skip;

linuxOnlyTest('native DEB permission inspector rejects alias ancestry without refusing valid package',()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-deb-permissions-'));
  const check=path.join(root,'tools','verify-native-package-permissions.py');
  try{
    const base=path.join(tmp,'base');
    const control=path.join(base,'DEBIAN');
    const contents=path.join(base,'usr','share','rc012');
    fs.mkdirSync(control,{recursive:true});
    fs.mkdirSync(contents,{recursive:true});
    // The test must not inherit host umask (0002/0077): Debian rejects
    // group-writable archive parents and a non-readable control directory.
    // These are synthetic fixture paths, not installed product permissions.
    for(const dir of [base,path.join(base,'usr'),path.join(base,'usr','share'),
      contents,control])fs.chmodSync(dir,0o755);
    fs.writeFileSync(path.join(control,'control'),[
      'Package: rc012-package-permission-fixture','Version: 0.1.0',
      'Architecture: all','Maintainer: QA <qa@example.invalid>',
      'Description: read-only permission fixture',''
    ].join('\n'));
    fs.chmodSync(path.join(control,'control'),0o644);
    for(let i=0;i<101;i++){
      const fixture=path.join(contents,'file-'+i);
      fs.writeFileSync(fixture,randomBytes(128),{mode:0o644});
      fs.chmodSync(fixture,0o644);
    }
    const deb=path.join(tmp,'valid.deb');
    const build=spawnSync('/usr/bin/dpkg-deb',['--build',base,deb],{
      encoding:'utf8',timeout:15000});
    assert.equal(build.status,0,build.stderr);
    assert.ok(fs.statSync(deb).size>=4096);
    const inspect=file=>spawnSync('python3',[check,file],{
      encoding:'utf8',timeout:15000});
    const allowed=inspect(deb);
    assert.equal(allowed.status,0,allowed.stderr);
    assert.match(allowed.stdout,/RC012_PACKAGE_CONTENT_PERMISSIONS_PASS/);
    const alias=path.join(tmp,'alias');
    fs.symlinkSync(tmp,alias,'dir');
    const denied=inspect(path.join(alias,'valid.deb'));
    assert.notEqual(denied.status,0,'symlink ancestor must not redirect package selection');
    assert.match(denied.stderr,/RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID/);
    // Lexical aliases and a leaf symlink must be denied before dpkg-deb opens anything.
    for(const unsafe of [tmp+'/./valid.deb',tmp+'/base/../valid.deb']){
      const ambiguous=inspect(unsafe);
      assert.notEqual(ambiguous.status,0,'lexically aliased package path must fail');
      assert.match(ambiguous.stderr,/RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID/);
    }
    const leafAlias=path.join(tmp,'valid-alias.deb');
    fs.symlinkSync(deb,leafAlias,'file');
    const refusedLeaf=inspect(leafAlias);
    assert.notEqual(refusedLeaf.status,0);
    assert.match(refusedLeaf.stderr,/RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID/);
    const hard=path.join(tmp,'hard.deb');fs.linkSync(deb,hard);
    const linked=inspect(deb);
    assert.notEqual(linked.status,0);
    assert.match(linked.stderr,/RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID/);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});


linuxOnlyTest('native pinned Node downloader retries only expired 618 and preserves exact source scope',()=>{
  const begin=source.indexOf('download_pinned_node() {');
  const end=source.indexOf('\ndownload_pinned_node "$BASE/SHASUMS256.txt"',begin);
  assert.ok(begin>=0&&end>begin,'source-pinned CDN helper must exist');
  const helper=source.slice(begin,end);
  assert.match(source,/NODE_OFFICIAL_MANIFEST_PIN_MISMATCH/);
  assert.match(source,/NODE_RUNTIME_SHA_MISMATCH/);
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-pinned-node-cdn-'));
  try{
    const bin=path.join(tmp,'bin');
    fs.mkdirSync(bin);
    const curl=path.join(bin,'curl');
    fs.writeFileSync(curl,"#!/bin/sh\nn=0\ntest -f \"$RC_COUNTER\" && n=\"$(cat \"$RC_COUNTER\")\"\nn=$((n+1))\nprintf %s \"$n\" > \"$RC_COUNTER\"\ndest=''\nwhile test \"$#\" -gt 0; do\n  if test \"$1\" = --output; then dest=\"$2\"; shift 2; else shift; fi\ndone\nif { test \"$RC_MODE\" = one618 && test \"$n\" = 1; } || test \"$RC_MODE\" = always618; then printf 618; exit 22; fi\nif test \"$RC_MODE\" = always403; then printf 403; exit 22; fi\nprintf fixture > \"$dest\"\nprintf 200\n",{mode:0o755});
    const counter=path.join(tmp,'count'),output=path.join(tmp,'artifact');
    const base='https://nodejs.org/dist/v26.14.0';
    const prelude=['set -euo pipefail','BASE='+base,
      'NODE_ASSET=node-v26.14.0-linux-x64.tar.xz',helper];
    // Exact fixture script travels on stdin; bash argv is constant.
    // The untrusted URL remains process environment data and cannot execute.
    const scriptInput=[...prelude,
      'download_pinned_node "$RC_INPUT_URL" "$RC_OUTPUT" 3'].join('\n')+'\n';
    const run=(mode,url)=>spawnSync('bash',['--noprofile','--norc','-s'],{
      input:scriptInput,encoding:'utf8',timeout:6000,
      env:{...process.env,PATH:bin+path.delimiter+process.env.PATH,
        RC_MODE:mode,RC_COUNTER:counter,RC_OUTPUT:output,
        RC_INPUT_URL:url,RC_SENTINEL:path.join(tmp,'unexpected-command-side-effect')}
    });
    for(const [mode,status,attempts] of [
      ['one618',0,2],['always618',8,3],['always403',8,1]
    ]){
      fs.rmSync(counter,{force:true});fs.rmSync(output,{force:true});
      const r=run(mode,base+'/SHASUMS256.txt');
      assert.equal(r.status,status,mode+': '+r.stderr);
      assert.equal(Number(fs.readFileSync(counter,'utf8')),attempts,mode);
      if(mode==='one618')assert.equal(fs.readFileSync(output,'utf8'),'fixture');
      else assert.equal(fs.existsSync(output),false);
    }
    fs.rmSync(counter,{force:true});fs.rmSync(output,{force:true});
    const denied=run('one618','https://evil.invalid/replaced');
    assert.equal(denied.status,8);
    assert.equal(fs.existsSync(counter),false);
    assert.equal(fs.existsSync(output),false);
    // Hostile URL data is not reinterpreted as a second shell program.
    const injected=run('one618','https://evil.invalid/$(touch "$RC_SENTINEL")');
    assert.equal(injected.status,8);
    assert.equal(fs.existsSync(path.join(tmp,'unexpected-command-side-effect')),false);
    assert.equal(fs.existsSync(counter),false);
    assert.equal(fs.existsSync(output),false);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('one native Linux package installs one dpkg-owned code root shared by all owner profiles',()=>{
  assert.equal(spawnSync('bash',['-n',builderPath]).status,0);
  assert.match(source,/dpkg-deb --root-owner-group --build/);
  assert.match(source,/mktemp -d -- "\$\{TMPDIR:-\/tmp\}\/commander-v012-dpkg-build-XXXXXX"/,
    'native QA staging must honor the owner-selected filesystem instead of hardcoding quota-limited /tmp');
  assert.doesNotMatch(source,/git -C "\$ROOT" archive --format=tar "\$HEAD"/,
    'native Core must not embed whole tracked repository');
  assert.match(source,/node "\$ROOT\/packaging\/unified\/prepare\.mjs"/,
    'both GUI and Linux Core must use one reviewed source allowlist');
  assert.match(source,/cp -a -- "\$PUBLIC_CORE\/\." "\$APP\/"/);
  assert.match(source,/RC012_NATIVE_PUBLIC_CORE_ALLOWLIST_PASS/);
  assert.match(source,/const staged=validateCore\(stage,\{buildOnly:true\}\),native=validateCore\(installed,\{buildOnly:true\}\);/,
    'both staged and packaged Core must use the explicit build-only validation boundary');
  assert.match(source,/if\(inspectNativeBuildIdentity\(root\)\.version!==version\)process\.exit\(1\);/);
  assert.ok(source.indexOf('if(inspectNativeBuildIdentity(root).version!==version)process.exit(1);') <
    source.indexOf('STAGE="$(mktemp -d'), 'release identity must be checked before native staging');
  assert.match(source,/PACKAGE_DIR=\/usr\/lib\/chatgpt-remote-commander/);
  assert.match(source,/native-package-output-guard\.mjs" "\$ROOT" "\$OUT"/);
  assert.match(source,/EXPECTED_PACKAGE_SHA256/);
  assert.match(source,/native-package-output-verify\.mjs" "\$ROOT" "\$OUT" "\$EXPECTED_PACKAGE_SHA256"/);
  assert.doesNotMatch(source,/native-package-output-guard\.mjs" (?:absent|verify)/,
    'package creation CLI must not expose a caller-controlled security mode');
  assert.match(source,/usr\/lib\/systemd\/user\/chatgpt-remote-commander@\.service/);
  assert.match(source,/%h\/\.local\/state\/chatgpt-remote-commander\/profiles\/%i\/config\.json/);
  assert.match(source,/Environment=COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS=1/);
  assert.match(source,/ProtectSystem=full/);
  assert.match(source,/serviceAutoStart=false/);
  assert.doesNotMatch(source,/usr\/lib\/systemd\/system\/chatgpt-remote-commander\.service/);
  assert.doesNotMatch(source,/systemctl enable/);
  assert.doesNotMatch(source,/systemctl start/);
  assert.doesNotMatch(source,/DEBIAN\/postinst/);
  assert.ok(match,'native preflight must be installed in the package');
});

linuxOnlyTest('native package output guard rejects symlinked dist and installer parents',()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc-package-output-symlink-'));
  try{
    const outside=path.join(tmp,'outside');
    fs.mkdirSync(outside);
    const rootA=path.join(tmp,'root-a');fs.mkdirSync(rootA);
    fs.symlinkSync(outside,path.join(rootA,'dist'),'dir');
    assert.throws(()=>resolveNativePackageOutput(rootA),{code:'NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE'});
    const rootB=path.join(tmp,'root-b');fs.mkdirSync(path.join(rootB,'dist'),{recursive:true});
    fs.symlinkSync(outside,path.join(rootB,'dist','installer'),'dir');
    assert.throws(()=>resolveNativePackageOutput(rootB),{code:'NATIVE_PACKAGE_OUTPUT_PARENT_UNSAFE'});
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('native package output guard rejects paths outside the canonical package directory',()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc-package-output-path-'));
  try{
    assert.throws(()=>resolveNativePackageOutput(tmp,'../outside.deb'),{code:'NATIVE_PACKAGE_OUTPUT_OUTSIDE_ROOT'});
    assert.throws(()=>resolveNativePackageOutput(tmp,path.join(tmp,'other','package.deb')),{code:'NATIVE_PACKAGE_OUTPUT_OUTSIDE_ROOT'});
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('native package output guard enforces no-clobber and staged-to-final SHA parity',()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc-package-output-sha-'));
  try{
    const dir=path.join(tmp,'dist','installer');fs.mkdirSync(dir,{recursive:true});
    const output=path.join(dir,'Remote-Commander-Linux-amd64.deb');
    const bytes=Buffer.alloc(1500,7);
    const sha=createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(output,bytes);
    assert.throws(()=>resolveNativePackageOutput(tmp),{code:'NATIVE_PACKAGE_OUTPUT_ALREADY_EXISTS'});
    assert.equal(verifyNativePackageOutput(tmp,output,sha),sha);
    assert.throws(()=>verifyNativePackageOutput(tmp,output,'0'.repeat(64)),{code:'NATIVE_PACKAGE_OUTPUT_SHA256_MISMATCH'});
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('native package output guard rejects hardlinked artifact bytes',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-native-package-hardlink-'));
 try{
  const out=path.join(dir,'dist','installer','Remote-Commander-Linux-amd64.deb');
  fs.mkdirSync(path.dirname(out),{recursive:true});
  const bytes=Buffer.alloc(1500,4),digest=createHash('sha256').update(bytes).digest('hex');
  fs.writeFileSync(out,bytes);
  const alias=path.join(dir,'alias');fs.linkSync(out,alias);
  assert.throws(()=>verifyNativePackageOutput(dir,out,digest),{code:'NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE'});
  assert.equal(fs.readFileSync(alias).equals(bytes),true);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

linuxOnlyTest('native package verifier refuses FIFO raced into the checked output without hanging',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-native-package-fifo-'));
 try{
  const out=path.join(dir,'dist','installer','Remote-Commander-Linux-amd64.deb');
  fs.mkdirSync(path.dirname(out),{recursive:true});
  const bytes=Buffer.alloc(1500,7),digest=createHash('sha256').update(bytes).digest('hex');
  fs.writeFileSync(out,bytes);
  const fifo=path.join(dir,'fifo'),hook=path.join(dir,'hook.mjs');
  execFileSync('mkfifo',[fifo]);
  // Fixed executable fixture; paths remain data passed through the environment.
  fs.writeFileSync(hook,`import fs from 'node:fs';
 const target=process.env.RC012_QA_PACKAGE_FIFO_TARGET;
 const fifo=process.env.RC012_QA_PACKAGE_FIFO_SOURCE;
 if(!target||!fifo)throw Error('QA_PACKAGE_FIFO_ENV_REQUIRED');
 const original=fs.lstatSync;let n=0;
 fs.lstatSync=function(p,...a){const stat=original.call(fs,p,...a);
  if(p===target&&++n===2){fs.renameSync(p,p+'.original');fs.renameSync(fifo,p);}
  return stat;};`);
  const cli=path.join(root,'tools','native-package-output-verify.mjs');
  const result=spawnSync(process.execPath,['--import',hook,cli,dir,out,digest],{
    encoding:'utf8',timeout:3000,
    env:{...process.env,RC012_QA_PACKAGE_FIFO_TARGET:out,RC012_QA_PACKAGE_FIFO_SOURCE:fifo}
  });
  assert.equal(result.error,undefined,result.error?.message);
  assert.notEqual(result.status,0,result.stderr);
  assert.match(result.stderr,/NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE/);
  assert.equal(fs.lstatSync(out).isFIFO(),true);
  assert.equal(fs.statSync(out+'.original').size,1500);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

linuxOnlyTest('native package output guard rejects a symlink at the final artifact path',()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc-package-output-target-'));
  try{
    const dir=path.join(tmp,'dist','installer');fs.mkdirSync(dir,{recursive:true});
    const target=path.join(tmp,'outside.deb');fs.writeFileSync(target,'not the package');
    const output=path.join(dir,'Remote-Commander-Linux-amd64.deb');fs.symlinkSync(target,output);
    assert.throws(()=>verifyNativePackageOutput(tmp,output,createHash('sha256').update('not the package').digest('hex')),
      {code:'NATIVE_PACKAGE_OUTPUT_TARGET_UNSAFE'});
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('native instance preflight accepts a private config bound to its owner profile',()=>{
  const result=runPreflight(valid());
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/NATIVE_PROFILE_CONFIG_PREFLIGHT_PASS/);
});

linuxOnlyTest('native instance preflight rejects missing trusted ingress and non-loopback endpoints',()=>{
  for(const patch of [
    {host:'0.0.0.0'},
    {port:80},
    {port:65536},
    {instance:{profile:'other'}}
  ]){
    const result=runPreflight({...valid(),...patch});
    assert.notEqual(result.status,0,JSON.stringify(patch));
  }
  assert.notEqual(runPreflight(valid(),{trusted:'0'}).status,0);
});

linuxOnlyTest('native instance preflight refuses unprivate config and mutable state in managed code',()=>{
  assert.notEqual(runPreflight(valid(),{mode:0o644}).status,0);
  const inCode='/usr/lib/chatgpt-remote-commander/var/audit.jsonl';
  assert.notEqual(runPreflight({...valid(),auditLog:inCode}).status,0);
  assert.notEqual(runPreflight({...valid(),runtimeState:'var/runtime.json'}).status,0);
});

test('native Linux package embeds the previously pinned tunnel client with license and provenance',()=>{
  assert.match(source,/install-tunnel-client-linux\.sh" --install-dir "\$STAGE\/tunnel-download"/);
  assert.match(source,/tunnel-client-pin\.json/);
  assert.match(source,/NATIVE_TUNNEL_UNAPPROVED_PIN/);
  assert.match(source,/NATIVE_TUNNEL_BINARY_PROVENANCE_MISMATCH/);
  assert.match(source,/tunnel-client-provenance\.json/);
  assert.match(source,/for name in tunnel-client cloudflared LICENSE NOTICE/);
  assert.match(source,/cp -a -- "\$TUNNEL_SRC\/\." "\$TUNNEL\/"/);
  assert.match(source,/tunnelAutoStart=false/);
  assert.doesNotMatch(source,/systemctl\s+--user\s+(start|enable|restart)\s+chatgpt-remote-commander-tunnel@/);
});

test('native per-owner tunnel unit loads existing credentials and never autostarts',()=>{
  const unit=source.match(/cat > "\$DEB\/usr\/lib\/systemd\/user\/chatgpt-remote-commander-tunnel@\.service" <<'TUNNELUNIT'\n([\s\S]*?)\nTUNNELUNIT/)?.[1];
  assert.ok(unit,'tunnel unit must be included in the package');
  assert.match(unit,/LoadCredential=api-key:%h\/\.config\/chatgpt-remote-commander\/credentials\/%i\.key/);
  assert.match(unit,/ConditionPathExists=%h\/\.config\/tunnel-client\/%i\.yaml/);
  assert.match(unit,/Environment=HOME=%h/);
  assert.match(unit,/Environment=PATH=\/usr\/bin:\/bin:\/usr\/sbin:\/sbin/);
  assert.match(unit,/UnsetEnvironment=NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS/);
  assert.match(unit,/NoNewPrivileges=yes/);
  assert.match(unit,/ProtectSystem=full/);
  assert.doesNotMatch(unit,/ExecStart=.*(curl|install|enroll|sudo|pkexec)/);
  const launcher=source.match(/cat > "\$DEB\$PACKAGE_DIR\/tunnel\/native-tunnel-launch\.sh" <<'TUNNELLAUNCH'\n([\s\S]*?)\nTUNNELLAUNCH/)?.[1];
  assert.ok(launcher,'standalone tunnel launcher must be packaged');
  assert.match(launcher,/CREDENTIALS_DIRECTORY/);
  assert.doesNotMatch(launcher,/export CONTROL_PLANE_API_KEY/);
  assert.match(launcher,/native-tunnel-supervisor-linux\.mjs/);
  assert.match(launcher,/\"\$profile\"\s*$/m);
  assert.doesNotMatch(launcher,/\"\$profile\"\s+\"\$config_dir\"/);
  assert.match(source,/install -m 0644 "\$APP\/src\/native-tunnel-supervisor-linux\.mjs"/);
  assert.doesNotMatch(launcher,/echo "\$CONTROL_PLANE_API_KEY"|printf.*CONTROL_PLANE_API_KEY/);
  if(process.platform==='linux'){
    for(const profile of ['../escape','', 'profile with spaces']){
      const out=spawnSync('sh',['-s','--',profile],{
        input:launcher,encoding:'utf8',timeout:3000,
        env:{...process.env,CREDENTIALS_DIRECTORY:''}
      });
      assert.notEqual(out.status,0);
      assert.doesNotMatch(out.stdout+out.stderr,/token|secret-value/i);
    }
  }
});


test('native Linux QA package pins Node 26.14.0 signed November 2026 LTS release',()=>{
  assert.match(source,/^NODE_VERSION=26\.14\.0$/m);
  assert.match(source,/^NODE_SHA256=9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1$/m);
  assert.match(source,/^NODE_ASSET="node-v\$NODE_VERSION-linux-x64\.tar\.xz"$/m);
  assert.match(source,/actual_manifest_line/);
  assert.match(source,/sha256sum -c --status/);
  assert.doesNotMatch(source,/^NODE_VERSION=22\.23\.3$/m);
});

linuxOnlyTest('native Debian package version equals canonical dev train and advances dev.14',()=>{
  const declaration=source.match(/^DEB_VERSION="[^"\n]+"$/m);
  assert.ok(declaration,'builder must derive a Debian-compatible version from the canonical source');
  assert.match(source,/^Version: \$DEB_VERSION$/m,'native dpkg control must use derived version');
  const out=spawnSync('bash',['-s','--'],{
    input:declaration[0]+';printf "%s" "$DEB_VERSION"\n',
    encoding:'utf8',env:{...process.env,VERSION:'0.12.0-dev.15'}
  });
  assert.equal(out.status,0,out.stderr);
  assert.equal(out.stdout,'0.12.0~dev.15');
  const monotonic=spawnSync('dpkg',['--compare-versions',out.stdout,'gt','0.12.0~dev.14']);
  assert.equal(monotonic.status,0,'dev.15 must upgrade an installed dev.14 package');
});

linuxOnlyTest('optional native desktop dependencies survive unified DEB control merge',()=>{
  const merger=fs.readFileSync(path.join(root,'packaging/unified/merge-native-deb.sh'),'utf8');
  assert.match(source,/^Recommends: python3, python3-pil, python3-gi, gir1.2-gdkpixbuf-2.0, xdotool, x11-utils$/m);
  const start=merger.indexOf('def field(s,name,required=True):');
  const end=merger.indexOf("if field(gui_control,'Package')",start);
  assert.ok(start>=0&&end>start);
  assert.match(merger,/gui_control,recommends=merge_relationship\(gui_control,native_control,'Recommends',False\)/);
  const fixture=[
    merger.slice(start,end),
    "native='Depends: libc6, ca-certificates\\nRecommends: python3, python3-pil, python3-gi, gir1.2-gdkpixbuf-2.0, xdotool, x11-utils\\nDescription: Native\\n'",
    "gui='Depends: libgtk-3-0,\\n ca-certificates\\nRecommends: libappindicator3-1,\\n python3\\nDescription: GUI\\n multiline text\\n'",
    "s,deps=merge_relationship(gui,native,'Depends',True)",
    "s,rec=merge_relationship(s,native,'Recommends',False)",
    "assert deps==['libc6','ca-certificates','libgtk-3-0']",
    "assert rec==['python3','python3-pil','python3-gi','gir1.2-gdkpixbuf-2.0','xdotool','x11-utils','libappindicator3-1']",
    "assert 'Description: GUI\\n multiline text\\n' in s",
    "s2,_=merge_relationship('Depends: libc6\\nDescription: GUI\\n',native,'Recommends',False)",
    "assert 'Recommends: python3, python3-pil, python3-gi, gir1.2-gdkpixbuf-2.0, xdotool, x11-utils\\n' in s2",
    "try: field('Depends: libc6\\nDepends: curl\\n','Depends')",
    "except SystemExit as error: assert str(error)=='RC012_MERGE_DUPLICATE_CONTROL Depends'",
    "else: raise AssertionError('duplicate control accepted')"
  ].join('\n');
  const run=spawnSync('/usr/bin/python3',['-c',fixture],{encoding:'utf8',timeout:5000});
  assert.equal(run.status,0,run.stderr||run.stdout);
});

linuxOnlyTest('native and merged dpkg builders strip group-write bits and verify every installed file',()=>{
  const merger=fs.readFileSync(path.join(root,'packaging/unified/merge-native-deb.sh'),'utf8');
  assert.match(source,/find "\$DEB" -type f -exec chmod go-w/);
  assert.match(source,/verify-native-package-permissions\.py/);
  assert.match(merger,/find "\$WORK\/native" -type d -exec chmod go-w/);
  assert.match(merger,/find "\$WORK\/native" -type f -exec chmod go-w/);
  assert.match(merger,/verify-native-package-permissions\.py/);
  const verifier=path.join(root,'tools/verify-native-package-permissions.py');
  assert.ok(fs.statSync(verifier).isFile());
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-deb-modes-fixture-'));
  const pkg=path.join(tmp,'pkg'),files=path.join(pkg,'usr/share/rc012-fixture');
  const output=path.join(tmp,'fixture.deb');
  try{
    fs.mkdirSync(files,{recursive:true,mode:0o755});
    fs.mkdirSync(path.join(pkg,'DEBIAN'),{mode:0o755});
    // dpkg requires 0755+ even when the invoking QA worker uses umask 077.
    fs.chmodSync(path.join(pkg,'DEBIAN'),0o755);
    fs.writeFileSync(path.join(pkg,'DEBIAN/control'),
      'Package: rc012-package-permission-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: QA fixture\nDescription: local permission test\n');
    const weak=path.join(files,'0.bin');
    for(let i=0;i<110;i++){
      const target=path.join(files,String(i)+'.bin');
      fs.writeFileSync(target,randomBytes(128));
      fs.chmodSync(target,i===0?0o664:0o644);
    }
    const build=()=>spawnSync('dpkg-deb',['--root-owner-group','--build',pkg,output],{encoding:'utf8',timeout:12000});
    let result=build();
    assert.equal(result.status,0,result.stderr);
    let verify=spawnSync('python3',[verifier,output],{encoding:'utf8',timeout:12000});
    assert.equal(verify.status,4,verify.stderr);
    assert.match(verify.stderr,/GROUP_OR_WORLD_WRITABLE/);
    fs.chmodSync(weak,0o644);
    result=build();
    assert.equal(result.status,0,result.stderr);
    verify=spawnSync('python3',[verifier,output],{encoding:'utf8',timeout:12000});
    assert.equal(verify.status,0,verify.stderr);
    assert.match(verify.stdout,/RC012_PACKAGE_CONTENT_PERMISSIONS_PASS/);
    // An untrusted PATH may never substitute an executable for dpkg-deb.
    const fakeBin=path.join(tmp,'untrusted-bin'),marker=path.join(tmp,'hijack-mark');
    fs.mkdirSync(fakeBin);
    const attacker=path.join(fakeBin,'dpkg-deb');
    fs.writeFileSync(attacker,'#!/bin/sh\\nprintf exploited > "'+marker+'"\\nexit 88\\n'.replaceAll('\\n','\n'));
    fs.chmodSync(attacker,0o755);
    verify=spawnSync('python3',[verifier,output],{
      encoding:'utf8',timeout:12000,env:{...process.env,PATH:fakeBin+path.delimiter+process.env.PATH}
    });
    assert.equal(verify.status,0,verify.stderr);
    assert.equal(fs.existsSync(marker),false,'untrusted PATH executable ran');
    const alias=path.join(tmp,'alias.deb');
    fs.symlinkSync(output,alias);
    verify=spawnSync('python3',[verifier,alias],{encoding:'utf8',timeout:12000});
    assert.notEqual(verify.status,0,'symlinked archive accepted');
    assert.match(verify.stderr,/RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID/);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

linuxOnlyTest('merged DEB Installed-Size is recomputed from final payload',()=>{
  const merger=fs.readFileSync(path.join(root,'packaging/unified/merge-native-deb.sh'),'utf8');
  const iterStart=merger.indexOf('def iter_entries(path):');
  const iterEnd=merger.indexOf('for src,rel in iter_entries(gui):',iterStart);
  const sizeStart=merger.indexOf('def installed_size_kib(root):');
  const sizeEnd=merger.indexOf('size_kib=installed_size_kib(native)',sizeStart);
  assert.ok(iterStart>=0&&iterEnd>iterStart&&sizeStart>=0&&sizeEnd>sizeStart);
  assert.ok(merger.includes("size_kib=installed_size_kib(native)\ngui_control=set_installed_size(gui_control,size_kib)\n(native/'DEBIAN/control').write_text(gui_control)"));
  const fixture=['import os,pathlib,stat,subprocess,tempfile',
    merger.slice(iterStart,iterEnd),merger.slice(sizeStart,sizeEnd),
    "with tempfile.TemporaryDirectory(prefix=\"rc012-size-fixture-\") as tmp:\n    root=pathlib.Path(tmp)/\"pkg\"; root.mkdir()\n    control=root/\"DEBIAN\"; control.mkdir(mode=0o755); control.chmod(0o755)\n    (control/\"metadata\").write_bytes(b\"x\"*8192)\n    payload=root/\"usr\"; payload.mkdir()\n    (payload/\"core\").write_bytes(b\"x\"*1025)\n    os.link(payload/\"core\",payload/\"core-hardlink\")\n    (payload/\"gui\").write_bytes(b\"y\"*2049)\n    (payload/\"link\").symlink_to(\"core\")\n    (payload/\"empty\").mkdir()\n    size=installed_size_kib(root)\n    assert size==9,size\n    raw=\"Package: rc012-size-fixture\\nVersion: 1.0\\nArchitecture: all\\nMaintainer: QA fixture\\nInstalled-Size: 1\\nDescription: fixture\\n continuation\\n\"\n    assert \"Installed-Size: 9\\n\" in set_installed_size(raw,size)\n    assert set_installed_size(raw,size).count(\"Installed-Size:\")==1\n    assert \"Installed-Size: 9\\n\" in set_installed_size(raw.replace(\"Installed-Size: 1\\n\",\"\"),size)\n    assert \"Installed-Size: 9\\n\" in set_installed_size(raw.replace(\"Installed-Size: 1\",\"installed-size: 1\"),size)\n    assert \" continuation\\n\" in set_installed_size(raw,size)\n    try: set_installed_size(raw+\"installed-size: 2\\n\",size)\n    except SystemExit as error: assert str(error)==\"RC012_MERGE_DUPLICATE_CONTROL Installed-Size\"\n    else: raise AssertionError(\"duplicate size accepted\")\n    (control/\"metadata\").unlink()\n    (control/\"control\").write_text(set_installed_size(raw,size))\n    out=pathlib.Path(tmp)/\"fixture.deb\"\n    subprocess.run([\"dpkg-deb\",\"--root-owner-group\",\"--build\",str(root),str(out)],check=True,capture_output=True)\n    actual=subprocess.check_output([\"dpkg-deb\",\"--field\",str(out),\"Installed-Size\"],text=True).strip()\n    assert actual==\"9\",actual\n"].join('\n');
  const run=spawnSync('/usr/bin/python3',['-c',fixture],{encoding:'utf8',timeout:12000});
  assert.equal(run.status,0,run.stderr||run.stdout);
});
