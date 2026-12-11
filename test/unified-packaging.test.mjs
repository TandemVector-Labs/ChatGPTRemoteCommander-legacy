import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {spawn,spawnSync} from 'node:child_process';
import {Readable} from 'node:stream';
import {createV2PrivatePairMcpIngress} from '../src/v2-private-pair-mcp-http-ingress.mjs';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {makeOwnerPrivateTestTemp} from './helpers/owner-private-temp.mjs';
import {readBoundHostConfiguration} from '../src/file-write-guard.mjs';
const require=createRequire(import.meta.url);
const {validateCore,preparePreviewCore,previewConfig}=require('../packaging/unified/pilot-runtime.cjs');
const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const resource=path.join(repo,'packaging/unified/.stage/core');
const sha=p=>createHash('sha256').update(fs.readFileSync(p)).digest('hex');

test('exact stable-version build intent is separate from all promotion authority',async()=>{
 const {verifyBuildIdentity,inspectNativeBuildIdentity}=require('../packaging/unified/native-build-identity.cjs');
 const {verifyV012Publication}=await import('../tools/universal-install/release-admission-0.12.mjs');
 const train=JSON.parse(fs.readFileSync(path.join(repo,'docs/release-train-0.12.json'),'utf8'));
 const input=(version,extra={})=>({coreVersion:version,guiVersion:version,lockVersion:version,
   lockRootVersion:version,runtimeVersion:version,train:{...train,sourceVersion:version,...extra}});
 assert.equal(inspectNativeBuildIdentity(repo).version,train.sourceVersion);
 const dev=input('0.12.0-dev.98');
 assert.deepEqual(verifyBuildIdentity(dev),{version:'0.12.0-dev.98',buildIntent:'development-no-promote',
   publicationApproved:false,installationApproved:false});
 const stable=input('0.12.1',{nativeBuildIntent:'stable-version-no-promote'});
 assert.deepEqual(verifyBuildIdentity(stable),{version:'0.12.1',buildIntent:'stable-version-no-promote',
   publicationApproved:false,installationApproved:false});
 assert.throws(()=>verifyV012Publication('0.12.1','v0.12.1',stable.train),/APPROVAL_DENIED/);
 for(const version of ['0.12.0-dev.01','0.12.0-rc.1','0.12.0','0.13.0','v0.12.0','0.12.1\n'])
   assert.throws(()=>verifyBuildIdentity(input(version,{nativeBuildIntent:'stable-version-no-promote'})),/IDENTITY_DENIED/);
 assert.throws(()=>verifyBuildIdentity(input('0.12.1')),/IDENTITY_DENIED/);
 assert.throws(()=>verifyBuildIdentity(input('0.12.0-dev.98',{nativeBuildIntent:'stable-version-no-promote'})),/IDENTITY_DENIED/);
 for(const field of ['guiVersion','lockVersion','lockRootVersion','runtimeVersion'])
   assert.throws(()=>verifyBuildIdentity({...stable,[field]:'0.12.0-dev.98'}),/IDENTITY_DENIED/);
 for(const patch of [{isStable:true},{publishApproved:true},{autoupdateApproved:true},
   {installedPromotionApproved:true},{releaseTag:'v0.12.1'},{channel:'stable'},
   {status:'RELEASE_APPROVED'},{firstStable:'0.12.0'},{schema:null}])
   assert.throws(()=>verifyBuildIdentity({...stable,train:{...stable.train,...patch}}),/IDENTITY_DENIED/);
});

test('stable-version staged Core is build-only and cannot enter default preview validation',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-unified-stable-build-'));
 try{
   const target=path.join(dir,'source');
   fs.cpSync(resource,target,{recursive:true,force:false,errorOnExist:true});
   const marker=path.join(target,'source-manifest.json');
   const m=JSON.parse(fs.readFileSync(marker,'utf8'));
   for(const rel of ['package.json','packaging/unified/package.json']){
     const p=path.join(target,rel),j=JSON.parse(fs.readFileSync(p,'utf8'));
     j.version='0.12.1';fs.writeFileSync(p,JSON.stringify(j)+'\n');m.files[rel]=sha(p);
   }
   const runtime='src/runtime-version.mjs',rp=path.join(target,runtime);
   fs.writeFileSync(rp,fs.readFileSync(rp,'utf8').replace(/CORE_VERSION='[^']+'/,"CORE_VERSION='0.12.1'"));
   m.files[runtime]=sha(rp);
   fs.writeFileSync(marker,JSON.stringify(m));
   assert.throws(()=>validateCore(target,{buildOnly:true}),/UNIFIED_SOURCE_VERSION_MISMATCH/);
   m.buildIntent='stable-version-no-promote';
   fs.writeFileSync(marker,JSON.stringify(m));
   assert.equal(validateCore(target,{buildOnly:true}).count,m.count);
   assert.throws(()=>validateCore(target),/UNIFIED_SOURCE_VERSION_MISMATCH/);
   assert.throws(()=>preparePreviewCore(target,path.join(dir,'preview')),/UNIFIED_SOURCE_VERSION_MISMATCH/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('pinned minimatch, glob, ASAR, cross-spawn and tar remediations preserve the builder graph',()=>{
 const gui=JSON.parse(fs.readFileSync(path.join(repo,'packaging/unified/package.json'),'utf8'));
 const lock=JSON.parse(fs.readFileSync(path.join(repo,'packaging/unified/package-lock.json'),'utf8'));
 assert.deepEqual(gui.overrides,{'minimatch@>=7.0.0 <11.0.1':'11.0.10','glob':'14.0.7','@electron/asar':'4.3.4','cross-spawn':'7.1.2','tar@>=7.0.0 <8.1.2':'8.1.2'});
 const tarPackages=Object.entries(lock.packages).filter(([name])=>name.endsWith('/tar'));
 assert.ok(tarPackages.length>0,'the installer graph must resolve tar');
 for(const [name,pkg] of tarPackages) assert.equal(pkg.version,'8.1.2',name+' must resolve the security pin');
 assert.match(gui.version,/^0\.12\.0-dev\.[1-9][0-9]*$/);
 assert.equal(lock.version,gui.version);
 assert.equal(lock.packages[''].version,gui.version);
 assert.equal(lock.packages['node_modules/minimatch'].version,'11.0.10');
 assert.equal(lock.packages['node_modules/cross-spawn'].version,'7.1.2');
 assert.match(lock.packages['node_modules/cross-spawn'].integrity,/^sha512-/);
 const asar=lock.packages['node_modules/@electron/asar'];
 assert.equal(asar?.version,'4.3.4');
 assert.match(asar?.integrity??'',/^sha512-/);
 assert.equal(asar?.engines?.node,'>=22.12.0');
 const globs=Object.entries(lock.packages).filter(([name])=>name.endsWith('/glob'));
 assert.ok(globs.length>0,'the installer graph must resolve glob');
 for(const [name,meta] of globs){
   assert.equal(meta.version,'14.0.7',name+' must resolve the security pin');
   assert.match(meta.integrity??'',/^sha512-/);
 }
 assert.equal(lock.packages['node_modules/glob/node_modules/minimatch'],undefined,
   'the vulnerable legacy glob dependency subtree must be gone');
 assert.match(lock.packages['node_modules/dir-compare/node_modules/minimatch']?.version??'',/^3\./);
 const nested=Object.entries(lock.packages)
   .filter(([name])=>/(?:^|\/)node_modules\/minimatch$/.test(name));
 for(const [name,meta] of nested){
   const [major,minor,patch]=meta.version.split('.').map(Number);
   assert.ok([major,minor,patch].every(Number.isSafeInteger)
     &&(major<7||major>11||(major===11&&(minor>0||patch>0))),
     'minimatch must be outside the overridden range: '+name);
 }
});

test('native Linux and Electron builder derive one exact prerelease version from Core, GUI, and release train',()=>{
 const core=JSON.parse(fs.readFileSync(path.join(repo,'package.json'),'utf8'));
 const gui=JSON.parse(fs.readFileSync(path.join(repo,'packaging/unified/package.json'),'utf8'));
 const train=JSON.parse(fs.readFileSync(path.join(repo,'docs/release-train-0.12.json'),'utf8'));
 assert.match(core.version,/^0\.12\.0-dev\.[1-9][0-9]*$/);
 assert.equal(core.version,gui.version);
 assert.equal(train.sourceVersion,core.version);
 assert.equal(train.status,'INTEGRATION_CANDIDATE_NOT_FINAL');
 assert.equal(train.publishApproved,false);
 assert.equal(train.installedPromotionApproved,false);
 const native=fs.readFileSync(path.join(repo,'tools/build-native-linux-package.sh'),'utf8');
 const prepare=fs.readFileSync(path.join(repo,'packaging/unified/prepare.mjs'),'utf8');
 const merged=fs.readFileSync(path.join(repo,'packaging/unified/merge-native-deb.sh'),'utf8');
 const upgrade=fs.readFileSync(path.join(repo,'test/unified-native-upgrade-smoke.sh'),'utf8');
 assert.match(native,/inspectNativeBuildIdentity\(root\)/);
 assert.match(prepare,/buildIdentity\.inspectNativeBuildIdentity\(repo\)/);
 assert.match(prepare,/pkg\.version!==build\.version/);
 assert.match(merged,/inspectNativeBuildIdentity\(root\)/);
 assert.match(prepare,/UNIFIED_VERSION_IDENTITY_UNCOMMITTED/);
 for(const script of [merged,upgrade]){
   assert.match(script,/Remote-Commander-Unified-\$\{VERSION\}-Linux-amd64\.deb/);
   assert.doesNotMatch(script,/Remote-Commander-Unified-0\.12\.0-dev\.1-Linux-amd64\.deb/);
 }
 assert.match(merged,/VERSION.*==.*CORE_VERSION/);
 assert.match(merged,/RC012_GUI_MAINTAINER_SCRIPT_OMITTED/);
 assert.match(merged,/RC012_MERGE_UNEXPECTED_GUI_CONTROL/);
 assert.match(merged,/RC012_MERGE_NATIVE_CONTROL_UNEXPECTED/);
 assert.match(merged,/RC012_MERGE_SOURCE_HEAD_MISMATCH/);
 assert.match(merged,/RC012_MERGE_SOURCE_PIN_VERIFIED/);
 assert.match(merged,/--source-preflight/);
 assert.match(merged,/dpkg-deb --fsys-tarfile "\$GUI"/);
 assert.match(merged,/git -C "\$BASE" rev-parse HEAD\^\{tree\}/);
 assert.match(merged,/RC012_MERGED_PACKAGE_UNEXPECTED_MAINTAINER/);
 assert.doesNotMatch(merged,/shutil\.copy2\(p,native\/'DEBIAN'\/p\.name\)/);
 assert.match(upgrade,/VERSION.*==.*GUI_VERSION/);
 for(const program of [native,prepare,merged,upgrade])
   assert.doesNotMatch(program,/[\x22\x27]0\.12\.0-dev\.1[\x22\x27]/,
     'native build and delivery must not pin one stale candidate revision');
});

test('Linux final DEB must match exact public Core manifest in BOTH native and GUI roots',()=>{
 const builder=fs.readFileSync(path.join(repo,'tools/build-native-linux-package.sh'),'utf8');
 const merge=fs.readFileSync(path.join(repo,'packaging/unified/merge-native-deb.sh'),'utf8');
 assert.equal(builder.includes('git -C "$ROOT" archive --format=tar "$HEAD"'),false,
   'whole-repository native source archive reintroduces optional extensions');
 assert.ok(builder.includes('node "$ROOT/packaging/unified/prepare.mjs"'));
 assert.ok(builder.includes('validateCore(installed,{buildOnly:true})'));
 assert.ok(merge.includes('RC012_MERGE_UNMANIFESTED_PUBLIC_CORE_'));
 assert.ok(merge.includes("for label,root in [('native',core),('gui',gui_core)]"));
 assert.ok(merge.includes('observed!=allowed'));
 assert.ok(merge.includes('RC012_MERGE_PUBLIC_CORE_EXTENSION_LEAK_'));
});
test('Linux native package reuses the verified public Core and hosted path allowlist',()=>{
 const native=fs.readFileSync(path.join(repo,'tools/build-native-linux-package.sh'),'utf8');
  assert.ok(native.includes('node "$ROOT/packaging/unified/prepare.mjs"'));
 assert.ok(native.includes('validateCore(installed,{buildOnly:true})'));
 assert.ok(native.includes('cp -a -- "$PUBLIC_CORE/." "$APP/"'));
 assert.doesNotMatch(native,/git -C "\$ROOT" archive --format=tar "\$HEAD" \|/);
 const prepare=fs.readFileSync(path.join(repo,'packaging/unified/prepare.mjs'),'utf8');
 assert.ok(prepare.includes("'src','tools','vendor','assets','config.json','package.json'"));
 const hosted=fs.readFileSync(path.join(repo,'test/unified-native-upgrade-smoke.sh'),'utf8');
 assert.match(hosted,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/);
 assert.match(hosted,/RC012_PUBLIC_NATIVE_APP_ALLOWLIST_PASS/);
 assert.ok(hosted.includes('python3 - "$OLD" "$NEW"'));
});

test('Windows native build splits unpacked x64 and NSIS, fails closed, and never publishes',()=>{
 const gui=JSON.parse(fs.readFileSync(path.join(repo,'packaging/unified/package.json'),'utf8'));
 const workflow=fs.readFileSync(path.join(repo,'.github/workflows/unified-installer-pilot.yml'),'utf8');
 const phases=gui.scripts['build:win'].split(' && ');
 assert.deepEqual(phases,[
   'electron-builder --win --x64 --dir --publish never',
   'electron-builder --win nsis --x64 --prepackaged ../../dist/unified/win-unpacked --publish never'
 ]);
 assert.match(workflow,/run: npm run build:win/);
});

test('one installer definition uses Windows NSIS per user and Linux DEB, not old host repairs',()=>{
 const y=fs.readFileSync(path.join(repo,'packaging/unified/electron-builder.yml'),'utf8');
 assert.match(y,/target: nsis/);
 assert.match(y,/perMachine: false/);
 assert.match(y,/allowElevation: false/);
 assert.match(y,/target: deb/);
 assert.match(y,/packageName: chatgpt-remote-commander/);
 assert.match(y,/include: legacy-inno-guard[.]nsh/);
 const migration=fs.readFileSync(path.join(repo,'packaging/unified/owner-windows-legacy-migrate.ps1'),'utf8');
 assert.match(y,/owner-windows-legacy-migrate[.]ps1/);
 for(const marker of ['RC012_OWNER_LEGACY_GUI_MIGRATION_READY',
   'RC012_OWNER_GUI_TRANSACTIONAL_MIGRATION_INSTALL_PASS',
   'RC012_OWNER_LEGACY_GUI_ROLLBACK_PASS',
   'RC012_INSTALLER_SHA256_MISMATCH','RC012_LEGACY_GUI_RUNNING']){
   assert.ok(migration.includes(marker),marker);
 }
 assert.match(migration,/Remove-Item -LiteralPath \$legacyKey/);
 assert.match(migration,/Restore-Legacy \$r/);
 const nsis=fs.readFileSync(path.join(repo,'packaging/unified/legacy-inno-guard.nsh'),'utf8');
 assert.match(nsis,/!macro customInit/);
 assert.equal((nsis.match(/Uninstall\\RemoteCommander/g)||[]).length,3);
 assert.equal((nsis.match(/Abort "RC012_LEGACY_INNO_PRESENT/g)||[]).length,3);
 assert.match(y,/migration-preflight[.]mjs/);
 assert.match(y,/from: .stage\/core/);
});
test('hosted Ubuntu prefetches signed dependencies before expensive packaging; native upgrade consumes local cache',()=>{
 const y=fs.readFileSync(path.join(repo,'.github/workflows/unified-installer-pilot.yml'),'utf8');
 const script=fs.readFileSync(path.join(repo,'test/unified-native-upgrade-smoke.sh'),'utf8');
 assert.match(y,/Prefetch signed Ubuntu GUI dependencies/);
 assert.match(y,/test "\$\{VERSION_ID:-\}" = 24\.04/);
 assert.match(y,/test "\$\{VERSION_CODENAME:-\}" = noble/);
 assert.match(y,/Signed-By: \/usr\/share\/keyrings\/ubuntu-archive-keyring[.]gpg/);
 assert.match(y,/Acquire::Retries=3/);
 assert.match(y,/libnotify4 libsecret-1-0/);
 assert.match(script,/dpkg-query -W -f='[^']+\\n' libnotify4 libsecret-1-0/);
 assert.match(script,/sudo dpkg --install "\$OLD"/);
 assert.match(script,/sudo dpkg --install "\$NEW"/);
 assert.doesNotMatch(script,/apt-get --no-download install/);



 assert.doesNotMatch(script,/apt-get update/);
});

test('all staged Core, Companion, packaging and qualification inputs trigger both native package jobs at the exact PR head',()=>{
 const y=fs.readFileSync(path.join(repo,'.github/workflows/unified-installer-pilot.yml'),'utf8');
 const pr=y.match(/^  pull_request:\s*\n([\s\S]*?)(?=^  workflow_dispatch:)/m)?.[1];
 const prPaths=pr?.match(/^    paths:\s*\n([\s\S]*)/m)?.[1];
 assert.ok(prPaths,'missing actual pull_request paths filter');
 const patterns=[...prPaths.matchAll(/^      - "([^"\n]+)"\s*$/gm)].map(m=>m[1]);
 for(const target of [
   'src/**','tools/**','vendor/**','assets/**','config.json','package.json','package-lock.json',
   'extensions/chatgpt-companion/**','packaging/unified/**','installer/universal-install-contract.json','installer/products.json',
   'docs/release-train-0.12.json','test/**','.github/workflows/unified-installer-pilot.yml'
 ])assert.ok(patterns.includes(target),'missing source-triggered installer QA: '+target);
 assert.ok(patterns.every(pattern=>!pattern.startsWith('!')),'no negation may exclude a shipped input');
 // These four paths changed in the native cessation fix without matching the old filter.
 for(const file of ['src/async-operations.mjs','tools/native-root-operation-supervisor.mjs',
   'test/v012-native-async-root-lifetime.test.mjs','test/v012-native-deferred-proof-authenticity.test.mjs']){
   assert.ok(patterns.some(pattern=>pattern===file||(pattern.endsWith('/**')&&file.startsWith(pattern.slice(0,-2)))),'native fix missed: '+file);
 }
 assert.ok(y.includes('ref: ${{ github.event.pull_request.head.sha || github.sha }}'),
   'packaging must build the exact proposed source SHA, not the synthetic PR merge');
 assert.ok(y.includes('test "$(git rev-parse HEAD)" = "${{ github.event.pull_request.head.sha || github.sha }}"'));
 assert.ok(y.includes('os: [ubuntu-24.04, windows-latest]'));
 assert.match(y,/Build package \(Linux\)/);
 assert.match(y,/Build package \(Windows\)/);
 // The upload action must be immutable, not a mutable @v4 tag.
 const packageJob=y.match(/^  package:\s*\n([\s\S]*?)(?=^  exact-source-parity:)/m)?.[1];
 assert.ok(packageJob,'missing native package matrix');
 const uploads=packageJob.split(/^      - /m).filter(step=>
   /^(?: {8})?uses: actions\/upload-artifact@/m.test(step));
 // Historical baseline archive is distinct from the *current* candidate's
 // three signed-source artifacts. It is dispatch-only and must not be a
 // candidate package, public release, or extra native Core inventory.
 const historical=uploads.filter(step=>
   step.includes('name: rc012-historical-dev88-linux-verified-nopromote'));
 const candidateUploads=uploads.filter(step=>!historical.includes(step));
 assert.equal(candidateUploads.length,3,
   'exact Core inventory and two candidate native package uploads');
 assert.equal(historical.length,1,'one separately verified old Linux QA archive');
 assert.ok(historical[0].includes("if: runner.os == 'Linux' && github.event_name == 'workflow_dispatch'"));
 assert.ok(historical[0].includes('retention-days: 90'));
 assert.ok(historical[0].includes(
   'path: dist/qa-historical/Remote-Commander-Unified-0.12.0-dev.88-Linux-amd64.deb'));
 for(const step of uploads){
   assert.match(step,/^(?: {8})?uses: actions\/upload-artifact@[0-9a-f]{40}(?: #[^\r\n]*)?\s*$/m);
   assert.ok(step.includes('if-no-files-found: error'),'missing artifact must fail closed');
 }
 for(const [name,artifact,os] of [
   ['rc012-native-core-${{ runner.os }}','packaging/unified/.stage/core/source-manifest.json',null],
   ['rc-unified-linux-deb-qa','dist/unified/*.deb','Linux'],
   ['rc-unified-windows-nsis-qa','dist/unified/*.exe','Windows']
 ]){
   const matches=candidateUploads.filter(step=>step.split(/\r?\n/).some(line=>line.trim()===('name: '+name)));
   assert.equal(matches.length,1,'missing or duplicate upload: '+name);
   const step=matches[0];
   assert.ok(step.split(/\r?\n/).some(line=>line.trim()===('path: '+artifact)),'wrong artifact path: '+name);
   if(os)assert.ok(step.includes("if: runner.os == '"+os+"'"),'wrong artifact OS: '+name);
   else assert.ok(step.includes('include-hidden-files: true'),'hidden staged manifest must be included');
 }
});

test('staged exact-head public Core manifest excludes ALL optional extension files',()=>{
 const manifest=JSON.parse(fs.readFileSync(path.join(resource,'source-manifest.json'),'utf8'));
 assert.equal(manifest.schema,2);
 assert.equal(manifest.count,Object.keys(manifest.files).length);
 assert.ok(manifest.files['src/server-v0.3.mjs']);
 const optional=Object.keys(manifest.files).filter(p=>p==='extensions'||p.startsWith('extensions/'));
 assert.deepEqual(optional,[],'no optional extensions may ship in public Core');
 assert.equal(fs.existsSync(path.join(resource,'extensions')),false,
   'distributable public Core must physically exclude optional extensions');
});
test('public Core embeds owner cutover and recovery dependencies only under audited packaging paths',async()=>{
 const manifest=JSON.parse(fs.readFileSync(path.join(resource,'source-manifest.json'),'utf8'));
 const required=['packaging/unified/owner-pinned-provenance.mjs',
   'packaging/unified/migration-preflight.mjs',
   'packaging/unified/package.json',
   'packaging/unified/owner-dpapi-profile-recovery.ps1',
   'packaging/unified/owner-systemd-creds-profile-recovery.sh',
   'tools/plan-owner-private-tunnel-cutover.mjs',
   'tools/inspect-owner-private-tunnel-cutover.mjs'];
 for(const rel of required){
   assert.equal(manifest.files[rel],sha(path.join(resource,rel)),
     'embedded Core missing exact imported file: '+rel);
 }
 const packagedPaths=Object.keys(manifest.files).filter(x=>x.startsWith('packaging/')).sort();
 const embeddedGui=JSON.parse(fs.readFileSync(path.join(resource,'packaging/unified/package.json'),'utf8'));
 const embeddedCore=JSON.parse(fs.readFileSync(path.join(resource,'package.json'),'utf8'));
 assert.equal(embeddedGui.version,embeddedCore.version,'native candidate version must be derivable from embedded files');
 const embeddedRecovery=path.join(resource,'packaging/unified/owner-systemd-creds-profile-recovery.sh');
 if(process.platform==='linux'){
   const syntax=spawnSync('/bin/bash',['-n',embeddedRecovery],{encoding:'utf8',timeout:3000});
   assert.equal(syntax.status,0,syntax.stderr);
 }
 assert.deepEqual(packagedPaths,[
   'packaging/unified/owner-pinned-provenance.mjs',
   'packaging/unified/migration-preflight.mjs',
   'packaging/unified/package.json',
   'packaging/unified/owner-dpapi-profile-recovery.ps1',
   'packaging/unified/owner-systemd-creds-profile-recovery.sh'
 ].sort(),'packaging must not widen beyond the audited public recovery dependencies');
 const planner=await import(pathToFileURL(path.join(resource,
   'tools/plan-owner-private-tunnel-cutover.mjs')).href);
 assert.equal(typeof planner.planOwnerPrivateTunnelCutover,'function',
   'owner cutover planner must load from shipped Core in isolation');
});

test('unified preview fixture creates a private owner-admitted root before writing',async()=>{
 await assert.rejects(makeOwnerPrivateTestTemp('untrusted-prefix-'),{code:'OWNER_PRIVATE_TEST_TEMP_CLASS_INVALID'});
 const root=await makeOwnerPrivateTestTemp('rc-unified-');
 try{
   if(process.platform==='win32')
     assert.equal(path.dirname(root),fs.realpathSync.native(os.userInfo().homedir));
   const preview=path.join(root,'preview');
   fs.mkdirSync(preview,{recursive:true,mode:0o700});
   const file=path.join(preview,'preview-config.json');
   fs.writeFileSync(file,'{"fixture":"private"}',{mode:0o600});
   const admitted=await readBoundHostConfiguration({
     explicitConfigPath:file,defaultConfigPath:path.join(repo,'config.json')
   });
   assert.equal(admitted.configPath.toLowerCase(),file.toLowerCase());
   assert.equal(admitted.configRaw,'{"fixture":"private"}');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('immutable packaged source and restricted preview boot',async()=>{
 const manifest=validateCore(resource);
 assert.match(manifest.head,/^[0-9a-f]{40}$/);
 const dir=await makeOwnerPrivateTestTemp('rc-unified-');
 try{
   const one=preparePreviewCore(resource,dir);
   assert.equal(one.existing,false);
   const again=preparePreviewCore(resource,dir);
   assert.equal(again.existing,true);
   assert.equal(again.head,manifest.head);
   assert.equal(sha(path.join(one.target,'src/server-v0.3.mjs')),manifest.files['src/server-v0.3.mjs']);
   const cfg=previewConfig(one.target,dir,59315);
   const obj=JSON.parse(fs.readFileSync(cfg.file,'utf8'));
   assert.equal(obj.host,'127.0.0.1');
   assert.equal(obj.capabilityProfile.tier,'STANDARD');
   assert.equal(obj.powerMode.enabled,false);
   assert.equal(obj.powerMode.fullFilesystem,false);
   assert.equal(obj.powerMode.allowShell,false);
   assert.equal(obj.autoUpdate.enabled,false);
   assert.deepEqual(obj.browserCompanionMonitor,{enabled:false});
   assert.deepEqual(obj.allowedPrograms,[]);
   assert.deepEqual(obj.allowedRoots,[cfg.root]);
   const entry=path.join(one.target,'src/server-v0.3.mjs');
   const child=spawn(process.execPath,[entry],{
      cwd:one.target,stdio:['ignore','pipe','pipe'],
      env:{...process.env,REMOTE_COMMANDER_CONFIG:cfg.file,
        COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS:process.env.RC_TEST_PRIVILEGED_QUARANTINE==='1'?'1':'0'}
   });
   let log='';
   for(const s of [child.stdout,child.stderr])s.on('data',x=>{log=(log+x.toString()).slice(-2400);});
   try{
     const started=Date.now();let ok=false;
     while(Date.now()-started<(process.platform==='win32'?30000:9000)){
       if(child.exitCode!==null)break;
       ok=await new Promise(resolve=>{
         const req=http.get('http://127.0.0.1:59315/health',res=>{res.resume();resolve(res.statusCode===200);});
         req.on('error',()=>resolve(false));req.setTimeout(700,()=>{req.destroy();resolve(false);});
       });
       if(ok)break;
       await new Promise(r=>setTimeout(r,150));
     }
     assert.ok(ok,'real isolated 0.12 core should expose /health; '+log);
     // The native owner-controlled PRIVATE catalog must represent the ACTUAL
     // installed Core definitions, not just a few manually selected stubs.
     // This is only discovery parity; no native owner or tool grant is issued.
     const real=await fetch('http://127.0.0.1:59315/mcp',{
       method:'POST',headers:{'content-type':'application/json'},
       body:JSON.stringify({jsonrpc:'2.0',id:3,method:'tools/list',params:{}})
     });
     if(real.status===403){
       // An elevated GitHub Windows runner has an administrator token.
       // The legacy Core correctly quarantines ALL /mcp traffic in that
       // context. Never disable the quarantine just to make QA green.
       const healthResponse=await fetch('http://127.0.0.1:59315/health');
       assert.equal(healthResponse.status,200);
       const health=await healthResponse.json();
       assert.equal(health.privilegedLegacyHttpQuarantined,true);
       assert.equal(health.protectedIngress?.required,true);
       assert.equal(health.protectedIngress?.code,'V2_G1_INGRESS_NOT_WIRED');
       console.log('RC012_REAL_CORE_CATALOG_PARITY_QUARANTINED_NO_BYPASS');
     }else{
       assert.equal(real.status,200);
       const body=await real.json();
       const realCatalog=body.result?.tools;
       assert.ok(Array.isArray(realCatalog)&&realCatalog.length>40,
         'real Core catalog was not discoverable on isolated STANDARD preview');
       let attemptedEffects=0,nativeLookups=0;
       const ingress=createV2PrivatePairMcpIngress({
         resolveTrustedConversation:async()=>({
           source:'native-conversation-attested',sessionHandle:'chat1'
         }),
         attestTransport:async()=>({
           authenticated:true,peerType:'owner-pinned-private-tunnel-mtls',
           sessionSource:'native-owner-private-pair'
         }),
         ownerStack:{requestOwnerBinding:async()=>{attemptedEffects++;},
           nativeSessionBindings:{resolveNativeRoute:async()=>{
             nativeLookups++;
             throw Error('no real J01 binding in discovery-only QA');
           }}},
         operationGate:{execute:async()=>{attemptedEffects++;throw Error('not granted');}},
         trustedToolCatalog:realCatalog,
         // Even a misconfigured permissive callback must not admit bad
         // arguments that the real Core's immutable schema rejects.
         validateToolInput:async(name,args)=>{
           if(name==='read_text')args.path='forbidden-after-validation';
           return true;
         },
         resolveTrustedToolRoute:async()=>{throw Error('not admitted');}
       });
       const req=Readable.from([Buffer.from(JSON.stringify({
         jsonrpc:'2.0',id:4,method:'tools/list',params:{}
       }))]);
       req.socket={encrypted:true,authorized:true};req.url='/mcp';req.method='POST';
       req.rawHeaders=['Content-Type','application/json'];
       let responseStatus=null,responseBytes=null;
       const res={writeHead(status){responseStatus=status;},
         end(data){responseBytes=data;}};
       await ingress.handle(req,res);
       assert.equal(responseStatus,200,
         'private one-tunnel discovery cannot represent actual Core catalog');
       const privateTools=JSON.parse(String(responseBytes)).result.tools;
       // Strip reserved private-control tools by identity, not position.
       // Adding a no-effect status tool must not shift Core catalog parity.
       const privateControlNames=new Set([
         'v2_private_status','v2_private_owner_bind','v2_workflow_step'
       ]);
       const privateCatalog=privateTools.filter(tool=>!privateControlNames.has(tool.name));
       assert.equal(privateTools.filter(tool=>privateControlNames.has(tool.name)).length,3,
         'all reserved private-control tools must remain separate from the Core catalog');
       assert.deepEqual(privateCatalog,realCatalog,
         'private catalog must preserve every actual Core tool definition');
       const coreRead=realCatalog.find(t=>t.name==='read_text');
       assert.ok(coreRead?.inputSchema?.required?.includes('path'),
         'source Core must require a path for read_text');
       const invalid=Readable.from([Buffer.from(JSON.stringify({
         jsonrpc:'2.0',id:5,method:'tools/call',
         params:{name:'read_text',arguments:{},
           _meta:{'openai/session':'chat1'}}
       }))]);
       invalid.socket={encrypted:true,authorized:true};
       invalid.url='/mcp';invalid.method='POST';
       invalid.rawHeaders=['Content-Type','application/json'];
       let denialStatus=null,denialBytes=null;
       await ingress.handle(invalid,{
         writeHead(status){denialStatus=status;},
         end(data){denialBytes=data;}
       });
       assert.equal(denialStatus,200,
         'real Core schema invalid input must be rejected before J01 lookup');
       assert.equal(JSON.parse(String(denialBytes)).result.isError,true);
       const replay=Readable.from([Buffer.from(JSON.stringify({
         jsonrpc:'2.0',id:6,method:'tools/call',
         params:{name:'read_text',arguments:{path:'README.md'},
           _meta:{'openai/session':'chat1'}}
       }))]);
       replay.socket={encrypted:true,authorized:true};
       replay.url='/mcp';replay.method='POST';
       replay.rawHeaders=['Content-Type','application/json'];
       let replayStatus=null,replayBytes=null;
       await ingress.handle(replay,{
         writeHead(status){replayStatus=status;},end(data){replayBytes=data;}
       });
       assert.equal(replayStatus,200);
       assert.equal(JSON.parse(String(replayBytes)).result.isError,true,
         'misbehaving callback cannot mutate the real validated Core input');
       assert.equal(nativeLookups,0,
         'input mutation must be denied before native owner lookup');
       assert.equal(attemptedEffects,0,
         'discovery must not request native owner consent or execute a tool');
       console.log('RC012_REAL_CORE_CATALOG_PARITY_COUNT='+realCatalog.length);
     }
   }finally{
     child.kill();
     await new Promise(resolve=>{if(child.exitCode!==null)return resolve();child.once('exit',resolve);setTimeout(resolve,1500).unref();});
   }
   // Runtime data in the isolated var dir must not invalidate the immutable source.
   fs.mkdirSync(path.join(one.target,'var'),{recursive:true});
   fs.writeFileSync(path.join(one.target,'var','runtime-state.json'),'{}');
   assert.equal(validateCore(one.target).count,manifest.count);
   // Unmanifested executable code and a changed helper module must both fail closed.
   const unexpected=path.join(one.target,'src','extra.mjs');
   fs.writeFileSync(unexpected,'export const injected=true;');
   assert.throws(()=>validateCore(one.target),/UNIFIED_CORE_UNEXPECTED_FILE/);
   fs.rmSync(unexpected);
   const helper=path.join(one.target,'src','tools-v0.3.mjs');
   fs.appendFileSync(helper,'\\n// deliberately tampered helper\\n');
   assert.throws(()=>preparePreviewCore(resource,dir),/UNIFIED_SOURCE_HASH_MISMATCH/);
   fs.copyFileSync(path.join(resource,'src','tools-v0.3.mjs'),helper);
   const bad=path.join(one.target,'src/server-v0.3.mjs');
   fs.appendFileSync(bad,'\n// tampered\n');
   assert.throws(()=>preparePreviewCore(resource,dir),/UNIFIED_SOURCE_HASH_MISMATCH/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('preview rejects paths outside controlled port range',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-unified-invalid-'));
 try{assert.throws(()=>previewConfig(resource,dir,0),/UNIFIED_PREVIEW_PORT/);}
 finally{fs.rmSync(dir,{recursive:true,force:true});}
});

function makeUpgradeFixture(from,to,head,tree){
  fs.cpSync(from,to,{recursive:true,force:false,errorOnExist:true});
  const cfg=path.join(to,'config.json');
  fs.appendFileSync(cfg,'\n');
  const marker=path.join(to,'source-manifest.json');
  const m=JSON.parse(fs.readFileSync(marker,'utf8'));
  m.head=head;m.tree=tree;m.files['config.json']=sha(cfg);
  fs.writeFileSync(marker,JSON.stringify(m,null,2)+'\n');
  assert.equal(validateCore(to).head,head);
}
test('preview upgrade is atomic, retains bounded runtime data and only one previous Core',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-unified-upgrade-'));
  try{
    const source2=path.join(dir,'source-2'),source3=path.join(dir,'source-3');
    const data=path.join(dir,'user');
    makeUpgradeFixture(resource,source2,'1'.repeat(40),'2'.repeat(40));
    makeUpgradeFixture(source2,source3,'3'.repeat(40),'4'.repeat(40));
    const first=preparePreviewCore(resource,data);
    const previous=validateCore(first.target);
    const varDir=path.join(first.target,'var');
    fs.mkdirSync(varDir,{recursive:true});
    fs.writeFileSync(path.join(varDir,'owner-preview-state.json'),JSON.stringify({preserved:true}));
    const second=preparePreviewCore(source2,data);
    assert.equal(second.upgraded,true);
    assert.equal(second.previousHead,previous.head);
    assert.equal(validateCore(second.target).head,'1'.repeat(40));
    assert.equal(validateCore(path.join(data,'runtime','core.rollback')).head,previous.head);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(second.target,'var','owner-preview-state.json'),'utf8')),{preserved:true});
    const third=preparePreviewCore(source3,data);
    assert.equal(third.upgraded,true);
    assert.equal(validateCore(third.target).head,'3'.repeat(40));
    assert.equal(validateCore(path.join(data,'runtime','core.rollback')).head,'1'.repeat(40));
    assert.ok(!fs.existsSync(path.join(data,'runtime','.core-rollback-retired')));
    assert.ok(!fs.existsSync(path.join(data,'runtime','.core-incoming')));
    assert.equal(preparePreviewCore(source3,data).existing,true);
    assert.equal(validateCore(resource).head,previous.head);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('preview upgrade refuses oversized runtime data without replacing current Core',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-unified-upgrade-limit-'));
  try{
    const source2=path.join(dir,'source-2'),data=path.join(dir,'user');
    makeUpgradeFixture(resource,source2,'5'.repeat(40),'6'.repeat(40));
    const first=preparePreviewCore(resource,data);
    const old=validateCore(first.target);
    const varDir=path.join(first.target,'var');
    fs.mkdirSync(varDir,{recursive:true});
    fs.writeFileSync(path.join(varDir,'too-large.bin'),Buffer.alloc(4*1024*1024+1));
    assert.throws(()=>preparePreviewCore(source2,data),/UNIFIED_RUNTIME_DATA_TOO_LARGE_FOR_AUTOMATIC_UPGRADE/);
    assert.equal(validateCore(first.target).head,old.head);
    assert.ok(!fs.existsSync(path.join(data,'runtime','core.rollback')));
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('hosted public native DEB path policy admits audited packaging files and rejects private paths', {
  skip: spawnSync(process.platform==='win32'?'python':'python3',['--version'],{windowsHide:true}).status!==0
},()=>{
  const source=fs.readFileSync(path.join(repo,'test/unified-native-upgrade-smoke.sh'),'utf8');
  const section=source.match(/python3 - "\$OLD" "\$NEW" <<'PUBLIC_APP_BOUNDARY'\r?\n([\s\S]+?)\r?\nPUBLIC_APP_BOUNDARY/u);
  assert.ok(section,'execute the same Python policy embedded in the actual hosted native upgrade test');
  const base=['src/server-v0.3.mjs','config.json','package.json','source-manifest.json','packaging',
    'packaging/unified','packaging/unified/owner-pinned-provenance.mjs',
    'packaging/unified/migration-preflight.mjs',
    'packaging/unified/package.json',
    'packaging/unified/owner-dpapi-profile-recovery.ps1',
    'packaging/unified/owner-systemd-creds-profile-recovery.sh'];
  const installerPaths=['installer','installer/products.json','installer/universal-install-contract.json'];
  // Independently attested dev88 and current dev98 both have these exact
  // two public installer metadata documents. Historical must not be weaker.
  const historical=[...base,...installerPaths];
  base.push(...installerPaths);
  const execute=(paths,types={})=>{
    const listingFor=entries=>entries.map(rel=>{
      const kind=types[rel]??(['packaging','packaging/unified','installer'].includes(rel)?'drwxr-xr-x':'-rw-r--r--');
      return kind+' root/root 10 2026-11-23 ./usr/lib/chatgpt-remote-commander/app/'+rel;
    }).join('\n');
    const code=[
      'import sys, subprocess',
      'old_listing,new_listing=sys.argv[1:3]',
      'subprocess.check_output=lambda args, **kwargs: old_listing if args[-1]=="old.deb" else new_listing',
      'sys.argv=["policy-test","old.deb","merged.deb"]',
      section[1]
    ].join('\n');
    const result=spawnSync(process.platform==='win32'?'python':'python3',['-c',code,listingFor(historical),listingFor(paths)],{
      cwd:repo,encoding:'utf8',timeout:process.platform==='win32'?30000:12000,windowsHide:true});
    assert.ifError(result.error); // A harness timeout must not pass as a policy rejection.
    return result;
  };
  const allowed=execute(base);
  assert.equal(allowed.status,0,allowed.stderr);
  assert.match(allowed.stdout,/RC012_PUBLIC_NATIVE_APP_ALLOWLIST_PASS/u);
  for(const forbidden of ['packaging/unified/private.mjs','packaging/secret.json',
    'extensions/specialist.mjs','docs/PROJECT_BRAIN.md','installer/private.json','installer/products.json.bak','installer/universal-install-contract.json/private']){
    const rejected=execute([...base,forbidden]);
    assert.notEqual(rejected.status,0,'must reject '+forbidden);
    assert.match(rejected.stderr,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/u);
  }
  const missingSourceManifest=execute(base.filter(p=>p!=='source-manifest.json'));
  assert.notEqual(missingSourceManifest.status,0);
  assert.match(missingSourceManifest.stderr,/RC012_PUBLIC_NATIVE_APP_REQUIRED_FILE_MISSING/u);
  for(const unexpected of ['source-manifest.json.bak','source-manifest.json/secret']) {
    const invalid=execute([...base,unexpected]);
    assert.notEqual(invalid.status,0);
    assert.match(invalid.stderr,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/u);
  }
  for(const required of ['packaging/unified/migration-preflight.mjs',
    'packaging/unified/package.json','packaging/unified/owner-dpapi-profile-recovery.ps1',
    'packaging/unified/owner-systemd-creds-profile-recovery.sh',...installerPaths]){
    const missing=execute(base.filter(p=>p!==required));
    assert.notEqual(missing.status,0,'must reject missing required '+required);
    assert.match(missing.stderr,/RC012_PUBLIC_NATIVE_APP_REQUIRED_FILE_MISSING/u);
  }
  for(const [rel,kind] of [
    ['packaging/unified/owner-pinned-provenance.mjs','lrwxrwxrwx'],
    ['packaging/unified','-rw-r--r--'],
    ['packaging/unified/owner-systemd-creds-profile-recovery.sh','lrwxrwxrwx'],
    ['source-manifest.json','drwxr-xr-x'],
    ['packaging/unified/migration-preflight.mjs','crw-rw-rw-'],
    ['src/server-v0.3.mjs','lrwxrwxrwx'],
    ['src/server-v0.3.mjs','drwxr-xr-x'],
    ['packaging','lrwxrwxrwx'],
    ['installer','lrwxrwxrwx'],
    ['installer/products.json','drwxr-xr-x'],
    ['installer/universal-install-contract.json','lrwxrwxrwx']
  ]){
    const invalid=execute(base,{[rel]:kind});
    assert.notEqual(invalid.status,0,'must reject wrong entry type: '+rel);
    assert.match(invalid.stderr,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/u);
  }
  const duplicate=execute([...base,'package.json']);
  assert.notEqual(duplicate.status,0,'duplicate payload entries are denied');
  assert.match(duplicate.stderr,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/u);
  const missingProvenance=execute(base.filter(p=>p!=='packaging/unified/owner-pinned-provenance.mjs'));
  assert.notEqual(missingProvenance.status,0);
  assert.match(missingProvenance.stderr,/RC012_PUBLIC_NATIVE_APP_REQUIRED_FILE_MISSING/u);
});

test('hosted public native DEB path policy checks actual archive entry types before installation', {
  skip: process.platform!=='linux'
},()=>{
  const source=fs.readFileSync(path.join(repo,'test/unified-native-upgrade-smoke.sh'),'utf8');
  const start="<<'PUBLIC_APP_BOUNDARY'\n", end='\nPUBLIC_APP_BOUNDARY';
  const pos=source.indexOf(start);
  assert.ok(pos>=0);
  const stop=source.indexOf(end,pos+start.length);
  assert.ok(stop>pos);
  const policy=source.slice(pos+start.length,stop);
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-deb-types-'));
  const files=['src/server-v0.3.mjs','config.json','package.json','source-manifest.json',
    'packaging/unified/owner-pinned-provenance.mjs','packaging/unified/migration-preflight.mjs',
    'packaging/unified/package.json','packaging/unified/owner-dpapi-profile-recovery.ps1',
    'packaging/unified/owner-systemd-creds-profile-recovery.sh'];
  const build=(name,change,includeInstaller=true)=>{
    const dir=path.join(temp,name);
    const app=path.join(dir,'usr/lib/chatgpt-remote-commander/app');
    fs.mkdirSync(path.join(dir,'DEBIAN'),{recursive:true});
    fs.chmodSync(path.join(dir,'DEBIAN'),0o755);
    fs.writeFileSync(path.join(dir,'DEBIAN/control'),
      'Package: rc012-deb-type-fixture\nVersion: 1\nArchitecture: all\nMaintainer: QA <qa@example.invalid>\nDescription: disposable type fixture\n');
    for(const rel of [...files,...(includeInstaller?['installer/products.json','installer/universal-install-contract.json']:[])]){
      const dest=path.join(app,rel);
      fs.mkdirSync(path.dirname(dest),{recursive:true});
      fs.writeFileSync(dest,'fixture\n');
    }
    change?.(app);
    const deb=path.join(temp,name+'.deb');
    const result=spawnSync('dpkg-deb',['--build','--root-owner-group',dir,deb],{
      encoding:'utf8',timeout:12000});
    assert.equal(result.status,0,result.stderr||String(result.error??''));
    return deb;
  };
  const run=(oldDeb,newDeb)=>spawnSync('python3',['-c',policy,oldDeb,newDeb],{
    encoding:'utf8',timeout:12000});
  const replaceWithLink=(app,rel)=>{
    const dest=path.join(app,rel);
    fs.unlinkSync(dest);
    fs.symlinkSync('package.json',dest);
  };
  try{
    const historical=build('historical');
    const valid=build('valid');
    const positive=run(historical,valid);
    assert.equal(positive.status,0,positive.stderr);
    const missing=run(historical,build('missing-installer',null,false));
    assert.notEqual(missing.status,0);
    assert.match(missing.stderr,/RC012_PUBLIC_NATIVE_APP_REQUIRED_FILE_MISSING/u);
    // Source-pinned dev88 must NOT pass if its own installer manifest is absent.
    const missingHistorical=run(build('missing-historical-installer',null,false),valid);
    assert.notEqual(missingHistorical.status,0);
    assert.match(missingHistorical.stderr,/RC012_PUBLIC_NATIVE_APP_REQUIRED_FILE_MISSING/u);
    for(const [name,change] of [
      ['provenance-link',app=>replaceWithLink(app,'packaging/unified/owner-pinned-provenance.mjs')],
      ['recovery-link',app=>replaceWithLink(app,'packaging/unified/owner-systemd-creds-profile-recovery.sh')],
      ['manifest-dir',app=>{const dest=path.join(app,'source-manifest.json');fs.unlinkSync(dest);fs.mkdirSync(dest);}],
      ['core-entry-link',app=>replaceWithLink(app,'src/server-v0.3.mjs')],
      ['core-entry-dir',app=>{const dest=path.join(app,'src/server-v0.3.mjs');fs.unlinkSync(dest);fs.mkdirSync(dest);}],
      ['parent-file',app=>{const dest=path.join(app,'packaging/unified');fs.rmSync(dest,{recursive:true});fs.writeFileSync(dest,'fixture\n');}],
      ['installer-link',app=>replaceWithLink(app,'installer/products.json')],
      ['installer-extra',app=>fs.writeFileSync(path.join(app,'installer/private.json'),'fixture\n')]
    ]){
      const bad=run(historical,build(name,change));
      assert.notEqual(bad.status,0,'must reject actual archive: '+name);
      assert.match(bad.stderr,/RC012_PUBLIC_NATIVE_APP_PATH_DISALLOWED/u);
    }
  }finally{
    fs.rmSync(temp,{recursive:true,force:true});
  }
});

test('native DEB merger pins identical canonical Core and GUI candidate versions',()=>{
 const source=fs.readFileSync(path.join(repo,'packaging/unified/merge-native-deb.sh'),'utf8');
 const version=JSON.parse(fs.readFileSync(path.join(repo,'package.json'),'utf8')).version;
 const expected=version.replace('-dev.','~dev.');
 assert.match(version,/^0\.12\.0-dev\.[1-9][0-9]*$/);
 assert.match(source,/EXPECTED_DEB_VERSION="\$\{VERSION\/-dev\.\/~dev\.\}"/);
 assert.match(source,/NATIVE_DEB_VERSION="\$\(pkg "\$NATIVE" Version\)"/);
 assert.match(source,/GUI_DEB_VERSION="\$\(pkg "\$GUI" Version\)"/);
 assert.match(source,/\$NATIVE_DEB_VERSION" == "\$EXPECTED_DEB_VERSION"/);
 assert.match(source,/\$GUI_DEB_VERSION" == "\$EXPECTED_DEB_VERSION"/);
 assert.match(source,/RC012_MERGE_VERSION_IDENTITY_MISMATCH/);
 assert.doesNotMatch(source,/RC012_MERGE_VERSION_NOT_UPGRADE/);
 if(process.platform==='linux'){
  const same=spawnSync('dpkg',['--compare-versions',expected,'eq',expected],{encoding:'utf8'});
  assert.equal(same.status,0,same.stderr);
  const newer=spawnSync('dpkg',['--compare-versions',expected,'gt','0.12.0~dev.12'],{encoding:'utf8'});
  assert.equal(newer.status,0,newer.stderr);
 }
});


test('packaged Electron add-on catalog uses physical resources and preserves exact receipt checks',()=>{
 const yaml=fs.readFileSync(path.join(repo,'packaging/unified/electron-builder.yml'),'utf8');
 const parts=yaml.split(/^extraResources:\s*$/m);
 assert.equal(parts.length,2,'one actual native resource inventory');
 assert.doesNotMatch(parts[0],/^\s+- from: \.stage\/catalog\s*$/m,'catalog must not use virtual ASAR file descriptors');
 assert.match(parts[1],/^\s+- from: \.stage\/catalog\s*$/m);
 assert.match(parts[1],/^\s+to: catalog\s*$/m);
 const main=fs.readFileSync(path.join(repo,'packaging/unified/main.cjs'),'utf8');
 assert.match(main,/app\.isPackaged\?path\.join\(process\.resourcesPath,'catalog'\)/);
 assert.match(main,/path\.join\(__dirname,'\.stage\/catalog'\)/);
 const reader=fs.readFileSync(path.join(repo,'packaging/unified/workspace-catalog.cjs'),'utf8');
 assert.match(reader,/fs\.fstatSync\(fd\)/);
 assert.match(reader,/receipt\.sha256!==createHash\('sha256'\)\.update\(raw\)\.digest\('hex'\)/);
});


test('build metadata accepts future trains without version-coded source changes',()=>{
  const {verifyBuildIdentity}=require('../packaging/unified/native-build-identity.cjs');
  const current=JSON.parse(fs.readFileSync(path.join(repo,'docs/release-train-0.12.json'),'utf8'));
  const next={...current,train:'0.13',targetPrerelease:'0.13.0',
    firstStable:'0.13.1',sourceVersion:'0.13.0-dev.7'};
  const common={
    coreVersion:'0.13.0-dev.7',guiVersion:'0.13.0-dev.7',
    lockVersion:'0.13.0-dev.7',lockRootVersion:'0.13.0-dev.7',
    runtimeVersion:'0.13.0-dev.7',train:next
  };
  assert.deepEqual(verifyBuildIdentity(common),{
    version:'0.13.0-dev.7',buildIntent:'development-no-promote',
    publicationApproved:false,installationApproved:false
  });
  const stable={...next,sourceVersion:'0.13.1',
    nativeBuildIntent:'stable-version-no-promote'};
  assert.deepEqual(verifyBuildIdentity({
    ...common,coreVersion:'0.13.1',guiVersion:'0.13.1',
    lockVersion:'0.13.1',lockRootVersion:'0.13.1',
    runtimeVersion:'0.13.1',train:stable
  }),{version:'0.13.1',buildIntent:'stable-version-no-promote',
    publicationApproved:false,installationApproved:false});
  for(const changed of [
    {...common,coreVersion:'0.13.0-dev.0'},
    {...common,train:{...next,train:'0.12'}},
    {...common,train:{...next,firstStable:'0.13.0'}},
    {...common,train:{...next,publishApproved:true}},
    {...common,train:{...next,sourceVersion:'0.13.0-dev.6'}}
  ])assert.throws(()=>verifyBuildIdentity(changed),/NATIVE_BUILD_IDENTITY_DENIED/);
});

test('product package excludes non-runtime test and QA source files',()=>{
  const {isPackagedRuntimeFile}=require('../packaging/unified/native-build-identity.cjs');
  const list=spawnSync('git',['ls-files','tools'],{
    cwd:repo,encoding:'utf8',timeout:10000
  });
  assert.equal(list.status,0);
  const files=list.stdout.split(/\r?\n/).filter(Boolean);
  const excluded=files.filter(file=>!isPackagedRuntimeFile(file));
  assert.equal(excluded.length,19);
  assert.ok(excluded.some(file=>file.endsWith('/pilot-cli.test.mjs')));
  assert.ok(excluded.some(file=>file.endsWith('/test.mjs')));
  assert.ok(excluded.some(file=>file.endsWith('/test-installed-ingress-10.py')));
  assert.ok(excluded.some(file=>file.includes('/qa-')));
  for(const file of [
    'tools/universal-install/native-cli.mjs',
    'tools/universal-install/native-transaction.mjs',
    'tools/commander-transfer-mesh/pilot-cli.mjs',
    'src/server-v0.3.mjs','config.json'
  ])assert.equal(isPackagedRuntimeFile(file),true,file);
  for(const file of ['/src/escape','tools/../secrets','tools\\test.mjs',''])
    assert.throws(()=>isPackagedRuntimeFile(file),/NATIVE_BUILD_IDENTITY_DENIED/);
});
