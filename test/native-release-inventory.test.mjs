import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync,execFileSync} from 'node:child_process';
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {inspectNativeReleaseInventory} from '../tools/universal-install/native-release-inventory.mjs';
import {verifyTaggedNativePair} from '../tools/universal-install/native-release-provenance-core.mjs';
import {officialNativeVerifierBinary,windowsNativePowerShell}
  from '../tools/universal-install/signed-native-provenance.mjs';
import {nativeV012ReleaseAssetSet} from '../tools/universal-install/release-admission-0.12.mjs';
const version='0.12.1';
const names=['Remote-Commander-Unified-'+version+'-Windows-x64.exe','Remote-Commander-Unified-'+version+'-Linux-amd64.deb'];
const fixture=t=>{
 const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-release-inventory-')));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 for(const [i,n] of names.entries())fs.writeFileSync(path.join(dir,n),Buffer.alloc(1500+i,i+1));
 return dir;
};
test('publisher inventory agrees with updater asset-set policy, without implying signature or approval',async t=>{
 const directory=fixture(t);
 const r=await inspectNativeReleaseInventory({version,directory});
 assert.equal(r.inventoryOnly,true);
 assert.equal(r.publicationApproved,false);
 assert.equal(r.provenanceVerified,false);
 assert.ok(nativeV012ReleaseAssetSet(r));
 for(const a of r.assets){
  const data=fs.readFileSync(path.join(directory,a.name));
  assert.equal(a.size,data.length);
  assert.equal(a.digest,'sha256:'+createHash('sha256').update(data).digest('hex'));
 }
});
test('inventory rejects release-root membership changed immediately after the entry snapshot',async t=>{
 const directory=fixture(t);
 const original=fs.readdirSync;
 let inserted=false;
 try{
  fs.readdirSync=function(input,...args){
   const snapshot=original.call(this,input,...args);
   if(!inserted&&input===directory){
    inserted=true;
    fs.writeFileSync(path.join(directory,'late-injected-untrusted.bin'),'not-a-release-asset');
   }
   return snapshot;
  };
  await assert.rejects(inspectNativeReleaseInventory({version,directory}),
    /RC012_NATIVE_RELEASE_INVENTORY_DENIED/);
  assert.equal(inserted,true,'membership-change hook must run');
 }finally{
  fs.readdirSync=original;
 }
});

test('rejects historical mixed files, incomplete sets, directories and cross-train or dev versions',async t=>{
 const directory=fixture(t);
 const inspect=(v=version)=>inspectNativeReleaseInventory({version:v,directory});
 for(const v of ['0.11.0','0.13.0','0.12.01','0.12.0-dev.24'])await assert.rejects(inspect(v));
 const extra=path.join(directory,'legacy.zip');fs.writeFileSync(extra,'fixture');
 await assert.rejects(inspect());fs.unlinkSync(extra);
 const f=path.join(directory,names[0]);fs.unlinkSync(f);
 await assert.rejects(inspect());fs.mkdirSync(f);
 await assert.rejects(inspect());fs.rmdirSync(f);
 fs.writeFileSync(f,Buffer.alloc(12));await assert.rejects(inspect());
});
test('rejects an alias hard link even with an otherwise valid pair',async t=>{
 const directory=fixture(t);
 const original=path.join(directory,names[0]);
 const outside=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-release-inventory-alias-'));
 t.after(()=>fs.rmSync(outside,{recursive:true,force:true}));
 fs.linkSync(original,path.join(outside,'copy'));
 await assert.rejects(inspectNativeReleaseInventory({version,directory}));
});

test('inventory rejects a regular candidate raced to FIFO without blocking', {skip:process.platform!=='linux'},t=>{
 const directory=fixture(t),scratch=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-inventory-fifo-'));
 t.after(()=>fs.rmSync(scratch,{recursive:true,force:true}));
 const file=path.join(directory,names[0]),fifo=path.join(scratch,'fifo'),hook=path.join(scratch,'hook.mjs');
 execFileSync('/usr/bin/mkfifo',[fifo]);
 // Keep subprocess source constant: fixture paths are data, never code.
 fs.writeFileSync(hook,`import fs from 'node:fs';
 const target=process.env.RC012_QA_RELEASE_FIFO_TARGET;
 const fifo=process.env.RC012_QA_RELEASE_FIFO_SOURCE;
 if(!target||!fifo)throw Error('QA_RELEASE_FIFO_ENV_REQUIRED');
 const original=fs.lstatSync;let swapped=false;
 fs.lstatSync=function(p,...a){const st=original.call(fs,p,...a);
  if(p===target&&!swapped){swapped=true;fs.renameSync(p,p+'.original');fs.renameSync(fifo,p);}
  return st;};`);
 const cli=fileURLToPath(new URL('../tools/universal-install/native-release-inventory.mjs',import.meta.url));
 const result=spawnSync(process.execPath,['--import',hook,cli,version,directory],{
  encoding:'utf8',timeout:3000,
  env:{...process.env,RC012_QA_RELEASE_FIFO_TARGET:file,RC012_QA_RELEASE_FIFO_SOURCE:fifo}
 });
 assert.equal(result.error,undefined,result.error?.message);
 assert.equal(result.status,2,result.stderr);assert.equal(result.stdout,'');
 assert.match(result.stderr,/RC012_NATIVE_RELEASE_INVENTORY_DENIED/);
 assert.equal(fs.lstatSync(file).isFIFO(),true);
 assert.equal(fs.statSync(file+'.original').size,1500);
});

test('development inventory must be explicitly selected and remain non-promoting',async t=>{
 const directory=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-dev-inventory-')));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const dev='0.12.0-dev.25';
 const devNames=['Remote-Commander-Unified-'+dev+'-Windows-x64.exe','Remote-Commander-Unified-'+dev+'-Linux-amd64.deb'];
 for(const n of devNames)fs.writeFileSync(path.join(directory,n),Buffer.alloc(1500,3));
 await assert.rejects(inspectNativeReleaseInventory({version:dev,directory}));
 const result=await inspectNativeReleaseInventory({version:dev,directory,channel:'development'});
 assert.equal(result.channel,'development');
 assert.equal(result.tag_name,'v'+dev);
 assert.equal(result.inventoryOnly,true);
 assert.equal(result.publicationApproved,false);
 assert.equal(result.provenanceVerified,false);
 assert.equal(nativeV012ReleaseAssetSet(result),null);
 const {nativeV012DevCandidateAssetSet}=await import('../tools/universal-install/release-admission-0.12.mjs');
 assert.ok(nativeV012DevCandidateAssetSet(result));
 for(const v of ['0.12.0-dev.0','0.12.0-dev.025','0.12.1-dev.25','0.13.0-dev.25','0.12.0','0.12.0-rc.25'])
   await assert.rejects(inspectNativeReleaseInventory({version:v,directory,channel:'development'}));
 await assert.rejects(inspectNativeReleaseInventory({version:dev,directory,channel:'unknown'}));
 const extra=path.join(directory,'legacy.zip');
 fs.writeFileSync(extra,'fixture');
 await assert.rejects(inspectNativeReleaseInventory({version:dev,directory,channel:'development'}));
 fs.unlinkSync(extra);
 fs.unlinkSync(path.join(directory,devNames[1]));
 await assert.rejects(inspectNativeReleaseInventory({version:dev,directory,channel:'development'}));
});

test('CLI requires an explicit development channel and cannot promote a candidate',t=>{
 const directory=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-dev-inventory-cli-')));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const dev='0.12.0-dev.25';
 for(const suffix of ['Windows-x64.exe','Linux-amd64.deb'])
  fs.writeFileSync(path.join(directory,'Remote-Commander-Unified-'+dev+'-'+suffix),Buffer.alloc(1500,7));
 const cli=fileURLToPath(new URL('../tools/universal-install/native-release-inventory.mjs',import.meta.url));
 const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:10000,windowsHide:true});
 for(const args of [[dev,directory],[dev,directory,'--unknown'],[dev,directory,'--development','extra'],['0.12.0',directory,'--development']]){
  const out=run(...args);
  assert.equal(out.status,2);
  assert.equal(out.stdout,'');
  assert.match(out.stderr,/RC012_NATIVE_RELEASE_INVENTORY_DENIED/);
 }
 const out=run(dev,directory,'--development');
 assert.equal(out.status,0,out.stderr);
 const result=JSON.parse(out.stdout);
 assert.equal(result.channel,'development');
 assert.equal(result.draft,true);
 assert.equal(result.prerelease,true);
 assert.equal(result.inventoryOnly,true);
 assert.equal(result.publicationApproved,false);
 assert.equal(result.provenanceVerified,false);
 assert.equal(result.assets.length,2);
 assert.equal(nativeV012ReleaseAssetSet(result),null);
});

test('inventory rejects a symlink/junction ancestor even when the final staging leaf is a directory',
 async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-inventory-ancestor-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const actual=path.join(root,'actual');
 const alias=path.join(root,'alias');
 fs.mkdirSync(actual,{mode:0o700});
 fs.symlinkSync(actual,alias,process.platform==='win32'?'junction':'dir');
 const directory=path.join(actual,'assets');
 fs.mkdirSync(directory,{mode:0o700});
 for(const [i,n] of names.entries())fs.writeFileSync(path.join(directory,n),Buffer.alloc(1500+i,i+1));
 await assert.rejects(inspectNativeReleaseInventory({version,directory:path.join(alias,'assets')}),
  /RC012_NATIVE_RELEASE_INVENTORY_DENIED/);
});

test('inventory rejects group-writable staging even when assets and hashes are valid',
 {skip: process.platform==='win32'}, async t=>{
 const directory=fixture(t);
 fs.chmodSync(directory,0o775);
 await assert.rejects(inspectNativeReleaseInventory({version,directory}),
  /RC012_NATIVE_RELEASE_INVENTORY_DENIED/);
});


test('positive release fixtures use canonical native paths without weakening denial',t=>{
 const directory=fixture(t);
 assert.equal(directory,fs.realpathSync.native(directory));
});

test('stable checksum output is exact, deterministic and separate from the two native assets',t=>{
 const directory=fixture(t);
 const cli=fileURLToPath(new URL('../tools/universal-install/native-release-inventory.mjs',import.meta.url));
 const run=(...args)=>spawnSync(process.execPath,[cli,version,directory,...args],{
  encoding:'utf8',timeout:10000,windowsHide:true
 });
 const expected=names.slice().sort().map(n=>createHash('sha256')
  .update(fs.readFileSync(path.join(directory,n))).digest('hex')+'  '+n+'\n').join('');
 const result=run('--checksums');
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stdout,expected);
 assert.deepEqual(fs.readdirSync(directory).sort(),names.slice().sort());
 assert.equal(run('--checksums').stdout,expected);
 const invalid=run('--checksums','--development');
 assert.equal(invalid.status,2);
 assert.equal(invalid.stdout,'');
 fs.writeFileSync(path.join(directory,'SHA256SUMS.txt'),expected);
 const extra=run('--checksums');
 assert.equal(extra.status,2);
 assert.equal(extra.stdout,'');
});

test('development candidates cannot produce stable checksum output',t=>{
 const directory=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-dev-sums-')));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const dev='0.12.0-dev.88';
 for(const suffix of ['Windows-x64.exe','Linux-amd64.deb'])
  fs.writeFileSync(path.join(directory,'Remote-Commander-Unified-'+dev+'-'+suffix),Buffer.alloc(1500,7));
 const cli=fileURLToPath(new URL('../tools/universal-install/native-release-inventory.mjs',import.meta.url));
 const result=spawnSync(process.execPath,[cli,dev,directory,'--checksums'],{
  encoding:'utf8',timeout:10000,windowsHide:true
 });
 assert.equal(result.status,2);
 assert.equal(result.stdout,'');
});

test('native QA uses one exact same-run two-package inventory before provenance and keeps evidence outside asset root',()=>{
 const y=fs.readFileSync(new URL('../.github/workflows/unified-installer-pilot.yml',import.meta.url),'utf8');
 const job=y.split('\n  qa-provenance:\n')[1]?.split('\n  native-windows-same-family-cycle:\n')[0];
 assert.ok(job);
 assert.equal((job.match(/path: dist\/qa-provenance\n/g)||[]).length,2);
 assert.ok(job.includes('if: github.event_name == \'workflow_dispatch\''));
 assert.ok(job.includes('native-release-inventory.mjs "$version" "$GITHUB_WORKSPACE/dist/qa-provenance" --development > "$RUNNER_TEMP/rc012-native-inventory.json"'));
 assert.ok(job.indexOf('native-release-inventory.mjs')<job.indexOf('uses: actions/attest@'));
 assert.ok(job.includes("subject-path: 'dist/qa-provenance/*'"));
 assert.ok(job.includes('--deny-self-hosted-runners'));
 assert.ok(job.includes('path: ${{ runner.temp }}/rc012-native-inventory.json'));
 assert.ok(!job.includes('contents: write'));
 assert.ok(!job.includes('gh release'));
 assert.ok(y.includes('rc012-historical-dev88-linux-verified-nopromote'));
 assert.ok(y.includes('rc012-historical-dev88-windows-verified-nopromote'));
 assert.equal((y.match(/retention-days: 90/g)||[]).length,2);
});
test('historical Windows rollback fetch and attestation share the actual public repository, run, branch and commit',()=>{
 const y=fs.readFileSync(new URL('../.github/workflows/unified-installer-pilot.yml',import.meta.url),'utf8');
 const job=y.split('\n  native-windows-same-family-cycle:\n')[1];
 assert.ok(job);
 for(const literal of [
  "$run=46696156234",
  "$oldRepo='GOD13emad/ChatGPTRemoteCommander'",
  "$oldRef='refs/heads/fix/rc012-personal-node26-canary-20261201'",
  "$oldCommit='17b586c0930b0051de14444696fd4de29e87ef7c'",
  'gh api "repos/$oldRepo/actions/runs/$run/attempts/$attempt"',
  "('refs/heads/'+$record.head_branch) -cne $oldRef",
  "$record.event -cne 'workflow_dispatch'",
  "$record.conclusion -cne 'success'",
  '$selectionText=node tools/rc012-historical-asset-recovery.mjs windows',
  'gh run download $selection.run --repo $oldRepo --name $selection.name --dir $dest',
  'a3440414849c474b981d45cc4aa1fb33cf984ebc0a3cfb5ce4ec53e2f550ffaa',
  'gh attestation verify $old --repo $oldRepo --source-ref $oldRef --source-digest $oldCommit --signer-workflow "$oldRepo/.github/workflows/unified-installer-pilot.yml" --deny-self-hosted-runners'
 ])assert.ok(job.includes(literal),literal);
 const metadata=job.indexOf('gh api "repos/$oldRepo/actions/runs/$run/attempts/$attempt"');
 assert.ok(metadata>0,'must retain exact old source and job metadata');
 for(const guard of ['[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)','$OutputEncoding=[Text.UTF8Encoding]::new($false)']){
   const at=job.indexOf(guard);
   assert.ok(at>0&&at<metadata,'native UTF-8 must precede strict Unicode job matching: '+guard);
 }
 assert.ok(!job.includes('--repo $env:GITHUB_REPOSITORY'));
});


test('Windows historical rollback asset guard pins exact dev.88 byte length and SHA-256',()=>{
 const script=fs.readFileSync(new URL('./unified-windows-same-family-upgrade-smoke.ps1',import.meta.url),'utf8');
 assert.ok(script.includes("$oldVersion='0.12.0-dev.88'"));
 assert.ok(script.includes('$old.Length -ne 122405337'));
 assert.ok(script.includes("'a3440414849c474b981d45cc4aa1fb33cf984ebc0a3cfb5ce4ec53e2f550ffaa'"));
 assert.ok(script.includes("throw 'RC012_NSIS_NATIVE_ASSET_SET_INVALID'"));
 assert.ok(script.includes("throw 'RC012_NSIS_SOURCE_BYTES_UNVERIFIED'"));
 assert.ok(!script.includes('122281401'));
 assert.ok(!script.includes('d7f1bd0fe25b64912927f55df0b283bce2eff21bcd3d9f02a515275ac25bf319'));
});

test('tagged pair evidence requires two exact proofs and remains non-authorizing',async t=>{
 const directory=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc012-tagged-pair-')));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const version='0.12.1',tag='v0.12.1',expectedCommit='a'.repeat(40);
 const win='Remote-Commander-Unified-0.12.1-Windows-x64.exe';
 const lin='Remote-Commander-Unified-0.12.1-Linux-amd64.deb';
 for(const [i,name] of [win,lin].entries())fs.writeFileSync(path.join(directory,name),Buffer.alloc(1500+i,i+1));
 const args={version,tag,expectedCommit,directory};
 const repo='GOD13emad/ChatGPTRemoteCommander';
 const calls=[];
 // Mock only the fixed trusted-gh identity inside this non-promoting fixture.
 // Production selection, file ownership and Authenticode checks remain intact.
 // Respect any already-qualified fixed candidate (including WinGet-only hosts).
 // Without an installed trusted binary, supply a synthetic fixed-path fixture.
 const availableGh=(()=>{try{return officialNativeVerifierBinary();}catch{return null;}})();
 const ghPath=availableGh??(process.platform==='win32'
   ?'C:\\Program Files\\GitHub CLI\\gh.exe':'/usr/bin/gh');
 const originalExists=fs.existsSync.bind(fs);
 const originalLstat=fs.lstatSync.bind(fs);
 const originalAccess=fs.accessSync.bind(fs);
 const fakeStat={isFile:()=>true,isSymbolicLink:()=>false,nlink:1,
   size:5*1024*1024,mode:0o100755,uid:process.getuid?.()??0};
 let ghIdentityProbes=0,nativeAuthChecks=0;
 t.mock.method(fs,'existsSync',p=>p===ghPath?true:originalExists(p));
 t.mock.method(fs,'lstatSync',(p,...args)=>{
   if(p===ghPath){ghIdentityProbes++;return fakeStat;}
   return originalLstat(p,...args);
 });
 t.mock.method(fs,'accessSync',(p,...args)=>p===ghPath?undefined:originalAccess(p,...args));
 // The production Windows trust check invokes the imported spawnSync directly.
 // Mock that actual subprocess boundary only for the scope of this test.
 const actualSpawn=childProcess.spawnSync.bind(childProcess);
 t.mock.method(childProcess,'spawnSync',(exe,argv,options)=>{
   if(process.platform==='win32'&&exe===windowsNativePowerShell()
     &&argv.includes('-EncodedCommand')){
     nativeAuthChecks++;
     return {status:0,stdout:'RC012_GH_SIGNER_VALID',stderr:''};
   }
   return actualSpawn(exe,argv,options);
 });
 syncBuiltinESMExports();
 t.after(()=>{t.mock.restoreAll();syncBuiltinESMExports();});
 const makeRun=({wrongRef=false,failLinux=false,mutateFirst=false}={})=>(_exe,argv)=>{
  if(argv[0]==='--version')return {status:0,stdout:'gh version 2.103.2 (2026-10-23)\n'};
  assert.deepEqual(argv.slice(0,2),['attestation','verify']);
  assert.equal(argv[argv.indexOf('--source-ref')+1],'refs/tags/v0.12.1');
  assert.equal(argv[argv.indexOf('--source-digest')+1],expectedCommit);
  const name=path.basename(argv[2]);
  calls.push(name);
  if(failLinux&&name===lin)return {status:1,stdout:''};
  const digest=createHash('sha256').update(fs.readFileSync(argv[2])).digest('hex');
  const ref=wrongRef&&name===lin?'refs/heads/main':'refs/tags/v0.12.1';
  const san='https://github.com/'+repo+'/.github/workflows/unified-installer-pilot.yml@'+ref;
  if(mutateFirst&&name===lin)fs.writeFileSync(path.join(directory,win),Buffer.alloc(1500,7));
  return {status:0,stdout:JSON.stringify([{verificationResult:{
   statement:{predicateType:'https://slsa.dev/provenance/v1',subject:[{name,digest:{sha256:digest}}]},
   signature:{certificate:{sourceRepositoryIdentifier:'1374266155',
    sourceRepositoryOwnerIdentifier:'94546844',sourceRepositoryURI:'https://github.com/'+repo,
    sourceRepositoryDigest:expectedCommit,runnerEnvironment:'github-hosted',
    issuer:'https://token.actions.githubusercontent.com',sourceRepositoryRef:ref,
    githubWorkflowRef:ref,githubWorkflowRepository:repo,githubWorkflowSHA:expectedCommit,
    buildSignerDigest:expectedCommit,buildSignerURI:san,buildConfigURI:san,subjectAlternativeName:san}},
   verifiedIdentity:{subjectAlternativeName:{regexp:'verified-by-cli'}}
  }}])};
 };
 const receipt=await verifyTaggedNativePair(args,{run:makeRun()});
 assert.ok(ghIdentityProbes>=2,'fixture must exercise the trusted verifier boundary');
 assert.equal(nativeAuthChecks,process.platform==='win32'?2:0,
   'fixture must intercept the actual Windows Authenticode subprocess');
 assert.deepEqual(calls,[win,lin]);
 assert.equal(receipt.provenanceVerified,true);
 assert.equal(receipt.publicationApproved,false);
 assert.equal(receipt.installationApproved,false);
 assert.equal(receipt.tagResolutionVerified,false);
 assert.equal(receipt.liveCoreChanged,false);
 assert.deepEqual(receipt.assets.map(a=>a.name),[win,lin]);
 for(const a of receipt.assets)assert.equal(a.proof.sourceRef,'refs/tags/v0.12.1');
 await assert.rejects(verifyTaggedNativePair(args,{run:makeRun({wrongRef:true})}),/SIGSTORE_SUBJECT_MISMATCH/);
 await assert.rejects(verifyTaggedNativePair(args,{run:makeRun({failLinux:true})}),/SIGSTORE_VERIFICATION_FAILED/);
 for(const bad of [{version:'0.12.0'},{tag:'v0.12.0'},{expectedCommit:'a'.repeat(40)+'\n'}])
  await assert.rejects(verifyTaggedNativePair({...args,...bad},{run:makeRun()}),/PAIR_PROVENANCE_DENIED/);
 fs.writeFileSync(path.join(directory,'extra.txt'),'not an asset');
 const count=calls.length;
 await assert.rejects(verifyTaggedNativePair(args,{run:makeRun()}),/INVENTORY_DENIED/);
 assert.equal(calls.length,count);
 fs.unlinkSync(path.join(directory,'extra.txt'));
 await assert.rejects(verifyTaggedNativePair(args,{run:makeRun({mutateFirst:true})}),/PAIR_PROVENANCE_DENIED/);
 assert.deepEqual(fs.readdirSync(directory).sort(),[win,lin].sort());
});

test('tagged pair CLI denies an invalid release identity without emitting evidence',()=>{
 const cli=fileURLToPath(new URL('../tools/universal-install/native-release-provenance-pair.mjs',import.meta.url));
 const result=spawnSync(process.execPath,[cli,'0.12.1','v0.12.0','a'.repeat(40),os.tmpdir()],
   {encoding:'utf8',timeout:10000,windowsHide:true});
 assert.equal(result.status,2);
 assert.equal(result.stdout,'');
 assert.match(result.stderr,/RC012_NATIVE_RELEASE_PAIR_PROVENANCE_DENIED/);
});
