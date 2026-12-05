import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {evaluateWindowsRelease} from '../tools/verify-windows-release-policy.mjs';

const policy=JSON.parse(readFileSync('docs/UNSIGNED_WINDOWS_RELEASE_POLICY_0.12.0.json','utf8'));
const releaseNotes=readFileSync('docs/RELEASE_0.12.0.md','utf8');
const credits=readFileSync('docs/PUBLISHER_AND_MAINTAINERS.md','utf8');
const example={signed:'false',version:'0.12.0',tag:'v0.12.0',policy,releaseNotes};

// Synthetic non-current authorizations, never copies of a retired owner grant.
test('complete synthetic waivers cannot authorize any non-current release',()=>{
 for(const version of ['0.10.24','0.10.25','0.10.26','0.10.27']){
  const tag='v'+version;
  const retired={...policy,version,tag};
  for(const fixture of [retired,{...retired,scope:'all-versions'},policy]){
   assert.throws(()=>evaluateWindowsRelease({signed:'false',version,tag,policy:fixture,releaseNotes}),/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
  }
  assert.throws(()=>evaluateWindowsRelease({signed:'true',version,tag}),/WINDOWS_RELEASE_VERSION_NOT_AUTHORIZED/);
  for(const signed of ['false','true']){
   const proc=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{encoding:'utf8',env:{...process.env,RELEASE_VERSION:version,RELEASE_TAG:tag,SETUP_SIGNED:signed}});
   assert.notEqual(proc.status,0);
   assert.match(proc.stderr,/WINDOWS_(UNSIGNED_)?RELEASE_(VERSION_)?NOT_AUTHORIZED/);
  }
 }
});

test('draft release title reflects branded and observed v0.10.26 signing status',()=>{
 const workflow=readFileSync('.github/workflows/release-sync.yml','utf8');
 for(const expected of [
  'SETUP_SIGNED: ${{ needs.build-windows-setup.outputs.installer_signed }}',
  'title="TandemVector Labs | Remote Commander Core $tag"',
  'if [ "$SETUP_SIGNED" = "false" ]',
  'title="$title | UNSIGNED Preview"',
  '--title "$title"','--verify-tag','--draft'
 ])assert.ok(workflow.includes(expected),expected);
});

test('a valid signed same-version installer still qualifies independently',()=>{
 const x=evaluateWindowsRelease({signed:'true',version:'0.12.0',tag:'v0.12.0'});
 assert.equal(x.allowed,true);
 assert.equal(x.mode,'AUTHENTICODE_SIGNED');
});

test('future and historical unsigned versions require new approval',()=>{
 for(const version of ['0.10.25','0.10.23']){
  assert.throws(()=>evaluateWindowsRelease({...example,version,tag:'v'+version}),/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
 }
});

test('unexpected signing status fails closed rather than guessing',()=>{
 for(const signed of ['','unknown','NotSigned','True','FALSE'])
  assert.throws(()=>evaluateWindowsRelease({signed,version:'0.12.0',tag:'v0.12.0'}),/WINDOWS_RELEASE_SIGNATURE_STATUS_UNVERIFIED/);
});

test('expanded policy, wrong source evidence and mismatched tag fail closed',()=>{
 assert.throws(()=>evaluateWindowsRelease({...example,tag:'v0.10.20'}),/WINDOWS_RELEASE_TAG_VERSION_MISMATCH/);
 const current=JSON.parse(readFileSync('docs/UNSIGNED_WINDOWS_RELEASE_POLICY_0.12.0.json','utf8'));
 const currentNotes=readFileSync('docs/RELEASE_0.12.0.md','utf8');
 for(const change of [
  {scope:'all-versions'},
  {allowUnsignedWithGitHubAttestation:false},
  {publishedInstallerSignature:'Valid'},
  {verification:''},
  {riskAcknowledgement:''},
  {tag:'v0.10.25'},
  {version:'0.10.25'}
 ]){
  assert.throws(()=>evaluateWindowsRelease({signed:'false',version:'0.12.0',tag:'v0.12.0',policy:{...current,...change},releaseNotes:currentNotes}),/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
 }
});

test('public company and release disclosure are unambiguous without false OS publisher promise',()=>{
 for(const keyword of ['Windows installer: UNSIGNED','Unknown publisher','SmartScreen','GitHub attestation',
  'v0.12.0','J01','TandemVector Labs','Aliakbar Emadoddin','mohammadmohammadzadeh19960-code','NoPromote'])
  assert.ok(releaseNotes.includes(keyword),keyword);
 assert.match(credits,/legal company/);
 assert.match(credits,/UNSIGNED/);
 assert.match(credits,/not a trusted Authenticode/);
});

test('company branding in package and Windows installer is project metadata only',()=>{
 const pkg=JSON.parse(readFileSync('package.json','utf8'));
 const inno=readFileSync('installer/RemoteCommander.iss','utf8');
 const csproj=readFileSync('desktop/RemoteCommanderDashboard/RemoteCommanderDashboard.csproj','utf8');
 const installer=readFileSync('desktop/install-windows.ps1','utf8');
 assert.equal(pkg.author,'Aliakbar Emadoddin (GOD13emad)');
 assert.deepEqual(pkg.contributors,['MMZ (mohammadmohammadzadeh19960-code)']);
 assert.equal(pkg.publisherBrand,'TandemVector Labs (GitHub: TandemVector-Labs)');
 assert.match(inno,/AppPublisher=TandemVector Labs/);
 assert.match(csproj,/<Company>TandemVector Labs<\/Company>/);
 assert.match(csproj,/<Authors>Aliakbar Emadoddin;MMZ<\/Authors>/);
 assert.match(installer,/-Name Publisher -Value 'TandemVector Labs'/);
 assert.match(releaseNotes,/do not replace Authenticode/);
});

test('native first-release verifier refuses retired signed and unsigned release requests',()=>{
 const base={...process.env,RELEASE_VERSION:'0.10.24',RELEASE_TAG:'v0.10.24'};
 const unsigned=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{
  encoding:'utf8',env:{...base,SETUP_SIGNED:'false'}});
 assert.notEqual(unsigned.status,0);
 assert.match(unsigned.stderr,/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
 const signed=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{
  encoding:'utf8',env:{...base,SETUP_SIGNED:'true'}});
 assert.notEqual(signed.status,0);
 assert.match(signed.stderr,/WINDOWS_RELEASE_VERSION_NOT_AUTHORIZED/);
 const approved=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{
  encoding:'utf8',env:{...base,RELEASE_VERSION:'0.10.26',RELEASE_TAG:'v0.10.26',SETUP_SIGNED:'false'}});
 assert.notEqual(approved.status,0);
 assert.match(approved.stderr,/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
 const future=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{
  encoding:'utf8',env:{...base,RELEASE_VERSION:'0.10.27',RELEASE_TAG:'v0.10.27',SETUP_SIGNED:'false'}});
 assert.notEqual(future.status,0);
});

test('v0.12.0 unsigned Stable distribution is approved by owner but does not waive release admission',()=>{
 const candidate=JSON.parse(readFileSync('docs/UNSIGNED_WINDOWS_RELEASE_POLICY_0.12.0.json','utf8'));
 const notes=readFileSync('docs/RELEASE_0.12.0.md','utf8');
 const args={signed:'false',version:'0.12.0',tag:'v0.12.0',policy:candidate,releaseNotes:notes};
 assert.equal(candidate.ownerApproval.includes('2026-11-10'),true);
 assert.equal(candidate.scope,'only-this-version');
 assert.equal(candidate.releaseChannel,'public-stable-after-independent-acceptance');
 assert.equal(candidate.stableAutoUpdateAllowed,false);
 assert.equal(candidate.releaseEligibility,'NO_PROMOTE_UNTIL_RELEASE_TRAIN_AND_HOSTED_CI_PASS');
 assert.equal(candidate.publishedInstallerSignature,'NotSigned');
 for(const required of ['Windows installer: UNSIGNED','Unknown publisher','SmartScreen','Smart App Control','GitHub attestation','do not replace Authenticode','NoPromote'])
  assert.ok(notes.includes(required),required);
 assert.deepEqual(evaluateWindowsRelease(args),{mode:'UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE',allowed:true});
 for(const version of ['0.10.26','0.12.1','0.13.0'])
  assert.throws(()=>evaluateWindowsRelease({...args,version,tag:'v'+version}),/WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
 for(const changes of [
  {scope:'all-versions'},
  {releaseChannel:'public-prerelease-not-stable'},
  {stableAutoUpdateAllowed:true},
  {releaseEligibility:'RELEASE_APPROVED'},
  {publishedInstallerSignature:'Valid'},
  {ownerApproval:'no consent'},
  {evidenceSourceCommit:'unknown'},
  {riskAcknowledgement:'SmartScreen only'}
 ]) assert.throws(()=>evaluateWindowsRelease({...args,policy:{...candidate,...changes}}),/WINDOWS_UNSIGNED/);
 assert.throws(()=>evaluateWindowsRelease({...args,releaseNotes:'Windows installer: UNSIGNED; SmartScreen; GitHub attestation'}),
  /WINDOWS_UNSIGNED_STABLE_RELEASE_ADMISSION_NOT_READY/);
 const env={...process.env,RELEASE_VERSION:'0.12.0',RELEASE_TAG:'v0.12.0',SETUP_SIGNED:'false'};
 const allowed=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{encoding:'utf8',env,windowsHide:true,timeout:15000});
 assert.equal(allowed.status,0,allowed.stderr);
 assert.match(allowed.stdout,/UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE/);
 const standing=spawnSync(process.execPath,['tools/verify-windows-release-policy.mjs'],{encoding:'utf8',env:{...env,RELEASE_VERSION:'0.12.1',RELEASE_TAG:'v0.12.1'},windowsHide:true,timeout:15000});
 assert.equal(standing.status,0,standing.stderr);
 assert.match(standing.stdout,/UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE/);
 const train=JSON.parse(readFileSync('docs/release-train-0.12.json','utf8'));
 assert.equal(train.isStable,false);
 assert.equal(train.publishApproved,false);
 assert.equal(train.fleetCoverage.acceptedHostIds.length,0);
});


test('first public release verifier rejects other signed tags and refuses missing risk disclosure',()=>{
 const policy=JSON.parse(readFileSync('docs/UNSIGNED_WINDOWS_RELEASE_POLICY_0.12.0.json','utf8'));
 const releaseNotes=readFileSync('docs/RELEASE_0.12.0.md','utf8');
 for(const version of ['0.10.24','0.10.25','0.10.26']){
  assert.throws(()=>evaluateWindowsRelease({signed:'true',version,tag:'v'+version}),/WINDOWS_RELEASE_VERSION_NOT_AUTHORIZED/);
 }
 const args={signed:'false',version:'0.12.0',tag:'v0.12.0',policy,releaseNotes};
 assert.throws(()=>evaluateWindowsRelease({...args,releaseNotes:'NoPromote; Windows installer: UNSIGNED; SmartScreen'}),/WINDOWS_UNSIGNED_RELEASE_RISK_NOTICE_MISSING/);
});
