import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {evaluateWindowsRelease} from '../tools/verify-windows-release-policy.mjs';

const policy=JSON.parse(readFileSync('docs/UNSIGNED_WINDOWS_RELEASE_POLICY.json','utf8'));
const notes=readFileSync('docs/RELEASE_0.12.1.md','utf8');
const candidate={version:'0.12.1',tag:'v0.12.1',signed:'false',policy,releaseNotes:notes};

test('standing owner unsigned approval covers v0.12.1 distribution mode only',()=>{
  assert.equal(policy.effectiveDate,'2026-12-05');
  assert.equal(policy.scope,'all-owner-products-until-free-trusted-signing');
  assert.deepEqual(evaluateWindowsRelease(candidate),
    {mode:'UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE',allowed:true});
  for(const word of ['Windows installer: UNSIGNED','Unknown publisher','SmartScreen',
    'Smart App Control','GitHub attestation','do not replace Authenticode','NoPromote'])
    assert.ok(notes.includes(word),word);
  const manifest=JSON.parse(readFileSync('docs/release-train-0.12.json','utf8'));
  assert.equal(manifest.status,'INTEGRATION_CANDIDATE_NOT_FINAL');
  assert.equal(manifest.publishApproved,false);
  assert.equal(manifest.installedPromotionApproved,false);
  assert.equal(manifest.autoupdateApproved,false);
  const publication=spawnSync(process.execPath,
    ['tools/verify-v012-publish-readiness.mjs','0.12.1','v0.12.1'],
    {encoding:'utf8',windowsHide:true,timeout:15000});
  assert.notEqual(publication.status,0,'distribution-mode waiver must not turn NoPromote into a release');
});

test('wrong v2 policy, missing risk disclosure and mismatched tags fail closed',()=>{
  const mutated=[
    {schema:'commander-unsigned-windows-release-v1'},
    {scope:'any-product-without-integrity-checks'},
    {effectiveDate:'2026-01-01'},
    {ownerApproval:'none'},
    {allowUnsignedWithGitHubAttestation:false},
    {publishedInstallerSignature:'Valid'},
    {releaseChannel:'public-without-independent-acceptance'},
    {releaseEligibility:'RELEASE_APPROVED'},
    {stableAutoUpdateAllowed:true},
    {verification:''},
    {riskAcknowledgement:''}
  ];
  for(const change of mutated)assert.throws(
    ()=>evaluateWindowsRelease({...candidate,policy:{...policy,...change}}),
    /WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
  for(const releaseNotes of ['',notes.replace('Unknown publisher','unknown'),
    notes.replace('GitHub attestation','unverified'),
    notes.replace('Smart App Control','other control')])
    assert.throws(()=>evaluateWindowsRelease({...candidate,releaseNotes}),
      /WINDOWS_UNSIGNED_RELEASE_RISK_NOTICE_MISSING/);
  assert.throws(()=>evaluateWindowsRelease({...candidate,tag:'v0.12.2'}),
    /WINDOWS_RELEASE_TAG_VERSION_MISMATCH/);
});

test('standing policy does not reopen historical versions or accept unverified signature status',()=>{
  for(const version of ['0.10.25','0.11.0','0.12.0']){
    assert.throws(()=>evaluateWindowsRelease({...candidate,version,tag:'v'+version}),
      /WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED/);
  }
  for(const signed of ['','NotSigned','unknown','TRUE','FALSE'])
    assert.throws(()=>evaluateWindowsRelease({...candidate,signed}),
      /WINDOWS_RELEASE_SIGNATURE_STATUS_UNVERIFIED/);
  assert.deepEqual(evaluateWindowsRelease({...candidate,signed:'true'}),
    {mode:'AUTHENTICODE_SIGNED',allowed:true});
});
