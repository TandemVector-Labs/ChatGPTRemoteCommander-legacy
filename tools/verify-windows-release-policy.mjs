import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

// Publishing mode authorization only; release train, native owner and
// artifact acceptance are independently checked and cannot be bypassed.
function standingUnsignedPolicyVersion(version) {
  const [major,minor,patch]=version.split(".").map(Number);
  return major>0 || minor>12 || (minor===12 && patch>=1);
}

export function evaluateWindowsRelease({signed,version,tag,policy,releaseNotes}) {
  if (!/^\d+\.\d+\.\d+$/.test(version)||tag!==`v${version}`)
    throw new Error('WINDOWS_RELEASE_TAG_VERSION_MISMATCH');
  // 0.12.0 retains its historical exact-version authorization; 0.12.1+ uses
  // the owner's 2026-12-05 standing unsigned distribution policy.
  if (version !== '0.12.0' && !standingUnsignedPolicyVersion(version))
    throw new Error(signed === 'false'
      ? 'WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED'
      : 'WINDOWS_RELEASE_VERSION_NOT_AUTHORIZED');
  if (signed === 'true') return {mode:'AUTHENTICODE_SIGNED',allowed:true};
  if (signed !== 'false') throw new Error('WINDOWS_RELEASE_SIGNATURE_STATUS_UNVERIFIED');
  if (version !== '0.12.0') {
    if (policy?.schema !== 'commander-unsigned-windows-release-v2' ||
        policy.scope !== 'all-owner-products-until-free-trusted-signing' ||
        policy.effectiveDate !== '2026-12-05' ||
        !policy.ownerApproval?.includes('2026-12-05') ||
        policy.allowUnsignedWithGitHubAttestation !== true ||
        policy.publishedInstallerSignature !== 'NotSigned' ||
        policy.releaseChannel !== 'public-stable-after-independent-acceptance' ||
        policy.releaseEligibility !== 'NO_PROMOTE_UNTIL_RELEASE_TRAIN_AND_HOSTED_CI_PASS' ||
        policy.stableAutoUpdateAllowed !== false ||
        !policy.verification?.includes('GitHub Sigstore') ||
        !policy.riskAcknowledgement?.includes('SmartScreen') ||
        !policy.riskAcknowledgement?.includes('Smart App Control') ||
        !policy.riskAcknowledgement?.includes('do not replace Authenticode'))
      throw new Error('WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED');
    // This verifies disclosure for the exact tag, not a Release Approved manifest.
    if (typeof releaseNotes !== 'string' ||
        !releaseNotes.includes('v'+version) ||
        !releaseNotes.includes('Windows installer: UNSIGNED') ||
        !releaseNotes.includes('Unknown publisher') ||
        !releaseNotes.includes('SmartScreen') ||
        !releaseNotes.includes('Smart App Control') ||
        !releaseNotes.includes('GitHub attestation') ||
        !releaseNotes.includes('do not replace Authenticode'))
      throw new Error('WINDOWS_UNSIGNED_RELEASE_RISK_NOTICE_MISSING');
    return {mode:'UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE',allowed:true};
  }
  if (policy?.schema !== 'commander-unsigned-windows-release-v1' ||
      policy.version !== version || policy.tag !== tag ||
      policy.allowUnsignedWithGitHubAttestation !== true ||
      policy.scope !== 'only-this-version' ||
      policy.publishedInstallerSignature !== 'NotSigned' ||
      !policy.riskAcknowledgement?.includes('SmartScreen') ||
      !policy.riskAcknowledgement?.includes('do not replace Authenticode') ||
      !policy.verification?.includes('GitHub Sigstore'))
    throw new Error('WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED');
  // Explicit v0.12.0-only owner authorization waives Authenticode, not other release gates.
  if (version==='0.12.0' && (
      policy.releaseChannel !== 'public-stable-after-independent-acceptance' ||
      policy.stableAutoUpdateAllowed !== false ||
      policy.releaseEligibility !== 'NO_PROMOTE_UNTIL_RELEASE_TRAIN_AND_HOSTED_CI_PASS' ||
      !/^[0-9a-f]{40}$/.test(policy.evidenceSourceCommit??'') ||
      !policy.ownerApproval?.includes('2026-11-10') ||
      !policy.riskAcknowledgement?.includes('Smart App Control') ||
      !releaseNotes.includes('NO_PROMOTE') &&
      !releaseNotes.includes('NoPromote')
    )) throw new Error('WINDOWS_UNSIGNED_STABLE_RELEASE_ADMISSION_NOT_READY');
  if (!releaseNotes.includes('Windows installer: UNSIGNED') ||
      !releaseNotes.includes('SmartScreen') ||
      !releaseNotes.includes('GitHub attestation'))
    throw new Error('WINDOWS_UNSIGNED_RELEASE_RISK_NOTICE_MISSING');
  return {mode:'UNSIGNED_WITH_REQUIRED_SIGSTORE_PROVENANCE',allowed:true};
}

const ownScript = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (ownScript) {
  try {
    const version=process.env.RELEASE_VERSION??'';
    const tag=process.env.RELEASE_TAG??'';
    const signed=process.env.SETUP_SIGNED??'';
    if(!/^\d+\.\d+\.\d+$/.test(version))throw new Error('WINDOWS_RELEASE_VERSION_INVALID');
    if(version!=='0.12.0' && !standingUnsignedPolicyVersion(version))
      throw new Error(signed==='false'
        ? 'WINDOWS_UNSIGNED_RELEASE_NOT_AUTHORIZED'
        : 'WINDOWS_RELEASE_VERSION_NOT_AUTHORIZED');
    const policyPath=version==='0.12.0'
      ? 'docs/UNSIGNED_WINDOWS_RELEASE_POLICY_0.12.0.json'
      : 'docs/UNSIGNED_WINDOWS_RELEASE_POLICY.json';
    const policy=JSON.parse(readFileSync(policyPath,'utf8'));
    const releaseNotes=readFileSync(`docs/RELEASE_${version}.md`,'utf8');
    const decision=evaluateWindowsRelease({signed,version,tag,policy,releaseNotes});
    console.log('WINDOWS_RELEASE_DISTRIBUTION_POLICY_PASS mode='+decision.mode+' tag='+tag);
  } catch (e) {
    console.error('WINDOWS_RELEASE_DISTRIBUTION_POLICY_DENIED: '+e.message);
    process.exitCode=1;
  }
}
