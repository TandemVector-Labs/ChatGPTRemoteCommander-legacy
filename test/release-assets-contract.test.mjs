import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json','utf8'));
const builder = readFileSync('tools/build-release-assets.sh','utf8');
const workflow = readFileSync('.github/workflows/release-sync.yml','utf8');
// The first public tree must never masquerade as an older published build.
if (!/^0\.12\.0(?:-dev\.[1-9][0-9]*)?$/.test(pkg.version))
  throw new Error('RC012_FIRST_RELEASE_VERSION_REQUIRED');
const firstStableNotes = readFileSync('docs/RELEASE_0.12.1.md','utf8');
if (!firstStableNotes.includes('NoPromote') ||
    !firstStableNotes.includes('NOT PUBLISHED') ||
    !firstStableNotes.includes('Windows installer: UNSIGNED'))
  throw new Error('RC012_FIRST_STABLE_NOTES_DISCLOSURE_REQUIRED');

const releaseSyncPathSection = workflow.replace(/\r\n/g, '\n').split('  pull_request:\n')[1]?.split('\npermissions:')[0] || '';
if (!releaseSyncPathSection.includes("      - 'install.sh'"))
  throw new Error('RELEASE_SYNC_LINUX_INSTALL_SOURCE_TRIGGER_MISSING');

// PRs still build/verify the unsigned Windows installer, but should not
// persist the ~171MB artifact. Non-PR publish must retain its exact artifact.
const releaseWorkflowLF = workflow.replace(/\r\n/g, '\n');
const windowsBuild = releaseWorkflowLF.split('  build-windows-setup:\n')[1]?.split('  build-linux-bootstrap:\n')[0];
const windowsUploadMarker =
  '      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n';
const windowsUploadParts = windowsBuild?.split(windowsUploadMarker);
if (!windowsUploadParts || windowsUploadParts.length !== 2 ||
    !windowsUploadParts[1].startsWith(
      "        if: github.event_name != 'pull_request'\n        with:\n" +
      '          name: remote-commander-windows-setup\n') ||
    !windowsUploadParts[1].includes('          retention-days: 7\n') ||
    !releaseWorkflowLF.includes("  publish:\n    if: github.event_name == 'push' && github.ref == 'refs/tags/v0.12.1'\n") ||
    !releaseWorkflowLF.includes('          name: remote-commander-windows-setup\n          path: dist/windows-setup')) {
  throw new Error('RELEASE_SYNC_PR_MUST_NOT_STORE_WINDOWS_SETUP_OR_BREAK_PUBLICATION');
}

const browserFetcher = readFileSync('scripts/fetch-browser-setup.ps1','utf8');
const innoFetcher = readFileSync('scripts/install-inno-setup.ps1','utf8');
const ownerBroker = readFileSync('tools/workspace-owner-broker.mjs','utf8');
const ownerLauncher = readFileSync('tools/launch-owner-workspace.ps1','utf8');
const ownerPreparer = readFileSync('tools/prepare-owner-workspace-candidate.ps1','utf8');
const browserVersion = '0.8.1';
const browserSha256 = 'dcf4c5bc5d0ca8788f803e469246512af3745c81f578411dbabf6ce2a97feca2';
if (!/^[0-9a-f]{64}$/.test(browserSha256)) throw new Error('Browser release SHA pin must be concrete');

for (const required of [
  'plugin-template.zip',
  'plugin-template-v$VERSION.zip',
  'ChatGPT-Remote-Commander-v$VERSION-Installer.zip',
  'ChatGPT-Remote-Commander-Windows-Setup-v$VERSION.zip',
  'ChatGPT-Remote-Commander-Windows-Setup.zip',
  'ChatGPT-Remote-Commander-Linux-Setup-v$VERSION.zip',
  'ChatGPT-Remote-Commander-Linux-Setup.zip',
  'setup-wizard.ps1',
  'setup-wizard.sh',
  'build-device-plugin.ps1',
  'build-device-plugin.sh',
  'tools/generate-device-plugin.mjs',
  'server-install-windows.ps1',
  'server-install-linux.sh',
  'tools/workspace-owner-broker.mjs',
  'tools/launch-owner-workspace.ps1',
  'SHA256SUMS.txt',
  'SHA256SUMS-INSTALLER.txt',
  'zip_tree',
  'sha256sum -c SHA256SUMS.txt',
  'count="$('
]) {
  if (!builder.includes(required)) throw new Error(`release asset builder missing ${required}`);
}
if (!builder.includes('python3 "$ROOT/tools/check-public-release-boundary.py" "$OUT"'))
  throw new Error('PUBLIC_RELEASE_PRIVATE_EXTENSION_PATH_GATE_MISSING');
if (!builder.includes('[[ "$count" -eq 19 ]]')) throw new Error('release asset count guard missing');
if (!builder.includes('Release commit: $COMMIT')) throw new Error('installer bundle provenance missing');
for (const marker of [
  'tools/workspace-owner-broker.mjs',
  'tools/launch-owner-workspace.ps1',
  'tools/prepare-owner-workspace-candidate.ps1',
  'cp "$ROOT/$f" "$installer_stage/$f"'
]) if (!builder.includes(marker)) throw new Error('OWNER_BROKER_RELEASE_INPUT_MISSING ' + marker);
if (!ownerLauncher.includes('OWNER_WORKSPACE_OWNER_SID_MISMATCH') ||
    !ownerLauncher.includes('OWNER_WORKSPACE_CUA_PIPE_ORPHAN_REQUIRES_RECONCILIATION') ||
    ownerLauncher.includes('Stop-Process -Id $existing')) {
  throw new Error('OWNER_LAUNCHER_MUST_BIND_SID_AND_NEVER_KILL_PREEXISTING_CUA');
}
if (!ownerLauncher.includes('OWNER_WORKSPACE_LAUNCHER_HASH_MISMATCH') ||
    !ownerLauncher.includes('OWNER_WORKSPACE_NODE_HASH_MISMATCH') ||
    !ownerLauncher.includes('OWNER_WORKSPACE_PORT_IN_USE')) {
  throw new Error('OWNER_LAUNCHER_RUNTIME_PIN_GUARD_MISSING');
}
if (!ownerPreparer.includes("ownerSid = $ownerSid") ||
    !ownerPreparer.includes('scheduledTaskChanged = $false') ||
    !ownerPreparer.includes('activeConfigChanged = $false')) {
  throw new Error('OWNER_CANDIDATE_MUST_REMAIN_TASK_NEUTRAL');
}


if (!builder.includes('PIN_WIZARDS') ||
    !builder.includes('"$installer_stage/setup-wizard.ps1" "$windows_stage/setup-wizard.ps1"') ||
    !builder.includes('"$installer_stage/setup-wizard.sh" "$linux_stage/setup-wizard.sh"'))
  throw new Error('R178_VERSIONED_ZIP_SETUP_SOURCE_PIN_MISSING');


for (const required of [
  'actions/setup-dotnet@26b0ec14cb23fa6904739307f278c14f94c95bf1',
  './scripts/install-inno-setup.ps1',
  './scripts/fetch-browser-setup.ps1',
  "-Version '0.8.1'",
  "-Sha256 'dcf4c5bc5d0ca8788f803e469246512af3745c81f578411dbabf6ce2a97feca2'",
  '-BrowserInstaller $browser',
  '.\\installer\\build-setup.ps1',
  'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a',
  'actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c',
  "if: github.event_name == 'push' && github.ref == 'refs/tags/v0.12.1'",
  'Remote-Commander-Setup-v${version}.exe',
  'bash tools/build-release-assets.sh dist/release',
  'sha256sum -c SHA256SUMS.txt',
  'mapfile -t assets',
  'test "${#assets[@]}" -eq "$expected_count"',
  'gh release create "$tag" "${assets[@]}"',
  '--verify-tag'
]) {
  if (!workflow.includes(required)) throw new Error(`release workflow missing ${required}`);
}
if (workflow.includes('gh release upload')) throw new Error('immutable release workflow must attach assets at create time, not after publication');
// R499: v0.10.24 may be tagged and attested, but never silently become
// latest Stable while owner endpoints have autoUpdate.enabled=true and the
// Saeid host is unreachable. Preserve atomic full-asset draft creation.
if (!(workflow.includes('gh release create "$tag" "${assets[@]}"') &&
      workflow.includes('--notes-file "$notes"') &&
      workflow.includes('            --draft')) ||
    !workflow.includes('RELEASE_SYNC_DRAFT_STAGED tag=$tag') ||
    workflow.includes('RELEASE_SYNC_PUBLISHED tag=$tag assets='))
  throw new Error('R499_RELEASE_MUST_REMAIN_DRAFT_PENDING_FLEET_ACCEPTANCE');

if (workflow.includes('choco install innosetup')) throw new Error('release workflow must not depend on mutable Chocolatey Inno acquisition');
if (!browserFetcher.includes('releases/download/v$Version/$Name')) throw new Error('Browser fetcher must use immutable versioned release URL');
if (!browserFetcher.includes('Get-FileHash') || !browserFetcher.includes('Browser SHA256 mismatch')) throw new Error('Browser dependency hash verification missing');
if (!innoFetcher.includes('9c73c3bae7ed48d44112a0f48e66742c00090bdb5bef71d9d3c056c66e97b732')) throw new Error('Inno Setup compiler hash pin missing');
if (!workflow.includes(browserVersion) || !workflow.includes(browserSha256)) throw new Error('Browser release pin missing from workflow');
if (!workflow.includes('docs/RELEASE_${version}.md')) throw new Error('release notes must follow package version');
if (pkg.version !== '0.10.26') {
  const dev = /^(0\.11\.0-dev\.[1-9]\d*|0\.12\.0-dev\.[1-9]\d*)$/.test(pkg.version);
  if (!dev) throw new Error(`unexpected package version ${pkg.version}`);
  const trainPath = pkg.version.startsWith('0.12.') ? 'docs/release-train-0.12.json' : 'docs/release-train-0.11.json';
  const train = JSON.parse(readFileSync(trainPath,'utf8'));
  if (train.sourceVersion !== pkg.version || train.isStable !== false ||
      train.publishApproved !== false || train.autoupdateApproved !== false ||
      train.installedPromotionApproved !== false || train.releaseTag !== null)
    throw new Error('development source cannot satisfy a stable publication gate');
}

// R171: Provenance must fail closed before an immutable release can be published.
for (const marker of [
  'id-token: write',
  'attestations: write',
  'actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6',
  "subject-path: 'dist/release/*'",
  'R171_IMMUTABLE_TAG_AND_ASSETS_PREATTEST_PASS',
  'git cat-file -t',
  'refs/tags/$tag^{commit}',
  'test "$count" -eq "$expected_count"'
]) if (!workflow.includes(marker)) throw new Error('R171_ATTESTATION_CONTRACT_MISSING ' + marker);
const a=workflow.indexOf('id: release_identity');
const b=workflow.indexOf('name: Attest immutable release assets');
const c=workflow.indexOf('name: Publish matching qualified tag with assets');
if (!(a>0 && b>a && c>b)) throw new Error('R171_ATTESTATION_ORDER_REJECT');
const releaseOnly=workflow.slice(workflow.indexOf('  publish:'),c);
if (!releaseOnly.includes('contents: write') || !releaseOnly.includes('id-token: write') || !releaseOnly.includes('attestations: write')) throw new Error('R171_PUBLISH_PERMISSIONS_REJECT');
const qaJobStart=workflow.indexOf('  qa-provenance:');
if(qaJobStart<0)throw new Error('R171_QA_PROVENANCE_SCOPE_MISSING');
const buildSection=workflow.slice(workflow.indexOf('  build-windows-setup:'),qaJobStart);
const qaJob=workflow.slice(qaJobStart,workflow.indexOf('  publish:'));
if(!qaJob.includes("if: github.event_name == 'push' && github.ref == 'refs/heads/integration/v012-unsigned-approval-20261110'")||!qaJob.includes('id-token: write')||!qaJob.includes('attestations: write'))throw new Error('R171_QA_ATTEST_SCOPE_INVALID');
if (buildSection.includes('id-token: write') || buildSection.includes('attestations: write')) throw new Error('R171_BUILD_PERMISSIONS_WIDENED');
if (!workflow.includes("if: ${{ steps.release_identity.outputs.accepted == 'true' }}")) throw new Error('R171_TAG_GUARD_MISSING');
console.log('R171_ATTESTATION_CONTRACT_PASS');

console.log('RELEASE_ASSET_CONTRACT_PASS');

// K308: keep the packaged owner endpoint restricted to exact-session workspace operations.
for (const forbidden of ['owner_session_shell','workspace_driver_diagnostic','execFileAsync','EncodedCommand','powershell.exe','SendInput','SendKeys']) {
  if (ownerBroker.includes(forbidden)) throw new Error('OWNER_BROKER_PRIVILEGED_TOOL_EXPOSED ' + forbidden);
}
for (const required of ['timingSafeEqual','127.0.0.1','SESSION0_FORBIDDEN','INTERACTIVE_OWNER_REQUIRED','allowMouse:false,allowKeyboard:false,allowWindowFocus:false','browserControl:{enabled:false,allowInput:false']) {
  if (!ownerBroker.includes(required)) throw new Error('OWNER_BROKER_SECURITY_GUARD_MISSING ' + required);
}

for (const required of ['OWNER_WORKSPACE_OWNER_SID_MISMATCH','OWNER_WORKSPACE_NODE_HASH_MISMATCH','OWNER_WORKSPACE_NODE_VERSION_MISMATCH','OWNER_WORKSPACE_PORT_IN_USE','OWNER_WORKSPACE_LAUNCHER_HASH_MISMATCH']) {
  if (!ownerLauncher.includes(required)) throw new Error('OWNER_LAUNCHER_IDENTITY_GUARD_MISSING ' + required);
}
for (const required of ['OWNER_WORKSPACE_CANDIDATE_NOT_NOPROMOTE','OWNER_WORKSPACE_CANDIDATE_BROKER_HASH_MISMATCH','OWNER_WORKSPACE_CANDIDATE_LAUNCHER_HASH_MISMATCH','OWNER_WORKSPACE_CANDIDATE_NODE_VERSION_INVALID','OWNER_WORKSPACE_CANDIDATE_PORT_IN_USE','[IO.FileMode]::CreateNew','OWNER_WORKSPACE_CANDIDATE_SELFTEST_RECEIPT_MISMATCH','scheduledTaskChanged = $false','activeConfigChanged = $false']) {
  if (!ownerPreparer.includes(required)) throw new Error('OWNER_CANDIDATE_PREPARER_GUARD_MISSING ' + required);
}
for (const required of ['OWNER_WORKSPACE_RELEASE_PATH_ESCAPE','OWNER_WORKSPACE_BROKER_HASH_MISMATCH','OWNER_WORKSPACE_CUA_HASH_MISMATCH','OWNER_WORKSPACE_OWNER_MISMATCH','if ($SelfTest)']) {
  if (!ownerLauncher.includes(required)) throw new Error('OWNER_LAUNCHER_GUARD_MISSING ' + required);
}


// A provenance-aware launcher must authenticate the pinned executable before any version probe.
const cuaVersionProbeAt=ownerLauncher.indexOf('& $cua --version');
if (cuaVersionProbeAt !== -1) {
  const cuaManifestHashGuardAt=ownerLauncher.indexOf("throw 'OWNER_WORKSPACE_CUA_HASH_MISMATCH'");
  const cuaPinnedProvenanceGuardAt=ownerLauncher.indexOf("throw 'OWNER_WORKSPACE_CUA_PROVENANCE_INVALID'");
  if (!(cuaManifestHashGuardAt >= 0 && cuaPinnedProvenanceGuardAt > cuaManifestHashGuardAt &&
        cuaVersionProbeAt > cuaPinnedProvenanceGuardAt))
    throw new Error('OWNER_LAUNCHER_CUA_VERIFICATION_MUST_PRECEDE_EXECUTION');
}

// R11: unsigned Windows distribution requires exact version opt-in, source provenance
// and release notes. Authenticode status remains visible; no false signing claims.
for (const m of [
 'id: verify_installer_signature',
 'Get-AuthenticodeSignature -LiteralPath $setup',
 "signature.Status -eq 'Valid'",
 'installer_signed: ${{ steps.verify_installer_signature.outputs.signed }}',
 'Authorize Windows distribution mode for this exact version',
 'tools/verify-windows-release-policy.mjs',
 'Verify GitHub provenance of final installer before release',
 'gh attestation verify "$artifact" --repo "$GH_REPO"',
 '--source-ref "refs/tags/$tag"',
 '--source-digest "$commit"',
 '--signer-workflow "$GH_REPO/.github/workflows/release-sync.yml"',
 'WINDOWS_RELEASE_GITHUB_PROVENANCE_VERIFIED'
]) if (!workflow.includes(m)) throw new Error('UNSIGNED_ATTESTED_RELEASE_GUARD_MISSING ' + m);
const releaseIdentityAt=workflow.indexOf('id: release_identity');
const policyAt=workflow.indexOf('name: Authorize Windows distribution mode');
const attestAt=workflow.indexOf('name: Attest immutable release assets');
const verifyAt=workflow.indexOf('name: Verify GitHub provenance of final installer');
const publishAt=workflow.indexOf('name: Publish matching qualified tag with assets');
if (!(releaseIdentityAt>0 && policyAt>releaseIdentityAt && attestAt>policyAt &&
 verifyAt>attestAt && publishAt>verifyAt)) throw new Error('UNSIGNED_ATTESTED_RELEASE_ORDER_REJECT');
if (workflow.includes('name: Block unsigned setup before production release'))
 throw new Error('LEGACY_UNSATISFIABLE_SIGNATURE_GATE_PRESENT');
if (!workflow.includes('docs/UNSIGNED_WINDOWS_RELEASE_POLICY.*') ||
 !workflow.includes('docs/RELEASE_0.12.1.md') ||
 !workflow.includes('test/unsigned-windows-release-policy.test.mjs'))
 throw new Error('UNSIGNED_RELEASE_POLICY_TRIGGER_MISSING');
console.log('R11_SCOPED_UNSIGNED_ATTESTED_RELEASE_GUARD_PASS');

for (const marker of [
  'needs: [build-windows-setup, build-linux-bootstrap]',
  'remote-commander-linux-onefile-QA',
  'Add verified Linux single-file setup for v0.10.26+',
  'LINUX_ONEFILE_LEGACY_SKIP',
  'LINUX_ONEFILE_RELEASE_ASSET_VERIFIED',
  'sha256sum Remote-Commander-Linux-Setup.run >> SHA256SUMS.txt',
  'expected_count=21'
]) if (!workflow.includes(marker)) throw Error('LINUX_ONEFILE_RELEASE_GATE_MISSING '+marker);
if (workflow.indexOf('LINUX_ONEFILE_RELEASE_ASSET_VERIFIED')>workflow.indexOf('id: release_identity')) throw Error('LINUX_ASSET_MUST_PRECEDE_ATTESTATION');
