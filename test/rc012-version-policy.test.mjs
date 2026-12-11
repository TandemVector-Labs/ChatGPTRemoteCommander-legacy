import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const json = path => JSON.parse(readFileSync(join(root, path), 'utf8'));
const require = createRequire(import.meta.url);
const { verifyBuildIdentity, inspectNativeBuildIdentity } = require('../packaging/unified/native-build-identity.cjs');

test('RC012 owner-facing four-component development label maps to valid three-component package SemVer', () => {
  const manifest = json('docs/release-train-0.12.json');
  const core = json('package.json');
  const gui = json('packaging/unified/package.json');
  const lock = json('packaging/unified/package-lock.json');
  const plugin = json('plugin-template/plugin.json');
  const codex = json('plugin-template/.codex-plugin/plugin.json');
  const dashboard = readFileSync(join(root, 'desktop/RemoteCommanderDashboard/RemoteCommanderDashboard.csproj'), 'utf8');

  assert.match(manifest.displayVersion, /^\d+\.\d+\.\d+\.\d+$/, 'four-component owner-facing build label');
  assert.match(manifest.sourceVersion, /^\d+\.\d+\.\d+-dev\.\d+$/, 'SemVer-compatible internal version');
  assert.equal(manifest.displayVersion, manifest.sourceVersion.replace('-dev.', '.'));
  assert.ok(dashboard.includes('<Version>'+manifest.sourceVersion+'</Version>'), 'Windows Dashboard version must match Core');
  for (const tag of ['FileVersion','AssemblyVersion'])
    assert.ok(dashboard.includes('<'+tag+'>'+manifest.displayVersion+'</'+tag+'>'), tag+' must match owner-facing build number');
  for (const [name, version] of [
    ['Core', core.version],
    ['Electron', gui.version],
    ['Electron lock root', lock.version],
    ['Electron lock package', lock.packages[''].version],
    ['Plugin', plugin.version],
    ['Codex Plugin', codex.version]
  ]) {
    assert.equal(version, manifest.sourceVersion, name + ' version must match exactly');
  }
  assert.equal(manifest.displayVersion, '0.12.0.122');
  assert.equal(manifest.sourceVersion, '0.12.0-dev.122');
  assert.equal(manifest.firstStable, '0.12.1');
  assert.equal(manifest.status, 'INTEGRATION_CANDIDATE_NOT_FINAL');
  assert.equal(manifest.channel, 'development');
  assert.equal(manifest.isStable, false);
  assert.equal(manifest.publishApproved, false);
  assert.equal(manifest.autoupdateApproved, false);
  assert.equal(manifest.installedPromotionApproved, false);
  assert.equal(manifest.releaseTag, null);
  assert.ok(manifest.components.every(component => component.verified === false));
  assert.deepEqual(manifest.fleetCoverage?.acceptedHostIds ?? [], []);
});

test('native build and runtime identities are exactly pinned and old stable is denied', async () => {
  const manifest = json('docs/release-train-0.12.json');
  const runtime = readFileSync(join(root, 'src/runtime-version.mjs'), 'utf8');
  assert.ok(runtime.includes("CORE_VERSION='" + manifest.sourceVersion + "'"));
  assert.equal(inspectNativeBuildIdentity(root).version, manifest.sourceVersion);
  const same = version => ({coreVersion:version, guiVersion:version, lockVersion:version,
    lockRootVersion:version, runtimeVersion:version,
    train:{...manifest, sourceVersion:version}});
  assert.equal(verifyBuildIdentity(same(manifest.sourceVersion)).buildIntent, 'development-no-promote');
  assert.throws(() => verifyBuildIdentity(same('0.12.0')), /NATIVE_BUILD_IDENTITY_DENIED/);
  const stable = same('0.12.1');
  stable.train.nativeBuildIntent = 'stable-version-no-promote';
  assert.deepEqual(verifyBuildIdentity(stable), {version:'0.12.1', buildIntent:'stable-version-no-promote',
    publicationApproved:false, installationApproved:false});
  const { verifyV012Publication } = await import('../tools/universal-install/release-admission-0.12.mjs');
  assert.throws(() => verifyV012Publication('0.12.1', 'v0.12.1', stable.train), /APPROVAL_DENIED/);
});

test('the real Windows owner Canary CAS regression is mandatory in both CI gates',()=>{
  const script=json('package.json').scripts['test:universal-install'];
  const workflow=readFileSync(join(root,'.github/workflows/unified-installer-pilot.yml'),'utf8');
  const required='test/native-canary-package-transition-windows.test.mjs';
  assert.ok(script.includes(required),'the general installer CI must run real Windows CAS tests');
  assert.match(workflow,/run:\s*node --test[^\r\n]*test\/native-canary-package-transition-windows\.test\.mjs/,
    'source-pinned NoPromote installer must run the same real Windows CAS tests');
});

test('source-pinned manual NoPromote workflow is SHA-isolated from later manual version bumps',()=>{
  const workflow=readFileSync(join(root,'.github/workflows/unified-installer-pilot.yml'),'utf8');
  const required="  group: unified-pilot-"+'$'+"{{ github.event_name == 'workflow_dispatch' && github.sha || github.ref }}";
  assert.ok(workflow.includes(required),'manual NoPromote acceptance must be keyed by immutable triggering SHA');
  assert.match(workflow,/cancel-in-progress:\s*true/,'latest PR cancellation remains active');
  const group=(event,sha,ref)=>'unified-pilot-'+(event==='workflow_dispatch'?sha:ref);
  assert.notEqual(group('workflow_dispatch','a'.repeat(40),'refs/heads/feat/x'),
    group('workflow_dispatch','b'.repeat(40),'refs/heads/feat/x'));
  assert.equal(group('pull_request','a'.repeat(40),'refs/pull/936/merge'),
    group('pull_request','b'.repeat(40),'refs/pull/936/merge'));
});
