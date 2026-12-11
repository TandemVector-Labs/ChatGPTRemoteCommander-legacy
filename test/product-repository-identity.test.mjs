import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const file=rel=>fs.readFileSync(path.join(root,rel),'utf8');
const releaseRepo='GOD13emad/ChatGPTRemoteCommander';
const retiredStaging='TandemVector-Labs/ChatGPTRemoteCommander-v012';

test('single product has one canonical publication source across installer/updater/attestation',()=>{
 const active=[
  'tools/universal-install/signed-native-provenance.mjs',
  'tools/universal-install/native-github-publication.mjs',
  'tools/universal-install/managed-updates.mjs',
  'auto-update-linux.sh','auto-update-windows.ps1','install.sh','install.ps1',
  'server-install-linux.sh','server-install-windows.ps1',
  'setup-wizard.sh','setup-wizard.ps1','install-work-plugin.sh','install-work-plugin.ps1',
  'tools/build-linux-single-file.sh','tools/offline-shallow-source.ps1',
  'START_HERE.md','WORK_SETUP.md',
  'plugin-template/plugin.json','plugin-template/.codex-plugin/plugin.json',
  'package.json','packaging/unified/package.json',
  '.github/workflows/server-install-canary.yml'
 ];
 for(const rel of active){
  const source=file(rel);
  assert.ok(source.includes(releaseRepo),'missing exact product source: '+rel);
  assert.ok(!source.includes(retiredStaging),'staging unexpectedly active: '+rel);
 }
 const signed=file('tools/universal-install/signed-native-provenance.mjs');
 assert.match(signed,/const REPO_ID='1374266155';/);
 assert.match(signed,/const OWNER_ID='94546844';/);
 const publish=file('tools/universal-install/native-github-publication.mjs');
 assert.match(publish,/const ID=1374266155,OWNER=94546844;/);
 assert.ok(!signed.includes('1477266283'));
 assert.ok(!publish.includes('334108004'));
});

test('one product version and original project authority survive source consolidation without Stable promotion',()=>{
 const pkg=JSON.parse(file('package.json'));
 assert.match(pkg.version,/^0\.12\.0-dev\.[1-9][0-9]*$/);
 assert.match(pkg.repository,/GOD13emad\/ChatGPTRemoteCommander/);
 assert.ok(pkg.scripts.test.includes('node --test test/product-repository-identity.test.mjs'));
 assert.ok(pkg.scripts.check.includes('node --check test/product-repository-identity.test.mjs'));
 const policy=file('docs/RELEASE_AUTHORITY.md');
 assert.match(policy,/one product/);
 assert.ok(policy.includes('v0.12.0'));
 assert.ok(policy.includes('NoPromote'));
 // Do not demand superseded release authority text in the current policy.
 // The historical project Brain retains older staging provenance.
 assert.ok(policy.includes('INTEGRATION_CANDIDATE_NOT_FINAL'));
 const ownerVersion=pkg.version.replace('-dev.','.');
 assert.ok(policy.includes('owner-facing `'+ownerVersion+'`'));
 assert.ok(policy.includes('SemVer `'+pkg.version+'`'));
 const train=file('docs/RELEASE_TRAIN_0.12.md');
 assert.ok(train.includes('`'+ownerVersion+'`'));
 assert.ok(train.includes('`'+pkg.version+'`'));
 assert.ok(policy.includes('v0.12.1'));
 assert.ok(policy.includes('README-only before acceptance of the personal Stable'));
 assert.ok(policy.includes(releaseRepo));
 const brain=file('docs/PROJECT_BRAIN.md');
 assert.ok(brain.includes('RC012-20261201-UNIFIED-PRODUCT-CONTINUITY'));
 assert.ok(brain.includes('historical records below'));
 for(const f of ['docs/PROJECT_BRAIN.md','docs/PROJECT_CONTROL_STATE.md','docs/PROJECT_KNOWLEDGE_EVIDENCE.md']){
  assert.ok(fs.statSync(path.join(root,f)).size>50000,'original project authority/knowledge must not disappear: '+f);
 }
});
