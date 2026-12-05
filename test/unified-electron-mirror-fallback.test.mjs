import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const workflow=fs.readFileSync(new URL('../.github/workflows/unified-installer-pilot.yml',import.meta.url),'utf8');
const pack=JSON.parse(fs.readFileSync(new URL('../packaging/unified/package.json',import.meta.url),'utf8'));
test('offline Electron retry is scoped to the pinned official-checksum installer and the ephemeral Ubuntu CI job',()=>{
  assert.equal(pack.devDependencies.electron,'45.3.0');
  const head=workflow.indexOf('- name: Prepare Chromium SUID sandbox on trusted ephemeral Linux CI only');
  const tail=workflow.indexOf('- name: Prove bundled Electron MV3 extension loads',head);
  assert.ok(head>=0 && tail>head);
  const step=workflow.slice(head,tail);
  assert.match(step,/runner\.os == 'Linux' && github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
  assert.match(step,/require\('\.\/packaging\/unified\/node_modules\/electron\/package\.json'\)\.version/);
  assert.match(step,/unset electron_use_remote_checksums npm_config_electron_use_remote_checksums/);
  assert.ok(step.includes('4930ece46f988e5874df77e943d98a10655d3da9e268e66ed86c1250bdca089c'));
  assert.ok(step.indexOf('unset electron_use_remote_checksums') < step.indexOf('ELECTRON_MIRROR='));
  assert.match(step,/ELECTRON_MIRROR="https:\/\/npmmirror\.com\/mirrors\/electron\/"/);
  assert.match(step,/ELECTRON_CUSTOM_DIR="v\{\{ version \}\}"/);
  assert.match(step,/node packaging\/unified\/node_modules\/electron\/install\.js/);
  assert.match(step,/node -e "require\('\.\/packaging\/unified\/node_modules\/electron'\)" >\/dev\/null/);
  assert.match(step,/sudo chown root:root "\$helper"/);
  assert.match(step,/sudo chmod 4755 "\$helper"/);
  assert.match(step,/test "\$\(stat -c '%u:%a' "\$helper"\)" = "0:4755"/);
  assert.doesNotMatch(step,/ELECTRON_SKIP_BINARY_DOWNLOAD\s*=|electron_use_remote_checksums\s*=|strict-ssl\s+false|curl\s+--insecure/);
});
