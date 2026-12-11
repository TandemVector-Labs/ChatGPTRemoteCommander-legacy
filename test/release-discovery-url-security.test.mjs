import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { assertPinnedReleaseDiscovery, extractReleaseDiscoveryEndpoint, isPinnedReleaseEndpoint, PINNED_RELEASE_ENDPOINT } from './release-discovery-contract.mjs';

const fixture = {
  windows: fs.readFileSync('auto-update-windows.ps1','utf8'),
  linux: fs.readFileSync('auto-update-linux.sh','utf8'),
};

test('release discovery calls use one exact, canonical HTTPS GitHub repository endpoint',()=>{
  for (const [platform,source] of Object.entries(fixture)){
    assert.equal(extractReleaseDiscoveryEndpoint(source,platform),PINNED_RELEASE_ENDPOINT);
    assert.equal(assertPinnedReleaseDiscovery(source,platform),PINNED_RELEASE_ENDPOINT);
  }
});

test('release discovery rejects deceptive origin, path, URL decorations and credentials',()=>{
  const bad = [
    'http://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://github.com.evil.invalid/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://github.com@evil.invalid/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://evil.invalid/https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://github.com:444/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest?redirect=https://evil.invalid',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest#anything',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest/extra',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest/../latest',
    'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/LATEST',
    'https://github.com/tandemvector-labs/ChatGPTRemoteCommander-v012/releases/latest',
    'https://github.com/TandemVector-Labs/ChatGPTRemoteCommander/releases/latest',
    'https://GITHUB.COM/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'https://login:password@github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest',
    'javascript:location.href',
    'not-a-url',
  ];
  assert.equal(isPinnedReleaseEndpoint(PINNED_RELEASE_ENDPOINT),true);
  for(const value of bad)assert.equal(isPinnedReleaseEndpoint(value),false,value);
});

test('release discovery contract rejects a forged or missing network call, even if trusted URL appears elsewhere',()=>{
  for (const [platform,source] of Object.entries(fixture)){
    const malicious='https://github.com.evil.invalid/GOD13emad/ChatGPTRemoteCommander/releases/latest';
    const replaced=source.replace(PINNED_RELEASE_ENDPOINT,malicious);
    assert.notEqual(replaced,source,'test must mutate actual source');
    assert.throws(()=>assertPinnedReleaseDiscovery(replaced,platform),/RELEASE_DISCOVERY_UNTRUSTED_ENDPOINT/);
    assert.throws(()=>assertPinnedReleaseDiscovery(source.replace(PINNED_RELEASE_ENDPOINT, 'https://evil.invalid/https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest'),platform),/RELEASE_DISCOVERY_UNTRUSTED_ENDPOINT/);
    assert.throws(()=>assertPinnedReleaseDiscovery(source.replace(PINNED_RELEASE_ENDPOINT,''),platform),/RELEASE_DISCOVERY_CALL_CARDINALITY|RELEASE_DISCOVERY_UNTRUSTED_ENDPOINT/);
    assert.throws(()=>assertPinnedReleaseDiscovery(source+('\n'+(platform==='windows'
      ? "$latest=Invoke-WebRequest -Method Head -Uri '"+PINNED_RELEASE_ENDPOINT+"' -MaximumRedirection 5 -TimeoutSec 20"
      : PINNED_RELEASE_ENDPOINT+' 2>/dev/null || true)"')),platform),/RELEASE_DISCOVERY_CALL_CARDINALITY/);
  }
});

test('release redirects must remain anchored to the same HTTPS GitHub owner and repository',()=>{
  const windows=fixture.windows.replace("if($effective -cmatch '^https://github[.]com","if($effective -cmatch 'https://github[.]com");
  assert.notEqual(windows,fixture.windows);
  assert.throws(()=>assertPinnedReleaseDiscovery(windows,'windows'),/Windows redirect must be bound/);

  const linux=fixture.linux.replace("'s#^https://github[.]com","'s#https://github[.]com");
  assert.notEqual(linux,fixture.linux);
  assert.throws(()=>assertPinnedReleaseDiscovery(linux,'linux'),/Linux redirect must be bound/);
  assert.throws(()=>extractReleaseDiscoveryEndpoint(fixture.linux,'mac'),/RELEASE_DISCOVERY_PLATFORM_INVALID/);
});

test('one distribution authority binds updater, installer, plugin and signed native publication',()=>{
  const repo='GOD13emad/ChatGPTRemoteCommander';
  const read=p=>fs.readFileSync(p,'utf8');
  for(const p of ['install.sh','install.ps1','server-install-linux.sh','server-install-windows.ps1',
    'auto-update-linux.sh','auto-update-windows.ps1','install-work-plugin.sh','install-work-plugin.ps1',
    'setup-wizard.sh','setup-wizard.ps1','tools/build-linux-single-file.sh','tools/offline-shallow-source.ps1',
    'tools/universal-install/managed-updates.mjs','tools/universal-install/native-github-publication.mjs',
    'tools/universal-install/signed-native-provenance.mjs']){
    assert.ok(read(p).includes(repo),p);
  }
  for(const p of ['plugin-template/plugin.json','plugin-template/.codex-plugin/plugin.json']){
    const plugin=JSON.parse(read(p));
    assert.equal(plugin.repository,'https://github.com/'+repo,p);
    assert.equal(plugin.homepage,'https://github.com/'+repo,p);
  }
  assert.equal(JSON.parse(read('package.json')).repository,'https://github.com/'+repo);
  assert.equal(JSON.parse(read('packaging/unified/package.json')).homepage,'https://github.com/'+repo);
  assert.match(read('tools/universal-install/native-github-publication.mjs'),/const ID=1374266155,OWNER=94546844;/);
  assert.match(read('tools/universal-install/signed-native-provenance.mjs'),/const REPO_ID='1374266155';/);
  assert.match(read('tools/universal-install/signed-native-provenance.mjs'),/const OWNER_ID='94546844';/);
});
