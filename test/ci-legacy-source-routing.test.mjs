import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (name) => readFileSync(resolve(root, name), 'utf8');
const legacy = 'https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-legacy.git';

test('Windows installer keeps canonical default and restricts Legacy to CI with exact SHA', () => {
  for (const file of ['server-install-windows.ps1', 'install.ps1']) {
    const code = read(file);
    assert.ok(code.includes('[switch]$CiLegacySource'), file);
    assert.ok(code.includes('CI_LEGACY_SOURCE_DENIED'), file);
    assert.ok(code.includes("GetEnvironmentVariable('GITHUB_ACTIONS','Process')"), file);
    assert.ok(code.includes("GetEnvironmentVariable('GITHUB_REPOSITORY','Process')"), file);
    assert.ok(code.includes("$ExpectedCommit -cnotmatch '^[0-9a-fA-F]{40}$'"), file);
    assert.ok(code.includes("$Repo = 'https://github.com/GOD13emad/ChatGPTRemoteCommander.git'"), file);
    assert.ok(code.includes(legacy), file);
  }
  assert.ok(read('server-install-windows.ps1').includes("$args += '-CiLegacySource'"));
});

test('Legacy hosted canary pins Windows and Linux source with GitHub exact head', () => {
  const workflow = read('.github/workflows/server-install-canary.yml');
  assert.ok(workflow.includes('REMOTE_COMMANDER_REPO_URL: ' + legacy));
  assert.ok(workflow.includes('-CiLegacySource -InstallDir'));
  assert.ok(workflow.includes('-e REMOTE_COMMANDER_REPO_URL="$REMOTE_COMMANDER_REPO_URL"'));
  assert.ok(workflow.includes('RC_EXPECTED_COMMIT: $' + '{{ github.event.pull_request.head.sha || github.sha }}'));
  assert.ok(read('server-install-linux.sh').includes('REMOTE_COMMANDER_REPO_URL'));
  assert.ok(read('install.sh').includes('REMOTE_COMMANDER_REPO_URL'));
});

test('Legacy option fails closed in local non-CI Windows PowerShell', { skip: process.platform !== 'win32' }, () => {
  for (const file of ['server-install-windows.ps1', 'install.ps1']) {
    const r = spawnSync('pwsh', ['-NoLogo','-NoProfile','-NonInteractive','-File',resolve(root,file),'-CiLegacySource','-ExpectedCommit','a'.repeat(40)], {
      encoding: 'utf8',
      timeout: 5000,
      env: { ...process.env, GITHUB_ACTIONS: 'false', GITHUB_REPOSITORY: 'TandemVector-Labs/ChatGPTRemoteCommander-legacy' },
    });
    assert.notEqual(r.status, 0, file);
    assert.match(r.stderr + r.stdout, /CI_LEGACY_SOURCE_DENIED/, file);
  }
});