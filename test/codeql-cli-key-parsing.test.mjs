import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
function run(tool, args) {
  return spawnSync(process.execPath, [path.join(root, tool), ...args], {
    cwd: root, encoding: 'utf8', timeout: 10_000
  });
}

test('device-plugin generator rejects unknown and prototype-sensitive CLI keys before any filesystem action', () => {
  for (const key of ['__proto__', 'constructor', 'prototype', 'toString', 'random']) {
    const result = run('tools/generate-device-plugin.mjs', ['--' + key, 'bad']);
    assert.equal(result.status, 2, key + ': ' + result.stderr);
    assert.equal(result.stderr.trim(), 'unexpected argument: --' + key, key);
  }
  assert.equal(run('tools/generate-device-plugin.mjs', ['--help']).status, 0);
  const duplicate = run('tools/generate-device-plugin.mjs', ['--profile', 'a', '--profile', 'b']);
  assert.equal(duplicate.status, 2);
  assert.equal(duplicate.stderr.trim(), 'duplicate argument: --profile');
  const duplicateHelp = run('tools/generate-device-plugin.mjs', ['--help', '--help']);
  assert.equal(duplicateHelp.status, 2);
});

test('universal installer CLI rejects inherited-property names', () => {
  for (const key of ['--__proto__', '--constructor', '--toString']) {
    const result = run('tools/universal-install/engine.mjs', [key, 'unsafe']);
    assert.equal(result.status, 2, key + ': ' + result.stderr);
    assert.match(result.stderr, /ARGUMENT_INVALID/);
  }
  assert.equal(run('tools/universal-install/engine.mjs', ['--help']).status, 0);
});

test('delivery-health CLI rejects unrecognized keys and does not read arbitrary state', () => {
  const result = run('tools/delivery-health-readonly.mjs', [
    '--__proto__', 'danger', '--profile', 'default', '--expected-active-commit', 'bad'
  ]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /DELIVERY_HEALTH_ARGUMENT/);
});

test('backend update CLI rejects forged property names without starting a transaction', () => {
  for (const key of ['--constructor', '--prototype']) {
    const result = run('tools/commander-transfer-mesh/backend-update.mjs', ['plan', key, 'danger']);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /R16_INVALID_FLAGS/);
  }
});
