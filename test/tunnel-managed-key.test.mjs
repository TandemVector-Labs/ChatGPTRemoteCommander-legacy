import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isApprovedManagedTunnel, isManagedTunnelInvocation, sanitizedTunnelChildEnv } from '../tools/tunnel-managed-key.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const runner = path.join(root, 'tools/tunnel-log-runner.mjs');
const goodArgs = ['run','--profile','example-profile','--profile-dir',path.join(root,'profiles'),
  '--log.file','stdout',...(process.platform === 'linux' ? ['--log.level','warn'] : [])];
const dummyEnv = { PATH: process.env.PATH, CONTROL_PLANE_API_KEY: 'test-only-runtime',
  OPENAI_API_KEY: 'test-only-unrelated', SAFE_TEST_FIELD: 'ok' };

test('only strict managed tunnel arguments are eligible for key custody', () => {
  assert.equal(isManagedTunnelInvocation(goodArgs), true);
  assert.equal(isManagedTunnelInvocation(goodArgs.slice(0, 7)), true);
  assert.equal(isManagedTunnelInvocation([...goodArgs,'--extra']), false);
  assert.equal(isManagedTunnelInvocation(goodArgs.map((x,i) => i===2 ? '../escape' : x)), false);
  assert.equal(isManagedTunnelInvocation(goodArgs.map((x,i) => i===4 ? 'relative' : x)), false);
  assert.equal(isManagedTunnelInvocation(goodArgs.map((x,i) => i===6 ? 'file' : x)), false);
  assert.equal(isManagedTunnelInvocation(['--','run',...goodArgs]), false);
});

test('generic children never receive either API credential', () => {
  const env = sanitizedTunnelChildEnv(dummyEnv);
  assert.deepEqual(env, { PATH: process.env.PATH, SAFE_TEST_FIELD: 'ok' });
  assert.equal(dummyEnv.CONTROL_PLANE_API_KEY, 'test-only-runtime');
});

test('verified managed environment forwards only the required key', () => {
  const env = sanitizedTunnelChildEnv(dummyEnv, true);
  assert.equal(env.CONTROL_PLANE_API_KEY, 'test-only-runtime');
  assert.equal(env.SAFE_TEST_FIELD, 'ok');
  assert.equal(Object.hasOwn(env, 'OPENAI_API_KEY'), false);
});

test('managed child without a valid runtime key fails closed', () => {
  for (const key of [undefined, '', 'contains\nnewline', 'x'.repeat(16385)]) {
    assert.throws(() => sanitizedTunnelChildEnv({ CONTROL_PLANE_API_KEY: key }, true),
      /MANAGED_TUNNEL_CREDENTIAL_UNAVAILABLE/);
  }
});

test('arbitrary child executable never passes managed executable admission', () => {
  assert.equal(isApprovedManagedTunnel(process.execPath, goodArgs), false);
  assert.equal(isApprovedManagedTunnel(path.join(root,'tools','tunnel-client'), goodArgs), false);
  assert.equal(isApprovedManagedTunnel('tunnel-client', goodArgs), false);
  assert.equal(isApprovedManagedTunnel('', goodArgs), false);
});

test('runner refuses opt-in for unapproved child before spawning or marking active', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tvl-managed-env-deny-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const marker = path.join(dir,'child-executed');
  const log = path.join(dir,'out.log'), status = path.join(dir,'status.json');
  const script = "require('node:fs').writeFileSync(" + JSON.stringify(marker) + ",'unexpected')";
  const r = spawnSync(process.execPath, [runner,'--log-file',log,'--status-file',status,
    '--managed-tunnel','--',process.execPath,'-e',script],
    { env: { ...process.env, CONTROL_PLANE_API_KEY: 'test-only-runtime' },
      encoding: 'utf8', timeout: 10000 });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /MANAGED_TUNNEL_EXECUTABLE_UNTRUSTED/);
  assert.equal(fs.existsSync(marker), false);
  assert.equal(fs.existsSync(status), false);
  assert.equal(r.stderr.includes('test-only-runtime'), false);
});

test('runner rejects duplicated managed-tunnel flags', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tvl-managed-flag-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const r = spawnSync(process.execPath, [runner,'--log-file',path.join(dir,'log'),
    '--status-file',path.join(dir,'status'),'--managed-tunnel','--managed-tunnel','--',
    process.execPath,'--version'], { encoding:'utf8', timeout:10000 });
  assert.equal(r.status,2);
  assert.match(r.stderr,/duplicate managed-tunnel/);
});
