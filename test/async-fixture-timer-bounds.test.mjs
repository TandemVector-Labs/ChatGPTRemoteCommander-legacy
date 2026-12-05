import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const fixture = fileURLToPath(new URL('./async-operation-fixture.mjs', import.meta.url));
const call = (args, cwd) => spawnSync(process.execPath, [fixture, ...args],
  { cwd, encoding: 'utf8', timeout: 5000 });

test('sleep accepts zero and ordinary small positive delays', () => {
  for (const delay of ['0', '2']) {
    const result = call(['sleep', delay, 'fixture-complete']);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, 'fixture-complete');
  }
});
test('sleep rejects out-of-range and non-integer values before scheduling', () => {
  for (const delay of ['-1', '120001', '1.5', 'Infinity']) {
    const result = call(['sleep', delay]);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /QA_FIXTURE_INTEGER_OUT_OF_RANGE/);
  }
});
test('effect rejects invalid delay before file changes and preserves a valid effect', t => {
  const parent = fs.realpathSync.native(os.tmpdir());
  const cwd = fs.mkdtempSync(path.join(parent, 'rc-fixture-invalid-effect-'));
  t.after(() => fs.rmSync(cwd, { force: true, recursive: true }));
  if (process.platform !== 'win32') fs.chmodSync(cwd, 0o700);
  const marker = path.join(cwd, 'effect.txt');
  const rejected = call(['effect', marker, '120001'], cwd);
  assert.equal(rejected.status, 2, rejected.stderr);
  assert.equal(fs.existsSync(marker), false);
  const accepted = call(['effect', marker, '0'], cwd);
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.equal(accepted.stdout, 'effect-done');
  assert.equal(fs.readFileSync(marker, 'utf8'), 'x');
});
