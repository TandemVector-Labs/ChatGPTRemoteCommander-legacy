import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadNativeGrantCredential } from '../src/native-grant-credentials.mjs';

const fixture = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rc012-native-grant-test-'));
  const inner = path.join(dir, 'real');
  fs.mkdirSync(inner, { mode: 0o700 });
  const file = path.join(inner, 'rc-native-grant-profile1');
  fs.writeFileSync(file, Buffer.alloc(32, 0x52), { mode: 0o600 });
  return { dir, inner, file };
};

test('Native Grant loads exact single-link 32-byte credential without disclosing it', {
  skip: process.platform !== 'linux'
}, async t => {
  const f = fixture();
  t.after(() => fs.rmSync(f.dir, { recursive: true, force: true }));
  const secret = await loadNativeGrantCredential('profile1', { credentialsDirectory: f.inner });
  assert.equal(secret.length, 32);
  assert.equal(secret.toString('hex'), '52'.repeat(32));
  secret.fill(0);
  assert.equal(fs.readFileSync(f.file).toString('hex'), '52'.repeat(32));
});

test('Native Grant refuses profile traversal, alias directories and symlink leaves', {
  skip: process.platform !== 'linux'
}, async t => {
  const f = fixture();
  t.after(() => fs.rmSync(f.dir, { recursive: true, force: true }));
  await assert.rejects(loadNativeGrantCredential('../profile1', {
    credentialsDirectory: f.inner
  }), /NATIVE_GRANT_PROFILE_INVALID/);
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: f.inner + '/../real'
  }), /NATIVE_GRANT_SERVICE_CREDENTIALS_REQUIRED/);
  const alias = path.join(f.dir, 'alias');
  fs.symlinkSync(f.inner, alias, 'dir');
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: alias
  }), /NATIVE_GRANT_CREDENTIAL_DIRECTORY_UNTRUSTED/);
  const outsider = path.join(f.dir, 'outsider');
  fs.writeFileSync(outsider, Buffer.alloc(32, 0x41));
  fs.unlinkSync(f.file);
  fs.symlinkSync(outsider, f.file);
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: f.inner
  }), /NATIVE_GRANT_CREDENTIAL_NOT_DELIVERED|NATIVE_GRANT_CREDENTIAL_CHANGED/);
});

test('Native Grant refuses hardlinks, oversized credentials and missing data', {
  skip: process.platform !== 'linux'
}, async t => {
  const f = fixture();
  t.after(() => fs.rmSync(f.dir, { recursive: true, force: true }));
  const hard = path.join(f.dir, 'hard');
  fs.linkSync(f.file, hard);
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: f.inner
  }), /NATIVE_GRANT_CREDENTIAL_CHANGED/);
  fs.unlinkSync(hard);
  fs.writeFileSync(f.file, Buffer.alloc(33));
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: f.inner
  }), /NATIVE_GRANT_CREDENTIAL_CHANGED/);
  fs.unlinkSync(f.file);
  await assert.rejects(loadNativeGrantCredential('profile1', {
    credentialsDirectory: f.inner
  }), /NATIVE_GRANT_CREDENTIAL_NOT_DELIVERED/);
});
