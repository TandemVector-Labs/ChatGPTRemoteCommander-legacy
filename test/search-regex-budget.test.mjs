import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { searchFiles as current } from '../src/power-tools-v0.3.mjs';
import { searchFiles as legacy } from '../src/power-tools.mjs';
import { assessAccessStatus } from '../src/full-access-status.mjs';

function fixture(t) {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'rc012-search-redos-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bucket = path.join(root, 'bucket');
  fs.mkdirSync(bucket);
  fs.writeFileSync(path.join(bucket, 'slow.txt'), 'a'.repeat(32) + '!', { mode: 0o600 });
  fs.writeFileSync(path.join(bucket, 'literal.x'), 'small', { mode: 0o600 });
  fs.writeFileSync(path.join(bucket, 'literalax'), 'near-miss', { mode: 0o600 });
  const config = {
    capabilityProfile: { tier:'FULL_POWER', explicitlyAuthorized:true, disabledCapabilities:[] },
    powerMode: { enabled:true, fullFilesystem:true, allowShell:true, allowProcessControl:true,
      blockedShellPatterns:[], maxFileBytes:1024, backupRoot:path.join(root,'.backup') }
  };
  return { root, ctx: { roots:[root], config,
    accessStatus:assessAccessStatus(config,null,{platform:'linux',effectiveUid:1000}) } };
}

for (const [label, search] of [['v0.3', current], ['legacy', legacy]]) {
  test(label + ' terminates pathological user regex off the event loop', async t => {
    const { root, ctx } = fixture(t);
    const started = Date.now();
    await assert.rejects(
      search(ctx,{path:root,regex:true,pattern:'^(a+)+$',depth:2,
        searchContent:true,maxResults:20,maxContentBytes:1024,maxDurationMs:1800}),
      error => error?.code === 'SEARCH_REGEX_TIMEOUT'
    );
    assert.ok(Date.now()-started < 3200, 'search remained blocked by RegExp');
    // Verify the aborted matcher did not poison a subsequent invocation.
    const result = await search(ctx,{path:root,regex:true,pattern:'^literal',depth:2,maxResults:20});
    assert.ok(result.results.some(x => x.relativePath.replaceAll('\\','/').endsWith('bucket/literal.x')));
  });
  test(label + ' literal mode handles regex metacharacters literally', async t => {
    const { root, ctx } = fixture(t);
    const result = await search(ctx,{path:root,regex:false,pattern:'literal.x',depth:2,maxResults:20});
    assert.equal(result.results.filter(x => x.type === 'file' && x.match === 'name').length,1);
  });
  test(label + ' refuses malformed user regex before starting a worker', async t => {
    const { root, ctx } = fixture(t);
    await assert.rejects(search(ctx,{path:root,regex:true,pattern:'[',depth:1}), SyntaxError);
  });
  test(label + ' limits excessive user regex patterns before worker spawn', async t => {
    const { root, ctx } = fixture(t);
    await assert.rejects(search(ctx,{path:root,regex:true,pattern:'a'.repeat(513),depth:1}),
      error => error?.code === 'SEARCH_REGEX_PATTERN_LIMIT');
  });
}
