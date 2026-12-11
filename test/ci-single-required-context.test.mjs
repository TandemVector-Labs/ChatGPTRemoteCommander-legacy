import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root=path.resolve(import.meta.dirname,'..');
const text=fs.readFileSync(path.join(root,'.github/workflows/ci.yml'),'utf8').replace(/\r\n/g,'\n');

test('one required CI job per feature PR while retaining canonical main and tag push coverage',()=>{
 const start=text.indexOf('\non:\n');
 const end=text.indexOf('\npermissions:\n',start);
 assert.ok(start>=0&&end>start,'CI trigger and permission boundaries must exist');
 const events=text.slice(start+1,end);
 assert.match(events,/^on:\n  push:\n    branches: \[main\]\n    tags: \['\*\*'\]\n  pull_request:\n/m);
 assert.doesNotMatch(events,/pull_request_target:/,'no elevated untrusted-PR trigger');
 assert.doesNotMatch(events,/workflow_run:/,'avoid indirect event duplication');
 assert.ok(!events.includes('branches-ignore:'),'do not smuggle a hidden PR scope exemption');
});

test('Windows and pinned Ubuntu 24.04 matrix identities, action pins and read-only token remain explicit',()=>{
 assert.match(text,/permissions:\n  contents: read/);
 assert.match(text,/jobs:\n  test:\n/);
 assert.match(text,/os: \[windows-latest, ubuntu-24\.04\]/);
 assert.match(text,/runs-on: \$\{\{ matrix\.os \}\}/);
 assert.match(text,/actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1/);
 assert.match(text,/actions\/setup-node@820762786026740c76f36085b0efc47a31fe5020/);
 assert.match(text,/node tools\/run-bounded-test-script\.mjs --script test --concurrency 1 --prioritize-sensitive 1/);
 assert.match(text,/npm run audit/);
});
test('mandatory V1/V2 and browser security gates remain standalone CI steps',()=>{
 // This catches a malformed workflow where a new step is accidentally
 // appended to the preceding scalar run line (GitHub then creates NO jobs).
 assert.doesNotMatch(text,/^[ \t]*run:.* {3,}- name:/m);
 const sequence=[
  '      - name: Verify pinned G1 source digest and negative release admission',
  '        run: node --test test/v101-g1-release-coverage.test.mjs test/v101-v2-protected-dispatcher.test.mjs',
  '      - name: Verify V1/V2 source pin contract and browser path-admission negatives',
  '        run: node --test test/v101-interop-source-pin-contract.test.mjs test/browser-owner-source-trust.test.mjs test/browser-trusted-executable-search.test.mjs && node --test --test-name-pattern="Firefox WebDriver helper ignores an untrusted geckodriver injected into PATH" test/browser-firefox-native.test.mjs',
  '      - name: Execute Git-pinned V1/V2 source interoperability (NoPromote)',
  '        run: node tools/v1-01/run-ci-pinned-v2-interop.mjs'
 ].join('\n');
 assert.ok(text.includes(sequence),'security steps must each occupy exact YAML lines');
});
test('integration retains PR824 and PR825 mandated test entries',()=>{
 const pkg=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
 for(const script of ['test','check','test:profiles']){
  assert.match(pkg.scripts[script],/test\/runner-policy-continuity-paths\.test\.mjs/,
   'PR825 runner-policy regression missing from '+script);
 }
 assert.match(pkg.scripts['test:timeout-bounds'],/test\/async-fixture-timer-bounds\.test\.mjs/,
  'PR824 async timer regression missing from timeout suite');
});
test('full-history audit has complete checkout and real Git fixture qualification on both platforms',()=>{
 const checkout=text.indexOf('      - uses: actions/checkout@');
 const full=text.indexOf('          fetch-depth: 0',checkout);
 const setup=text.indexOf('      - uses: actions/setup-node@',checkout);
 assert.ok(checkout>=0&&full>checkout&&full<setup);
 const step='      - name: Verify full-history audit preflight on local Git fixtures\n'+
   '        run: node --test test/security-audit-provenance.test.mjs';
 assert.equal(text.split(step).length,2);
 assert.ok(text.indexOf(step)<text.indexOf('      - run: npm run audit'));
});
