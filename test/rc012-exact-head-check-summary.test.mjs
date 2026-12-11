import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeExactHead } from '../tools/rc012-exact-head-check-summary.mjs';

const headSha = 'a'.repeat(40);
const check = (id, name, conclusion = 'success', status = 'completed', sha = headSha) =>
  ({ id, name, status, conclusion, head_sha: sha });
const page = (check_runs, total_count = check_runs.length) => ({ total_count, check_runs });
const run = (requiredNames, ...pages) => summarizeExactHead({ headSha, requiredNames, pages });

test('only complete exact evidence can pass', () => {
  const result = run(['Windows', 'Linux'], page([check(1, 'Windows')], 2), page([check(2, 'Linux')], 2));
  assert.equal(result.allRequestedChecksPassed, true);
});

test('older success cannot attest current SHA', () => {
  const result = run(['CodeQL'], page([check(1, 'CodeQL', 'success', 'completed', 'b'.repeat(40))]));
  assert.equal(result.checks[0].state, 'missing');
  assert.equal(result.otherHeadRecords, 1);
  assert.equal(result.allRequestedChecksPassed, false);
});

test('skipped and neutral rollback are not success', () => {
  for (const conclusion of ['skipped', 'neutral', 'cancelled']) {
    assert.equal(run(['rollback'], page([check(1, 'rollback', conclusion)])).checks[0].state, 'not-run');
  }
});

test('pending, missing, and conflicting outcomes remain distinct', () => {
  const result = run(['CodeQL','CI','rollback'], page([
    check(1, 'CodeQL'), check(2, 'CodeQL', 'failure'), check(3, 'CI', null, 'in_progress'),
  ]));
  assert.deepEqual(result.checks.map(c => c.state), ['failed', 'pending', 'missing']);
  assert.equal(result.allRequestedChecksPassed, false);
});

test('a partial response is not complete even if requested checks appear green', () => {
  assert.equal(run(['CI'], page([check(1, 'CI')], 2)).allRequestedChecksPassed, false);
});

test('duplicate page entries deduplicate but conflicting records are unverified', () => {
  assert.equal(run(['CI'], page([check(1, 'CI')]), page([check(1, 'CI')])).allRequestedChecksPassed, true);
  assert.equal(run(['CI'], page([check(1, 'CI')]), page([check(1, 'CI', 'failure')])).complete, false);
});

test('rejects a short SHA or an empty required check list', () => {
  assert.throws(() => summarizeExactHead({ headSha: 'abc', requiredNames: ['CI'], pages: [page([])] }));
  assert.throws(() => run([], page([])));
});
