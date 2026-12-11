import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const FULL_SHA = /^[a-f0-9]{40}$/i;
const BLOCKED = new Set(['failure', 'timed_out', 'action_required', 'startup_failure', 'stale']);
const NOT_RUN = new Set(['skipped', 'neutral', 'cancelled']);

export function summarizeExactHead({ headSha, requiredNames, pages }) {
  if (typeof headSha !== 'string' || !FULL_SHA.test(headSha)) throw new TypeError('Expected an exact 40-character commit SHA');
  if (!Array.isArray(requiredNames) || !requiredNames.length ||
      requiredNames.some(n => typeof n !== 'string' || !n.trim())) {
    throw new TypeError('Expected at least one required check name');
  }
  if (!Array.isArray(pages) || !pages.length ||
      pages.some(p => !Array.isArray(p?.check_runs) || !Number.isSafeInteger(p.total_count) || p.total_count < 0)) {
    throw new TypeError('Expected one or more GitHub check-runs response pages');
  }
  const exact = new Map();
  let unverifiedRecords = 0;
  let otherHeadRecords = 0;
  for (const { check_runs: records } of pages) {
    for (const check of records) {
      if (typeof check?.head_sha !== 'string' || !FULL_SHA.test(check.head_sha) ||
          !Number.isSafeInteger(check.id) || check.id <= 0 ||
          typeof check.name !== 'string' || !check.name.trim()) {
        unverifiedRecords++;
        continue;
      }
      if (check.head_sha.toLowerCase() !== headSha.toLowerCase()) {
        otherHeadRecords++;
        continue;
      }
      const signature = JSON.stringify([check.name, check.status, check.conclusion]);
      if (exact.has(check.id) && exact.get(check.id).signature !== signature) {
        unverifiedRecords++;
      } else {
        exact.set(check.id, { check, signature });
      }
    }
  }
  const complete = unverifiedRecords === 0 && otherHeadRecords === 0 &&
    pages.every(p => p.total_count === exact.size);
  const byName = new Map();
  for (const { check } of exact.values()) {
    if (!byName.has(check.name)) byName.set(check.name, []);
    byName.get(check.name).push(check);
  }
  const checks = [...new Set(requiredNames)].map(name => {
    const evidence = (byName.get(name) ?? []).sort((a, b) => a.id - b.id)
      .map(({ id, status, conclusion }) => ({ id, status, conclusion }));
    let state;
    if (!evidence.length) state = 'missing';
    else if (evidence.some(e => e.status === 'completed' && BLOCKED.has(e.conclusion))) state = 'failed';
    else if (evidence.some(e => e.status !== 'completed')) state = 'pending';
    else if (evidence.every(e => e.conclusion === 'success')) state = 'passed';
    else if (evidence.some(e => NOT_RUN.has(e.conclusion))) state = 'not-run';
    else state = 'unknown';
    return { name, state, evidence };
  });
  return { headSha, complete, unverifiedRecords, otherHeadRecords, checks,
    allRequestedChecksPassed: complete && checks.every(check => check.state === 'passed') };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { argv: [, , sha, ...requiredNames] } = process;
    const input = JSON.parse(readFileSync(0, 'utf8'));
    const summary = summarizeExactHead({ headSha: sha, requiredNames, pages: Array.isArray(input) ? input : [input] });
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
    if (!summary.allRequestedChecksPassed) process.exitCode = 1;
  } catch (error) {
    process.stderr.write('Invalid check evidence: ' + error.message + '\n');
    process.exitCode = 2;
  }
}
