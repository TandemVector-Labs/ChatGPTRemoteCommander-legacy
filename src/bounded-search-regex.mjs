import { Worker } from 'node:worker_threads';

// JavaScript RegExp.test() can block the event loop indefinitely on untrusted
// regexes. Evaluate regex=true patterns in a disposable bounded worker thread.
// Literal searches stay on the caller's event loop (escaped regex is linear).
const MATCH_BUDGET_MS = 500;
const MAX_PATTERN_LENGTH = 512;

function failure(code) {
  return Object.assign(new Error(code), { code });
}

export function createSearchMatcher(pattern, flags, isRegex, deadline) {
  if (!isRegex) {
    const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const matcher = new RegExp(escaped, flags);
    return { test: text => matcher.test(text), close: async () => {} };
  }
  if (pattern.length > MAX_PATTERN_LENGTH) throw failure('SEARCH_REGEX_PATTERN_LIMIT');
  // Reject invalid syntax before worker creation, preserving RegExp errors.
  const compiled = new RegExp(pattern, flags);
  const worker = new Worker(new URL('./bounded-search-regex-worker.mjs', import.meta.url), {
    workerData: { source: compiled.source, flags: compiled.flags },
    resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 8 }
  });
  let dead = false;
  let termination = null;
  const terminate = () => (termination ??= worker.terminate().catch(() => {}));
  worker.on('error', () => { dead = true; });
  worker.on('exit', () => { dead = true; });

  let nextId = 0;
  return {
    test(text) {
      if (dead) return Promise.reject(failure('SEARCH_REGEX_WORKER_FAILED'));
      const budget = Math.min(MATCH_BUDGET_MS, deadline - Date.now());
      if (budget <= 0) return Promise.reject(failure('SEARCH_REGEX_TIMEOUT'));
      const id = ++nextId;
      return new Promise((resolve, reject) => {
        let settled = false;
        let timer;
        const cleanup = () => {
          if (timer) clearTimeout(timer);
          worker.off('message', message);
          worker.off('error', errored);
          worker.off('exit', exited);
        };
        const fail = code => {
          if (settled) return;
          settled = true;
          cleanup();
          dead = true;
          void terminate();
          reject(failure(code));
        };
        const message = reply => {
          if (reply?.id !== id || settled) return;
          settled = true;
          cleanup();
          resolve(reply.matched === true);
        };
        const errored = () => fail('SEARCH_REGEX_WORKER_FAILED');
        const exited = () => fail('SEARCH_REGEX_WORKER_FAILED');
        worker.on('message', message);
        worker.on('error', errored);
        worker.on('exit', exited);
        timer = setTimeout(() => fail('SEARCH_REGEX_TIMEOUT'), budget);
        try {
          worker.postMessage({ id, text });
        } catch {
          fail('SEARCH_REGEX_WORKER_FAILED');
        }
      });
    },
    async close() {
      dead = true;
      await terminate();
    }
  };
}
