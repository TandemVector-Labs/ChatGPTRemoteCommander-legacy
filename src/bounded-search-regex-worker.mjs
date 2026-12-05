import { parentPort, workerData } from 'node:worker_threads';

if (!parentPort) throw new Error('SEARCH_REGEX_WORKER_PORT_REQUIRED');
const matcher = new RegExp(workerData.source, workerData.flags);
parentPort.on('message', ({ id, text }) => {
  // No filesystem, shell, network or command delegation: only boolean matching.
  parentPort.postMessage({ id, matched: matcher.test(text) });
});
