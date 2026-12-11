import assert from 'node:assert/strict';
import path from 'node:path';
import { cp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { rmSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { makeOwnerPrivateTestTemp } from './helpers/owner-private-temp.mjs';
import { requireNonElevatedLegacyHttp } from './fixtures/legacy-http-token-admission.mjs';

// Per-run fixture paths avoid collisions between independent qualification invocations.
const instanceId = randomUUID();
// Native owner-private fixtures avoid shared runner TEMP ACLs and DOS aliases.
const tempRoot = await makeOwnerPrivateTestTemp('rc-concurrency-smoke-');
const root = path.join(tempRoot, 'root-' + instanceId);
const isolatedApp = path.join(tempRoot, 'app-' + instanceId);
const isolatedSrc = path.join(isolatedApp, 'src');
const configPath = path.join(tempRoot, 'config-' + instanceId + '.json');
process.once('exit', () => { try { rmSync(tempRoot, { recursive: true, force: true }); } catch {} });
const liveRuntimeStatePath = path.resolve('var', 'mcp-runtime.json');
const isolatedRuntimeStatePath = path.join(isolatedApp, 'var', 'mcp-runtime.json');
const requestPrefix = `concurrency-${randomUUID()}`;

async function sha256IfPresent(filePath) {
  try {
    const data = await readFile(filePath);
    return createHash('sha256').update(data).digest('hex');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

const liveRuntimeStateBefore = await sha256IfPresent(liveRuntimeStatePath);

await rm(root, { recursive: true, force: true });
await rm(isolatedApp, { recursive: true, force: true });
await mkdir(root, { recursive: true });
await mkdir(isolatedApp, { recursive: true });
await cp(path.resolve('src'), isolatedSrc, { recursive: true });
// Ask the OS to select an available loopback port and hold it during setup.
const reservation = createServer();
await new Promise((resolve,reject)=>{
 reservation.once('error',reject);
 reservation.listen(0,'127.0.0.1',resolve);
});
const port = reservation.address()?.port;
assert.ok(Number.isInteger(port) && port > 0, 'OS_ASSIGNED_PORT_REQUIRED');
const endpoint = `http://127.0.0.1:${port}/mcp`;
const config = {
  capabilityProfile: { tier: 'STANDARD' },
  host: '127.0.0.1', port, allowedRoots: [root],
  allowedPrograms: ['git', 'node'], maxReadBytes: 524288,
  maxWriteBytes: 524288, maxCommandMs: 30000,
  auditLog: path.join(root, 'audit.jsonl'),
  powerMode: { enabled: false, fullFilesystem: false, allowShell: false, allowProcessControl: false, allowPermanentDelete: false }
};
// The host intentionally runs with umask=0002 in QA; the isolated Core
// must still receive an owner-private config, never group-writable 0664.
await writeFile(configPath, JSON.stringify(config, null, 2), {mode:0o600});
await new Promise((resolve,reject)=>reservation.close(err=>err?reject(err):resolve()));

const server = spawn(process.execPath, [path.join(isolatedSrc, 'server-v0.3.mjs')], {
  env: { ...process.env, REMOTE_COMMANDER_CONFIG: configPath },
  stdio: ['ignore', 'pipe', 'pipe']
});
let serverOutput = '';
server.stdout.on('data', (chunk) => { serverOutput += chunk.toString('utf8'); });
server.stderr.on('data', (chunk) => { serverOutput += chunk.toString('utf8'); });
process.once('exit', () => { try { server.kill('SIGTERM'); } catch {} });

async function waitForHealth() {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health`);
      if (response.ok) return;
    } catch { /* startup */ }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`server did not become healthy: ${serverOutput}`);
}

async function waitForRuntimeState(timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const state = JSON.parse(await readFile(isolatedRuntimeStatePath, 'utf8'));
      if (state.port === port && path.resolve(state.projectDir) === isolatedApp) return state;
      lastError = new Error('runtime state identity mismatch');
    } catch (error) {
      if (error?.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`runtime state did not become ready: ${lastError?.message ?? 'unknown'}; ${serverOutput}`);
}

let nextId = 1;
async function callTool(name, args = {}) {
  const response = await fetch(endpoint, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: nextId++, method: 'tools/call',
      params: { name, arguments: args }
    })
  });
  assert.equal(response.status, 200);
  const body = await response.json();
  if (body.error) throw new Error(body.error.message);
  assert.equal(body.result.isError, false, `${name}: ${body.result.content?.[0]?.text ?? 'tool error'}`);
  return body.result.structuredContent;
}

try {
  await waitForHealth();
  const isolatedState = await waitForRuntimeState();
  assert.equal(isolatedState.port, port);
  assert.equal(path.resolve(isolatedState.projectDir), isolatedApp);
  // Hosted Windows runners use an elevated token. The legacy HTTP listener
  // must refuse every unauthenticated MCP operation instead of exercising
  // parallel mutations through a protected interface.
  const positiveAllowed=await requireNonElevatedLegacyHttp({
    skip: reason=>console.log('CONCURRENCY_SMOKE_PROTECTED_HTTP_DENIAL_PASS: '+reason)
  },port);
  if(!positiveAllowed){
    await assert.rejects(stat(path.join(root,'parallel-0.txt')),{code:'ENOENT'});
    await assert.rejects(stat(path.join(root,'shared-append.txt')),{code:'ENOENT'});
  }else{

  const readOnlyCalls = Array.from({ length: 40 }, (_, index) =>
    index % 2 === 0 ? callTool('system_status') : callTool('list_directory', { path: root, depth: 0 })
  );
  const readOnlyResults = await Promise.all(readOnlyCalls);
  assert.equal(readOnlyResults.length, 40);
  const distinctWrites = Array.from({ length: 20 }, (_, index) =>
    callTool('write_text', {
      requestId: `${requestPrefix}-parallel-${index}`,
      path: path.join(root, `parallel-${index}.txt`),
      content: `value-${index}`
    })
  );
  const distinctResults = await Promise.all(distinctWrites);
  assert.equal(distinctResults.length, 20);

  const shared = path.join(root, 'shared-append.txt');
  const tokens = Array.from({ length: 30 }, (_, index) => `token-${index.toString().padStart(2, '0')}\n`);
  await Promise.all(tokens.map((token, index) => callTool('write_text', {
    requestId: `${requestPrefix}-shared-${index}`,
    path: shared, content: token, mode: 'append'
  })));
  const sharedText = await readFile(shared, 'utf8');
  for (const token of tokens) {
    const count = sharedText.split(token).length - 1;
    assert.equal(count, 1, `missing/duplicate token: ${token.trim()}`);
  }
  assert.equal(sharedText.split(/\r?\n/).filter(Boolean).length, tokens.length);

  const status = await callTool('system_status');
  assert.equal(status.concurrency.httpConcurrent, true);
  assert.equal(status.concurrency.pathMutationLocks, true);
  console.log('CONCURRENCY_SMOKE_PASS');
  }
} finally {
  server.kill('SIGTERM');
  await Promise.race([
    new Promise((resolve) => server.once('close', resolve)),
    new Promise((resolve) => setTimeout(resolve, 1500))
  ]);
  await rm(tempRoot, { recursive: true, force: true });

  const liveRuntimeStateAfter = await sha256IfPresent(liveRuntimeStatePath);
  assert.equal(
    liveRuntimeStateAfter,
    liveRuntimeStateBefore,
    'concurrency smoke must never modify or restore the live runtime ownership marker'
  );
}
