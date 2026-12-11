import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as deadlineTimer } from 'node:timers/promises';
import { probeWindowsAdministrator } from '../src/windows-admin-token.mjs';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function freePort() {
  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  await new Promise((resolve) => listener.close(resolve));
  return port;
}

async function post(port, id, name, args) {
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name, arguments: args }
    })
  });
  const body = await response.json();
  assert.equal(response.status, 200);
  if (body.error) throw new Error(body.error.message);
  if (body.result?.isError) throw new Error(body.result.content?.[0]?.text || 'tool error');
  return body.result.structuredContent;
}

async function waitTerminal(port, operationId) {
  const deadline = Date.now() + 15000;
  let id = 100;
  while (Date.now() < deadline) {
    const state = await post(port, id++, 'operation_status', { operationId });
    if (['SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED', 'UNCERTAIN'].includes(state.status)) return state;
    await wait(50);
  }
  throw new Error('operation did not reach terminal state');
}

test('HTTP async operation returns immediately, retry is idempotent, and output stays file-backed', async t => {
  const root = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'rc-async-http-'));
  const serverRoot = path.join(root, 'server');
  const dataRoot = path.join(root, 'data');
  const toolsRoot = path.join(serverRoot, 'tools');
  const stateRoot = path.join(root, 'operation-state');
  const port = await freePort();
  let child;
  let childClosed;
  let stderr='';
  let stdoutBytes=0;
  let phase='fixture-setup';
  const enterPhase=value=>{phase=value;console.log('R157_ASYNC_HTTP_LAST_PHASE='+value);};
  enterPhase(phase);

  try {
    await fs.mkdir(serverRoot, { recursive: true });
    await fs.mkdir(dataRoot, { recursive: true, mode: 0o700 });
    const canonicalDataRoot = await fs.realpath(dataRoot);
    await fs.mkdir(toolsRoot, { recursive: true });
    await fs.cp(new URL('../src/', import.meta.url), path.join(serverRoot, 'src'), { recursive: true });
    await fs.copyFile(new URL('../tools/operation-worker.mjs', import.meta.url), path.join(toolsRoot, 'operation-worker.mjs'));
    const fixture = path.join(canonicalDataRoot, 'async-fixture.mjs');
    await fs.copyFile(new URL('./async-operation-fixture.mjs', import.meta.url), fixture);

    const config = {
      capabilityProfile: { tier: 'STANDARD' },
      host: '127.0.0.1',
      port,
      allowedRoots: [canonicalDataRoot],
      allowedPrograms: ['node'],
      maxReadBytes: 1024 * 1024,
      maxWriteBytes: 1024 * 1024,
      maxCommandMs: 20000,
      auditLog: 'var/audit.jsonl',
      asyncOperations: {
        enabled: true,
        backgroundFirst: true,
        stateDir: stateRoot,
        maxOutputBytes: 65536
      },
      powerMode: {
        enabled: false,
        fullFilesystem: false,
        allowShell: false,
        allowProcessControl: false,
        allowPermanentDelete: false,
        guiControl: { enabled: false },
        browserControl: { enabled: false }
      }
    };
    const configPath = path.join(serverRoot, 'config.json');
    await fs.writeFile(configPath, JSON.stringify(config, null, 2));

    child = spawn(process.execPath, [path.join(serverRoot, 'src', 'server-v0.3.mjs')], {
      cwd: serverRoot,
      env: { ...process.env, REMOTE_COMMANDER_CONFIG: configPath },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    childClosed=new Promise(resolve=>child.once('close',resolve));
    child.stderr.on('data', (chunk) => { if (stderr.length < 8192) stderr += chunk.toString('utf8').slice(0,8192-stderr.length); });
    child.stdout.on('data', (chunk) => { stdoutBytes += chunk.length; });

    enterPhase('server-startup');
    let healthy = false;
    // Release qualification runs test files in parallel. Keep startup bounded,
    // but give the copied fixture server 10s of process-start headroom; this is
    // independent of Commander's synchronous transport deadline.
    for (let attempt = 0; attempt < 400; attempt += 1) {
      if (child.exitCode !== null) break;
      try {
        const response = await fetch(`http://127.0.0.1:${port}/health`);
        if (response.ok) { healthy = true; break; }
      } catch {}
      await wait(25);
    }
    assert.equal(healthy, true, stderr || `server failed to become healthy; exitCode=${child.exitCode}`);

    enterPhase('native-token-and-quarantine');
    const nativeToken = process.platform === 'win32'
      ? await probeWindowsAdministrator() : null;
    if(process.platform==='win32'){
      const safeToken={ok:nativeToken?.ok===true,isAdmin:nativeToken?.isAdmin===true,
        isSystem:nativeToken?.isSystem===true,elevation:nativeToken?.elevation??null,
        source:nativeToken?.source??null,code:nativeToken?.code??null};
      console.log('R157_ASYNC_HTTP_TOKEN_PROBE='+JSON.stringify(safeToken));
    }
    const url='http://127.0.0.1:'+port;
    const health = await (await fetch(url+'/health')).json();
    if(process.platform==='win32') console.log('R157_ASYNC_HTTP_QUARANTINE='+String(health.privilegedLegacyHttpQuarantined===true));
    if(nativeToken?.ok === true && nativeToken.isAdmin === true) {
      // Hosted Windows Actions may use an elevated Administrator token.
      // A legacy unauthenticated MCP path must remain quarantined.
      assert.equal(health.privilegedLegacyHttpQuarantined,true);
      const blocked=await fetch(url+'/mcp',{
        method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}})
      });
      assert.equal(blocked.status,403);
      assert.deepEqual(await blocked.json(),{error:'trusted_transport_required'});
      return t.skip('elevated native Windows token: fail-closed admission verified; positive STANDARD requires non-admin host');
    }
    assert.equal(health.privilegedLegacyHttpQuarantined,false,
      'STANDARD loopback fixture must be reachable by a verified non-elevated host token');

    const effect = path.join(canonicalDataRoot, 'effect.txt');
    const request = {
      requestId: 'http-retry-1',
      tool: 'run_project_command',
      arguments: {
        program: 'node',
        args: [fixture, 'effect', effect, '1200'],
        cwd: canonicalDataRoot,
        timeoutMs: 5000
      }
    };
    enterPhase('operation-start');
    const startedAt = Date.now();
    const first = await post(port, 1, 'operation_start', request);
    const elapsed = Date.now() - startedAt;
    assert.ok(elapsed < 1000, `operation_start stayed open for ${elapsed}ms`);
    enterPhase('idempotent-retry');
    const retry = await post(port, 2, 'operation_start', request);
    assert.equal(retry.operationId, first.operationId);
    assert.equal(retry.duplicate, true);

    enterPhase('operation-terminal');
    const final = await waitTerminal(port, first.operationId);
    assert.equal(final.status, 'SUCCEEDED');
    assert.equal(await fs.readFile(effect, 'utf8'), 'x');

    enterPhase('file-backed-result');
    const result = await post(port, 3, 'operation_result', { operationId: first.operationId, tailBytes: 1024 });
    assert.equal(result.state.status, 'SUCCEEDED');
    assert.equal(result.stdoutTail, 'effect-done');
    assert.equal(result.result.stdout.path.endsWith('stdout.log'), true);

    const durableState = await fs.readFile(path.join(stateRoot, 'operations', first.operationId, 'state.json'), 'utf8');
    assert.equal(durableState.includes(effect), false);
    assert.equal(durableState.includes(fixture), false);

    enterPhase('declared-long-command-auto-defer');
    const autoEffect=path.join(canonicalDataRoot,'follow.txt');
    const autoInput={
      requestId:'http-automatic-command-15000',
      program:'node', args:[fixture,'effect',autoEffect,'1200'],
      cwd:canonicalDataRoot,timeoutMs:15000
    };
    const deferred=await post(port,31,'run_project_command',autoInput);
    assert.ok(/^[a-f0-9-]{36}$/.test(deferred.operationId??''));
    assert.equal(deferred.status,'QUEUED');
    const autoRetry=await post(port,32,'run_project_command',autoInput);
    assert.equal(autoRetry.operationId,deferred.operationId);
    assert.equal(autoRetry.duplicate,true);
    await assert.rejects(post(port,33,'run_project_command',
      {...autoInput,timeoutMs:15500}),/REQUEST_ID_CONFLICT/);
    await assert.rejects(post(port,35,'run_project_command',
      {...autoInput,requestId:undefined}),/DURABLE_COMMAND_REQUEST_ID_REQUIRED/);
    await assert.rejects(post(port,36,'run_project_command',
      {...autoInput,requestId:'http-oversized-30001',timeoutMs:30001}),/timeoutMs/i);
    const autoTerminal=await waitTerminal(port,deferred.operationId);
    assert.equal(autoTerminal.status,'SUCCEEDED');
    assert.equal(await fs.readFile(autoEffect,'utf8'),'x');
    const autoResult=await post(port,34,'operation_result',
      {operationId:deferred.operationId,tailBytes:128});
    assert.equal(autoResult.stdoutTail,'effect-done');

    enterPhase('large-output-start');
    const large = await post(port, 4, 'operation_start', {
      requestId: 'http-large-1',
      tool: 'run_project_command',
      arguments: {
        program: 'node',
        args: [fixture, 'large', '200000'],
        cwd: canonicalDataRoot,
        timeoutMs: 5000
      }
    });
    enterPhase('large-output-terminal');
    await waitTerminal(port, large.operationId);
    enterPhase('large-output-result');
    const largeResult = await post(port, 5, 'operation_result', { operationId: large.operationId, tailBytes: 512 });
    assert.equal(largeResult.result.stdout.totalBytes, 200000);
    assert.equal(largeResult.result.stdout.capturedBytes, 65536);
    assert.equal(largeResult.result.stdout.truncated, true);
    assert.equal(Buffer.byteLength(largeResult.stdoutTail), 512);
    assert.ok(JSON.stringify(largeResult).length < 10000);
  } catch (error) {
    const safeName=typeof error?.name==='string' && /^[A-Za-z0-9_]{1,48}$/.test(error.name) ? error.name : 'Error';
    const safeCode=typeof error?.code==='string' && /^[A-Z0-9_]{1,64}$/.test(error.code) ? error.code : null;
    const safeScalar=value=>typeof value==='boolean'||(typeof value==='number'&&Number.isFinite(value))||
      (typeof value==='string'&&['QUEUED','RUNNING','SUCCEEDED','FAILED','TIMED_OUT','CANCELLED','UNCERTAIN','UNVERIFIED'].includes(value)) ? value : null;
    const assertion=error?.code==='ERR_ASSERTION' ? {
      operator:typeof error.operator==='string'&&/^[A-Za-z]{1,24}$/.test(error.operator)?error.operator:null,
      actual:safeScalar(error.actual),expected:safeScalar(error.expected)
    } : null;
    console.log('R157_ASYNC_HTTP_FAILURE_PHASE='+phase);
    console.log('R157_ASYNC_HTTP_FAILURE_NAME='+safeName);
    if(safeCode)console.log('R157_ASYNC_HTTP_FAILURE_CODE='+safeCode);
    if(phase==='server-startup'){
      const known=['ERR_MODULE_NOT_FOUND','ERR_INVALID_ARG_TYPE','ERR_UNKNOWN_FILE_EXTENSION','EACCES','EPERM','ENOENT','EADDRINUSE','SyntaxError','ReferenceError','TypeError','Error'];
      const stderrClass=known.find(kind=>stderr.includes(kind))??'UNCLASSIFIED';
      const serverDiag={exitCode:Number.isInteger(child?.exitCode)?child.exitCode:null,
        signalCode:['SIGTERM','SIGINT','SIGKILL'].includes(child?.signalCode)?child.signalCode:null,
        stderrClass,stderrBytes:Buffer.byteLength(stderr),stdoutBytes};
      console.log('R157_ASYNC_HTTP_SERVER_STARTUP='+JSON.stringify(serverDiag));
    }
    if(assertion)console.log('R157_ASYNC_HTTP_FAILURE_ASSERTION='+JSON.stringify(assertion));
    throw error;
  } finally {
    let cleanupPhase='server-stop';
    try {
      if (child) {
        if(child.exitCode===null&&child.signalCode===null)child.kill();
        const timer=new AbortController();
        try{
          const closed=await Promise.race([
            childClosed.then(()=>true),
            deadlineTimer(5000,false,{signal:timer.signal})
          ]);
          assert.equal(closed,true,'owned fixture server did not close');
        }finally{timer.abort();}
      }
      cleanupPhase='fixture-remove';
      // Windows can briefly retain handles after a child has exited.
      // Node retries only transient removal errors and still throws on failure.
      await fs.rm(root, { recursive: true, force: true,
        maxRetries:8, retryDelay:100 });
      await assert.rejects(fs.lstat(root),{code:'ENOENT'});
    } catch (error) {
      const code=['EPERM','EACCES','EBUSY','ENOTEMPTY','ENOENT'].includes(error?.code)?error.code:'UNCLASSIFIED';
      console.log('R157_ASYNC_HTTP_CLEANUP_FAILURE_PHASE='+cleanupPhase);
      console.log('R157_ASYNC_HTTP_CLEANUP_FAILURE_CODE='+code);
      throw error;
    }
  }
});
