import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import { parseArgs, runDoctor, validateEndpoint } from '../tools/doctor.mjs';

test('validateEndpoint accepts loopback MCP URLs', () => {
  assert.equal(validateEndpoint('http://127.0.0.1:47831/mcp').hostname, '127.0.0.1');
  assert.equal(validateEndpoint('http://localhost:47831/mcp').hostname, '127.0.0.1');
  assert.equal(validateEndpoint('http://[::1]:47831/mcp').hostname, '[::1]');
  assert.equal(validateEndpoint('https://127.0.0.1:47831/mcp').protocol, 'https:');
});

test('validateEndpoint rejects remote hosts and URL secrets', () => {
  assert.throws(() => validateEndpoint('https://example.com/mcp'), /loopback-only/);
  assert.throws(() => validateEndpoint('http://user:pass@127.0.0.1:47831/mcp'), /credentials/);
  assert.throws(() => validateEndpoint('http://127.0.0.1:47831/mcp?token=x'), /query/);
});

test('parseArgs enforces timeout bounds and known arguments', () => {
  assert.throws(() => parseArgs(['--timeout-ms', '20']), /between 500 and 30000/);
  assert.throws(() => parseArgs(['--wat']), /unknown argument/);
  const parsed = parseArgs(['--expected-device', 'device-a', '--json']);
  assert.equal(parsed.expectedDevice, 'device-a');
  assert.equal(parsed.json, true);
});

async function withMockServer({ version = '0.8.15', deviceName = 'device-a', tools, configSha256 = null }, fn) {
  const toolNames = tools || ['system_status', 'list_directory', 'read_text', 'write_text', 'run_project_command', 'gui_status'];
  const server = http.createServer(async (req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.method === 'GET' && req.url === '/health') {
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    if (req.method !== 'POST' || req.url !== '/mcp') {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not found' }));
      return;
    }
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw);
    if (body.method === 'tools/list') {
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { tools: toolNames.map((name) => ({ name })) } }));
      return;
    }
    if (body.method === 'tools/call' && body.params?.name === 'system_status') {
      res.end(JSON.stringify({
        jsonrpc: '2.0', id: body.id,
        result: {
          isError: false,
          structuredContent: {
            version, deviceName, configSha256,
            protocols: ['2026-07-28'],
            allowedRootsEnforced: false,
            powerMode: { enabled: true, fullFilesystem: true },
            guiControl: { enabled: true }
          }
        }
      }));
      return;
    }
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32601, message: 'unknown' } }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address();
    await fn(`http://127.0.0.1:${address.port}/mcp`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('runDoctor passes healthy matching server and config', async () => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'rc-doctor-'));
  try {
    const configPath = path.join(tmp, 'config.json');
    const raw = '{"host":"127.0.0.1"}\n';
    await writeFile(configPath, raw);
    const sha = createHash('sha256').update(raw).digest('hex');
    await withMockServer({ configSha256: sha }, async (endpoint) => {
      const report = await runDoctor({ endpoint, expectedVersion: '0.8.15', expectedDevice: 'device-a', configPath, timeoutMs: 10000 });
      assert.equal(report.ok, true);
      assert.equal(report.tools.count, 6);
      assert.equal(report.tools.guiCount, 1);
      assert.deepEqual(report.warnings, []);
    });
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test('runDoctor reports version drift', async () => {
  await withMockServer({ version: '0.5.1' }, async (endpoint) => {
    const report = await runDoctor({ endpoint, expectedVersion: '0.8.10', timeoutMs: 10000 });
    assert.equal(report.ok, false);
    assert.equal(report.checks.find((item) => item.name === 'version').ok, false);
  });
});

test('runDoctor reports missing core tool', async () => {
  await withMockServer({ tools: ['system_status', 'list_directory'] }, async (endpoint) => {
    const report = await runDoctor({ endpoint, expectedVersion: '0.8.10', timeoutMs: 10000 });
    assert.equal(report.ok, false);
    assert.match(report.checks.find((item) => item.name === 'tools/list').detail, /missing:/);
  });
});

test('doctor rejects unintended MCP routes and pins localhost to numeric loopback', () => {
  assert.throws(() => validateEndpoint('http://127.0.0.1:47831/other/mcp'), /endpoint path/);
  assert.throws(() => validateEndpoint('http://127.0.0.1/mcp'), /port/);
  assert.equal(validateEndpoint('http://localhost:47831/mcp').hostname, '127.0.0.1');
});

test('runDoctor rejects an unintended endpoint before any fixture request', async () => {
  let requests = 0;
  const server = http.createServer((req,res) => {
    requests++;
    res.setHeader('content-type','application/json');
    res.end(JSON.stringify({status:'ok'}));
  });
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  try {
    await assert.rejects(runDoctor({endpoint:'http://127.0.0.1:'+server.address().port+'/other/mcp'}), /endpoint path/);
    assert.equal(requests,0);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});


test('doctor rejects an oversized streamed response before waiting for EOF', async () => {
  const server = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/health') {
      // Bounded synthetic fixture: no content length, no EOF before cancellation.
      res.write(Buffer.alloc(2 * 1024 * 1024 + 1, 0x20));
      return;
    }
    res.end(JSON.stringify({error: {message: 'fixture'}}));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const report = await runDoctor({endpoint: 'http://127.0.0.1:' + server.address().port + '/mcp', timeoutMs: 1500});
    assert.equal(report.checks.find(item => item.name === 'health').detail, 'response too large');
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

test('doctor decodes a split multibyte UTF-8 health response', async () => {
  const server = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/health') {
      const bytes = Buffer.from(JSON.stringify({status: 'سالم'}));
      const i = bytes.indexOf(Buffer.from('س')) + 1;
      res.write(bytes.subarray(0, i));
      setImmediate(() => res.end(bytes.subarray(i)));
      return;
    }
    res.end(JSON.stringify({error: {message: 'fixture'}}));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const report = await runDoctor({endpoint: 'http://127.0.0.1:' + server.address().port + '/mcp', timeoutMs: 1500});
    const health = report.checks.find(item => item.name === 'health');
    assert.equal(health.ok, true);
    assert.equal(health.detail, 'سالم');
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});

test('direct doctor API enforces the same timeout bounds before making requests', async () => {
  let requests = 0;
  const server = http.createServer((req, res) => {
    requests++;
    res.end('{}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const endpoint = 'http://127.0.0.1:' + server.address().port + '/mcp';
    for (const timeoutMs of [0, 499, 30001, 1000.5, NaN, Infinity, '1000', -1, null]) {
      await assert.rejects(runDoctor({endpoint, timeoutMs}), /between 500 and 30000/);
    }
    assert.equal(requests, 0);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
});
