import test from 'node:test';
import assert from 'node:assert/strict';
import { compactToolSuccessPayload, RETRY_GUARD_LIMITS, serializeBoundedJsonResponse, synchronousCommandInput, shouldAutoDeferCommand } from '../src/retry-guard.mjs';

test('synchronous command guard reserves transport headroom at 10s and rejects longer direct calls before execution', () => {
  assert.equal(RETRY_GUARD_LIMITS.syncCommandMaxMs, 10000);
  assert.equal(synchronousCommandInput({ program: 'node' }).timeoutMs, 10000);
  assert.equal(synchronousCommandInput({ timeoutMs: 10000 }).timeoutMs, 10000);
  assert.throws(() => synchronousCommandInput({ timeoutMs: 10001 }), /SYNCHRONOUS_COMMAND_DEADLINE_RISK/);
  assert.throws(() => synchronousCommandInput({ timeoutMs: 10001 }), /start_terminal \+ bounded read_terminal/);
});

test('large tool results are not duplicated into content text', () => {
  const payload = { data: 'x'.repeat(RETRY_GUARD_LIMITS.duplicateTextMaxBytes + 4096) };
  const out = compactToolSuccessPayload(payload);
  assert.equal(out.structuredContent, payload);
  assert.equal(out.isError, false);
  assert.match(out.content[0].text, /omitted from duplicate text rendering/);
  assert.ok(Buffer.byteLength(out.content[0].text, 'utf8') < 1024);
});

test('oversized final MCP response is replaced by a compact JSON-RPC error', () => {
  const body = { jsonrpc: '2.0', id: 7, result: { data: 'x'.repeat(RETRY_GUARD_LIMITS.mcpResponseMaxBytes + 4096) } };
  const bounded = serializeBoundedJsonResponse(body);
  assert.equal(bounded.overflow, true);
  assert.ok(bounded.data.length < 2048);
  const parsed = JSON.parse(bounded.data.toString('utf8'));
  assert.equal(parsed.id, 7);
  assert.equal(parsed.error.code, -32051);
  assert.match(parsed.error.message, /MCP_RESPONSE_TOO_LARGE/);
});

test('explicit long Shell and project command calls choose durable route without coercion',()=>{
  for(const name of ['run_shell','run_project_command']){
    assert.equal(shouldAutoDeferCommand(name,{timeoutMs:10000}),false);
    assert.equal(shouldAutoDeferCommand(name,{timeoutMs:10001}),true);
    assert.equal(shouldAutoDeferCommand(name,{timeoutMs:15000}),true);
    assert.equal(shouldAutoDeferCommand(name,{}),false);
    for(const invalid of ['15000',{},NaN,Infinity,-Infinity,true,0.5]){
      assert.equal(shouldAutoDeferCommand(name,{timeoutMs:invalid}),false);
    }
  }
  assert.equal(shouldAutoDeferCommand('file_info',{timeoutMs:15000}),false);
  assert.throws(()=>synchronousCommandInput({timeoutMs:15000}),/SYNCHRONOUS_COMMAND_DEADLINE_RISK/);
});
