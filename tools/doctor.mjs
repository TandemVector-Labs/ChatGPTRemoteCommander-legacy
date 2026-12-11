import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const projectDir = path.resolve(here, '..');
const packagePath = path.join(projectDir, 'package.json');
const DEFAULT_ENDPOINT = 'http://127.0.0.1:47831/mcp';
const DEFAULT_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export function validateEndpoint(value) {
  if (typeof value !== 'string' || value.length > 256 || value.includes('\\')) {
    throw new Error('doctor endpoint must use a canonical URL');
  }
  const url = new URL(value);
  if (url.username || url.password) throw new Error('doctor endpoint must not contain credentials');
  if (url.search || url.hash) throw new Error('doctor endpoint must not contain query or fragment');
  if (!['127.0.0.1', '[::1]'].includes(url.hostname)) {
    throw new Error('doctor endpoint must be numeric loopback-only');
  }
  if (url.protocol !== 'http:') throw new Error('doctor endpoint must use http');
  if (url.pathname !== '/mcp') throw new Error('doctor endpoint path must be exactly /mcp');
  const port = Number(url.port);
  if (!Number.isSafeInteger(port) || port < 1024 || port > 65535) {
    throw new Error('doctor endpoint must include a nonprivileged explicit port');
  }
  if (url.href !== value) throw new Error('doctor endpoint must use a canonical URL');
  return url;
}

function validateRequestTarget(value) {
  const url = value instanceof URL ? value : new URL(value);
  if (url.pathname !== '/mcp' && url.pathname !== '/health') {
    throw new Error('doctor request target must be /mcp or /health');
  }
  const base = validateEndpoint(url.origin + '/mcp');
  if (url.href !== base.origin + url.pathname) {
    throw new Error('doctor request target must be canonical');
  }
  return url.href;
}

function validateTimeout(value) {
  if (!Number.isSafeInteger(value) || value < 500 || value > 30000) {
    throw new Error('--timeout-ms must be an integer between 500 and 30000');
  }
  return value;
}

export function parseArgs(argv) {
  const out = { endpoint: DEFAULT_ENDPOINT, expectedDevice: null, expectedVersion: null, configPath: null, json: false, timeoutMs: DEFAULT_TIMEOUT_MS };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') out.json = true;
    else if (arg === '--url') out.endpoint = argv[++i];
    else if (arg === '--expected-device') out.expectedDevice = argv[++i];
    else if (arg === '--expected-version') out.expectedVersion = argv[++i];
    else if (arg === '--config') out.configPath = argv[++i];
    else if (arg === '--timeout-ms') out.timeoutMs = Number(argv[++i]);
    else throw new Error(`unknown argument: ${arg}`);
  }
  out.timeoutMs = validateTimeout(out.timeoutMs);
    validateEndpoint(out.endpoint);
  return out;
}

async function readBounded(response) {
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > MAX_RESPONSE_BYTES) {
    await response.body?.cancel().catch(() => {});
    throw new Error('response too large');
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = '';
  let complete = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) throw new Error('response too large');
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    if (Buffer.byteLength(text, 'utf8') > MAX_RESPONSE_BYTES) throw new Error('response too large');
    return text;
  } finally {
    if (!complete) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function requestJson(url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), validateTimeout(timeoutMs));
  try {
    const target = validateRequestTarget(url);
    const response = await fetch(target, { ...init, signal: controller.signal, redirect: 'error' });
    const text = await readBounded(response);
    if (!response.ok) throw new Error(`HTTP ${response.status}: ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  } finally {
    clearTimeout(timer);
  }
}

async function rpc(endpoint, method, params, timeoutMs, id) {
  const body = await requestJson(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) })
  }, timeoutMs);
  if (body?.error) throw new Error(`${body.error.code ?? 'RPC'}: ${body.error.message ?? 'RPC error'}`);
  return body?.result;
}

async function toolCall(endpoint, name, args, timeoutMs, id) {
  const result = await rpc(endpoint, 'tools/call', { name, arguments: args }, timeoutMs, id);
  if (result?.isError) {
    const message = result?.content?.map((item) => item?.text).filter(Boolean).join(' ') || `${name} failed`;
    throw new Error(message);
  }
  return result?.structuredContent ?? result;
}

async function fileSha256(filePath) {
  const data = await readFile(filePath);
  return createHash('sha256').update(data).digest('hex');
}

export async function runDoctor(options = {}) {
  const pkg = JSON.parse(await readFile(packagePath, 'utf8'));
  const endpoint = validateEndpoint(options.endpoint || DEFAULT_ENDPOINT);
  const expectedVersion = options.expectedVersion || pkg.version;
  const timeoutMs = validateTimeout(options.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : options.timeoutMs);
  const checks = [];
  const warnings = [];
  let id = 1;

  const health = new URL(endpoint.href);
  health.pathname = '/health';
  health.search = '';
  health.hash = '';

  try {
    const healthBody = await requestJson(health, { method: 'GET' }, timeoutMs);
    checks.push({ name: 'health', ok: true, detail: healthBody?.status || healthBody?.ok || 'HTTP 200' });
  } catch (error) {
    checks.push({ name: 'health', ok: false, detail: error.message });
  }

  let status = null;
  try {
    status = await toolCall(endpoint, 'system_status', {}, timeoutMs, id++);
    checks.push({ name: 'system_status', ok: true, detail: `${status?.deviceName || 'unknown'} / ${status?.version || 'unknown'}` });
  } catch (error) {
    checks.push({ name: 'system_status', ok: false, detail: error.message });
  }

  let toolNames = [];
  try {
    const listed = await rpc(endpoint, 'tools/list', undefined, timeoutMs, id++);
    toolNames = Array.isArray(listed?.tools) ? listed.tools.map((tool) => tool.name) : [];
    const required = ['system_status', 'list_directory', 'read_text', 'write_text', 'run_project_command'];
    const missing = required.filter((name) => !toolNames.includes(name));
    checks.push({ name: 'tools/list', ok: missing.length === 0, detail: missing.length ? `missing: ${missing.join(', ')}` : `${toolNames.length} tools` });
  } catch (error) {
    checks.push({ name: 'tools/list', ok: false, detail: error.message });
  }

  if (status) {
    checks.push({ name: 'version', ok: status.version === expectedVersion, detail: `expected ${expectedVersion}; active ${status.version ?? 'unknown'}` });
    if (options.expectedDevice) {
      checks.push({ name: 'device', ok: status.deviceName === options.expectedDevice, detail: `expected ${options.expectedDevice}; active ${status.deviceName ?? 'unknown'}` });
    }
    if (options.configPath) {
      const configPath = path.resolve(options.configPath);
      const expectedSha = await fileSha256(configPath);
      checks.push({ name: 'configSha256', ok: status.configSha256 === expectedSha, detail: status.configSha256 === expectedSha ? 'match' : 'mismatch' });
    }
    if (status.powerMode?.enabled && status.powerMode?.fullFilesystem && status.allowedRootsEnforced !== false) {
      warnings.push('Power Mode reports fullFilesystem=true but allowedRootsEnforced is not false.');
    }
  }

  const failures = checks.filter((check) => !check.ok);
  return {
    ok: failures.length === 0,
    expected: { version: expectedVersion, device: options.expectedDevice || null },
    active: status ? {
      version: status.version ?? null,
      deviceName: status.deviceName ?? null,
      configSha256: status.configSha256 ?? null,
      protocols: status.protocols ?? [],
      powerModeEnabled: status.powerMode?.enabled === true,
      fullFilesystem: status.powerMode?.fullFilesystem === true,
      guiEnabled: status.guiControl?.enabled === true
    } : null,
    tools: { count: toolNames.length, guiCount: toolNames.filter((name) => name.startsWith('gui_')).length },
    checks,
    warnings
  };
}

function printHuman(report) {
  for (const check of report.checks) {
    console.log(`${check.ok ? 'PASS' : 'FAIL'}  ${check.name}: ${check.detail}`);
  }
  for (const warning of report.warnings) console.log(`WARN  ${warning}`);
  console.log(report.ok ? 'REMOTE_COMMANDER_DOCTOR_PASS' : 'REMOTE_COMMANDER_DOCTOR_FAIL');
}

async function main() {
  try {
    const options = parseArgs(process.argv.slice(2));
    const report = await runDoctor(options);
    if (options.json) console.log(JSON.stringify(report, null, 2));
    else printHuman(report);
    process.exitCode = report.ok ? 0 : 2;
  } catch (error) {
    console.error(`REMOTE_COMMANDER_DOCTOR_ERROR: ${error.message}`);
    process.exitCode = 1;
  }
}

const invoked = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : '';
if (invoked === import.meta.url) await main();
