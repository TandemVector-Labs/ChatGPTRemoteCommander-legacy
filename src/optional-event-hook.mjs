// Optional, owner-installed, process-isolated event relay; not a specialty integration.
// No project data, arguments, credentials, outputs, or permission decisions are forwarded.
import { spawn as nodeSpawn } from 'node:child_process';
import { createHash, randomUUID as nodeRandomUUID } from 'node:crypto';
import { lstatSync } from 'node:fs';
import { readPinnedFileSync } from './pinned-file-read-sync.mjs';
import os from 'node:os';
import path from 'node:path';

const TOOLS = new Set([
  'workflow_create','workflow_run_start','workflow_run_tick','workflow_checkpoint',
  'workflow_note','workflow_needs_chat','workflow_resume','workflow_reconcile',
  'workflow_finalize','workflow_run_resolve','operation_start','operation_result'
]);

function safePath(file, platform) {
  if (typeof file !== 'string' || file.length === 0 || file.length > 1024 || /[\x00-\x1f]/.test(file)) return false;
  const p = platform === 'win32' ? path.win32 : path.posix;
  return (platform === 'linux' || platform === 'darwin' || platform === 'win32')
    && p.isAbsolute(file) && p.extname(file).toLowerCase() === '.mjs'
    && (platform !== 'win32' || /^[A-Za-z]:[\\/]/.test(file));
}

export const RELAY_DIGEST_ENV = 'COMMANDER_OPTIONAL_RELAY_SHA256';
const relayPreload = new URL('./optional-event-hook-preload.mjs', import.meta.url).href;

export function readPinnedRelayScript(file, digest, platform = process.platform, home = os.homedir()) {
  const reason = 'OPTIONAL_RELAY_SCRIPT_UNTRUSTED';
  const p=platform==='win32'?path.win32:path.posix;
  const ownerHome=p.resolve(home);
  const extensionRoot=p.resolve(ownerHome,'.local','share','chatgpt-remote-commander','extensions');
  const resolved=p.resolve(file);
  if (!safePath(file, platform) || !extensionRoot.startsWith(ownerHome+p.sep)
    || !resolved.startsWith(extensionRoot+p.sep)
    || !/^[a-f0-9]{64}$/.test(digest ?? '')) throw Error(reason);
  const stat = lstatSync(resolved, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.size < 1n) throw Error(reason);
  const bytes = readPinnedFileSync(resolved, 1024 * 1024, stat, reason);
  if (createHash('sha256').update(bytes).digest('hex') !== digest) throw Error(reason);
  return bytes;
}

function safeEnvironment(env) {
  const out = {};
  for (const name of ['PATH', 'HOME', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA',
    'XDG_RUNTIME_DIR', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'LANG']) {
    if (typeof env[name] === 'string') out[name] = env[name];
  }
  return out;
}

/**
 * Generic observer only. The separately installed, SHA-pinned .mjs script
 * runs as a child of the *current* Node runtime, never in Commander's process.
 * Installing the script does not grant any new Commander tool authority.
 */
export function createOptionalEventHook(config = {}, deps = {}) {
  const enabled = config?.enabled === true;
  const extensionId = typeof config?.extensionId === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(config.extensionId)
    ? config.extensionId : null;
  const script = config?.adapterPath;
  const sha = typeof config?.adapterSha256 === 'string' ? config.adapterSha256.toLowerCase() : '';
  const platform = deps.platform ?? process.platform;
  const spawn = deps.spawn ?? nodeSpawn;
  const env = deps.env ?? process.env;
  const home = deps.home ?? os.homedir();
  const execPath = deps.execPath ?? process.execPath;
  const uuid = deps.randomUUID ?? nodeRandomUUID;
  const p = platform === 'win32' ? path.win32 : path.posix;
  const allowedPath = safePath(script, platform)
    && (()=>{const root=p.resolve(home,'.local','share','chatgpt-remote-commander','extensions');
      const resolved=p.resolve(script);return root.startsWith(p.resolve(home)+p.sep)
        &&resolved.startsWith(root+p.sep);})();
  const ready = () => {
    if (!enabled || !extensionId || !allowedPath) return false;
    try {
      readPinnedRelayScript(script, sha, platform, home);
      return true;
    } catch { return false; }
  };
  // A cold Node worker under isolated Windows standard-user CI may require
  // longer startup; this remains a fixed, single-child fail-closed deadline.
  const childDeadlineMs = platform === 'win32' ? 6000 : 2000;
  const sessionId = uuid();
  let inFlight = false, attempts = 0, relayProcessExitedZero = 0, dropped = 0;
  function emitTool(name, outcome = {}) {
    if (!TOOLS.has(name) || !ready()) return false;
    if (inFlight) { dropped++; return false; }
    inFlight = true;
    attempts++;
    let child, timer, settled = false;
    const settle = code => {
      if (settled) return;
      settled = true;
      inFlight = false;
      if (timer) clearTimeout(timer);
      if (code === 0) relayProcessExitedZero++;
    };
    try {
      child = spawn(execPath, ['--import', relayPreload, script], {
        // Keep the child inside the pinned adapter's owner-controlled directory;
        // the volume root may be inaccessible in a restricted standard-user token.
        cwd: p.dirname(script),
        shell: false, windowsHide: true,
        stdio: ['pipe', 'ignore', 'ignore'], env: { ...safeEnvironment(env), [RELAY_DIGEST_ENV]: sha }
      });
      child.once('error', () => settle(-1));
      child.once('close', code => settle(code));
      child.stdin?.on?.('error', () => settle(-1));
      timer = setTimeout(() => { if (!settled) {
        try { child.kill(); } catch {}
        settle(-1);
      } }, childDeadlineMs);
      timer.unref?.();
      child.stdin?.end?.(JSON.stringify({
        schemaVersion: 1, kind: 'tool_outcome', extensionId,
        tool: name, failed: outcome?.failed === true, sessionId
      }) + '\n');
      return true;
    } catch { settle(-1); return false; }
  }
  return Object.freeze({
    emitTool,
    status: () => ({
      enabled, ready: !!ready(), extensionId,
      attempts, relayProcessExitedZero, dropped, inFlight, deliveryConfirmed: false
    })
  });
}
