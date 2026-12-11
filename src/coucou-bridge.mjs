// Optional, outbound-only Coucou display adapter for Commander.
// No browser/cookie access, no permissions, no commands, no project text.
import { spawn as nodeSpawn } from 'node:child_process';
import { createHash, randomUUID as nodeRandomUUID } from 'node:crypto';
import { existsSync, lstatSync, openSync, fstatSync, readSync, writeSync,
  fchmodSync, closeSync, constants } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

export const COUCOU_AGENT = 'remote-commander';

// Verify a bounded regular-file snapshot, not an unchecked second path lookup.
// The later spawn is still path-based: owner-controlled ancestry is required.
function openVerifiedCoucouHookFd(hookPath, expectedSha256) {
  if (!/^[a-f0-9]{64}$/.test(expectedSha256 ?? '')) return null;
  const maxBytes = 20 * 1024 * 1024;
  const valid = st => st.isFile() && !st.isSymbolicLink()
    && st.nlink === 1 && st.size >= 1 && st.size <= maxBytes;
  const same = (a, b) => valid(a) && valid(b) && a.dev === b.dev
    && a.ino === b.ino && a.size === b.size
    && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
  let fd;
  let approved = false;
  try {
    const before = lstatSync(hookPath);
    if (!valid(before)) return null;
    const flags = constants.O_RDONLY | (process.platform === 'win32' ? 0
      : ((constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)));
    fd = openSync(hookPath, flags);
    const opened = fstatSync(fd);
    if (!same(before, opened)) return null;
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(64 * 1024);
    let position = 0;
    while (position < opened.size) {
      // Positional reads leave the descriptor's offset at zero for exec.
      const count = readSync(fd, buffer, 0,
        Math.min(opened.size - position, buffer.length), position);
      if (count === 0) return null;
      hash.update(buffer.subarray(0, count));
      position += count;
    }
    if (readSync(fd, buffer, 0, 1, position) !== 0) return null;
    if (!same(opened, fstatSync(fd)) || !same(opened, lstatSync(hookPath))
      || hash.digest('hex') !== expectedSha256) return null;
    approved = true;
    return fd;
  } catch { return null; }
  finally { if (!approved && fd !== undefined) { try { closeSync(fd); } catch {} } }
}

export function verifyCoucouHook(hookPath, expectedSha256) {
  const fd = openVerifiedCoucouHookFd(hookPath, expectedSha256);
  if (fd === null) return false;
  try { return true; }
  finally { try { closeSync(fd); } catch {} }
}

// Linux O_TMPFILE (020000000 | O_DIRECTORY) creates an unnamed inode, and
// O_EXCL prevents a link from being created later. If unsupported, fail
// closed rather than launching the mutable source Hook.
// Ref: Linux open(2), https://man7.org/linux/man-pages/man2/open.2.html
const LINUX_UNNAMED_FILE = 0o20000000 | constants.O_DIRECTORY;

export function spawnPinnedCoucouHookLinux(hookPath, expectedSha256, args, options, spawnFn = nodeSpawn) {
  if (process.platform !== 'linux' || !existsSync('/proc/self/fd')) return null;
  const original = openVerifiedCoucouHookFd(hookPath, expectedSha256);
  if (original === null) return null;
  let writer;
  let anonymous;
  try {
    const before = fstatSync(original);
    // The only source of executable bytes is the previously validated FD.
    writer = openSync(tmpdir(),
      LINUX_UNNAMED_FILE | constants.O_EXCL | constants.O_RDWR, 0o700);
    const buffer = Buffer.alloc(64 * 1024);
    const hash = createHash('sha256');
    let position = 0;
    while (position < before.size) {
      const count = readSync(original, buffer, 0,
        Math.min(before.size - position, buffer.length), position);
      if (count <= 0) return null;
      let written = 0;
      while (written < count) {
        const n = writeSync(writer, buffer, written,
          count - written, position + written);
        if (n <= 0) return null;
        written += n;
      }
      hash.update(buffer.subarray(0, count));
      position += count;
    }
    const after = fstatSync(original);
    if (before.dev !== after.dev || before.ino !== after.ino
      || before.size !== after.size || before.mtimeMs !== after.mtimeMs
      || before.ctimeMs !== after.ctimeMs || after.nlink !== 1
      || hash.digest('hex') !== expectedSha256) return null;
    if (fstatSync(writer).size !== before.size) return null;
    // All writable FDs must close before exec (Linux ETXTBSY). The read-only
    // anonymous inode remains available to the interpreter as child fd 3.
    fchmodSync(writer, 0o500);
    anonymous = openSync('/proc/self/fd/' + writer, constants.O_RDONLY);
    const snapshot = fstatSync(anonymous);
    if (!snapshot.isFile() || snapshot.nlink !== 0
      || snapshot.size !== before.size || (snapshot.mode & 0o777) !== 0o500) return null;
    closeSync(writer);
    writer = undefined;
    return spawnFn('/proc/self/fd/3', args, {
      ...options, shell: false, stdio: ['pipe', 'ignore', 'ignore', anonymous]
    });
  } catch { return null; }
  finally {
    if (anonymous !== undefined) { try { closeSync(anonymous); } catch {} }
    if (writer !== undefined) { try { closeSync(writer); } catch {} }
    try { closeSync(original); } catch {}
  }
}

const EVENTS = Object.freeze({
  workflow_create:        { event: 'SessionStart',    label: 'Workflow created' },
  workflow_run_start:     { event: 'UserPromptSubmit', label: 'Workflow started' },
  workflow_run_tick:      { event: 'PreToolUse',       label: 'Workflow step' },
  workflow_checkpoint:    { event: 'PostToolUse',      label: 'Workflow checkpoint' },
  workflow_note:          { event: 'PostToolUse',      label: 'Workflow update' },
  workflow_needs_chat:    { event: 'Notification',     label: 'Workflow needs review' },
  workflow_resume:        { event: 'UserPromptSubmit', label: 'Workflow resumed' },
  workflow_reconcile:     { event: 'PostToolUse',      label: 'Workflow reconciled' },
  workflow_finalize:      { event: 'Stop',             label: 'Workflow finalized' },
  workflow_run_resolve:   { event: 'Stop',             label: 'Workflow resolved' },
  operation_start:        { event: 'UserPromptSubmit', label: 'Commander operation queued' },
  operation_result:       { event: 'PostToolUse',      label: 'Commander operation receipt read' }
});

function safeEnvironment(env) {
  // No API keys, user-defined transport secrets, cloud credentials, or session
  // variables are inherited by the third-party subprocess.
  const allowed = [
    'PATH', 'HOME', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA',
    'XDG_RUNTIME_DIR', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'LANG'
  ];
  const result = {};
  for (const name of allowed) {
    if (typeof env[name] === 'string') result[name] = env[name];
  }
  return result;
}

/**
 * Fixed safe-label mapping. Caller-provided arguments, paths, project names,
 * prompts, file contents, credentials, and tool responses are never included.
 */
export function createCoucouEvent(toolName, failed = false, sessionId = '') {
  const route = Object.hasOwn(EVENTS, toolName) ? EVENTS[toolName] : null;
  if (!route || typeof sessionId !== 'string' || !sessionId) return null;
  const kind = failed
    ? (route.event === 'Stop' ? 'StopFailure' : 'PostToolUseFailure')
    : route.event;
  return {
    hook_event_name: kind,
    coucou_agent: COUCOU_AGENT,
    session_id: sessionId,
    tool_name: route.label
  };
}

/**
 * The hook is never invoked unless owner config opts in and points to an
 * existing, absolute, OS-correct executable named exactly coucou-hook[.exe].
 *
 * Child exit code 0 is only a relay process signal, NOT proof that Coucou GUI
 * displayed the event or that a ChatGPT response was delivered.
 */
export function createCoucouBridge(config = {}, dependencies = {}) {
  const platform = dependencies.platform ?? process.platform;
  const env = dependencies.env ?? process.env;
  const fileExists = dependencies.fileExists ?? existsSync;
  const verifyHook = dependencies.verifyHook ?? verifyCoucouHook;
  const injectedSpawn = typeof dependencies.spawn === 'function' ? dependencies.spawn : null;
  const randomUUID = dependencies.randomUUID ?? nodeRandomUUID;
  const enabled = config?.enabled === true;
  const nativePath = platform === 'win32' ? path.win32 : path.posix;
  const hookPath = typeof config?.hookPath === 'string' ? config.hookPath : '';
  const hookSha256 = typeof config?.hookSha256 === 'string' ? config.hookSha256.toLowerCase() : '';
  const validPath = platform === 'win32' || platform === 'linux' || platform === 'darwin';
  // Native Windows/macOS launch by mutable pathname is not yet accepted.
  // Production executes only the anonymous, byte-verified Linux FD.
  // An injected spawn is reserved for trusted test doubles, never config.
  const nativePinnedLinux = platform === 'linux' && process.platform === 'linux'
    && dependencies.spawn === undefined && dependencies.verifyHook === undefined;
  const launchSupported = nativePinnedLinux || injectedSpawn !== null;
  const expectedName = platform === 'win32' ? 'coucou-hook.exe' : 'coucou-hook';
  const pathIsSafe = validPath && hookPath.length > 0 && hookPath.length <= 1024
    && !/[\x00-\x1f]/.test(hookPath)
    && nativePath.isAbsolute(hookPath)
    && nativePath.basename(hookPath).toLowerCase() === expectedName;
  const ready = () => {
    if (!launchSupported || !enabled || !pathIsSafe || !/^[a-f0-9]{64}$/.test(hookSha256)) return false;
    try { return fileExists(hookPath) === true && verifyHook(hookPath, hookSha256) === true; }
    catch { return false; }
  };
  const opaqueSession = randomUUID();
  let inFlight = false;
  let relayProcessExitedZero = 0;
  let dropped = 0;
  let attempted = 0;

  function emitTool(toolName, options = {}) {
    // Check the binary hash before every launch; fail closed if it changed since startup.
    if (!ready()) return false;
    const event = createCoucouEvent(toolName, options?.failed === true, opaqueSession);
    if (!event) return false;
    if (inFlight) { dropped++; return false; }
    inFlight = true;
    attempted++;
    let child;
    let timer;
    let settled = false;
    const settle = (code) => {
      if (settled) return;
      settled = true;
      inFlight = false;
      if (timer) clearTimeout(timer);
      if (code === 0) relayProcessExitedZero++;
    };
    try {
      const args = ['--agent', COUCOU_AGENT, event.hook_event_name];
      const options = {
        shell: false, windowsHide: true,
        stdio: ['pipe', 'ignore', 'ignore'],
        env: safeEnvironment(env)
      };
      // Production on native Linux uses an inode-pinned exec. Explicit
      // trusted test doubles keep their existing simulation contract.
      if (!launchSupported) { settle(-1); return false; }
      child = nativePinnedLinux
        ? spawnPinnedCoucouHookLinux(hookPath, hookSha256, args, options)
        : injectedSpawn(hookPath, args, options);
      if (!child) { settle(-1); return false; }
      child.once('error', () => settle(-1));
      child.once('close', (code) => settle(code));
      child.stdin?.on?.('error', () => settle(-1));
      timer = setTimeout(() => {
        if (settled) return;
        try { child.kill(); } catch { /* bridge never blocks Commander */ }
        settle(-1);
      }, 750);
      timer.unref?.();
      // Coucou expects exactly one newline-terminated hook JSON record on stdin.
      child.stdin?.end?.(JSON.stringify(event) + '\n');
      return true;
    } catch {
      settle(-1);
      return false;
    }
  }

  function status() {
    return {
      enabled, ready: ready(), hookedAgent: COUCOU_AGENT,
      relayProcessExitedZero, eventsAttempted: attempted,
      eventsDropped: dropped, inFlight, guiDeliveryConfirmed: false
    };
  }

  return Object.freeze({ emitTool, status });
}
