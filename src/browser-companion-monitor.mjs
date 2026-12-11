import os from 'node:os';
import path from 'node:path';
import { mkdir, lstat, writeFile, rename, unlink, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { randomUUID } from 'node:crypto';

const MAX_BYTES = 64 * 1024;

// Restrict exported writer paths to the owner's fixed, application-scoped state
// directory. Synthetic test fixtures must explicitly opt in to a subtree of
// the operating system's temporary directory; arbitrary absolute paths are
// not an authority to replace or chmod monitor files.
function confinedBrowserCompanionRoot(root, {
  platform = process.platform, allowTemporaryFixture = false
} = {}) {
  if (platform !== process.platform) throw new Error('BROWSER_COMPANION_ROOT_INVALID');
  const flavor = platform === 'win32' ? path.win32 : path.posix;
  if (typeof root !== 'string' || root.length > 4096 || root.includes('\0') ||
      !flavor.isAbsolute(root)) throw new Error('BROWSER_COMPANION_ROOT_INVALID');
  const components = platform === 'win32' ? root.split(/[\\/]/) : root.split('/');
  if (components.includes('..')) throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  const normalized = flavor.resolve(root);
  if (normalized === flavor.parse(normalized).root)
    throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');

  const ownerRoot = defaultBrowserCompanionRoot({platform});
  if (ownerRoot && flavor.isAbsolute(ownerRoot) &&
      normalized === flavor.resolve(ownerRoot)) return normalized;

  if (allowTemporaryFixture) {
    const fixtureBase = flavor.resolve(os.tmpdir());
    const relative = flavor.relative(fixtureBase, normalized);
    if (relative && relative !== '..' &&
        !relative.startsWith('..' + flavor.sep) &&
        !flavor.isAbsolute(relative)) return normalized;
  }
  throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
}

export function defaultBrowserCompanionRoot({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA;
    return local ? path.win32.join(local, 'ChatGPTRemoteCommander', 'browser-companion') : '';
  }
  const state = env.XDG_STATE_HOME;
  return state ? path.posix.join(state, 'chatgpt-remote-commander', 'browser-companion')
    : path.posix.join(home, '.local', 'state', 'chatgpt-remote-commander', 'browser-companion');
}


async function proveNoRedirectedAncestors(root, flavor, {allowMissing = false} = {}) {
  const volume = flavor.parse(root).root;
  const relative = flavor.relative(volume, root);
  if (!volume || relative.startsWith('..') || flavor.isAbsolute(relative))
    throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  let current = volume;
  for (const part of ['', ...relative.split(flavor.sep).filter(Boolean)]) {
    if (part) current = flavor.join(current, part);
    let info;
    try { info = await lstat(current); }
    catch (error) {
      if (allowMissing && error?.code === 'ENOENT') continue;
      throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
    }
    if (!info.isDirectory() || info.isSymbolicLink())
      throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  }
}

async function provePrivateRoot(root, { platform = process.platform } = {}) {
  const flavor = platform === 'win32' ? path.win32 : path.posix;
  if (!root || !flavor.isAbsolute(root)) throw new Error('BROWSER_COMPANION_ROOT_INVALID');
  // Never create or chmod a monitor snapshot at the filesystem volume root,
  // including POSIX "/" and Windows drive/share roots.
  const normalizedRoot = flavor.normalize(root);
  if (normalizedRoot === flavor.parse(normalizedRoot).root)
    throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  // A raw .. after a link may resolve differently from lexical normalization.
  // Refuse ambiguous user-supplied paths instead of checking one and writing another.
  const components = platform === 'win32' ? root.split(/[\\/]/) : root.split('/');
  if (components.includes('..')) throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  // Structural ancestor checks remain mandatory for both platforms.
  await proveNoRedirectedAncestors(root, flavor, {allowMissing: platform !== 'win32'});
  if (platform !== 'win32') {
    await mkdir(root, { recursive: true, mode: 0o700 });
  }
  await proveNoRedirectedAncestors(root, flavor);
  if (platform === 'win32') {
    // Windows continues to use its existing structural root validation.
    let stat;
    try { stat = await lstat(root); } catch { throw new Error('BROWSER_COMPANION_ROOT_MISSING'); }
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
    return { directory: root, fd: null, inode: stat };
  }
  if (constants.O_NOFOLLOW === undefined || constants.O_DIRECTORY === undefined)
    throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
  // Keep the verified inode open through the transaction. chmod follows
  // symlinks by path, so chmod the pinned descriptor instead.
  let fd;
  try { fd = await open(root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW); }
  catch { throw new Error('BROWSER_COMPANION_ROOT_UNSAFE'); }
  try {
    const pinned = await fd.stat();
    if (!pinned.isDirectory()) throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
    if (typeof process.getuid === 'function' && pinned.uid !== process.getuid())
      throw new Error('BROWSER_COMPANION_ROOT_OWNER_MISMATCH');
    // Inspect the pathname only AFTER obtaining the no-following descriptor.
    // A swap before open is caught by the post-open path/inode comparison;
    // a later swap cannot redirect writes through the pinned descriptor.
    await proveNoRedirectedAncestors(root, flavor);
    let inspected;
    try { inspected = await lstat(root); }
    catch { throw new Error('BROWSER_COMPANION_ROOT_UNSAFE'); }
    if (!inspected.isDirectory() || inspected.isSymbolicLink() ||
        inspected.dev !== pinned.dev || inspected.ino !== pinned.ino)
      throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
    await fd.chmod(0o700);
    const after = await fd.stat();
    if (after.dev !== pinned.dev || after.ino !== pinned.ino ||
        (after.mode & 0o077) !== 0)
      throw new Error('BROWSER_COMPANION_ROOT_NOT_PRIVATE');
    await proveNoRedirectedAncestors(root, flavor);
    const current = await lstat(root);
    if (!current.isDirectory() || current.isSymbolicLink() ||
        current.dev !== pinned.dev || current.ino !== pinned.ino)
      throw new Error('BROWSER_COMPANION_ROOT_UNSAFE');
    return { directory: '/proc/self/fd/' + fd.fd, fd, inode: pinned };
  } catch (error) {
    await fd.close();
    throw error;
  }
}

export function sanitizeMonitorSnapshot(input, now = Date.now()) {
  const text = value => typeof value === 'string' ? value.slice(0, 160) : '';
  const optionalText = value => {
    const normalized = text(value);
    return normalized ? normalized : null;
  };
  const truth = value => value === true;
  const cap = input?.gui?.capabilities ?? {};
  const guiPolicy = input?.gui?.policy ?? {};
  const capability = (name, policyName) =>
    Object.prototype.hasOwnProperty.call(cap, name) ? truth(cap[name]) : truth(guiPolicy[policyName]);
  const extensions = Array.isArray(input?.extensions?.items) ? input.extensions.items.slice(0, 32).map(item => ({
    id: text(item?.id).slice(0, 64),
    version: text(item?.version).slice(0, 64)
  })).filter(item => item.id) : [];
  return {
    schema: 1,
    kind: 'COMMANDER_LIVE_MONITOR',
    observedAtEpochMs: now,
    expiresAtEpochMs: now + 10000,
    identity: {
      deviceName: text(input?.identity?.deviceName),
      profile: text(input?.identity?.profile),
      version: text(input?.identity?.version),
      configSha256: /^[a-f0-9]{64}$/.test(input?.identity?.configSha256 ?? '') ? input.identity.configSha256 : '',
      port: Number.isInteger(input?.identity?.port) ? input.identity.port : 0,
      platform: text(input?.identity?.platform)
    },
    gui: {
      enabled: truth(input?.gui?.enabled),
      available: truth(input?.gui?.available),
      uncertain: truth(input?.gui?.uncertain),
      backend: optionalText(input?.gui?.backend),
      sessionType: optionalText(input?.gui?.sessionType),
      reason: optionalText(input?.gui?.reason),
      capabilities: {
        screenshot: capability('screenshot', 'allowScreenshot'),
        mouse: capability('mouse', 'allowMouse'),
        keyboard: capability('keyboard', 'allowKeyboard'),
        focus: capability('focus', 'allowWindowFocus')
      }
    },
    browser: {
      enabled: truth(input?.browser?.enabled),
      available: truth(input?.browser?.available),
      uncertain: truth(input?.browser?.uncertain),
      backend: optionalText(input?.browser?.backend),
      reason: optionalText(input?.browser?.reason)
    },
    workflows: {
      enabled: truth(input?.workflows?.enabled),
      engineEnabled: truth(input?.workflows?.engineEnabled),
      runCount: Number.isInteger(input?.workflows?.runCount) ? Math.max(0, Math.min(input.workflows.runCount, 10000)) : 0
    },
    extensions: { count: extensions.length, items: extensions },
    operations: {
      active: Number.isInteger(input?.operations?.active) ? Math.max(0, input.operations.active) : 0,
      lockedKeys: Number.isInteger(input?.operations?.lockedKeys) ? Math.max(0, input.operations.lockedKeys) : 0
    }
  };
}

export async function writeBrowserCompanionMonitor(root, input, options = {}) {
  const safeRoot = confinedBrowserCompanionRoot(root, options);
  const guard = await provePrivateRoot(safeRoot, options);
  try {
    const snapshot = sanitizeMonitorSnapshot(input, options.now?.() ?? Date.now());
    const data = JSON.stringify(snapshot) + '\n';
    if (Buffer.byteLength(data) > MAX_BYTES) throw new Error('BROWSER_COMPANION_SNAPSHOT_LIMIT');
    // Synthetic regression seam; ordinary callers never pass this option.
    if (typeof options.afterRootValidated === 'function') await options.afterRootValidated();
    const flavor = (options.platform ?? process.platform) === 'win32' ? path.win32 : path.posix;
    const target = flavor.join(guard.directory, 'commander-monitor.json');
    const temporary = flavor.join(guard.directory, '.commander-monitor-' + process.pid + '-' + randomUUID() + '.tmp');
    try {
      if ((options.platform ?? process.platform) === 'win32') {
        await writeFile(temporary, data, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      } else {
        // Keep permissions bound to the exclusive newly-created inode.
        // Path-based chmod after write permits a same-user symlink swap.
        const file = await open(temporary,
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
        try {
          await file.writeFile(data, { encoding: 'utf8' });
          await file.chmod(0o600);
        } finally { await file.close(); }
      }
      await rename(temporary, target);
    } catch (error) {
      try { await unlink(temporary); } catch {}
      throw error;
    }
    if (guard.fd) {
      let current;
      try { current = await lstat(safeRoot); }
      catch { throw new Error('BROWSER_COMPANION_ROOT_CHANGED'); }
      if (!current.isDirectory() || current.isSymbolicLink() ||
          current.dev !== guard.inode.dev || current.ino !== guard.inode.ino)
        throw new Error('BROWSER_COMPANION_ROOT_CHANGED');
    }
    return { target: flavor.join(safeRoot, 'commander-monitor.json'),
      bytes: Buffer.byteLength(data), observedAtEpochMs: snapshot.observedAtEpochMs };
  } finally { if (guard.fd) await guard.fd.close(); }
}

export function startBrowserCompanionMonitor({ snapshot, root = defaultBrowserCompanionRoot(), intervalMs = 2000, onError = () => {} } = {}) {
  if (typeof snapshot !== 'function') throw new Error('BROWSER_COMPANION_SNAPSHOT_PROVIDER_REQUIRED');
  const state = { enabled: true, lastWriteAtEpochMs: 0, lastError: '' };
  let stopped = false, running = false;
  const tick = async () => {
    if (stopped || running) return;
    running = true;
    try {
      const value = await snapshot();
      const receipt = await writeBrowserCompanionMonitor(root, value);
      state.lastWriteAtEpochMs = receipt.observedAtEpochMs;
      state.lastError = '';
    } catch (error) {
      state.lastError = String(error?.code ?? error?.message ?? error).slice(0, 160);
      onError(state.lastError);
    } finally {
      running = false;
    }
  };
  void tick();
  const timer = setInterval(() => void tick(), intervalMs);
  timer.unref?.();
  return {
    status: () => ({ ...state }),
    stop: () => { stopped = true; clearInterval(timer); state.enabled = false; }
  };
}
