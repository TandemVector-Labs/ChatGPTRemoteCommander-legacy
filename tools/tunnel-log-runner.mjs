#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { gzipSync, gunzipSync } from 'node:zlib';
import { nativeTunnelChildEnvironment } from '../src/tunnel-child-environment.mjs';
import { readBoundOwnerTunnelProfile } from '../src/file-write-guard.mjs';

const fail = (message) => {
  process.stderr.write(String(message) + '\n');
  process.exit(2);
};

function parse(argv) {
  const out = {
    logFile: '',
    statusFile: '',
    profile: '',
    maxBytes: 8 * 1024 * 1024,
    maxFiles: 3,
    child: []
  };
  let i = 0;
  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      out.child = argv.slice(i + 1);
      break;
    }
    const value = argv[i + 1];
    if (arg === '--log-file') { out.logFile = value ?? ''; i += 1; continue; }
    if (arg === '--status-file') { out.statusFile = value ?? ''; i += 1; continue; }
    if (arg === '--profile') {
      if (out.profile || typeof value !== 'string'
          || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value) || value.includes('..'))
        fail('TUNNEL_PROFILE_INVALID');
      out.profile = value; i += 1; continue;
    }
    if (arg === '--max-bytes') { out.maxBytes = Number(value); i += 1; continue; }
    if (arg === '--max-files') { out.maxFiles = Number(value); i += 1; continue; }
    fail('unknown argument: ' + arg);
  }
  if (!path.isAbsolute(out.logFile)) fail('--log-file must be absolute');
  if (!path.isAbsolute(out.statusFile)) fail('--status-file must be absolute');
  if (!Number.isSafeInteger(out.maxBytes) || out.maxBytes < 256 * 1024 || out.maxBytes > 64 * 1024 * 1024) {
    fail('--max-bytes must be an integer between 262144 and 67108864');
  }
  if (!Number.isSafeInteger(out.maxFiles) || out.maxFiles < 1 || out.maxFiles > 10) {
    fail('--max-files must be an integer between 1 and 10');
  }
  if (out.child.length < 2) fail('child executable and arguments are required after --');
  const executable = out.child[0];
  const invalidExecutable = () => fail('child executable must be an absolute executable file');
  if (!path.isAbsolute(executable) ||
      (process.platform === 'win32' && path.parse(executable).root.length < 2)) invalidExecutable();
  try {
    // Never pass a symlink/relative alias to the process launcher. Resolve
    // the actual executable before changing a log or inheriting credentials.
    const canonical = fs.realpathSync.native(executable);
    const info = fs.lstatSync(canonical);
    if (!path.isAbsolute(canonical) || !info.isFile() || info.isSymbolicLink()) invalidExecutable();
    if (process.platform !== 'win32') fs.accessSync(canonical, fs.constants.X_OK);
    // Preserve the canonical executable in its own typed field. Never
    // re-read the untrusted argv array to select the executable at launch.
    out.executable = canonical;
    out.child = out.child.slice(1);
  } catch { invalidExecutable(); }
  return out;
}

const cfg = parse(process.argv.slice(2));
// Refuse owner credential locations writable by a different POSIX principal
// before enumerating entries or launching a credential-bearing subprocess.
function assertPosixOwnerPrivateDirectory(directory) {
  let info;
  try { info = fs.lstatSync(directory); }
  catch { fail('TUNNEL_PROFILE_UNTRUSTED'); }
  if (!info.isDirectory() || info.isSymbolicLink()
      || info.uid !== process.getuid() || (info.mode & 0o022) !== 0)
    fail('TUNNEL_PROFILE_UNTRUSTED');
}
function ownerTunnelProfilePath(profile) {
  if (typeof profile !== 'string'
      || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(profile) || profile.includes('..'))
    fail('TUNNEL_PROFILE_INVALID');
  // The caller supplies only a validated profile id, never an arbitrary path.
  // Windows supervisors deliberately bind APPDATA to the selected owner profile;
  // Linux follows the same XDG_CONFIG_HOME rule as autostart-linux.sh.
  let directory;
  if (process.platform === 'win32') {
    const home = os.homedir();
    if (!path.isAbsolute(home)) fail('TUNNEL_PROFILE_HOME_REQUIRED');
    const roaming = path.join(home, 'AppData', 'Roaming');
    const appData = process.env.APPDATA;
    if (typeof appData !== 'string' || !path.isAbsolute(appData)
        || path.resolve(appData).toLowerCase() !== path.resolve(roaming).toLowerCase())
      fail('TUNNEL_PROFILE_CONFIG_ROOT_INVALID');
    directory = path.join(roaming, 'tunnel-client');
  } else {
    // POSIX os.homedir() trusts HOME. Bind to the OS passwd record instead;
    // HOME and XDG_CONFIG_HOME are ambient and may be attacker-controlled.
    let nativeHome;
    try { nativeHome = os.userInfo().homedir; }
    catch { fail('TUNNEL_PROFILE_HOME_REQUIRED'); }
    if (typeof nativeHome !== 'string' || !path.isAbsolute(nativeHome))
      fail('TUNNEL_PROFILE_HOME_REQUIRED');
    const home = path.resolve(nativeHome);
    const ambientHome = process.env.HOME;
    if (ambientHome && (typeof ambientHome !== 'string'
        || path.resolve(ambientHome) !== home)) fail('TUNNEL_PROFILE_HOME_REQUIRED');
    const configuredRoot = process.env.XDG_CONFIG_HOME;
    const requestedRoot = configuredRoot || path.join(home, '.config');
    if (typeof requestedRoot !== 'string' || !path.isAbsolute(requestedRoot))
      fail('TUNNEL_PROFILE_CONFIG_ROOT_INVALID');
    const relative = path.relative(home, path.resolve(requestedRoot));
    if (!relative || relative === '..' || relative.startsWith('..' + path.sep)
        || path.isAbsolute(relative) || relative.length > 1024)
      fail('TUNNEL_PROFILE_CONFIG_ROOT_INVALID');
    const parts = relative.split(path.sep);
    if (parts.length > 16) fail('TUNNEL_PROFILE_CONFIG_ROOT_INVALID');
    // Validate attacker-supplied syntax before checking owner directory metadata;
    // owner admission still occurs before directory enumeration and child effects.
    assertPosixOwnerPrivateDirectory(home);
    // Never use the environment-derived path for filesystem I/O. Select only
    // real direct-child directory entries under the trusted OS owner home.
    let cursor = home;
    for (const piece of parts) {
      if (!piece || piece === '.' || piece === '..') fail('TUNNEL_PROFILE_CONFIG_ROOT_INVALID');
      let children;
      try { children = fs.readdirSync(cursor, { withFileTypes: true }); }
      catch { fail('TUNNEL_PROFILE_UNTRUSTED'); }
      const matches = children.filter(entry => entry.isDirectory() && entry.name === piece);
      if (matches.length !== 1) fail('TUNNEL_PROFILE_UNTRUSTED');
      cursor = path.join(cursor, matches[0].name);
      assertPosixOwnerPrivateDirectory(cursor);
    }
    directory = path.join(cursor, 'tunnel-client');
  }
  const root = path.resolve(directory);
  if (process.platform !== 'win32') assertPosixOwnerPrivateDirectory(root);
  // Resolve only an existing direct child of the owner profile directory. The
  // selected directory entry, not a caller-built path, supplies the filename.
  // The pinned host-config reader still verifies alias, inode, size and race.
  let entries;
  try { entries = fs.readdirSync(root, { withFileTypes: true }); }
  catch { fail('TUNNEL_PROFILE_UNTRUSTED'); }
  const wanted = profile + '.yaml';
  const matches = entries.filter(entry => entry.isFile()
    && (process.platform === 'win32'
      ? entry.name.toLowerCase() === wanted.toLowerCase()
      : entry.name === wanted));
  if (matches.length !== 1) fail('TUNNEL_PROFILE_NOT_FOUND');
  const leaf = matches[0].name;
  if (path.basename(leaf) !== leaf) fail('TUNNEL_PROFILE_INVALID');
  const target = path.resolve(root, leaf);
  if (path.dirname(target) !== root) fail('TUNNEL_PROFILE_INVALID');
  return target;
}
let profileText = '';
if (cfg.profile) {
  if (typeof process.env.CONTROL_PLANE_API_KEY !== 'string'
      || !process.env.CONTROL_PLANE_API_KEY.trim()) fail('TUNNEL_CHILD_CREDENTIAL_REQUIRED');
  // Select an actual owner-local profile entry, then bind the opened YAML
  // to the owner-scoped nofollow file reader instead of the host JSON reader.
  let loaded;
  try {
    loaded = await readBoundOwnerTunnelProfile({
      explicitProfilePath: ownerTunnelProfilePath(cfg.profile)
    });
  } catch (error) {
    fail(typeof error?.code === 'string' ? error.code : 'TUNNEL_PROFILE_UNTRUSTED');
  }
  profileText = loaded.configRaw;
} else if (typeof process.env.CONTROL_PLANE_API_KEY === 'string'
    && process.env.CONTROL_PLANE_API_KEY.trim()) {
  fail('TUNNEL_PROFILE_REQUIRED');
}
const childEnv = nativeTunnelChildEnvironment(
  cfg.profile ? process.env.CONTROL_PLANE_API_KEY : null,
  process.env,
  profileText,
  process.platform
);
const startedAt = new Date().toISOString();
let child = null;
let fd = null;
let currentBytes = 0;
let rotations = 0;
let lastRotationAt = null;
let closing = false;
let fatal = null;

// The logger is invoked with owner-supplied absolute paths, but neither a
// symlinked ancestor nor a leaf alias may redirect its output to another
// owner's data. Inspect the *raw* components before path.dirname normalizes
// them. Re-check after creation and before opening a file.
function assertSafeLoggerPath(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || file.includes('\0'))
    fail('LOG_OUTPUT_ALIAS_DENIED');
  const root = path.parse(file).root;
  const segments = file.slice(root.length)
    .split(process.platform === 'win32' ? /[\\/]/ : /\//).filter(Boolean);
  if (!segments.length || segments.some(s => s === '.' || s === '..'))
    fail('LOG_OUTPUT_ALIAS_DENIED');
  let cursor = root;
  for (const segment of segments.slice(0, -1)) {
    cursor = path.join(cursor, segment);
    let info;
    try { info = fs.lstatSync(cursor); }
    catch (error) { if (error?.code === 'ENOENT') continue; throw error; }
    if (!info.isDirectory() || info.isSymbolicLink())
      fail('LOG_OUTPUT_ALIAS_DENIED');
  }
  let leaf;
  try { leaf = fs.lstatSync(file); }
  catch (error) { if (error?.code === 'ENOENT') return; throw error; }
  if (!leaf.isFile() || leaf.isSymbolicLink() || leaf.nlink !== 1
      || (process.platform !== 'win32' && leaf.uid !== process.getuid()))
    fail('LOG_OUTPUT_FILE_UNSAFE');
}
function mkdirPrivate(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    // Open first and use the exact directory handle for inspection and chmod.
    const dfd = fs.openSync(dir, fs.constants.O_RDONLY |
      (fs.constants.O_DIRECTORY ?? 0) | (fs.constants.O_NOFOLLOW ?? 0));
    try {
      const live = fs.fstatSync(dfd), info = fs.lstatSync(dir);
      if (!live.isDirectory() || !info.isDirectory() || info.isSymbolicLink()
          || live.dev !== info.dev || live.ino !== info.ino
          || live.uid !== process.getuid()) fail('LOG_OUTPUT_ALIAS_DENIED');
      fs.fchmodSync(dfd, 0o700);
    } finally { fs.closeSync(dfd); }
  } else {
    const info = fs.lstatSync(dir);
    if (!info.isDirectory() || info.isSymbolicLink())
      fail('LOG_OUTPUT_ALIAS_DENIED');
    try { fs.chmodSync(dir, 0o700); } catch {}
  }
}

assertSafeLoggerPath(cfg.logFile);
assertSafeLoggerPath(cfg.statusFile);
mkdirPrivate(path.dirname(cfg.logFile));
mkdirPrivate(path.dirname(cfg.statusFile));
assertSafeLoggerPath(cfg.logFile);
assertSafeLoggerPath(cfg.statusFile);

// Keep the checked owner-private directory alive throughout the logger's
// lifetime. Linux /proc/self/fd resolves beneath this inode even if the
// originally admitted pathname is renamed and replaced after validation.
// Public status JSON still reports cfg.logFile rather than an ephemeral fd.
const pinnedDirectories = [];
function pinOutputFile(file) {
  if (process.platform !== 'linux') return file;
  const dir = path.dirname(file);
  const dirFd = fs.openSync(dir, fs.constants.O_RDONLY
    | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW
    | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const current = fs.fstatSync(dirFd);
    assertSafeLoggerPath(file);
    const first = fs.lstatSync(dir);
    if (!first.isDirectory() || first.isSymbolicLink()
      || !current.isDirectory() || first.dev !== current.dev
      || first.ino !== current.ino || current.uid !== process.getuid()
      || (current.mode & 0o077) !== 0)
      fail('LOG_OUTPUT_ALIAS_DENIED');
    const latest = fs.lstatSync(dir);
    if (!latest.isDirectory() || latest.isSymbolicLink()
      || latest.dev !== current.dev || latest.ino !== current.ino)
      fail('LOG_OUTPUT_ALIAS_DENIED');
    pinnedDirectories.push(dirFd);
    return path.posix.join('/proc/self/fd', String(dirFd), path.basename(file));
  } catch (error) {
    fs.closeSync(dirFd);
    throw error;
  }
}
const ioLogFile = pinOutputFile(cfg.logFile);
const ioStatusFile = pinOutputFile(cfg.statusFile);
process.once('exit', () => {
  for (const dirFd of pinnedDirectories) {
    try { fs.closeSync(dirFd); } catch {}
  }
});

function archivePath(index) {
  return ioLogFile + '.' + index + '.gz';
}

function countArchives() {
  let n = 0;
  for (let i = 1; i <= cfg.maxFiles; i += 1) if (fs.existsSync(archivePath(i))) n += 1;
  return n;
}

function writeStatus(active, extra = {}) {
  assertSafeLoggerPath(cfg.statusFile);
  const body = {
    schema: 1,
    active,
    wrapperPid: process.pid,
    childPid: child?.pid ?? null,
    logFile: cfg.logFile,
    currentBytes,
    maxBytes: cfg.maxBytes,
    maxFiles: cfg.maxFiles,
    archivedFiles: countArchives(),
    rotations,
    startedAt,
    lastRotationAt,
    ...extra
  };
  const tmp = ioStatusFile + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(body, null, 2) + '\n', { mode: 0o600, flag:'wx' });
  try {
    const f = fs.openSync(tmp, 'r');
    try { fs.fsyncSync(f); } finally { fs.closeSync(f); }
  } catch {}
  fs.renameSync(tmp, ioStatusFile);
  // The atomic rename preserves the owner-private temporary inode's mode.
  // Avoid chmod by pathname after rename: that could follow a swapped link.
}

function openCurrent() {
  if (fd !== null) return;
  assertSafeLoggerPath(cfg.logFile);
  fd = fs.openSync(ioLogFile, fs.constants.O_WRONLY | fs.constants.O_APPEND |
    fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW ?? 0), 0o600);
  const info = fs.fstatSync(fd);
  if (!info.isFile() || info.nlink !== 1 ||
      (process.platform !== 'win32' && info.uid !== process.getuid())) {
    fs.closeSync(fd); fd = null; fail('LOG_OUTPUT_FILE_UNSAFE');
  }
  if (process.platform !== 'win32') fs.fchmodSync(fd, 0o600);
  currentBytes = info.size;
}

function closeCurrent() {
  if (fd === null) return;
  try { fs.fsyncSync(fd); } catch {}
  try { fs.closeSync(fd); } catch {}
  fd = null;
}

function readTail(file, maxBytes) {
  // Allocate from the size of the actual open regular file, not an
  // earlier pathname lookup. Bound the allocation at its point of use.
  const source = fs.openSync(file, fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const stat = fs.fstatSync(source);
    if (!stat.isFile()) throw new Error('LOG_TAIL_NOT_REGULAR');
    const length = Math.min(stat.size, maxBytes);
    if (!Number.isSafeInteger(length) || length < 0 || length > 67108864)
      throw new Error('LOG_TAIL_LIMIT');
    const start = stat.size - length;
    const buf = Buffer.alloc(length);
    if (length === 0) return buf;
    let offset = 0;
    while (offset < length) {
      const count = fs.readSync(source, buf, offset, length - offset, start + offset);
      if (count === 0) throw new Error('LOG_TAIL_SHORT_READ');
      offset += count;
    }
    return buf;
  } finally {
    fs.closeSync(source);
  }
}

function rotateArchives() {
  const oldest = archivePath(cfg.maxFiles);
  try { fs.rmSync(oldest, { force: true }); } catch {}
  for (let i = cfg.maxFiles - 1; i >= 1; i -= 1) {
    const from = archivePath(i);
    const to = archivePath(i + 1);
    if (!fs.existsSync(from)) continue;
    fs.renameSync(from, to);
  }
}

function rotateCurrent(reason) {
  closeCurrent();
  if (fs.existsSync(ioLogFile)) {
    const recent = readTail(ioLogFile, cfg.maxBytes);
    rotateArchives();
    const compressed = gzipSync(recent, { level: 6 });
    const tmp = archivePath(1) + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, compressed, { mode: 0o600 });
    const verify = fs.readFileSync(tmp);
    if (!verify.equals(compressed) || !gunzipSync(verify).equals(recent)) {
      fs.rmSync(tmp, { force: true });
      throw new Error('LOG_ARCHIVE_VERIFICATION_FAILED');
    }
    fs.renameSync(tmp, archivePath(1));
    fs.rmSync(ioLogFile, { force: true });
    rotations += 1;
    lastRotationAt = new Date().toISOString();
  }
  openCurrent();
  writeStatus(true, { lastRotationReason: reason });
}

function ensureStartupBound() {
  assertSafeLoggerPath(cfg.logFile);
  if (!fs.existsSync(ioLogFile)) return;
  const size = fs.statSync(ioLogFile).size;
  if (size > cfg.maxBytes) rotateCurrent('startup-legacy-oversize');
}

function writeChunk(chunk) {
  if (fatal) return;
  const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  let offset = 0;
  try {
    openCurrent();
    while (offset < data.length) {
      if (currentBytes >= cfg.maxBytes) rotateCurrent('size');
      const room = Math.max(1, cfg.maxBytes - currentBytes);
      const end = Math.min(data.length, offset + room);
      const slice = data.subarray(offset, end);
      fs.writeSync(fd, slice);
      currentBytes += slice.length;
      offset = end;
    }
  } catch (error) {
    fatal = error;
    try { child?.kill('SIGTERM'); } catch {}
  }
}

function forward(signal) {
  if (closing) return;
  closing = true;
  try {
    if (child && child.exitCode === null) child.kill(signal);
  } catch {}
  setTimeout(() => {
    try {
      if (child && child.exitCode === null) child.kill('SIGKILL');
    } catch {}
  }, 5000).unref();
}

process.on('SIGTERM', () => forward('SIGTERM'));
process.on('SIGINT', () => forward('SIGINT'));

ensureStartupBound();
openCurrent();
writeStatus(true, { lastRotationReason: rotations ? 'startup-legacy-oversize' : null });

const exe = cfg.executable;
const args = cfg.child;
// The shared builder admits only OS runtime values, one verified credential,
// and environment names explicitly referenced by this pinned owner profile.
child = spawn(exe, args, {
  stdio: ['ignore', 'pipe', 'pipe'],
  shell: false,
  windowsHide: true,
  env: childEnv
});
delete process.env.CONTROL_PLANE_API_KEY;
delete process.env.OPENAI_API_KEY;
child.once('spawn', () => { delete childEnv.CONTROL_PLANE_API_KEY; });
child.once('error', () => { delete childEnv.CONTROL_PLANE_API_KEY; });
writeStatus(true, { lastRotationReason: rotations ? 'startup-legacy-oversize' : null });

child.stdout.on('data', writeChunk);
child.stderr.on('data', writeChunk);
child.once('error', (error) => {
  fatal = fatal ?? error;
});
child.once('close', (code, signal) => {
  closeCurrent();
  const final = fatal ? 'LOGGER_FAILURE' : 'CHILD_EXIT';
  try {
    writeStatus(false, {
      lastExitCode: code,
      lastSignal: signal,
      terminalReason: final,
      errorCode: fatal?.code ?? null,
      errorMessage: fatal ? String(fatal.message || fatal).slice(0, 500) : null
    });
  } catch {}
  process.exitCode = fatal ? 70 : (Number.isInteger(code) ? code : 1);
});
