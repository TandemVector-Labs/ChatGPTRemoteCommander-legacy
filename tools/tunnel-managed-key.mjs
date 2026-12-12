import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

// Executable digests were extracted from the individually SHA256-verified,
// pinned v0.0.15 upstream release archives (not from local install metadata).
const PINNED = Object.freeze({
  'linux:x64': ['linux-amd64', 'tunnel-client', '286769f6b1b1837e89896b4684a3ec59c919f860fa2bc159442e3839b6468711'],
  'linux:arm64': ['linux-arm64', 'tunnel-client', '7764a78fc39ee04d1fc2ae74436df019d85de2a9d93de7c82030e14ef5ae93a0'],
  'win32:x64': ['windows-amd64', 'tunnel-client.exe', '1946de55a038313a9b9b2458d05fe1719fa9cf1f20a94dd5f38fc26a98bfdd42'],
  'win32:arm64': ['windows-arm64', 'tunnel-client.exe', '420a3a5536c0f598b9e6216f9b0c9324214f24eb8f3a61d7203d76163c266871']
});
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const samePath = (a, b) => process.platform === 'win32'
  ? path.normalize(a).toLowerCase() === path.normalize(b).toLowerCase()
  : path.normalize(a) === path.normalize(b);

export function isManagedTunnelInvocation(args) {
  if (!Array.isArray(args) || (args.length !== 7 && (process.platform !== 'linux' || args.length !== 9))) return false;
  const [verb, profileFlag, profile, dirFlag, profileDir, logFlag, logValue, ...remaining] = args;
  if (verb !== 'run' || profileFlag !== '--profile' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(profile)
      || dirFlag !== '--profile-dir' || typeof profileDir !== 'string'
      || !path.isAbsolute(profileDir) || /[\u0000\r\n]/.test(profileDir) || profileDir.length > 4096
      || logFlag !== '--log.file' || logValue !== 'stdout') return false;
  return process.platform === 'linux'
    ? (remaining.length === 0 || (remaining.length === 2 && remaining[0] === '--log.level' && remaining[1] === 'warn'))
    : process.platform === 'win32' && remaining.length === 0;
}

export function isApprovedManagedTunnel(executable, args) {
  try {
    const entry = PINNED[process.platform + ':' + process.arch];
    if (!entry || typeof executable !== 'string' || !path.isAbsolute(executable)
        || !isManagedTunnelInvocation(args)) return false;
    const tools = path.join(ROOT, 'tools');
    const folder = path.join(tools, 'tunnel-client-v0.0.15-' + entry[0]);
    const approvedPath = path.join(folder, entry[1]);
    if (!samePath(executable, approvedPath)
        || !samePath(fs.realpathSync.native(ROOT), ROOT)
        || !samePath(fs.realpathSync.native(approvedPath), approvedPath)) return false;
    for (const candidate of [ROOT, tools, folder, approvedPath]) {
      if (fs.lstatSync(candidate).isSymbolicLink()) return false;
    }
    const pin = JSON.parse(fs.readFileSync(path.join(tools, 'tunnel-client-pin.json'), 'utf8'));
    if (pin.version !== '0.0.15' || pin.releaseTag !== 'v0.0.15'
        || pin.upstreamCommit !== 'a390c168ff1b2d14e73a95991c186c6aba3ff5a0'
        || pin.sha256sumsSha256 !== '8a32bbcd724468f1874f12d5b0dedb6e6b07dfe5aa323cf5b4c070a5a81b0b4e') return false;
    const before = fs.statSync(approvedPath);
    if (!before.isFile() || before.size < 1024 * 1024 || before.size > 100 * 1024 * 1024) return false;
    if (process.platform === 'linux' && typeof process.getuid === 'function'
        && before.uid !== process.getuid() && before.uid !== 0) return false;
    const digest = createHash('sha256').update(fs.readFileSync(approvedPath)).digest('hex');
    const after = fs.statSync(approvedPath);
    return before.size === after.size && before.mtimeMs === after.mtimeMs
      && before.ino === after.ino && digest === entry[2];
  } catch {
    // All unrecognized platforms, unresolved aliases and malformed installs fail closed.
    return false;
  }
}

export function sanitizedTunnelChildEnv(parent, verifiedManagedTunnel = false) {
  const childEnv = { ...parent };
  const key = childEnv.CONTROL_PLANE_API_KEY;
  delete childEnv.CONTROL_PLANE_API_KEY;
  delete childEnv.OPENAI_API_KEY;
  if (verifiedManagedTunnel) {
    if (typeof key !== 'string' || !key || key.length > 16384 || /[\u0000\r\n]/.test(key)) {
      throw new Error('MANAGED_TUNNEL_CREDENTIAL_UNAVAILABLE');
    }
    childEnv.CONTROL_PLANE_API_KEY = key;
  }
  return childEnv;
}
