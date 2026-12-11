import { constants } from 'node:fs';
import { open, lstat, realpath } from 'node:fs/promises';
import path from 'node:path';

const PROFILE = /^[A-Za-z0-9_-]{1,64}$/;
const PREFIX = 'rc-native-grant-';
const same = (a, b) => a.dev === b.dev && a.ino === b.ino
  && a.mode === b.mode && a.uid === b.uid && a.gid === b.gid
  && a.nlink === b.nlink && a.size === b.size
  && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;

/**
 * Read exactly one fixed 32-byte secret from systemd LoadCredentialEncrypted.
 * CREDENTIALS_DIRECTORY is supplied by the service manager, not client input.
 * Canonical, descriptor-bound reads are integrity checks, not OS owner grants.
 * UID-sharing owner sessions are NOT independent security principals.
 */
export async function loadNativeGrantCredential(profileId, {
  platform = process.platform,
  credentialsDirectory = process.env.CREDENTIALS_DIRECTORY
} = {}) {
  if (platform !== 'linux') throw new Error('NATIVE_GRANT_LINUX_ONLY');
  if (typeof profileId !== 'string' || !PROFILE.test(profileId)) {
    throw new Error('NATIVE_GRANT_PROFILE_INVALID');
  }
  if (typeof credentialsDirectory !== 'string' ||
      !path.isAbsolute(credentialsDirectory) ||
      path.normalize(credentialsDirectory) !== credentialsDirectory ||
      credentialsDirectory.includes('\0') || credentialsDirectory.length > 4096) {
    throw new Error('NATIVE_GRANT_SERVICE_CREDENTIALS_REQUIRED');
  }
  let canonical, dir;
  try {
    canonical = await realpath(credentialsDirectory);
    if (canonical !== credentialsDirectory) throw new Error('NATIVE_GRANT_CREDENTIAL_DIRECTORY_UNTRUSTED');
    dir = await lstat(canonical, { bigint: true });
    if (!dir.isDirectory() || dir.isSymbolicLink()) {
      throw new Error('NATIVE_GRANT_CREDENTIAL_DIRECTORY_UNTRUSTED');
    }
  } catch (error) {
    if (error?.message === 'NATIVE_GRANT_CREDENTIAL_DIRECTORY_UNTRUSTED') throw error;
    throw new Error('NATIVE_GRANT_SERVICE_CREDENTIALS_UNAVAILABLE');
  }
  const filename = path.join(canonical, PREFIX + profileId);
  let handle;
  const unchanged = async () => {
    const [currentDir, currentFile, currentReal] = await Promise.all([
      lstat(canonical, { bigint: true }),
      lstat(filename, { bigint: true }),
      realpath(credentialsDirectory)
    ]);
    if (currentReal !== canonical || !currentDir.isDirectory()
      || currentDir.isSymbolicLink() || !same(dir, currentDir)
      || !currentFile.isFile() || currentFile.isSymbolicLink() || currentFile.nlink !== 1n
      || currentFile.size !== 32n) throw new Error('NATIVE_GRANT_CREDENTIAL_CHANGED');
    return currentFile;
  };
  try {
    const before = await unchanged();
    handle = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
      | (constants.O_NONBLOCK ?? 0));
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || !same(before, opened)) {
      throw new Error('NATIVE_GRANT_CREDENTIAL_CHANGED');
    }
    const buffer = Buffer.alloc(33);
    try {
      const { bytesRead } = await handle.read(buffer, 0, 33, 0);
      if (bytesRead !== 32 || !same(opened, await handle.stat({ bigint: true }))
        || !same(opened, await unchanged())) {
        throw new Error('NATIVE_GRANT_CREDENTIAL_CHANGED');
      }
      return Buffer.from(buffer.subarray(0, 32));
    } finally { buffer.fill(0); }
  } catch (error) {
    if (error?.message === 'NATIVE_GRANT_CREDENTIAL_CHANGED') throw error;
    throw new Error('NATIVE_GRANT_CREDENTIAL_NOT_DELIVERED');
  } finally { if (handle) await handle.close(); }
}
