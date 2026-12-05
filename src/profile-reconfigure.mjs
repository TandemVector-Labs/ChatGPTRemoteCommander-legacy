import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { buildProfileInstance, validateInstanceRecord } from './profile-instances.mjs';
import { readPinnedConfigInputSync } from './pinned-file-read-sync.mjs';

const readInput=file=>readPinnedConfigInputSync(file,'PROFILE_RECONFIGURE_INPUT_UNTRUSTED');

function atomicWrite(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = file + '.tmp-' + process.pid + '-' + Date.now().toString(36);
  fs.writeFileSync(temp, text, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temp, file);
}
function stamp() { return new Date().toISOString().replaceAll(':','-') + '-' + process.pid; }

export function reconfigureProfileInstance({
  profile,
  stateDirectory,
  baseConfigPath,
  powerMode,
  guiControl,
  allowedRoots,
  disableCapabilities = [],
  enableCapabilities = []
}) {
  if (guiControl === true && powerMode === false) throw new Error('PROFILE_RECONFIGURE_GUI_REQUIRES_POWER');
  if (typeof stateDirectory !== 'string' || !path.isAbsolute(stateDirectory)) throw new Error('PROFILE_RECONFIGURE_STATE_REQUIRED');
  const configFile = path.join(stateDirectory, 'config.json');
  const recordFile = path.join(stateDirectory, 'instance.json');
  if (!fs.existsSync(configFile) || !fs.existsSync(recordFile)) throw new Error('PROFILE_RECONFIGURE_INSTANCE_MISSING');

  const beforeConfig = readInput(configFile);
  const beforeRecord = readInput(recordFile);
  const oldConfigText = beforeConfig.toString('utf8');
  const oldConfig = JSON.parse(oldConfigText);
  const oldRecord = validateInstanceRecord(JSON.parse(beforeRecord.toString('utf8')));
  if (oldRecord.configSha256 !== createHash('sha256').update(oldConfigText, 'utf8').digest('hex')) throw new Error('PROFILE_RECONFIGURE_STALE_CONFIG_HASH');
  if (oldRecord.profile !== profile || oldConfig.instance?.profile !== profile || oldConfig.instance?.isolated !== true) throw new Error('PROFILE_RECONFIGURE_IDENTITY_MISMATCH');
  if (Number(oldConfig.port) !== Number(oldRecord.mcpPort)) throw new Error('PROFILE_RECONFIGURE_PORT_MISMATCH');
  const baseConfig = JSON.parse(readInput(baseConfigPath).toString('utf8'));
  const roots = allowedRoots?.length ? allowedRoots : oldConfig.allowedRoots;
  const built = buildProfileInstance({
    baseConfig,
    existingConfig: oldConfig,
    profile,
    port: oldRecord.mcpPort,
    stateDirectory,
    allowedRoots: roots,
    powerMode,
    guiControl,
    disableCapabilities,
    enableCapabilities
  });
  const nextRecord = { ...built.record, configPath: configFile };

  if (built.config.durableWorkflows.directory !== oldConfig.durableWorkflows?.directory) {
    throw new Error('PROFILE_RECONFIGURE_MEMORY_PATH_CHANGED');
  }
  if (built.config.runtimeState !== oldConfig.runtimeState) throw new Error('PROFILE_RECONFIGURE_RUNTIME_PATH_CHANGED');

  if(!readInput(configFile).equals(beforeConfig)||!readInput(recordFile).equals(beforeRecord))
    throw Error('PROFILE_RECONFIGURE_STALE_CONFIG_HASH');
  const backupRoot = path.join(stateDirectory, 'backups');
  fs.mkdirSync(backupRoot, { recursive: true, mode: 0o700 });
  // The timestamp + pid is diagnostic, not a unique filename. Reserve a
  // fresh private directory atomically so same-millisecond reconfigurations
  // cannot overwrite or collide with each other's exclusive snapshots.
  const backupDir = fs.mkdtempSync(path.join(backupRoot, 'reconfigure-' + stamp() + '-'));
  fs.writeFileSync(path.join(backupDir, 'config.json'),beforeConfig,{flag:'wx',mode:0o600});
  fs.writeFileSync(path.join(backupDir, 'instance.json'),beforeRecord,{flag:'wx',mode:0o600});
  try {
    atomicWrite(configFile, built.json);
    atomicWrite(recordFile, JSON.stringify(nextRecord, null, 2) + '\n');
    const checkRecord = validateInstanceRecord(JSON.parse(readInput(recordFile).toString('utf8')));
    if (checkRecord.configSha256 !== built.configSha256) throw new Error('PROFILE_RECONFIGURE_RECORD_HASH_MISMATCH');
    const afterConfig = readInput(configFile).toString('utf8');
    if (afterConfig !== built.json) throw new Error('PROFILE_RECONFIGURE_CONFIG_WRITE_MISMATCH');
    return {
      profile,
      mcpPort: oldRecord.mcpPort,
      backupDir,
      oldConfigSha256: oldRecord.configSha256,
      newConfigSha256: built.configSha256,
      powerMode: built.config.powerMode.enabled === true,
      guiControl: built.config.powerMode.guiControl?.enabled === true,
      capabilityProfile: built.config.capabilityProfile,
      durableWorkflows: built.config.durableWorkflows.enabled === true,
      supervisorRecycleRequired: oldRecord.configSha256 !== built.configSha256
    };
  } catch (error) {
    atomicWrite(configFile, beforeConfig.toString('utf8'));
    atomicWrite(recordFile, beforeRecord.toString('utf8'));
    throw error;
  }
}
