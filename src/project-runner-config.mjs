import fs from 'node:fs';
import path from 'node:path';
import { codexLaunchAuthorized, isCodexExecutable } from './no-codex-policy.mjs';

const RUNNER_ALLOWED_TOOLS = Object.freeze([
  'list_directory','read_text','file_info','write_text','create_directory'
]);

function clone(value) { return JSON.parse(JSON.stringify(value ?? {})); }

// A provider may be configured through a benign-looking symlink or an
// aliased ancestor directory. Apply the same forbidden-provider policy to
// its canonical executable, not only to the caller-supplied path spelling.
// This is an admission check; the execution layer must still pin the binary
// against replacement between admission and launch.
function executableReferencesCodex(file) {
  if (isCodexExecutable(file)) return true;
  if (typeof file !== 'string' || !file || file.includes('\0')) return false;
  try { return isCodexExecutable(fs.realpathSync.native(file)); }
  catch { return false; }
}

function executableFile(file, platform = process.platform) {
  if (typeof file !== 'string' || !file || file.includes('\0')) return false;
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile()) return false;
    if (platform !== 'win32') fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// Explicit local Codex runner admission must not trust a file merely because
// a configured name resolves and has the execute bit. Check the actual binary
// and its directory custody as well as symlink ownership. A safe owner-managed
// symlink to a protected binary remains supported.
function ownerControlledCodexFile(file, platform) {
  // The platform hint may be supplied by a caller: it never authorizes
  // skipping the executable custody checks of the running host.
  if (platform !== process.platform) return false;
  if (!executableFile(file, process.platform)) return false;
  try {
    const canonical=fs.realpathSync.native(file);
    const binary=fs.lstatSync(canonical);
    if (!binary.isFile()||binary.isSymbolicLink()) return false;
    if (platform==='win32') return true; // Windows token/ACL/signer admission is separate.
    const uid=process.getuid?.();
    if (!Number.isSafeInteger(uid)||uid<0) return false;
    const ownerControlled=st=>st.uid===uid||st.uid===0;
    if (!ownerControlled(binary)||(binary.mode&0o022)!==0) return false;
    const entry=fs.lstatSync(file);
    if (!ownerControlled(entry)||(!entry.isFile()&&!entry.isSymbolicLink())) return false;
    for (const leaf of [path.resolve(file),canonical]) {
      for (let dir=path.dirname(leaf);;dir=path.dirname(dir)) {
        const st=fs.lstatSync(dir);
        if (!st.isDirectory()||st.isSymbolicLink()||!ownerControlled(st)) return false;
        // A root-owned, sticky /tmp is expected; other writable parents are
        // mutable by a different principal and cannot anchor an executable.
        if ((st.mode&0o022)!==0&&!(st.uid===0&&(st.mode&0o1000)!==0)) return false;
        if (path.dirname(dir)===dir) break;
      }
    }
    return true;
  }catch{return false;}
}

export function discoverQualifiedProjectProvider() {
  return {
    status: 'FORBIDDEN',
    kind: 'codex',
    version: null,
    executable: null,
    reason: 'NO_CODEX_VIA_COMMANDER'
  };
}

function disableRunner(existing, reason = 'NO_AUTOMATIC_MODEL_PROVIDER') {
  const current = existing && typeof existing === 'object' && !Array.isArray(existing) ? clone(existing) : {};
  const currentProvider = current.provider && typeof current.provider === 'object' && !Array.isArray(current.provider)
    ? clone(current.provider) : {};
  const codex = current.kind === 'codex' || currentProvider.kind === 'codex'
    || executableReferencesCodex(current.executable) || executableReferencesCodex(currentProvider.executable);
  return {
    ...current,
    ...(codex ? { kind: 'disabled' } : {}),
    enabled: false,
    autoTick: false,
    provider: codex
      ? { kind: 'disabled', reason: 'NO_CODEX_VIA_COMMANDER' }
      : (Object.keys(currentProvider).length ? currentProvider : { kind: 'disabled', reason })
  };
}

function normalizedExplicitRunner(existing) {
  const current = clone(existing);
  const provider = clone(current.provider);
  return {
    ...current,
    enabled: true,
    autoTick: current.autoTick === true,
    provider: {
      ...provider,
      timeoutMs: Math.min(Number.isSafeInteger(Number(provider.timeoutMs)) ? Number(provider.timeoutMs) : 30_000, 30_000),
      maxOutputBytes: Number.isSafeInteger(Number(provider.maxOutputBytes))
        ? Math.min(Math.max(Number(provider.maxOutputBytes), 64), 16 * 1024 * 1024)
        : 2 * 1024 * 1024
    },
    allowedTools: Array.isArray(current.allowedTools) && current.allowedTools.length
      ? [...current.allowedTools] : [...RUNNER_ALLOWED_TOOLS],
    maxActions: Number.isSafeInteger(Number(current.maxActions)) ? Number(current.maxActions) : 32,
    maxDurationMs: Number.isSafeInteger(Number(current.maxDurationMs)) ? Number(current.maxDurationMs) : 300_000,
    maxPlannerCalls: Number.isSafeInteger(Number(current.maxPlannerCalls)) ? Number(current.maxPlannerCalls) : 128,
    adaptive: {
      enabled: current.adaptive?.enabled === true,
      maxExtensions: Number.isSafeInteger(Number(current.adaptive?.maxExtensions))
        ? Number(current.adaptive.maxExtensions) : 4
    },
    // Absence of team means single-planner mode. Never silently add workers
    // during configuration migration, update, or normalization.
    ...(current.team == null ? {} : { team: current.team }),
    worker: {
      enabled: current.worker?.enabled === true,
      // Preserve an omitted optional limit exactly. Adding a new default here
      // changes an authorized running policy and blocks candidate continuity.
      ...(Object.hasOwn(current.worker ?? {}, 'maxArtifactBytes')
        ? {maxArtifactBytes:Number.isSafeInteger(current.worker.maxArtifactBytes)
          ? current.worker.maxArtifactBytes : 65_536}
        : {})
    }
  };
}

export function mergeExplicitOwnerRunnerPolicy(activeConfig, canonicalConfig, { platform = process.platform } = {}) {
  const active = clone(activeConfig);
  const activeRunner = active?.durableWorkflows?.runner;
  const legacyPolicyDisabled = activeRunner?.enabled !== true
    && activeRunner?.provider?.kind === 'disabled'
    && activeRunner?.provider?.reason === 'NO_CODEX_VIA_COMMANDER';
  if (!legacyPolicyDisabled) {
    return { config: active, merged: false, status: 'ACTIVE_POLICY_PRESERVED' };
  }

  const canonical = applyProjectRunnerConfig(canonicalConfig, { platform });
  if (canonical.status !== 'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER') {
    return { config: active, merged: false, status: 'CANONICAL_OWNER_RUNNER_NOT_AUTHORIZED' };
  }

  active.durableWorkflows ??= {};
  active.durableWorkflows.runner = clone(canonical.config.durableWorkflows.runner);
  const verified = applyProjectRunnerConfig(active, { platform });
  if (verified.status !== 'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER') {
    return { config: clone(activeConfig), merged: false, status: 'ACTIVE_AUTHORITY_REJECTED_OWNER_RUNNER' };
  }
  return {
    config: verified.config,
    merged: true,
    status: 'RECOVERED_EXPLICIT_OWNER_CODEX_PROVIDER'
  };
}

// Authorization only consumes the explicitly relevant owner policy fields.
// Runtime/delivery paths, device labels and allowedRoots are NOT evidence of
// authority. Keep those data fields in the returned config without carrying
// them into the executable admission decision.
export function applyProjectRunnerBoundary(config, opts) {
  const policy={
    capabilityProfile:config?.capabilityProfile,
    powerMode:{enabled:config?.powerMode?.enabled===true,codexControl:config?.powerMode?.codexControl},
    durableWorkflows:{
      enabled:config?.durableWorkflows?.enabled,
      runner:config?.durableWorkflows?.runner
    }
  };
  const evaluated=applyProjectRunnerConfig(policy,opts);
  const workflows={...(config?.durableWorkflows??{})};
  if(Object.hasOwn(evaluated.config.durableWorkflows,'runner'))
    workflows.runner=evaluated.config.durableWorkflows.runner;
  return {...evaluated,config:{...config,durableWorkflows:workflows}};
}
export function applyProjectRunnerConfig(config, { platform = process.platform } = {}) {
  const next = clone(config);
  next.durableWorkflows ??= {};
  const profile = next.capabilityProfile ?? {};
  const disabled = new Set(Array.isArray(profile.disabledCapabilities) ? profile.disabledCapabilities : []);
  // Native-broker FULL_ACCESS requests the same workflow runner policy as
  // FULL_POWER, without authorizing any OS effect or signed Worker grant.
  // Keep the installed owner's broker enrollment distinct from this policy.
  const nativeOwnerEnrolled = profile.tier === 'FULL_ACCESS' &&
    profile.source === 'native-broker-verified-enrollment' &&
    profile.persistAcrossUpdates === true &&
    next.powerMode?.enabled === true &&
    next.powerMode?.fullFilesystem === true;
  const authorized = profile.explicitlyAuthorized === true &&
    (profile.tier === 'FULL_POWER' || nativeOwnerEnrolled);

  if (!authorized || disabled.has('workflow.project_engine') || next.durableWorkflows.enabled !== true) {
    if (next.durableWorkflows.runner && typeof next.durableWorkflows.runner === 'object') {
      next.durableWorkflows.runner = disableRunner(next.durableWorkflows.runner,
        disabled.has('workflow.project_engine') ? 'EXPLICITLY_DISABLED' : 'AUTHORITY_DISABLED');
    }
    return {
      config: next,
      status: disabled.has('workflow.project_engine') ? 'EXPLICITLY_DISABLED' : authorized ? 'WORKFLOW_DISABLED' : 'AUTHORITY_DISABLED',
      provider: null
    };
  }

  const existing = next.durableWorkflows.runner;
  const provider = existing?.provider;
  const executable = provider?.executable;
  const codexConfigured = existing?.kind === 'codex' || provider?.kind === 'codex'
    || executableReferencesCodex(existing?.executable) || executableReferencesCodex(executable);
  if (codexConfigured) {
    const authorizedCodex = existing?.enabled === true
      && provider?.kind === 'codex'
      && isCodexExecutable(executable)
      && ownerControlledCodexFile(executable, platform)
      && codexLaunchAuthorized(next);
    if (authorizedCodex) {
      next.durableWorkflows.runner = normalizedExplicitRunner(existing);
      return {
        config: next,
        status: 'PRESERVED_EXPLICIT_OWNER_CODEX_PROVIDER',
        provider: { kind: 'codex', executable, qualifiedVersion: null }
      };
    }
    next.durableWorkflows.runner = disableRunner(existing, 'NO_CODEX_VIA_COMMANDER');
    return {
      config: next,
      status: 'CODEX_FORBIDDEN',
      provider: { kind: 'disabled', reason: 'NO_CODEX_VIA_COMMANDER' }
    };
  }

  if (existing?.enabled === true && ['command', 'claude'].includes(provider?.kind)
      && executableFile(executable, platform)) {
    next.durableWorkflows.runner = normalizedExplicitRunner(existing);
    return {
      config: next,
      status: 'PRESERVED_EXPLICIT_NON_CODEX_PROVIDER',
      provider: { kind: provider.kind, executable, qualifiedVersion: null }
    };
  }

  if (existing && typeof existing === 'object') {
    next.durableWorkflows.runner = disableRunner(existing, 'NO_AUTOMATIC_MODEL_PROVIDER');
  } else {
    next.durableWorkflows.runner = {
      enabled: false,
      autoTick: false,
      provider: { kind: 'disabled', reason: 'NO_AUTOMATIC_MODEL_PROVIDER' }
    };
  }
  return {
    config: next,
    status: existing?.enabled === true ? 'PROVIDER_MISSING_OR_UNSUPPORTED' : 'NO_AUTOMATIC_MODEL_PROVIDER',
    provider: null
  };
}
