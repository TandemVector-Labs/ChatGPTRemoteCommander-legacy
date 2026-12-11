import { spawn,spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { terminateProcessTree } from './platform.mjs';
import { readPinnedFileSync } from './pinned-file-read-sync.mjs';

// Command identity must not be inherited from PATH: stdin can contain an
// owner-sensitive prompt. Windows PowerShell 5.1 is only used as the OS-pinned
// read-only verifier for Microsoft's signed PowerShell 7 executable.
const WINDOWS_NATIVE_PS5='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const WINDOWS_NATIVE_PWSH='C:\\Program Files\\PowerShell\\7\\pwsh.exe';
const WINDOWS_JOB_RUNNER_SHA256='f4fa1c8564b87d45bc0844384816810bebb578b3a815ff87bcc0b4055871f99c';
// The helper must never be executed from a mutable pathname after validation.
// Bind its execution to these exact bytes, pinned through one inode/handle.
function pinnedWindowsJobRunnerBytes(){
  const script=path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    '..','tools','run-owned-process-tree-windows.ps1');
  const st=fs.lstatSync(script,{bigint:true,throwIfNoEntry:false});
  if(!st?.isFile()||st.isSymbolicLink()||st.nlink!==1n||st.size<1n||st.size>65536n)
    throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT');
  let bytes;
  try { bytes=readPinnedFileSync(script,65536,st,'PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT'); }
  catch { throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT'); }
  if(createHash('sha256').update(bytes).digest('hex')!==WINDOWS_JOB_RUNNER_SHA256)
    throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT');
  return bytes;
}

// Pure boundary: this invocation embeds only the pinned script bytes. The
// on-disk script may be replaced after this point without changing the code
// that PowerShell runs. No new helper file or second open by -File is allowed.
export function encodePinnedWindowsJobRunner(bytes,{
  program,args,cwd,runId,timeoutMs,reportPath
}){
  if(!Buffer.isBuffer(bytes)||createHash('sha256').update(bytes).digest('hex')!==WINDOWS_JOB_RUNNER_SHA256)
    throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT');
  // PowerShell treats typographic quotes as delimiters. Never place untrusted
  // owner paths, arguments or IDs in PowerShell source, even with ASCII quote
  // escaping. Transmit them as UTF-8 JSON bytes behind a Base64 data boundary.
  const compressed=gzipSync(bytes,{level:9}).toString('base64');
  const payload=Buffer.from(JSON.stringify({
    program,cwd,argsJson:JSON.stringify(args),runId,reportPath
  }),'utf8').toString('base64');
  const code=[
    "$ErrorActionPreference='Stop'",
    "$raw=[Convert]::FromBase64String('"+compressed+"')",
    "$payloadJson=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+payload+"'))",
    "$payload=ConvertFrom-Json -InputObject $payloadJson -AsHashtable",
    "$memory=[IO.MemoryStream]::new($raw)",
    "$zip=[IO.Compression.GZipStream]::new($memory,[IO.Compression.CompressionMode]::Decompress)",
    "$reader=[IO.StreamReader]::new($zip,[Text.Encoding]::UTF8)",
    "try { $script=$reader.ReadToEnd() } finally { $reader.Dispose();$zip.Dispose();$memory.Dispose() }",
    "$runner=[ScriptBlock]::Create($script)",
    "& $runner -Program $payload.program -WorkingDirectory $payload.cwd"
      +" -ArgumentsJson $payload.argsJson -RunId $payload.runId"
      +" -TimeoutSeconds "+String(Math.max(1,Math.ceil(timeoutMs/1000)))
      +" -DrainGraceMs 2000 -ReportPath $payload.reportPath"
  ].join('\n');
  const encoded=Buffer.from(code,'utf16le').toString('base64');
  // Windows CreateProcessW command-line bound, including executable/options.
  if(encoded.length>28000)throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE');
  return ['-NoProfile','-NonInteractive','-EncodedCommand',encoded];
}

export function trustedWindowsContainmentPwsh(){
  if(process.platform!=='win32')throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE');
  const canonical=p=>path.win32.normalize(p).toLowerCase();
  for(const name of [
    'C:\\Windows','C:\\Windows\\System32','C:\\Windows\\System32\\WindowsPowerShell',
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0',
    'C:\\Program Files','C:\\Program Files\\PowerShell','C:\\Program Files\\PowerShell\\7'
  ]){
    const st=fs.lstatSync(name,{throwIfNoEntry:false});
    if(!st?.isDirectory()||st.isSymbolicLink()
      ||canonical(fs.realpathSync.native(name))!==canonical(name))
      throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_EXECUTABLE');
  }
  for(const file of [WINDOWS_NATIVE_PS5,WINDOWS_NATIVE_PWSH]){
    const st=fs.lstatSync(file,{throwIfNoEntry:false});
    if(!st?.isFile()||st.isSymbolicLink()||st.nlink<1
      ||(file===WINDOWS_NATIVE_PWSH&&st.nlink!==1)
      ||canonical(fs.realpathSync.native(file))!==canonical(file))
      throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_EXECUTABLE');
  }
  pinnedWindowsJobRunnerBytes();
  const psCode=[
    "$ErrorActionPreference='Stop'",
    "$target='C:\\Program Files\\PowerShell\\7\\pwsh.exe'",
    "$sig=Get-AuthenticodeSignature -LiteralPath $target -ErrorAction Stop",
    "if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation(,|$)'){exit 19}",
    "$allowed=@('S-1-5-18','S-1-5-32-544',([Security.Principal.NTAccount]'NT SERVICE\\TrustedInstaller').Translate([Security.Principal.SecurityIdentifier]).Value)",
    "$danger=([Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership)",
    "foreach($p in @('C:\\Program Files','C:\\Program Files\\PowerShell','C:\\Program Files\\PowerShell\\7',$target)){",
    " $acl=Get-Acl -LiteralPath $p -ErrorAction Stop",
    " foreach($ace in $acl.Access){",
    "  if($ace.AccessControlType -ne 'Allow' -or ([int]($ace.FileSystemRights -band $danger)) -eq 0){continue}",
    "  $sid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value",
    "  if($allowed -notcontains $sid){exit 20}",
    " }",
    "}",
    "[Console]::Out.Write('TRUSTED')"
  ].join('\n');
  const checked=spawnSync(WINDOWS_NATIVE_PS5,['-NoProfile','-NonInteractive','-Command',psCode],{
    encoding:'utf8',windowsHide:true,timeout:10000,maxBuffer:8192,shell:false,
    env:{SystemRoot:'C:\\Windows',windir:'C:\\Windows',PATH:'C:\\Windows\\System32'}
  });
  if(checked.error||checked.signal||checked.status!==0||checked.stdout?.trim()!=='TRUSTED')
    throw commandError('PROCESS_CONTAINMENT_UNTRUSTED_EXECUTABLE');
  return WINDOWS_NATIVE_PWSH;
}

const trustedProofs = new WeakSet();
const BINDING_FIELDS = Object.freeze([
  'workflowId', 'stepId', 'operationId', 'rootFingerprint', 'revision', 'leaseId', 'fencingToken'
]);

function proofPayload(proof) {
  return {
    schema: 1,
    workflowId: proof.workflowId,
    stepId: proof.stepId,
    operationId: proof.operationId,
    rootFingerprint: proof.rootFingerprint,
    revision: proof.revision,
    leaseId: proof.leaseId,
    fencingToken: proof.fencingToken,
    provider: proof.provider,
    runId: proof.runId,
    activeProcesses: proof.activeProcesses,
    verified: proof.verified,
    outcome: proof.outcome,
    cleanupRequired: proof.cleanupRequired,
    completedAt: proof.completedAt
  };
}

function digestProof(proof) {
  return createHash('sha256').update(JSON.stringify(proofPayload(proof))).digest('hex');
}

function validBinding(binding) {
  return !!binding
    && typeof binding.workflowId === 'string' && binding.workflowId.length > 0
    && typeof binding.stepId === 'string' && binding.stepId.length > 0
    && typeof binding.operationId === 'string' && binding.operationId.length > 0
    && /^[a-f0-9]{64}$/.test(binding.rootFingerprint ?? '')
    && Number.isSafeInteger(binding.revision) && binding.revision >= 0
    && /^[a-f0-9]{64}$/.test(binding.leaseId ?? '')
    && Number.isSafeInteger(binding.fencingToken) && binding.fencingToken > 0;
}

function issueTrustedProcessCessationProof(binding, observation) {
  if (!validBinding(binding)) throw new Error('PROCESS_CESSATION_BINDING_INVALID');
  if (!observation || observation.verified !== true || observation.activeProcesses !== 0
    || typeof observation.provider !== 'string' || !observation.provider
    || typeof observation.runId !== 'string' || observation.runId !== binding.operationId
    || typeof observation.outcome !== 'string' || !observation.outcome
    || typeof observation.completedAt !== 'string' || !Number.isFinite(Date.parse(observation.completedAt))) {
    throw new Error('PROCESS_CESSATION_OBSERVATION_INVALID');
  }
  const proof = Object.freeze({
    schema: 1,
    ...Object.fromEntries(BINDING_FIELDS.map(key => [key, binding[key]])),
    provider: observation.provider,
    runId: observation.runId,
    activeProcesses: 0,
    verified: true,
    outcome: observation.outcome,
    cleanupRequired: observation.cleanupRequired === true,
    completedAt: observation.completedAt,
    proofDigest: ''
  });
  const signed = Object.freeze({ ...proof, proofDigest: digestProof(proof) });
  trustedProofs.add(signed);
  return signed;
}

export function isTrustedProcessCessationProof(proof, expectedBinding) {
  if (!proof || typeof proof !== 'object' || !trustedProofs.has(proof) || !validBinding(expectedBinding)) return false;
  if (proof.schema !== 1 || proof.verified !== true || proof.activeProcesses !== 0
    || proof.runId !== expectedBinding.operationId || proof.proofDigest !== digestProof(proof)) return false;
  return BINDING_FIELDS.every(key => proof[key] === expectedBinding[key]);
}

export function serializeProcessCessationProof(proof) {
  if (!proof || typeof proof !== 'object' || !trustedProofs.has(proof)
    || proof.proofDigest !== digestProof(proof)) return null;
  return { ...proof };
}
// Durable receipts are accepted only after the WorkflowStore has verified its hash-chained state.
// This checks integrity and the full operation binding; proofDigest is not a public-key signature.
export function isSerializedProcessCessationProof(proof, expectedBinding) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof) || !validBinding(expectedBinding)) return false;
  const allowed = new Set(['schema', ...BINDING_FIELDS, 'provider', 'runId', 'activeProcesses',
    'verified', 'outcome', 'cleanupRequired', 'completedAt', 'proofDigest']);
  const keys = Object.keys(proof);
  if (keys.length !== allowed.size || keys.some(key => !allowed.has(key))) return false;
  if (proof.schema !== 1 || proof.verified !== true || proof.activeProcesses !== 0
    || typeof proof.provider !== 'string' || !proof.provider
    || typeof proof.runId !== 'string' || proof.runId !== expectedBinding.operationId
    || typeof proof.outcome !== 'string' || !proof.outcome
    || typeof proof.cleanupRequired !== 'boolean'
    || typeof proof.completedAt !== 'string' || !Number.isFinite(Date.parse(proof.completedAt))
    || !/^[a-f0-9]{64}$/.test(proof.proofDigest ?? '')
    || proof.proofDigest !== digestProof(proof)) return false;
  return BINDING_FIELDS.every(key => proof[key] === expectedBinding[key]);
}

function captureProcess(file, args, {
  cwd,
  env,
  timeoutMs = 30000,
  outputLimit = 32768,
  input = null,
  onTimeout = null
} = {}) {
  return new Promise(resolve => {
    let child;
    try {
      child = spawn(file, args, {
        cwd,
        env,
        windowsHide: true,
        shell: false,
        detached: false,
        stdio: [input === null ? 'ignore' : 'pipe', 'pipe', 'pipe']
      });
    } catch (error) {
      resolve({ code: null, signal: null, stdout: '', stderr: '', truncated: false, timedOut: false, spawnError: error });
      return;
    }
    let stdout = '';
    if(input!==null){
      child.stdin.on('error',()=>{});
      child.stdin.end(input);
    }
    let stderr = '';
    let truncated = false;
    let timedOut = false;
    let spawnError = null;
    const collect = (current, chunk) => {
      const value = chunk.toString('utf8');
      if (current.length >= outputLimit) { truncated = true; return current; }
      if (current.length + value.length > outputLimit) truncated = true;
      return current + value.slice(0, Math.max(0, outputLimit - current.length));
    };
    child.stdout?.on('data', chunk => { stdout = collect(stdout, chunk); });
    child.stderr?.on('data', chunk => { stderr = collect(stderr, chunk); });
    child.once('error', error => { spawnError = error; });
    const timer = setTimeout(() => {
      timedOut = true;
      Promise.resolve(onTimeout?.(child)).catch(() => {
        try { if (child.pid) terminateProcessTree(child.pid, { signal: 'SIGKILL' }); } catch {}
      });
    }, timeoutMs);
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, truncated, timedOut, spawnError });
    });
  });
}

function parseProperties(text) {
  const values = {};
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const at = line.indexOf('=');
    if (at > 0) values[line.slice(0, at)] = line.slice(at + 1);
  }
  return values;
}

async function cgroupActiveCount(controlGroup) {
  if (!controlGroup) return 0;
  if (typeof controlGroup !== 'string' || !controlGroup.startsWith('/')) return null;
  const base = '/sys/fs/cgroup';
  const target = path.resolve(base, controlGroup.slice(1));
  if (target !== base && !target.startsWith(base + path.sep)) return null;
  try {
    const raw = await readFile(path.join(target, 'cgroup.procs'), 'utf8');
    return raw.trim() ? raw.trim().split(/\s+/).length : 0;
  } catch (error) {
    if (error?.code === 'ENOENT') return 0;
    return null;
  }
}

function systemdEnvironment(env) {
  const lines = [];
  for (const [key, raw] of Object.entries(env ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    if (raw === undefined || raw === null) continue;
    const value = String(raw);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || /[\0\r\n]/.test(value)) {
      throw Object.assign(new Error('PROCESS_CONTAINMENT_ENV_INVALID'), { workflowCode: 'PROCESS_CONTAINMENT_ENV_INVALID' });
    }
    lines.push(key + '="' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"');
  }
  return lines.join('\n') + '\n';
}

function commandError(code, message = code) {
  return Object.assign(new Error(message), { workflowCode: code });
}

async function runLinuxContained({ program, args, cwd, timeoutMs, outputLimit, env, binding, input }) {
  const uid=process.getuid?.();
  if(!Number.isSafeInteger(uid)||uid<1)throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE');
  const runtimeDir=path.resolve('/run/user',String(uid));
  let runtimeInfo;
  try { runtimeInfo = await stat(runtimeDir); } catch { throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE'); }
  if (!runtimeInfo.isDirectory() || (runtimeInfo.mode & 0o077) !== 0
    || (typeof process.getuid === 'function' && runtimeInfo.uid !== process.getuid())) {
    throw commandError('PROCESS_CONTAINMENT_RUNTIME_DIR_UNSAFE');
  }

  const tempDir = await mkdtemp(path.join(runtimeDir, 'rc-wf-env-'));
  let envFile = path.join(tempDir, 'environment.conf');
  try {
    await chmod(tempDir, 0o700);
    await writeFile(envFile, systemdEnvironment(env), { mode: 0o600, flag: 'wx' });
    const runId = binding.operationId;
    const unitName = 'rc-workflow-' + runId.replace(/[^A-Za-z0-9]/g, '') + '.service';
    const systemdArgs = [
      '--user', '--service-type=exec', '--pipe', '--wait', '--quiet',
      '--unit=' + unitName,
      '--property=ExitType=cgroup',
      '--property=KillMode=control-group',
      '--property=RuntimeMaxSec=' + timeoutMs + 'ms',
      '--property=TimeoutStopSec=2000ms',
      '--property=CollectMode=inactive',
      '--property=EnvironmentFile=' + envFile,
      '--working-directory=' + cwd,
      '--', program, ...args
    ];
    const run = await captureProcess('systemd-run', systemdArgs, {
      cwd,
      env: process.env,
      timeoutMs: timeoutMs + 12000,
      outputLimit,
      input,
      onTimeout: async child => {
        await captureProcess('systemctl', ['--user', 'stop', unitName], {
          cwd, env: process.env, timeoutMs: 5000, outputLimit: 4096
        });
        if (child.pid) terminateProcessTree(child.pid, { signal: 'SIGKILL' });
      }
    });
    if (run.spawnError) throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE', 'systemd-run unavailable: ' + run.spawnError.message);

    const status = await captureProcess('systemctl', [
      '--user', 'show', unitName,
      '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState',
      '-p', 'Result', '-p', 'ControlGroup', '-p', 'ExecMainStatus'
    ], { cwd, env: process.env, timeoutMs: 5000, outputLimit: 8192 });
    const props = parseProperties(status.stdout);
    let activeProcesses = null;
    if (props.LoadState === 'not-found') activeProcesses = 0;
    else if (props.ControlGroup) activeProcesses = await cgroupActiveCount(props.ControlGroup);
    else if (['inactive', 'failed'].includes(props.ActiveState)) activeProcesses = 0;

    const resultKind = props.Result ?? '';
    const stateInactive = props.LoadState === 'not-found'
      || (props.LoadState === 'loaded' && ['inactive', 'failed'].includes(props.ActiveState));
    const resultKnown = ['success', 'exit-code', 'timeout', 'signal', 'watchdog'].includes(resultKind);
    const runCompleted = !run.spawnError && Number.isSafeInteger(run.code);
    const verified = !status.spawnError && !status.timedOut && status.code === 0 && stateInactive
      && ((props.LoadState === 'not-found' && runCompleted)
        || (props.LoadState === 'loaded' && resultKnown && activeProcesses === 0));
    const timedOut = resultKind === 'timeout' || run.timedOut;
    const completedAt = new Date().toISOString();
    const proof = verified ? issueTrustedProcessCessationProof(binding, {
      provider: 'systemd-service-exit-type-cgroup',
      runId,
      activeProcesses: 0,
      verified: true,
      outcome: resultKind || (run.code === 0 ? 'success' : 'unknown'),
      cleanupRequired: timedOut,
      completedAt
    }) : null;

    if (props.LoadState === 'loaded' && props.ActiveState === 'failed') {
      await captureProcess('systemctl', ['--user', 'reset-failed', unitName], {
        cwd, env: process.env, timeoutMs: 3000, outputLimit: 2048
      });
    }

    return {
      program, args, cwd, timeoutMs, timedOut,
      exitCode: run.code, signal: run.signal, stdout: run.stdout, stderr: run.stderr,
      truncated: run.truncated,
      isError: !verified,
      containment: {
        provider: 'systemd-service-exit-type-cgroup', runId, unitName,
        status: resultKind || props.ActiveState || props.LoadState || 'unknown',
        activeProcesses, verified, completedAt
      },
      ...(proof ? { processCessationProof: proof } : {})
    };
  } finally {
    try { await rm(tempDir, { recursive: true, force: true }); } catch {}
  }
}

// Stdout belongs to the child, not to the containment trust boundary.
// A separately persisted runner receipt is mandatory for proof issuance.
// Strip only the trailing, matching wrapper marker; handle a child with no newline.
export function stripWindowsJobReportForDisplay(raw, trustedReport) {
  const output=String(raw ?? '');
  if (!trustedReport || typeof trustedReport !== 'object'
    || typeof trustedReport.runId !== 'string'
    || typeof trustedReport.completedAt !== 'string') return output;
  const prefix='QUALIFICATION_JOB_RESULT ';
  const at=output.lastIndexOf(prefix);
  if (at<0) return output;
  const tail=output.slice(at+prefix.length).trim();
  if (!tail || tail.length>16384) return output;
  let candidate;
  try{candidate=JSON.parse(tail);}catch{return output;}
  if (candidate?.runId!==trustedReport.runId
    ||candidate?.status!==trustedReport.status
    ||candidate?.completedAt!==trustedReport.completedAt
    ||candidate?.cleanupVerified!==trustedReport.cleanupVerified
    ||candidate?.activeAfterCleanup!==trustedReport.activeAfterCleanup) return output;
  return output.slice(0,at);
}

async function runWindowsContained({ program, args, cwd, timeoutMs, outputLimit, env, binding, input }) {
  const pwsh=trustedWindowsContainmentPwsh();
  const runId = binding.operationId;
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'rc-wf-job-'));
  const reportPath = path.join(tempDir, 'report.json');
  try {
    const helperArgs=encodePinnedWindowsJobRunner(pinnedWindowsJobRunnerBytes(),{
      program,args,cwd,runId,timeoutMs,reportPath
    });
    const run = await captureProcess(pwsh, helperArgs, {
      cwd, env, timeoutMs: timeoutMs + 12000, outputLimit, input,
      onTimeout: child => { if (child.pid) terminateProcessTree(child.pid, { signal: 'SIGKILL' }); }
    });
    if (run.spawnError) throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE', 'PowerShell 7 Job Object runner unavailable: ' + run.spawnError.message);
    let report = null;
    try { report = JSON.parse(await readFile(reportPath, 'utf8')); } catch {}
    // Never use a marker supplied on child stdout as an alternate receipt.
    const output = stripWindowsJobReportForDisplay(run.stdout,report);
    const verified = run.code !== null && report?.runId === runId
      && ['PASS','FAIL','FAIL_CLEANED','DESCENDANT_LEAK_CLEANED','TIMEOUT_CLEANED'].includes(report.status)
      && report.cleanupVerified === true && report.activeAfterCleanup === 0
      && typeof report.completedAt === 'string';
    const timedOut = report?.timedOut === true || report?.status === 'TIMEOUT_CLEANED' || run.timedOut;
    const completedAt = verified ? report.completedAt : new Date().toISOString();
    const proof = verified ? issueTrustedProcessCessationProof(binding, {
      provider: 'windows-job-object',
      runId,
      activeProcesses: 0,
      verified: true,
      outcome: report.status,
      cleanupRequired: report.cleanupRequired === true,
      completedAt
    }) : null;
    return {
      program, args, cwd, timeoutMs, timedOut,
      exitCode: run.code, signal: run.signal, stdout: output, stderr: run.stderr,
      truncated: run.truncated,
      isError: !verified,
      containment: {
        provider: 'windows-job-object', runId,
        status: report?.status ?? 'RUNNER_ERROR',
        activeBeforeCleanup: Number.isSafeInteger(report?.activeBeforeCleanup) ? report.activeBeforeCleanup : null,
        activeAfterCleanup: Number.isSafeInteger(report?.activeAfterCleanup) ? report.activeAfterCleanup : null,
        cleanupRequired: report?.cleanupRequired === true,
        cleanupVerified: report?.cleanupVerified === true,
        verified, completedAt
      },
      ...(proof ? { processCessationProof: proof } : {})
    };
  } finally {
    try { await rm(tempDir, { recursive: true, force: true }); } catch {}
  }
}

export async function processContainmentAvailable() {
  if (process.platform === 'linux') {
    try {
      const uid=process.getuid?.();
      if(!Number.isSafeInteger(uid)||uid<1)return false;
      const runtimeDir=path.resolve('/run/user',String(uid));
      const runtimeInfo = await stat(runtimeDir);
      if (!runtimeInfo.isDirectory() || (runtimeInfo.mode & 0o077) !== 0
        || (typeof process.getuid === 'function' && runtimeInfo.uid !== process.getuid())) return false;
      const controllers = await readFile('/sys/fs/cgroup/cgroup.controllers', 'utf8');
      if (!controllers.trim()) return false;
      const [systemd, manager] = await Promise.all([
        captureProcess('systemd-run', ['--version'], { cwd:runtimeDir, env:process.env, timeoutMs:3000, outputLimit:4096 }),
        captureProcess('systemctl', ['--user','show-environment'], { cwd:runtimeDir, env:process.env, timeoutMs:3000, outputLimit:4096 })
      ]);
  const version = systemd.stdout.match(/^systemd\s+(\d+)/m);
      return systemd.code === 0 && manager.code === 0 && !!version && Number(version[1]) >= 250;
    } catch { return false; }
  }
  if (process.platform === 'win32') {
    const scriptPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'tools', 'run-owned-process-tree-windows.ps1');
    try {
      await stat(scriptPath);
      const pwsh=trustedWindowsContainmentPwsh();
      const version = await captureProcess(pwsh, ['-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.Major'], {
        cwd:process.cwd(), env:process.env, timeoutMs:3000, outputLimit:4096
      });
      return version.code === 0 && Number(version.stdout.trim()) >= 7;
    } catch { return false; }
  }
  return false;
}

export async function runContainedProjectCommand({ program, args, cwd, timeoutMs, outputLimit, env, binding, input = null }) {
  if (!validBinding(binding)) throw commandError('PROCESS_CONTAINMENT_BINDING_REQUIRED');
  if(input!==null&&((typeof input!=='string'&&!Buffer.isBuffer(input))
    ||Buffer.byteLength(input)>1024*1024))throw commandError('PROCESS_CONTAINMENT_INPUT_INVALID');
  if (!(await processContainmentAvailable())) throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE');
  if (process.platform === 'linux') {
    return runLinuxContained({ program, args, cwd, timeoutMs, outputLimit, env, binding, input });
  }
  if (process.platform === 'win32') {
    return runWindowsContained({ program, args, cwd, timeoutMs, outputLimit, env, binding, input });
  }
  throw commandError('PROCESS_CONTAINMENT_UNAVAILABLE');
}
