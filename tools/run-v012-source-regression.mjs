import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const files = [
  "test/effective-power-owner-grant.test.mjs",
  "test/operation-worker-execution-access.test.mjs",
  "test/v102-payload-audit.test.mjs",
  "test/windows-job-receipt.test.mjs",
  "test/v2-worker-grant-registry.test.mjs",
  "test/v2-native-owner-session-bindings.test.mjs",
  "test/j01-binding-v101-bridge.test.mjs",
  "test/v101-owner-bound-router-bridge.test.mjs",
  "test/v101-worker-identity-grant-adapter.test.mjs",
  "test/workflow-store.test.mjs",
  "test/worker-identity-authority.test.mjs",
  "test/worker-identity-store.test.mjs",
  "test/native-tunnel-attestor.test.mjs",
  "test/native-owner-session-provider-windows.test.mjs",
  "test/v101-g1-loopback-runtime.test.mjs",
  "test/v2-private-tunnel-mtls-attestor.test.mjs",
  "test/v2-private-tunnel-https-gateway.test.mjs",
  "test/v101-g1-canonical-workflow-runtime.test.mjs",
  "test/qa-v012-no-promote-ingress.test.mjs",
  "test/owner-pinned-provenance.test.mjs",
  "test/v012-owner-local-canary.test.mjs",
  "test/owner-dpapi-profile-recovery.test.mjs",
  "test/owner-systemd-creds-profile-recovery.test.mjs",
  "test/native-owner-session-provider-linux.test.mjs",
  "test/native-owner-dialog-streamsafe-contract.test.mjs",
  "test/local-ollama-planner.test.mjs",
  "test/native-tunnel-client-observer-linux.test.mjs",
  "test/v012-private-native-worker-adapter.test.mjs",
  "test/v012-private-owner-worker-key-provision.test.mjs",
  "test/windows-owner-tunnel-host-resolution.test.mjs",
  "test/v012-host-global-operation-lease.test.mjs",
  "test/v012-windows-host-global-operation-lease.test.mjs",
  "test/v012-native-operation-lease-gate.test.mjs",
  "test/v012-owner-native-host-lease-bootstrap.test.mjs",
  "test/gui-linux-session-route.test.mjs",
  "test/qa-v012-no-grant-source-coherence.test.mjs",
  "test/v101-pinned-interop-runner.test.mjs",
  "test/v012-shared-physical-root-fence.test.mjs",
  "test/v012-shared-physical-root-fence-windows-native.test.mjs",
  "test/v012-shared-core-workflow-fence.test.mjs",
  "test/v012-native-deferred-lease.test.mjs",
  "test/v012-native-async-root-lifetime.test.mjs",
  "test/v012-native-deferred-proof-authenticity.test.mjs",
  "test/v012-native-cessation-certificate.test.mjs",
  "test/v012-native-cessation-issuer.test.mjs",
  "test/v012-native-cessation-evidence-archive.test.mjs",
  "test/v012-owner-grant-administration.test.mjs",
  "test/v012-owner-grant-admin-unix.test.mjs",
  "test/v012-owner-grant-admin-cli-linux.test.mjs",
  "test/v012-owner-worker-key-evidence-linux.test.mjs",
  "test/v012-native-worker-registration-signer.test.mjs",
  "test/v012-native-worker-registration-signer-linux.test.mjs",
  "test/v012-owner-worker-signer-client-linux.test.mjs",
  "test/rc012-owner-native-scoped-canary-bootstrap-linux.test.mjs",
  "test/rc012-runtime-version-contract.test.mjs",
  "test/linux-native-owner-witness-paths.test.mjs",
  "test/native-tunnel-supervisor-linux.test.mjs",
  "test/linux-private-tunnel-owner-pin.test.mjs",
  "test/j01-owner-snapshot.test.mjs",
  "test/v101-j01-webauthn-standalone.test.mjs",
  "test/rc012-windows-owner-no-grant-bootstrap.test.mjs",
  "test/rc012-windows-canary-source-pin-negative.test.mjs",
  "test/rc012-windows-canary-profile-race-negative.test.mjs"
];

// Keep each test executable once. WorkflowStore's two slow process fixtures
// and the Linux owner-credential tests use exact name-filtered processes.
// Ordinary batches keep a 30-second deadline. Windows DPAPI recovery has
// independent test-declared 30s/60s limits, so it must not share a 30s batch
// with protected Core. Linux recovery likewise has bounded per-fixture budgets.
// Do not skip tests or disable timeouts when a hosted Windows worker is slow.
const batches = [
  files.slice(0, 2),
  files.slice(2, 4),
  files.slice(4, 5),
  files.slice(5, 7),
  files.slice(7, 9),
  files.slice(9, 10), // WorkflowStore: separate bounded DB/process regression
  files.slice(10, 12),
  files.slice(12, 13),
  files.slice(13, 15),
  files.slice(15, 17),
  files.slice(17, 18), // Canonical G1/WorkflowStore composition and mTLS denial
  files.slice(18, 20), // NoPromote and owner-pinned provenance
  files.slice(20, 21), // Protected Core: keep native boot scoped to 30s
  files.slice(21, 22), // Windows DPAPI recovery: test-declared 30s and 60s budgets
  files.slice(22, 23), // Linux encrypted recovery: two expensive fixtures
  files.slice(23, 30), // Native owner, dialogs, Tunnel, Worker, sealed key, hostname
  files.slice(30, 31), // Native Linux SQLite lease and cross-process tests
  files.slice(31, 32), // Windows ACL/SQLite native tests: separate aggregate budget
  files.slice(32, 33), // Protected operation gate with native lease
  files.slice(33, 34), // Native owner bootstrap: separate aggregate budget
  files.slice(34, 35), // Linux GUI routing contract
  files.slice(35, 36), // No-grant bootstrap and J01 timeout coherence
  files.slice(36, 37), // Pinned Interop runner negative contracts (not positive Interop)
  files.slice(37, 38), // Shared physical-root lifetime and quarantine
  files.slice(38, 39), // Independent native Windows holder/WorkflowStore
  files.slice(39, 40), // Protected Core gate and WorkflowTools composition
  files.slice(40, 41), // Exact native cessation, restart and stale-proof denial
  files.slice(41, 42), // Native async tree, durable public completion and revoke
  files.slice(42, 43), // Same-owner completion authenticity (90s fixture deadline)
  files.slice(43, 44), // Durable certificate verification (synthetic keys only)
  files.slice(44, 45), // Native observation issuer (isolated fixture only)
  files.slice(45, 46), // Linux public evidence archive (synthetic keys only)
  files.slice(46, 47), // Same native J01 owner grant administration
  files.slice(47, 48), // User-local Unix admin fixed-action gate
  files.slice(48, 49), // Native owner-bound CLI, no remote tool grants
  files.slice(49, 50), // Existing encrypted native Worker key and pair proof
  files.slice(50, 51), // Fixed native Worker registration signer
  files.slice(51, 52), // systemd signer denies unprovisioned credentials
  files.slice(52, 53), // One-shot native signer client source/credential denial
  files.slice(53, 54), // Explicit owner-scoped bootstrap, no auto grants
  files.slice(54, 55), // Exact public/private runtime version and release identity
  files.slice(55, 56), // Owner-pinned native witness paths are portable and explicit
  files.slice(56, 57), // Tunnel recovery, verified WAN and independent outage regression
  files.slice(57, 58), // Native owner-authorized packaged executable relocation and rollback
  files.slice(58, 59), // J01 immutable signed owner snapshot and replay denial
  files.slice(59, 60), // J01 WebAuthn exact signed assertion and nonce scope
  files.slice(60, 61), // Windows owner private DACL roots and trust pin, disposable native fixture
  files.slice(61, 62), // Windows Canary immutable template, isolated Git and inert owner effects
  files.slice(62, 63) // Windows Canary same-byte replacement race, isolated owner profile fixture
];
if(batches.flat().length!==files.length
  ||new Set(batches.flat()).size!==files.length
  ||batches.some(batch=>batch.length===0))
  throw new Error('V012_SOURCE_REGRESSION_COVERAGE_INVALID');
// Durable Commander operations have a 30-second transport deadline, not a
// release-test deadline. Independently replayable ranges avoid losing all
// test evidence when this suite approaches that cap. CI runs the full suite.
function selectedRange(argv){
  if(argv.length===0)return {first:1,last:batches.length};
  if(argv.length!==1||!/^--batch-range=[0-9]{1,2}-[0-9]{1,2}$/.test(argv[0]))
    throw new Error('V012_SOURCE_REGRESSION_BATCH_RANGE_INVALID');
  const [,numbers]=argv[0].split('=');
  const [first,last]=numbers.split('-').map(Number);
  if(first<1||last<first||last>batches.length)
    throw new Error('V012_SOURCE_REGRESSION_BATCH_RANGE_INVALID');
  return {first,last};
}
const range=selectedRange(process.argv.slice(2));
const slowWorkflowTests = [
  'WorkflowStore accepts only the contained runner proof bound to its acquired root lease',
  'trusted process-cessation receipt reconciles and releases only the expired matching root lease'
];
// Hosted Windows batch 6 complement exceeded its 30s process budget after
// successful assertions. Isolate measured expensive top-level fixtures; the
// exact complement still runs, including dynamic non-success result cases.
// This changes only Windows scheduling, not deadlines or test assertions.
const windowsWorkflowGroups = [
  [
    'status and health never erase an expired un-reconciled root lease',
    'host-declared read-only inspection tools have safe-retry receipts and verified workflow status',
    'startup recovery scans beyond the legacy first 25 stale workflow candidates',
    'workflow call binds canonical root lease and step identity to Host dispatch and durable receipts',
    'exact duplicate returns receipt and never executes twice',
    'tool exception remains uncertain; no blind retry'
  ],
  [
    'raw arguments and output never reach exported memory',
    'process-capable operation without a native cessation proof remains uncertain and cannot release its root lease',
    'second live process cannot reconcile another process in-flight',
    'process crash after external effect preserves uncertain intent and never repeats it',
    'two processes contend for same revision: exactly one records intent/action',
    'crash inside an uncommitted transaction is rolled back on reopen'
  ]
];
function workflowPartitions(platform,source){
  const groups = [...slowWorkflowTests.map(name => [name]),
    ...(platform === 'win32' ? windowsWorkflowGroups : [])];
  const names = groups.flat();
  // Literal unique top-level fixture names, not caller-controlled patterns.
  if(new Set(names).size !== names.length || names.some(name =>
    !/^[a-zA-Z0-9 ,:;_/-]+$/.test(name) ||
    source.split("test('" + name + "'").length !== 2))
    throw new Error('V012_SOURCE_REGRESSION_WORKFLOW_FIXTURE_INVALID');
  const pattern = group => '^(?:' + group.join('|') + ')$';
  return [...groups.map(group => ['--test-name-pattern=' + pattern(group)]),
    ['--test-skip-pattern=' + pattern(names)]];
}
const linuxOwnerRecoveryTests = [
  'Linux native owner credential recovery stages idempotently, verifies isolated restore and rejects tampering',
  'profile-specific owner recovery capsules never share a Tunnel or private TLS pair'
];
const slowWindowsGatewayTests = [
  'v0.12 protected Core composition denies owner J01 and Worker without protected consent',
  'real full-catalog 0.12 owner-local protected boot stays fail-closed without native grants'
];
const gatewayPatterns = slowWindowsGatewayTests.map(name => name.replaceAll('.', '[.]'));
const gatewaySlowPattern = '^(?:' + gatewayPatterns.join('|') + ')$';
for (let index = range.first-1; index < range.last; index++) {
  const batch = batches[index];
  if (!batch.length) continue;
  // The two disjoint name filters and their complement execute every test
  // exactly once; no tool behavior, assertions, or deadlines are skipped.
  // Hosted Windows twice hit the 30s aggregate limit in the Gateway file,
  // even after separating it from the attestor. Run each measured slow
  // top-level Gateway fixture separately, plus the exact complement.
  // Keep the same per-process deadline, assertions and non-Windows path.
  const isolatedWindowsTunnel = process.platform === 'win32' && index === 9;
  if (isolatedWindowsTunnel &&
    (batch.length !== 2 ||
     batch[0] !== 'test/v2-private-tunnel-mtls-attestor.test.mjs' ||
     batch[1] !== 'test/v2-private-tunnel-https-gateway.test.mjs'))
    throw new Error('V012_SOURCE_REGRESSION_TUNNEL_BATCH_INVALID');
  if (isolatedWindowsTunnel) {
    const gatewaySource = readFileSync(batch[1], 'utf8');
    if (slowWindowsGatewayTests.some(name => gatewaySource.split("test('" + name + "'").length !== 2))
      throw new Error('V012_SOURCE_REGRESSION_GATEWAY_FIXTURE_INVALID');
  }
  const partitions = index === 5 ? workflowPartitions(process.platform, readFileSync(batch[0], 'utf8')) : isolatedWindowsTunnel ? [[], ...gatewayPatterns.map(name => ['--test-name-pattern=^' + name + '$']), ['--test-skip-pattern=' + gatewaySlowPattern]]
    : index === 14 ? linuxOwnerRecoveryTests.map(name =>
    ['--test-name-pattern=^' + name + '$']) : [[]];
  for (let part = 0; part < partitions.length; part++) {
    process.stdout.write('V012_SOURCE_REGRESSION_BATCH_START_' + (index + 1) + '/' + batches.length +
      ' files=' + batch.length + ' partition=' + (part + 1) + '/' + partitions.length + '\n');
    const activeFiles = isolatedWindowsTunnel ? [batch[part === 0 ? 0 : 1]] : batch;
    const result = spawnSync(process.execPath, [
      '--test', '--test-concurrency=1', ...partitions[part], ...activeFiles
    ], {
      stdio: 'inherit',
      windowsHide: true,
      // The Windows DPAPI suite has two 30s/60s test deadlines; allow
      // bounded aggregate overhead without relaxing either assertion.
      // Linux owner recovery has two separate 50s/60s fixtures.
      // Native Linux lease has two 15s subprocess limits; Windows ACL/lease
      // has 215s of declared test limits; owner bootstrap has 245s.
      // Bound aggregate overhead separately, without weakening assertions.
      timeout: index === 13 ? 100000
        : index === 14 ? (part === 0 ? 55000 : 65000)
        : index === 16 ? 60000
        : index === 17 ? 240000
        : index === 19 ? 270000
        : index === 26 ? 125000
        : index === 27 ? 125000
        : index === 28 ? 100000
        : index === 46 ? 150000 // Windows native private DACL validation includes timed PowerShell child processes
        : 30000
    });
    if (result.error) {
      process.stderr.write('V012_SOURCE_REGRESSION_RUNNER_FAILED batch=' + (index + 1) +
        ' partition=' + (part + 1) + ': ' + result.error.message + '\n');
      process.exitCode = 1;
      break;
    }
    if (result.signal || result.status !== 0) {
      process.exitCode = result.status ?? 1;
      break;
    }
  }
  if (process.exitCode) break;
  process.stdout.write('V012_SOURCE_REGRESSION_BATCH_PASS_' + (index + 1) + '/' + batches.length + '\n');
}
