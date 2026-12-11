# Commander — one universal native installer authority (v0.12; NoPromote)

**Accepted architectural authority:** ONE native installation contract and
ONE shared transaction coordinator across all Commander owner hosts and future
releases. Native packages still come from `packaging/unified`: shared Electron
frontend, Windows user-local NSIS, Linux composed DEB. The single native
effects entrypoint is `tools/universal-install/native-cli.mjs`, implemented by
`native-transaction.mjs`, `native-journal.mjs`, `native-manifest.mjs` and
`native-os-adapters.mjs`. `tools/universal-install/engine.mjs` stays as a
disposable source-only QA verifier, not an alternate native effects controller.
The packager validates the authority and includes all five engine modules in
the exact source-pinned embedded Core manifest. Technical ChatGPT account and
exclusive Tunnel identities cannot change through installation.

**Scope:** adoption of code and architecture, not owner-host promotion,
accepted Full Access/J01 Worker authority or five-host replacement.

## Evidence standard / DoD

- Common package: one immutable Git commit and exact sorted, hashed, complete
  file inventory. A Git archive must force core.autocrlf=false and core.eol=lf for Windows/Linux byte identity; this is child-process-local and does not change the user's Git config.
- Common lifecycle: install, upgrade with previous-version retention,
  verification and rollback are implemented by the same source file and
  exercised on both OSes; dangerous roots, aliases and tampering are rejected.
- Common feature declaration: JSON lists Core/Browser/Control Center/Transfer/
  Workflow/Local AI/GUI/Access components and required source files. The suite
  verification proves source-file presence only, not functional parity.
- Actual unified native candidate: packaging/unified/prepare.mjs now checks
  the same contract and required embedded Core inventory; its existing
  Electron/NSIS/DEB pipeline remains the sole public-install candidate.
- Still open: accepted native cutover, full GUI
  visual/interaction parity, Browser, J01 owner grant, authenticated ChatGPT
  account tunnel, real installed canary/cutover, exact rollback and provenance.

## Same development invocation on Windows and Linux

    node tools/universal-install/engine.mjs --contract
    node tools/universal-install/engine.mjs --package --source ABS_REPO_ROOT --output ABS_NEW_BUNDLE_DIR --expected-commit EXACT40
    node tools/universal-install/engine.mjs --verify-suite --bundle ABS_BUNDLE_DIR --expected-commit EXACT40
    node tools/universal-install/engine.mjs --qa-install --bundle ABS_BUNDLE_DIR --target ABS_OWNER_HOME/rc-universal-qa-TEST --expected-commit EXACT40
    node tools/universal-install/engine.mjs --qa-verify --target ABS_OWNER_HOME/rc-universal-qa-TEST
    node tools/universal-install/engine.mjs --qa-upgrade --bundle ABS_NEW_BUNDLE --target ABS_OWNER_HOME/rc-universal-qa-TEST --expected-commit EXACT40
    node tools/universal-install/engine.mjs --qa-rollback --target ABS_OWNER_HOME/rc-universal-qa-TEST

The mandatory npm test runner now begins with test:universal-install on both OSes.

QA ONLY until approved! The engine copies complete source into immutable
owner-local QA releases and atomically swaps owner-local active metadata.
It never replaces installed Commander Core/Browser/UI, starts native service,
alters live routing, grants Full Power, or publishes a release. Test success
is not live installation, feature parity or visual parity proof.

v0.12.0-dev.11 remains INTEGRATION_CANDIDATE_NOT_FINAL; the existing
tools/verify-v012-publish-readiness.mjs explicitly rejects unapproved
stable promotion. Historical tools/one-install in other branches is design
provenance, not a competing active installer. The new shared transaction
and declarative manifest are code-tested across both OSes; OS-native
installation still requires independent owner approval. Next gate:
disposable native effect/rollback with this coordinator, followed by
owner-controlled release provenance, J01, verified protected Worker ingress,
single-Tunnel Core cutover, login/reboot and fleet recovery. Until these
conditions actually pass, all existing operational services are preserved.


## One host-independent native lifecycle is the installation standard

The shared lifecycle is
`manifest → inspect native package and installed baseline → independently
pinned release provenance → owner OS consent → exclusive journal lock →
native package effect → independent version, integrity and runtime checks →
commit / verified rollback or stop`. Windows uses the existing per-user
NSIS appId; Linux uses the same dpkg identity and polkit for owner-visible
privileged package operations. The Windows native adapter uses only the
built-in `System32/WindowsPowerShell/v1.0/powershell.exe` with PowerShell
5.1-compatible .NET SHA256 runtime fingerprints; no PowerShell 7/
`pwsh` prerequisite is required for installation. The same native
transaction, identity checks, owner approval and journal remain unchanged.

**Single public-Core source boundary:** `packaging/unified/prepare.mjs` uses a
positive Git archive allowlist excluding optional `extensions/` while still
checking them for dirty tracked source. The native Linux builder consumes and
validates that exact `.stage/core` artifact instead of `git archive HEAD` of
the whole repository. The combined DEB merger additionally refuses any native
or GUI Core file outside the same source manifest (including hidden optional
extensions). This applies to **both** Linux locations
`/usr/lib/chatgpt-remote-commander/app` and
`/opt/Remote Commander/resources/core` and must be confirmed in the actual
signed DEB. Previously owner-installed `dev.10` Core bytes are unchanged until
a separately approved signed replacement; a clean local build is not an
owner-host repair or Stable release acceptance. `--fresh` accepts only actual package absence
with no owner profile/legacy state. An existing Windows legacy
`HKCU/Uninstall/RemoteCommander` (or conflicting HKLM family) returns
`UNIVERSAL_NATIVE_LEGACY_MIGRATION_REQUIRED` **before any package effect**;
this is a preserved migration baseline, never a fresh install, silent
uninstall or permission to delete historic backups. Upgrade uses exact previous native
binary; rollback from a clean install requires native absence. Unknown
effects are reconciled before retry; a failed check is never a release PASS.
For a clean initial installation, the manifest includes the single candidate
package and independent owner-pinned release provenance schema 2; the owner
does not need an older package. Upgrades still require the old native package
and independently pinned schema 1. Only real OS-native uninstall with
independent absence readback can prove first-install rollback. The packaged
Core must include the canonical provenance verifier at
`packaging/unified/owner-pinned-provenance.mjs`; source preparation refuses
an incomplete native engine or unshipped verifier.

The one active authority is `installer/universal-install-contract.json`
and native effects coordinator `tools/universal-install/native-cli.mjs`.
`packaging/unified/prepare.mjs` enforces the complete shared engine inventory.
`native-smoke.mjs` still qualifies disposable hosted native OS scripts; its
QA PASS alone does NOT prove the new coordinator performed a real
owner-machine effect.

**Measured read-only fleet baseline (2026-11-22):** Emad Laptop Linux and
Emad PC Windows dev.9; MMZ Laptop Linux, Emad Server and Amirreza Server
dev.8. One unified NSIS registration per Windows Commander installation;
Remote Commander Browser registrations are a *different* application,
not a duplicate Core. A stale a982 Windows preflight incorrectly reported
no NSIS; the exact dba0 source correctly identifies installed unified NSIS.
Linux and Windows preflight still say `NO_PROMOTE`: authenticated
private pair ingress, real native J01 signed Worker grant/revocation,
full operational rollback and fleet cutover are unaccepted. No other
chat's active migration branch is modified by this design adoption.

## Disposable native effect acceptance through the shared coordinator

The hosted source-pinned Windows/Linux installer matrix now has a separate,
runner-only native-effects step BEFORE the older OS-specific lifecycle
smoke. It executes the exact native-transaction coordinator using a
single fresh native package, verifies registered installation, invokes the
native OS uninstaller and checks absence with the same shared policy and
journal. On the temporary Linux runner alone, polkit is substituted by
the runner's existing noninteractive sudo dpkg permission; no live user
sudo/polkit bypass or new production adapter permission is added. The test
refuses non-hosted owner machines. It proves OS package effects only after
the matching exact SHA GitHub workflow completes successfully, not owner
J01 consent, signed Worker admission, boot persistence or operational
fleet rollback.

## Exact cross-OS native Core artifact parity (automated)

The same native packaging/unified workflow now uploads its independently
prepared, source-commit-pinned source-manifest.json from each Windows and
Linux matrix build. A dependent exact-source-parity job checks every
embedded Core path and SHA-256 against the exact PR HEAD and Git tree.
A single mismatch fails the PR gate. It does NOT claim identical rendered
font pixels, identical native permissions or activated Full Power; these are
separate acceptance gates. The job does not install or promote on owner hosts.


### Required no-repeat owner-access onboarding (new accepted product UX)

The installed package approval below is ONLY a package-install consent.
It does not itself grant Commander host-user tools, install an elevated
service or replace the new one-time owner-paired client enrollment
specified in the sole authoritative docs/RELEASE_AUTHORITY.md.

After installation, ONE Commander Enable Access decision binds the
chosen real AI client/Tunnel to this host and persists revocable tool
authorization. Reboot/chat restarts do not ask for Commander permission.
If the owner selected Administrator/root, the OS must authorize the
appropriate privileged Windows service or Linux systemd service ONCE
at installation, with its own UAC/polkit/sudo approval as necessary.
No Commander prompt on every future command. Phone/Bluetooth are
optional factors; headless/legacy hosts remain supported. This is a
not-yet-qualified release requirement, not currently installed behavior.

### Shared Windows/Linux signed one-click owner package consent

The same shared CLI supports the **opt-in** `--attested-gui-approval`
for `--apply`, on **Windows and Linux**. It calls the official GitHub CLI
`gh attestation verify` against the *actual local package bytes*, pinned
repository `GOD13emad/ChatGPTRemoteCommander`, source commit from the
declarative manifest and the fixed signed
`.github/workflows/unified-installer-pilot.yml` workflow identity.
Self-hosted runners are rejected. For a clean first install, successful Sigstore
verification derives the manifest SHA for the shared byte verifier. An upgrade
also needs the independently accepted manifest SHA and Git head supplied by the
owner's trusted release configuration through `RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256`
and `RC012_OWNER_PINNED_SOURCE_HEAD`. The shared verifier checks both package
files against that manifest before asking for native owner consent.

Native owner package approval is separate and remains explicit: Linux uses
`zenity`, Windows uses an actual current-owner-session WinForms Yes/No
dialog via system Windows PowerShell. On Windows, the MessageBox is owned by an
invisible topmost Form so it stays visible above another active browser window;
No is the default and only an explicit Yes can approve. This is a visibility
fix, not an input takeover or automatic authorization. No GUI session,
denial, timeout, absent `gh`, failed attestation, changed manifest or source,
or invalid manifest identity are all fail-closed. The old `--gui-approval`
mode still requires an independently owner-pinned manifest SHA and HEAD;
the existing exact-transaction-ID TTY mode is also retained for legacy
owner-controlled operations.

After attested candidate and current owner baseline have been vetted,
one universal command on either OS is:

```text
node tools/universal-install/native-cli.mjs --apply --manifest ABSOLUTE_NATIVE_MANIFEST_PATH --attested-gui-approval
```

This mode is **package only / NoPromote**, does not change the active 0.11
Core or Tunnel, does not enroll accounts, bind chats or grant J01 Worker
rights. Signed candidate proof is **not** proof that the previous rollback
installer was signed: on the present dev.9 Windows and Linux owner hosts
the exact rollback asset has no matching GitHub attestation. Accordingly
`--attested-gui-approval` is not an unrestricted signed rollback command;
rollback continues to require the independent owner-pinned route and its
separate native authorization. Release and deployment acceptance still need
the applicable historical baseline and reversible install/rollback gates.
For Linux system DEB operations, polkit may ask separately for native OS
authorization. Windows per-user NSIS does not imply UAC elevation.

Validation status 2026-11-23: real GitHub Sigstore checks for the *older*
Windows source `258ca0dc6128ff3d263bd514c41e692dd020e2b8` and Linux
source `be6d48a0ebdeeb69e9e842f18064c9120c16a8b2` PASS.
These checks do **not** attest the new code. Linux isolated Xvfb GUI Yes/Cancel
PASS; Windows native dialog code and signed-release policy must run on
Windows CI and an owner-visible session before Windows canary acceptance.
No installed package has been promoted by this code path.

### Universal automatic update staging across Windows/Linux

**Source-stage implementation**: `tools/universal-install/managed-updates.mjs`
and `managed-update-scheduler.mjs` are the *same code on both OSes*.
The `--check` path queries the public GitHub REST API over HTTPS **without
GitHub account sign-in or `gh api`**, resolves tags to immutable SHA-1 commit
identities and only accepts the train from that exact commit. A missing or
unavailable release-train never counts as approval. Public discovery is
not itself cryptographic attestation or permission to install. On `--stage`,
the updater downloads only the exact release asset over GitHub HTTPS, confirms
its SHA256 and byte count, downloads Sigstore bundles from GitHub's PUBLIC
repository-attestations REST endpoint by SHA256, and verifies them with the
**official GitHub CLI offline `--bundle` verifier** against this fixed
repository, immutable source HEAD, trusted workflow signer and public Sigstore
root. There is **NO GitHub login, token or manually entered SHA256**; however,
the official `gh` executable is still needed locally for cryptographic
verification. Its absence, an unavailable bundle, bad identity, missing signed
rollback baseline, or owner refusal all FAIL CLOSED and cannot auto-install.
This is a shared dependency, not an OS-specific signature-verification patch.
On Windows the official GitHub CLI can be installed **without elevation** from
Microsoft WinGet's verified user-scope portable package:
`winget install --id GitHub.cli --exact --source winget --scope user --silent --accept-source-agreements --accept-package-agreements --disable-interactivity`.
The shared verifier recognizes the default user-local
`%LOCALAPPDATA%/Microsoft/WinGet/Links/gh.exe` alias even in a fresh Task
Scheduler session whose PATH has not yet refreshed. This adds a vetted
verification tool, NOT a GitHub account binding or package permission.
On two Windows server hosts, the official WinGet v2.105.0 package was
user-scope installed with WinGet SHA256 validation and returned an executable;
both live Commander native dev.8 installations remained unchanged.
The verifier also pins the immutable GitHub repository ID `1374266155`
and owner ID `94546844`, in addition to exact source HEAD, workflow,
Sigstore issuer and GitHub-hosted runner. Public API JSON alone never establishes
authenticity. The `--attested-gui-approval` native CLI now uses the same
public-bundle verification path before presenting a real owner Yes/Cancel dialog.
Observed real proof on Linux: GitHub PUBLIC attestation for immutable
`77831c3d` dev.10 DEB, anonymous `gh attestation verify --bundle`,
`signedCandidateVerified:true`, `rollbackSignatureVerified:false` and
`liveCoreChanged:false`; this is candidate acceptance only, not an
automatic or unsigned rollback grant. If the native package is **absent**
(as on the Saeid Windows owner account in the measured inventory), discovery
returns `NATIVE_FIRST_INSTALL_REQUIRED` instead of treating missing native
version as a broken updater. It must use the separately verified first-install
native manifest and explicit owner consent, not an update or automatic grant.
No login or privilege bypass is attempted.
The owner-local scheduler runs `--stage` every 6 hours through systemd user
timer (Linux) or a least-privilege Task Scheduler task (Windows). For each new
**published stable release**, the update manager checks the source-tagged
`docs/release-train-MAJOR.MINOR.json` and requires **all** of
`publishApproved:true`, `autoupdateApproved:true`,
`installedPromotionApproved:true`, `isStable:true`, `channel:stable`,
a matching exact release tag and sourceVersion, and a newer version than
the native installed package. It selects **only one uploaded artifact whose filename encodes the exact
approved stable release version, platform and supported architecture**;
a release containing only an older/dev package or a duplicate is rejected.
It also verifies the local package against the GitHub asset digest and
independent GitHub/Sigstore attestation pinned to the fixed repository,
exact source commit and fixed workflow signer. Successful staging returns
`candidatePath` for the later owner-approved native package transaction.
It never treats a PR or NoPromote workflow artifact as an auto-promoted release.

```text
node tools/universal-install/managed-updates.mjs --check
node tools/universal-install/managed-updates.mjs --stage
node tools/universal-install/managed-update-scheduler.mjs --enable
# For a later reviewed source revision, on an existing owner seat:
node tools/universal-install/managed-update-scheduler.mjs --refresh-source
```

The scheduler deploys only small user-local manager code from the **reviewed
source**, never starts an installer or claims a J01/Worker authorization.
`--refresh-source` is an owner-local, rerunnable atomic replacement of those
same two reviewed source files. It refuses alien/symlinked or group-writable
Linux installs, retains one `*.previous` recovery copy, and does not alter the
installed native package, Timer/Task Scheduler definitions, or privileged grants.
This replaces the old per-machine manual updater-source patches; source origin
must first be verified in the common GitHub branch/signed release.
The result `SIGNED_UPDATE_STAGED_AWAITING_OWNER` means installation must
still use the common owner-visible `--attested-gui-approval` path with a
reversible native manifest, baseline and OS privileges where applicable.
The current dev.10 train has `autoupdateApproved:false` and
`publishApproved:false` and **NO qualified stable release**: expected live
check output is `NO_APPROVED_NEW_RELEASE`. Its explicit owner-authorized
signed canary remains separate. Production 0.11 Tunnel never auto-switches.
Future stable-channel auto-install without a new owner click would require a
separately accepted publisher/OS policy and audited rollback; it is **not**
implemented by this staging scheduler.

**Legacy-entrypoint migration**: do not launch typed-hash scripts or request
`OWNER-APPROVED`/64-hex manifest values from the manager. The deprecated
`/home/aliemad/.cache/rc012-be6d-native-artifact-stage-20261122/owner-tty-canary-20261123.sh`
on Emad Linux is now a compatibility shim to the shared signed GUI command.
For any staged owner manifest the canonical operation is:
`node tools/universal-install/native-cli.mjs --apply --manifest ABS_NATIVE_MANIFEST.json --attested-gui-approval`.
Linux GUI automatically discovers the *same owner's* KDE/X11 or Wayland
seat from the user systemd manager if the remote command lacks DISPLAY;
strict checks require a local display, owner-private Xauthority (or owner
Wayland socket), and exact `/run/user/UID`. Missing, foreign or permissive
credentials fail closed. No per-host DISPLAY patch or password input is needed.
System package installation still requires separate polkit authorization. Other chats
must reuse the GitHub source/PR and this one contract, not create divergent
per-host verification prompts.

## Native owner-pair J01 validation without a signed Worker grant

The Linux owner-enrolled mTLS bootstrap now derives the canonical account-host
pair session handle from the owner-pinned Tunnel and OS-owner hash using the same
function as the protected runtime. Only that exact handle can reach the native
desktop-seat/current-owner J01 consent. A pair handle does not prove the
individual identity of any ChatGPT conversation; the owner prompt says so.

The no-effect Core/broker canary retains signed Worker, tool-route, lease and
dispatcher callbacks in permanent DENY mode. When the owner is present,
an explicit RC012_QA_J01_OWNER_BIND=1 on the existing
tools/qa-v012-protected-broker-run-linux.sh command requests a single real
native J01 consent over pinned mTLS. The prompt is never shown by default.
Denial or timeout does not pass. Even an approved binding is rechecked by a
denied Core tool call. No live Tunnel, service, OS privilege, credential or
installed Core is replaced by this diagnostic.

**Real three-profile owner-native admission evidence (2026-11-22):** On the
existing Emad Laptop, the SAME source-pinned no-grant canary invoked the
native J01 owner-visible consent separately for (Core profile, owner Tunnel):
(`default`, `chatgpt-remote-commander`, 48965), (`MMZ`,
`mmz-emad-laptop`, 48966) and (`saeed-emad`, `saeed-emad-laptop`,
48967). All three signed owner-pair admissions returned HTTP 200 over
client-authenticated TLS 1.3; anonymous clients were denied, and
`tools/call` without a Worker grant continued to fail 503
`PRIVATE_OWNER_ADMISSION_UNAVAILABLE`. Each source QA script confirmed
the preexisting service MainPID unchanged, and all temporary broker/Core
units were collected. The installed 0.11 Core and all active Tunnels were
not replaced. These are three actual, **ephemeral J01 consent
events for isolated canaries**, not three persistent production grants.

This proves only the native owner-pair binding seam, not a signed Worker,
live privileged tool effect, full Core restoration, or production cutover.


## Native owner-first Signed Worker binding contract

The source-pinned protected Core now supports the existing explicit
Worker callbacks OR exactly one synchronous
security.bindWorkerToNativeOwner({ownerStack, identity}) callback.
The factory is called after Native J01 creates its live owner-session bindings
and durable V2GrantRegistry, allowing the SAME owner and epoch to be
referenced during full Worker enrollment. Supplying both factory and direct
worker/lease callbacks, or an incomplete result, fails closed. Existing
owner-enrolled NO_GRANT canaries retain their denial behavior. This is only
an integration dependency repair: it does not itself create an Ed25519
credential, enroll a Worker, approve access, grant a tool, or prove live
cutover. A real owner-controlled key provider, exact action policy, signed
Worker registry and machine-global lease remain mandatory to activate it. This exact protected Core source path is included in the Unified Installer Pilot PR filters; every subsequent change requires fresh source-pinned Windows/Linux builds.


## Owner-pair local Signed Worker grant adapter (source stage)

The owner-local src/v012-private-native-worker-adapter.mjs allows the
existing WorkerIdentityAuthority to reuse the same native one-Tunnel J01
owner epoch and V2GrantRegistry without adding OAuth or impersonating a
specific ChatGPT chat. It validates the current pinned owner/Tunnel, same
native operation route, exact registered Worker/key/policy binding, active
grant revision and per-tool permission before AND after native argument
authorization. The adapter exposes no network listener, no new Tunnel and
no default Worker enrollment. The owner-provisioned callback selects the
actual operation, not any MCP-supplied route. Its real Ed25519 signatures
and WorkflowStore durable identity journal are exercised only with explicit
synthetic test identity, mock admin approvals and disposable data; production
requires live owner-key credential provisioning, native approval, machine
lease and actual protected Core tool verification. The canonical source QA
runner includes the fixture exactly once and the native package PR filter
includes the new module.


## Real owner-local encrypted Worker key stage (Linux, explicit consent)

An independently verified host-UID-v2 Linux native owner and the already
enrolled existing per-account Tunnel are mandatory. The one generic
tools/provision-owner-worker-key-linux.mjs supports:
- --preflight PROFILE: read-only current native owner seat and exact pinned
  Tunnel proof; all three Emad Laptop owner profiles PASS.
- --enroll PROFILE: deliberate, visible native OS owner consent, exact
  current owner/Tunnel epoch recheck, host/user systemd-creds encryption
  of a fresh 32-byte Ed25519 seed, atomic publication of ONLY an encrypted
  blob and its bounded owner-local public key ID/hash receipt. The seed is
  never written to an unencrypted file or emitted. Existing validated keys
  are reused and never overwritten. Wrong owner/profile, tampering, symlinks,
  weak permissions, and partial capsules are rejected.

The existing owner-private pair security directory is reused, not a second
Tunnel/Core installation. This stage issues no Worker identity registration,
no exact action grant and no OS elevation. Production activation requires a
real owner consent, durable signed-worker registry, native exact grants,
machine-global lease and genuine protected Core tool admission.
The new source paths are pinned into the single native installer QA.

### Deferred native operations and root reconciliation

Protected background operations retain the shared native project claim after
returning QUEUED. The existing Job Object/systemd cgroup provider supervises
the entire operation worker tree. A private completion receipt binds its
native cessation proof to the original operation, input digest and unique
lease owner. Public success and COMPLETED delivery wait for this proof.
Another profile of the same OS owner can reconcile the exact original
private receipt using the locator pinned in the host-global lease database;
the locator is never a remote tool argument or an execution grant.

Observation and cancellation still require the exact native owner/Worker
grant but do not wait for the project writer's lock. Missing proof, invalid
storage, unknown legacy effects and failed supervisor startup retain their
quarantine. No timeout, PID check or caller-supplied finished flag releases
the claim. This source mechanism neither enrolls a production root/Worker
nor elevates OS access or authorizes a live installation/cutover.

## Dependency management — MMZ implementation gate

The single native CLI now exposes `--dependency-plan`. The embedded contract orders declared direct prerequisites and product components, resolves release-approved version targets from the existing pins, and inventories native DEB prerequisites using dpkg/locally cached APT candidate metadata. A missing, older, unqualified, unobserved, or failed prerequisite blocks dependent readiness. Candidate discovery is not installation permission, and a cached APT candidate is not proof of current repository freshness. Newer installed OS packages are not downgraded. The packaged contract does not execute external binaries to discover their version. This is a read-only prerequisite plan, not an automatic updater or a claim that the full runtime dependency closure is accepted. Remaining work: qualify native Windows delivery, inventory the actual managed artifacts and all platform/feature dependencies, resolve signed compatible targets, apply through the existing native transaction with explicit OS-native consent, verify every effect and rollback, and test fresh/upgrade/repair/offline/failed dependency scenarios. No optional add-on, driver, enrollment, or unrelated OS package is silently installed or upgraded.

### Shared system-wide infrastructure policy

MMZ acceptance now includes system-wide inventory and latest compatible qualified updates of shared infrastructure (Windows machine Git, Node.js/npm and PowerShell 7; Linux OS packages, Git, archive tools, Python, OpenSSL and a qualified machine Node/npm provider; system-scoped Syncthing requires separate approved delivery). The product's immutable Electron/Node/Tunnel/CUA artifacts remain independently versioned and integrity-verified. A system-wide dependency group must be satisfied before the Core runtime. Do not interpret a machine path, registry receipt or cached package-manager version as verified provenance or latest availability. Resolve trusted fresh catalog targets before applying, request OS-native authorization where required, verify scope/version/provenance afterwards, preserve existing working services and rollback capability, and do not upgrade unrelated OS packages. This change adds inventory/ordering policy only; installation execution and complete dependency closure are not accepted yet.

Linux system-scope detection checks fixed `/usr/local/bin` and `/usr/bin` entries for Node, npm and Syncthing and root-controlled resolved targets under `/usr` or `/opt`. Multiple distinct targets or unsafe/unresolved paths block readiness. The planner retains dpkg/APT evidence alongside non-dpkg Node observations. Version labels inferred from directory names are hints only, never installed-version or provenance acceptance. The planner does not execute discovered binaries. Explicit dpkg `not-installed` records are missing, not broken installations.

### Explicit owner-required system software (27 capabilities)

The embedded installer contract now contains the complete owner-requested inventory, graph IDs and shared provider groups. Required on Linux and Windows: Node.js, npm, npx, Git, PowerShell, Python, Python venv, GitHub CLI (gh), ripgrep (rg), uv, uvx, OpenAI Tunnel Client, Cloudflared, Syncthing, Cua Driver, Beszel, Beszel Agent, llama.cpp, llama-server, llama-cli, Tailscale, .NET SDK, .NET Runtime, .NET Desktop Runtime, ASP.NET Core Runtime, Ollama, Codex CLI. The .NET Desktop Runtime is Windows-only and is reported as NOT_APPLICABLE on Linux; the remaining 26 capabilities are required, not silently optional. Unsupported/unqualified provider/platform combinations are blocking requirements, not accepted installations. npm/npx, Python venv, uvx, Cloudflared in the qualified Tunnel bundle, llama.cpp frontends, and matching .NET framework runtimes are verified as capabilities of shared providers where supported, rather than automatically installing redundant copies. A system-wide Tunnel/CUA requirement is distinct from the private source-pinned product runtime. Beszel, Agent, Tailscale, Ollama and other service-bearing software require separate enrollment/activation authority; the installer must not configure remote accounts, start exposed listeners, download models or remove existing compatible .NET major lines merely because the software is required. Upstream documentation references for provider qualification: https://learn.microsoft.com/en-us/dotnet/core/install/windows ; https://beszel.dev/guide/hub-installation ; https://www.beszel.dev/guide/agent-installation ; https://github.com/ggml-org/llama.cpp/releases ; https://docs.astral.sh/uv/getting-started/installation/ . This commit establishes the required catalog and ordering only, not provider effect deduplication execution, complete inventory, current release verification or actual machine installation acceptance.

Extended read-only inventory probes fixed Linux system executable entries for required CLI tools, Python venv package receipt, and framework-specific .NET directories/marker files. Windows batches fixed Program Files candidates and SDK/framework-specific directories through native metadata inspection. Candidate paths are deliberately incomplete (portable/custom install locations and registry/ACL qualification remain open); absence from them is not proof of absence. Observed versions/paths do not grant provenance, freshness or installation permission. Source layout reference: https://learn.microsoft.com/en-us/dotnet/core/install/how-to-detect-installed-versions and https://learn.microsoft.com/en-us/dotnet/core/distribution-packaging .

The read-only native dependency plan also emits a providerPlan: one ordered group per provider (17 groups), preserving external prerequisites and individual capability checks. Collapsing capabilities may introduce a provider-level cycle; such a graph fails closed. Provider grouping is not artifact deduplication acceptance: .NET can need multiple distinct installers, and no effect is authorized until fresh exact targets, artifact identity and capability-level verification are qualified. No second installer or transaction authority is introduced.

### Read-only upstream release discovery

`--dependency-targets` queries fixed official public metadata endpoints, bounded in size, time and concurrency, without credentials or redirects. Node selects the highest listed LTS with a platform asset and reports its bundled npm version; .NET selects the highest supported LTS channel and reports SDK and runtime versions separately. GitHub latest full releases are used for named upstreams; npm registry latest stable metadata for @openai/codex. These are discovery candidates only: neither TLS nor a release tag establishes an independently verified artifact or compatibility. No artifact URL is taken from metadata, no file is installed or executed, and no existing runtime is downgraded. Source-pinned Tunnel/CUA are not declared fresh. Python uses the official published releases database; Linux Git uses the highest stable tag on the first upstream tag page (not an installer or exhaustive release assertion), Tailscale uses its upstream latest full release. llama.cpp accepts historical build tags and stable semantic release tags. Unresolved sources stay explicit. GitHub latest release semantics: https://docs.github.com/en/rest/releases/releases ; Node distribution: https://nodejs.org/dist/index.json ; .NET metadata: https://github.com/dotnet/core/tree/main/release-notes ; npm provenance: https://docs.npmjs.com/viewing-package-provenance/ . Exact signed artifact resolution, trusted keys, package-manager verification and consent-bound native effects remain separate gates.

Exact artifact identity discovery selects fixed platform/architecture asset names for the GitHub-hosted providers with observed asset naming conventions, and requires one uploaded asset, exact release/repository URL, SHA-256, positive bounded size and asset ID. Node retrieves the exact platform filename digest from the official checksum text; signature verification is a distinct, still-unaccepted step. Existing Tunnel/CUA source pins retain archive and binary identities. No guessed alternative asset, arbitrary URL, missing digest, ambiguous duplicate, or unrelated GPU variant is accepted. A source may return a version without a binary (e.g. current llama.cpp or Tailscale release metadata). This is metadata identity only, not verified bytes, publisher authentication, package-manager acceptance, or installation authority.

### Multi-artifact provider identity

The same discovery CLI now resolves the entire .NET SDK/runtime/ASP.NET/Desktop (Windows only) artifact set from exact channel/release metadata (SHA-512), and the Codex npm wrapper plus the exact platform-native alias (SHA-512 SRI). A missing or mismatched member leaves the entire provider set unresolved. Python resolves its exact release-file metadata and Sigstore bundle reference where published; Linux Python and Git are explicitly source-build-required, not ready binary installers. Tailscale uses its official stable package checksum endpoints, without account enrollment or service changes. `artifactIdentities` counts providers with an identified set, `artifactCount` counts distinct required entries per provider, `sourceBuildProviders` identifies source-only delivery. No digest is treated as independent publisher verification. llama.cpp latest release exposes no suitable binary and remains unresolved. Source references: https://github.com/dotnet/core/tree/main/release-notes/schemas ; https://www.python.org/downloads/ ; https://docs.npmjs.com/verifying-registry-signatures/ ; https://pkgs.tailscale.com/stable/ ; https://www.kernel.org/signature.html . Actual provider selection, artifact byte verification, independent provenance, source build qualification, native effects and rollback are separate gates.

### Staged dependency byte integrity (QA only)

`verifyStagedDependencyArtifact` validates an already-staged canonical regular single-link file against an exact SHA-256 or SHA-512 artifact identity, optional declared size, bounded streamed read (16 GiB maximum), and pre/post descriptor/path snapshots. It rejects malformed identity, wrong name, noncanonical paths, empty/unsafe files, size or digest mismatch and observed mutation during hashing. The caller must use an isolated staging directory and rebind verification before any later native effect; a successful receipt does not establish independent publisher provenance, installation authorization, or immunity to subsequent file replacement. No download, extraction, execution, installation, or service activation is performed.

### Declared provider-set byte verification (QA only)

`native-cli.mjs --dependency-verify-staged '<target-row JSON>' <canonical-absolute-staging-directory>` is a read-only action. The target row comes from the existing discovery report (`ordered`); the local CLI binds OS and architecture, caps input at 16 KiB, rejects unresolved targets, duplicate/partial members and unexpected staging entries. The .NET SDK/runtime/ASP.NET/Desktop and Codex wrapper/native roles must be present with exact platform-specific filenames and versions. Other currently declared providers require one artifact. A 16 GiB aggregate bound and pre/post directory and member snapshots supplement the single-artifact verifier. The result verifies only bytes against supplied declared identities; it does not authenticate the metadata or publisher, qualify compatibility or an installer, authorize execution, or prove persistent custody after return. No download, extraction, package installation, or OS-wide effect. Future native effects must independently qualify provenance and rebind the verified artifact set.


### Native package-manager resolution (NoPromote)

The same native CLI dependency plan now includes a bounded read-only
`nativeOsResolution` receipt. Linux delegates feasibility to the installed APT
solver with `apt-get --simulate --no-remove --no-install-recommends install`,
using only the declared OS-owned prerequisite set and no caller-supplied package
arguments. Provider-owned software (e.g. machine Node, Git and Python) is not
silently replaced by distribution aliases. The probe uses the current local
catalog and performs no refresh, install, removal, service enrollment or
privilege change. APT simulation is advisory, not an independently pinned
transaction or proof of a complete dependency closure. Failure or unavailable
APT is explicit; Windows returns NOT_QUALIFIED until a verified native provider
adapter is admitted. WinGet/DSC is a candidate, not a required dependency or
accepted effect implementation. See official APT documentation
https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html and WinGet
https://learn.microsoft.com/en-us/windows/package-manager/configuration/ .
The one native transaction coordinator remains the sole product effects authority.
No live promotion or authorization flag changes.


### Shared public GitHub quota handling

The discovery CLI reuses the existing native updater's owner-local public GitHub backoff record. GitHub metadata reads are serialized per invocation; a quota denial or last successful quota response persists the next eligible time. Subsequent sequential invocations honor the same record, while independent vendor sources continue. Untrusted/unavailable quota state blocks GitHub discovery rather than bypassing the restriction. The record contains only the retry timestamp, not credentials or package data. No automatic retry, credential switching, installation or permission effects are authorized. This does not provide a distributed lock for concurrent processes or guarantee catalog availability. Source: https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api .


### Node.js signed staged artifact evidence (Linux verification host)

`--dependency-verify-node-vendor '<target row JSON>' <staging-directory> <signed-checksum-file> <keyring-file>` reuses the existing staged-byte verifier and OS GnuPG `gpgv` with a private temporary keyring and a source-pinned official active-release keyring. The signed manifest must contain the exact target filename and digest. Candidate pin: nodejs/release-keys commit 481637f813e912c4aa3622d7964ab426c97b8e8d, SHA256 140f2ad5260fd62773b6243ce8e1d3009645d558f121b8262c55e383dc285932. Rotation requires reviewed source change. No new cryptographic implementation, no caller-selected trust root, no download or installation within the verifier. Linux can verify staged Windows archive identities as well, but Windows verifier-host support and all OS-native install/rollback effects remain unqualified. Evidence is tied to bytes checked at verification time; rebind before effects. Reference https://github.com/nodejs/release-keys .


Node.js index metadata may list `win-arm64-zip` without `win-arm64-msi` even when the exact MSI exists in the official checksum manifest. For Windows ARM64 only, the ZIP marker is a candidate-discovery hint; the resolver still requires the unique exact MSI SHA256 row, never substitutes a ZIP, and does not grant provenance or installation. The signed-manifest verifier remains the independent admission evidence.


Linux source bootstrap uses the same reviewed Node release keyring pin before Node is available: system gpgv/gpgv2 and Python 3, signed checksum validation, exact archive hash and Node/npm/npx smoke in a private same-filesystem stage before atomically switching node-current. Existing version directories are never overwritten; earlier runtime remains on pre-promotion failure. Debian APT installs gpgv; other distributions must supply the trusted system verifier. The existing supported Node 22 bootstrap track is retained. This is a source-bootstrap safety improvement, not system-wide dependency installation or full transaction rollback.


Windows Server pre-Node bootstrap retains the existing native `msiexec` and Authenticode checks. The Node 22.23.5 x64 and arm64 MSI digests are source-pinned from the independently GnuPG-verified official signed manifest using the same reviewed candidate keyring. No unsigned checksum fetch is used for MSI admission. After a new installation, exact Node version/architecture and bundled npm/npx version must pass before the bootstrap can continue. Existing supported installations retain their prior reuse policy. A source-reviewed pin update is required for a later release. Windows Installer handles its own transaction rollback; this does not prove restoration after a successful MSI followed by a later failure, nor all-provider rollback.


Debian-family source bootstrap uses native APT to refresh trusted catalogs (bounded retries), simulate the explicit bootstrap package set, reject removals, then invoke one native no-remove/no-recommends install and verify each named package is installed via dpkg-query. A failed or uncertain effect is not retried automatically; reconcile native package state before continuing. The `gpgv` verifier is now part of the declared OS dependency graph. This is the bootstrap package subset only, not a claim that all shared provider effects or rollback are implemented.


Windows metadata inventory recognizes the existing fixed Program Files `RCGlobalTools/bin` paths for gh, rg, uv and uvx, in addition to their existing provider-specific paths. Multiple locations and unsafe/reparse entries remain unresolved; metadata never authorizes execution or establishes provenance. Do not install an additional WinGet package merely because an existing portable deployment has no WinGet registration. Other custom paths, wrappers and installer ownership still require independent qualification.

### Shared post-package Production activation transaction (NoPromote, source QA)

The native package installer deliberately leaves the active connector on its
old release. A **separate stage of that same `tools/universal-install` engine**,
`production-activation.mjs`, now specifies the shared activation contract for
both Windows and Linux. It does **not** install another Core, Tunnel, daemon or
independent state authority. It reuses the existing exclusive native journal;
reconciliation is required when an effect is uncertain. Only a trusted native
OS adapter may provide observations, current-owner consent and service effects.
The source module alone is **not** a wired, installed or promoted OS adapter.

To avoid a circular first-release gate, the same transaction has two exact
and **noninterchangeable** owner-consent channels:

1. `candidate` — privately evaluate an exact `-dev.N` source-pinned native
   candidate **before public Stable publication**, using the independently
   verified publisher/provenance bytes **and old rollback artifact**, genuine
   native owner seat, pinned Tunnel and signed Worker key, witness, existing
   protected route, old live Core and native service adapter. A genuine owner
   approval is still mandatory. This can only stage the **existing** protected
   production bootstrap `OWNER_PINNED_OPERATIONS_V1`; it grants no Worker
   identity, tool permission, account access, new Tunnel or primary cutover.
   The candidate must remain unpublished, not merely lacking an owner's
   release approval. The trusted native OS adapter must separately observe
   the authoritative GitHub Release publication state for the exact expected
   repository/tag/source HEAD; a published-but-not-accepted prerelease does
   **not** qualify as private/unpublished. Dev packages without independent
   provenance/rollback verification **remain blocked**.
2. `stable` — after private operational acceptance and the separate verified
   publication gate, accept only a signed, independently approved Stable
   native package, never a dev candidate or a self-asserted release flag.
   Publishing a tag, having Authenticode metadata and passing source QA do
   not retroactively certify the prior private candidate's operation. The
   trusted publication observation must identify `PUBLISHED_ACCEPTED`, not
   merely a non-draft release or a local `publishApproved` boolean.

The native adapter observation contract explicitly carries a verified
publication classification: `UNPUBLISHED`, `PUBLISHED_UNACCEPTED`,
`PUBLISHED_ACCEPTED` or `UNKNOWN`. It must produce an independently verified
`publicationObservationVerified` result from GitHub's release API and exact
pinned tag/source identity, **not from the package manifest or a release flag**.
Unknown/unverified state, `PUBLISHED_UNACCEPTED`, or disagreement with
`releasePublishedAndAccepted` is fail-closed before any service effect;
recheck the same observation after native consent and after the effect.
Rollback still remains available if release publication later changes.
No source-only fixture authorizes an adapter to assert these facts in production.
See GitHub REST Releases docs:
https://docs.github.com/en/rest/releases/releases .

A candidate acceptance proves only that the protected Core is ready for
**separate real J01/Worker/renewal and mTLS tests**. Those tests must pass
before the public `0.12.0` release is approved. After approved Stable
publication, the final public installed Core, primary MCP cutover and tested
rollback are distinct subsequent gates. The original Tunnel bytes, key,
profile, 0.11 service and ChatGPT main connector remain untouched by **either**
bootstrap transaction. Windows Authenticode/public publisher acceptance is
separate from Sigstore source-artifact provenance; the first-publication
unsigned waiver never changes the provenance requirement.

An exact post-effect readback and native journal commit are mandatory. If
activation fails, the adapter must restore the candidate bootstrap and prove
rollback while preserving the original Tunnel and Core; otherwise the same
native journal retains its lock for explicit reconciliation. Explicit rollback
remains permitted if the public stable release is later revoked or protected
Core health is lost, provided the current native owner, old live Core/Tunnel
and trusted native rollback adapter still validate. This prevents a broken
production service from trapping the owner without a rollback route.

Source QA: shared in-memory Windows/Linux adapter regressions and a real
native-journal fixture on each OS. The candidate and Stable channels have
distinct approval transaction IDs and explicitly fail their opposite release
conditions. Real owner-visible Windows/Linux candidate/Stable activation,
release provenance for the finally installed bytes, service-control adapters,
Signed Worker registration/renewal, primary ChatGPT connector migration and
multi-host rollback are still **NOT_RUN**. This source-only test never grants
a Stable release or changes the running Core/Tunnel.
Upstream building blocks: `systemctl --user` (systemd user services), official
OpenAI Tunnel Client `mcp.oauth_discovery: disabled` for static mTLS, and GitHub
Actions/Sigstore provenance. Authenticode publisher trust is a separate gate;
a self-signed certificate carrying a project author is not a public publisher.

### Real GitHub publication observation (single native CLI; read-only)

The existing `tools/universal-install/native-cli.mjs` now exposes:

```
node tools/universal-install/native-cli.mjs --publication-status v0.12.0-dev.88 EXACT_40_HEX_SOURCE_HEAD
```

This performs the **same on-host, official** authenticated `gh api` GitHub REST
release observation on Linux and Windows. `gh` is selected by the existing
trusted native executable policy and checked for a safe version; **ambient
`GH_TOKEN`, `GH_HOST`, proxy, TLS-CA and arbitrary PATH are not inherited**.
The repository numeric ID/owner ID and the exact full name are pinned; an
authenticated owner with GitHub `push` privilege is required before accepting
a 404 release-by-tag as `UNPUBLISHED`. A public published release is checked
against its actual Git reference and resolved commit (including annotated
tags). A candidate's missing public release under a privileged owner is
`UNPUBLISHED`; a public release with an exact source tag is
`PUBLISHED_UNACCEPTED` until **independent** signed package, provenance,
release-train and fleet admission finish. Unknown/draft, mismatched source,
403/429, incomplete responses or absent owner access fail closed. All output is
bounded and contains no GitHub credential, keys or signed-worker grants.

This command cannot install, switch systemd/Windows services, register a
Worker, publish a Release, approve Stable or migrate the ChatGPT connector.
The product's OS activation adapter must still bind this observation and its
repeat-after-consent result to the **same** signed native artifact and existing
native journal before promoting a candidate. A passing CLI observation is
**not** proof of that adapter or a real operational cutover. Uses the official
GitHub REST `GET /repos/{owner}/{repo}/releases/tags/{tag}` and immutable repo
ID/ref reads, not a new authentication service.

The same observer accepts later stable/development release families from
`0.12.0` onward (including `0.13.0` and `1.0.0`) through a bounded SemVer
validator. Only this **read-only** observation is future-compatible; the
separate Stable product manifest/admission rules must still explicitly qualify
each actual future release train and independent package provenance.

### Native Linux systemd candidate-service effect adapter (NoPromote)

The existing *single* `native-cli` has a non-mutating Linux inspection route:

```
node tools/universal-install/native-cli.mjs --activation-service-status
```

The `tools/universal-install/native-production-systemd.mjs` service adapter
reuses the **same** protected `default-v012` user-service instance and
fixed installed Core-module paths, switching only the two pinned bootstrap declarations
inside the owner's existing 0600 drop-in after the shared activation
transaction's independent source/rollback checks, exact native owner approval,
and exclusive crash-safe native journal. Its irreversible-effect boundary
requires the common `READY` transaction plan under independent native
owner approval and the same journal; it never edits the
Tunnel, original 0.11 unit, unrelated services or an OS-level service.
It validates exact owner UID, sole drop-in identity, no symlinks or group/world
permissions, active candidate and legacy PIDs, original file hash and a durable
owner-only baseline backup; uses atomic replace plus `fsync`, `systemctl --user
daemon-reload` and restart of **only the candidate service**. It rechecks the
candidate and legacy PID and rejects all other file bytes changing. On failure
the common `executeProductionActivation` orchestrator must invoke the already
implemented `restore()` and independently verify the baseline; an interrupted
or uncertain result retains the original journal lock until reconciliation.

This module is a *native Linux service effect primitive*, not a self-sufficient
production installer. It does not independently produce a Signed Worker grant,
J01 owner identity, trusted publisher proof or an approved package SHA.
**No live activation command is exposed** by `native-cli`; only inspection is.
Actual production activation requires integrating this effect primitive into
a trusted owner-installed complete OS evidence/consent adapter and verifying
protected tools after restart. The Windows native service identity and exact
Task Scheduler/NSIS effect adapter remain unqualified; its status invocation
explicitly fails closed rather than using an arbitrary existing Windows task.
The stable/public-release and main MCP cutover are separate later gates.

Reference platform APIs: systemd `systemctl --user show`, `daemon-reload`,
`restart` and owner-scoped drop-ins. Use official systemd documentation; do
not implement a duplicate background tunnel or create host-specific scripts.


### Native Linux service lifecycle qualification (NoPromote)

The common production-systemd test suite has an explicit native user-manager
QA case, using three temporary isolated units rather than a second supervisor:

```sh
RC012_NATIVE_SYSTEMD_LIFECYCLE_QA=1 node --test test/universal-production-systemd.test.mjs
```

The disposable graph uses the standard systemd `After`, `PartOf`,
`BindsTo` and `Upholds` relationships and the upstream unit's
`Restart=on-failure`. The test requires fail-closed downstream shutdown on
unexpected upstream termination, new process identities for all three units
after automatic recovery, downstream shutdown on explicit stop, unchanged
production process identities, and removal of the exact QA units. Hosted
or non-Linux tests skip this native-only case unless explicitly requested.

This is a lifecycle prerequisite, not a production activation adapter. In
particular the packaged opt-in Tunnel template currently orders itself after
Core; a private Tunnel/Witness/Core graph must not introduce a reverse
ordering cycle. The final owner-authorized adapter must bind the actual
enrolled profile, prove a cycle-free service graph, check signed Witness
readiness after startup, and invalidate stale Core/J01/Worker state when the
pinned Tunnel instance changes. Do not restart an unrelated or Legacy
Tunnel, automatically re-enroll a pin, or reuse expired owner approval.
An actual network reconnection, authenticated ChatGPT G01, new native
consent, Signed Worker registration/renewal and protected tool acceptance
remain distinct operational gates.

Platform reference: https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html
