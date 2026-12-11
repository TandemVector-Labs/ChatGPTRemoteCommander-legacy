# Remote Commander — active owner release authority

**Effective 2026-12-02 — single authoritative product and release policy.**

## Canonical line

The sole development, contributor integration, CodeQL remediation, source-build, review, validation and release repository is [`GOD13emad/ChatGPTRemoteCommander`](https://github.com/GOD13emad/ChatGPTRemoteCommander). Submit new developer work here. Integrate exact-SHA reviewed deltas in one coordinated source line; do not overwrite concurrent work or force-update protected `main`.

The organizational [`TandemVector-Labs/ChatGPTRemoteCommander`](https://github.com/TandemVector-Labs/ChatGPTRemoteCommander) must be **README-only before acceptance of the personal Stable**. It is not a second development or prerelease publisher. Historical organization PRs and refs are review inputs only. After publication and independent verification of the personal Stable, transfer only that accepted release snapshot to the organization through non-force protected review.

## Version and release contract

- **Current sole development candidate:** owner-facing `0.12.0.122`, with valid npm/Electron/Core/Plugin SemVer `0.12.0-dev.122`. Increment future development numbers monotonically and consistently across the two labels. Both labels identify **one product build**.
- **First planned Stable:** `v0.12.1`, first published and independently accepted in personal GitHub. Historical v0.12.0 Stable approval is not v0.12.1 release acceptance; the owner-wide standing unsigned distribution policy below applies to this version.
- **Future product roadmap:** qualified `0.12.x` maintenance → `0.13.x` → successive validated updates → final `1.0.0`.
- **Current state:** `INTEGRATION_CANDIDATE_NOT_FINAL` / NoPromote. No automatic update, installed promotion, release tag or public stable authorization.

## Publisher-signature policy — standing owner authorization (2026-12-05)

All owner-controlled products, including Remote Commander `v0.12.1` and subsequent versions, may be **distributed UNSIGNED** until a genuinely free, publicly trusted signing option has been independently qualified. This standing owner decision supersedes the earlier *version-only signature-waiver requirement*; no new per-version unsigned consent is required. An unsigned build is never claimed to have a trusted Windows publisher. Release notes must disclose `Unknown publisher`, SmartScreen, Smart App Control and enterprise-policy restrictions. No bypass or disablement of OS protections is permitted.

**Distribution-mode consent is not release acceptance.** Exact-source Windows/Linux CI, CodeQL, independent security/Code Owner review, GitHub Sigstore provenance and SHA-256 integrity, native owner G01/J01, HTTPS/mTLS, Signed Worker, installer/updater/R157, rollback/rescue, boot/login and complete fleet acceptance remain required. Do not tag, publish, retarget Latest or install/promote while `NoPromote` is in force. Revalidate actual code-signing trust before moving to free signed releases. The active machine-checkable Commander policy is [UNSIGNED_WINDOWS_RELEASE_POLICY.json](UNSIGNED_WINDOWS_RELEASE_POLICY.json); the version-specific v0.12.0 waiver remains historical.

## Practical device-independent security — owner correction 2026-12-06

The product must be useful on headless servers, older PCs, and machines
without Bluetooth, a smartphone, Windows Hello, or an active GUI. **Phone,
Bluetooth and stronger device-confirmation methods remain OPTIONAL
owner-selected enhancements**, never mandatory hardware requirements.
Do not delete existing optional phone/J01 research, supported connectors,
documentation or a future opt-in UI on this basis.

Use proportionate security rather than treating every action as an admin
transaction:

- **Tier A — Connection diagnostics:** authenticated pinned private mTLS
  transport and independently attested pair/conversation; read-only
  v2_private_status, discovery and bounded health. No repeat J01 prompt,
  phone or Worker grant. No privileged tool, arbitrary system_status
  metadata, filesystem, shell or process access at this level.
- **Tier B — Ordinary owner-token work (target behavior):** host-owner
  filesystem/project and permitted shell within an explicitly enrolled
  owner profile and current scoped authenticated session. Prefer one
  bounded owner session approval over repeated prompts, with action
  identifiers, revocation and audits. No Administrator/root implied.
  Existing signed Worker admission remains required until a separately
  reviewed per-session owner-token policy has passed real-host tests.
  This paragraph is a target, **not an authorization to bypass J01 now**.
- **Tier C — Elevated or destructive effects:** root/Administrator
  privilege, enrollment, delete/overwrite with high impact, security
  changes, public publish and irreversible routing require the relevant
  native OS permission and an exact, logged, revocable authorization.
  Never silence UAC/sudo, accept spoofable desktop prompts, or fabricate
  owner approval.
- **Optional stronger factors:** phone/Android Protected Confirmation,
  Bluetooth, platform WebAuthn, Windows Hello or an external key may be
  enabled when independently qualified and the owner chooses them.
  Their absence never blocks A or normal local owner-token workflows.
- **Headless/old-device fallback:** use existing OS account, owner-pinned
  private TLS/SSH credentials, an approved scoped machine identity, and
  recorded approval through a genuinely supported native remote operator
  workflow; do not require a local Windows Hello prompt or phone on a
  headless server. Admin operations remain blocked until a valid
  administrative authorization is received.

Rollout proceeds in independent gates: enable A without J01 once secure
pair identity is verified; independently qualify B on one owner host;
then C/rollback, installed artifacts and the fleet. NO_PROMOTE applies
to the existing blocked production cutover until the relevant exact
product and installer acceptance tests pass. No phone-only critical path.

### Source-only persisted pair restoration — current acceptance boundary

The new trusted native owner-pair restore path uses the ALREADY enrolled
owner+Worker+tool policy in the existing SQLite registry, with fresh OS
owner seat/SID recheck, current pinned mTLS/Tunnel identity, a verified
native Worker key and revoked/rotated-key rejection. It reuses the same
approved binding ID across Core restart, re-registers the short-lived
signed Worker automatically from the previously approved fixed
`worker.register` scope, and never opens a new Commander prompt on an
ordinary direct tool request. A missing/invalid/revoked record fails
closed; first-time enrollment still requires actual user action.

This path is presently **source-only**: it is wired into the production
Linux owner bootstrap and opt-in owner-pair stack, but has NOT been
installed on the six live hosts, validated against a real owner OS
session + ChatGPT authenticated current tool, or packaged as a qualified
native persistent Administrator/root Windows service. Windows Native
Core currently has no equivalent production persist resolver wired; the
one-click source contract and fixed local Unix CLI are not a finished
fleet cutover. NoPromote and reversible old routes remain in effect.
## One-time owner authorization — latest owner decision 2026-12-06

This newer decision SUPERSEDES older requirements for a separate J01
owner prompt on every normal Commander operation. Desired production UX:
after installation, open ChatGPT or an authorized local/other AI client,
select this host and choose ONE CLEAR Enable Commander Access action.
No further Commander approval prompt per tool, conversation, app restart
or OS reboot while the same host/client enrollment is valid.

The first-click consent must accurately disclose the local host/profile,
trusted AI client, full host-user shell/files/GUI scope, optional
Administrator/root service, persistence until revoked, and that compromise
of the paired API credential can permit remote control. Owner consent
must be real, recorded once, host-specific, revocable and visible in UI.

The default practical path:
1. Bind the real authenticated AI/Tunnel/API connection to the actual OS
   owner and host profile ONCE. Existing HTTPS/mTLS/SSH credentials can
   remain automatic transport internals, not repeated user ceremonies.
   A random internet caller and a different/rotated client never inherit
   the owner's grant.
2. Persist one owner-approved tool policy in the existing V2GrantRegistry
   across tool calls, conversations, software restarts and reboots until
   owner revocation. Explicitly selected host-user tools run without
   repeat J01 prompts. The existing batch worker policy already permits
   one approval for multiple tools and operations; finish the missing
   one-approval enrollment, persistence and revocation product wiring.
   Keep the existing 24-hour Worker parent TTL and remaining per-session
   restrictions until an explicitly reviewed persistent-owner profile
   has been implemented and proven on an actual host; do not extend
   existing short-lived grants implicitly.
3. If the owner selects permanently elevated Full Access, use a properly
   installed and permissioned Windows service or Linux system service.
   Obtain the necessary native ADMINISTRATOR/root authorization at
   INSTALL time. Operating-system UAC/polkit/sudo may require a separate
   confirmation; Commander must not spoof, disable or auto-accept it.
   The owner-approved service can then perform permitted actions
   without asking for Commander consent on every command.
4. Phone, Bluetooth, Windows Hello, WebAuthn and strong J01 exact-action
   approval remain OPTIONAL higher-assurance modes, never a prerequisite
   for headless servers, old PCs or normal single-click use.
5. Owner can inspect and REVOKE persistent access and disable/remove the
   elevated service; re-pairing requires new owner approval. Preserve
   transport authentication, owner/host binding, revocation/audit and
   OS filesystem/elevation controls automatically, not as popups.
   External publishing, payment, unauthorized data disclosure and
   unrelated irreversible effects are not blanket consented to merely
   by host enrollment.

Target acceptance: first owner setup once, then real current ChatGPT
and authorized local AI invoke system_status, file, shell and GUI
in multiple chats and after restart with ZERO repeat Commander approval
prompts; separately prove an OS-authorized elevated service for selected
Administrator/root actions; verify explicit revoke immediately denies
new requests and can rollback the former installed route. Device input,
certificate jargon or optional phone cannot be mandatory. Source-only implementation update: V2GrantRegistry.enrollPersistentOwnerPair
now atomically commits the pinned parent Worker and explicit tool policy with
ONE native owner approval. The signed internal worker.register can share
that decision. Same-pair retries do not re-prompt, and the registry
retains the grant until explicit revocation (or authenticated key change).
This is not yet a qualified reboot-persistent product: the existing
V2NativeOwnerSessionBindings intentionally expire after up to one hour
and are cleared on restart; a separate verified durable owner-pair
rehydration and native OS-approved Administrator/root service are required.
No installed Core or Router has been promoted. NoPromote remains in force.

This is
ACCEPTED PRODUCT DIRECTION, not proof it is shipped; maintain NoPromote
until the actual one-time mechanism and live-host installation pass.

## Product-first execution priority — owner decision 2026-12-06

**2026-12-09 owner priority / execution-lane checkpoint:** The developer/coordinator lane labeled **Emad** has **P0: rapid, genuine and reversible 0.12-family Cutover** of a real authenticated current ChatGPT connector, beginning with an owner-attended Emad Windows host and then Linux/fleet. This is a project role label, not a second human account or authority to bypass native OS consent. Execute the smallest dependency-ready full vertical slice rather than another cycle of preliminary scans. The current evidence/decision queue and complete historical contribution audit are in the single marked [Project Brain RC012 Emad fast-cutover checkpoint](PROJECT_BRAIN.md#rc012-emad-fast-cutover-p0-checkpoint--active-owner-priority-and-resumable-execution-2026-12-09), with reviewable PR #936 and independent security PR #942. This priority does **not** change the current development `0.12.0-dev.106` vs first planned Stable `v0.12.1`, one coordinated GitHub source, approval or release gates.

The owner's accepted execution goal is a single **usable, unified Remote Commander product**, not an expanding count of commits, workflows, scanner passes, PRs or candidate versions. This decision directs execution order and testing cadence; it **does not waive** authenticated paired-client identity, OS administrator/root authorization at installation, revocation, actual live-host rollback, CodeOwner or release acceptance. Per-operation J01 is OPTIONAL by the newer one-time decision above.

- **One writer and one source line.** Reuse the personal repository's existing coordinated RC012 integration PR and approved development root; preserve other contributors' dirty trees, exact provenance and historical commits. Do not start a parallel production implementation, new active branch, duplicate application, fleet installer or authority document merely to test one subsystem. Coordinate competing writers on the same root.
- **Vertical minimum deliverable first.** On one owner-attended Windows Emad
  profile execute real one-time pairing and durable tool approval, then
  system_status, read_text and run_shell on the new ChatGPT ingress
  across multiple actions/chats without another Commander prompt. Verify
  revocation, signed/audited grants and rollback. For explicit Full
  Access verify a properly native OS-approved persistent admin service;
  then qualify same code on Linux and headless hosts. Synthetic proofs
  or a healthy but unwired mTLS Tunnel are not acceptance.
- **Security boundary, automatic not interactive.** The one-time host
  approval is not valid for a different AI client, owner, key or host.
  Use native OS elevation for privileged installation; never use a
  fake J01 proof, auto-bypass UAC/sudo or grant anonymous access. Existing
  J01 exact-action receipts remain an optional stronger setting.
- **Batch by product behavior, not micro-fix.** Prioritize actual source wiring and a single end-to-end owner-host acceptance. Run focused local regressions while coding, but do not trigger repeated complete GitHub CI/installer/CodeQL on every small change. Freeze one coherent candidate and run exact-SHA hosted qualification/provenance/installer **once per materially changed integrated candidate**; targeted rerun only for evidenced environmental failures. Do not mistake a still-running workflow for accepted behavior.
- **Operational cutover.** Keep legacy working routes and available rollback bundles until the new authenticated end-to-end path is verified on each host. Only then change that host's route and read back installed source, signed admission, authorized tool, boot/login continuity and rollback. Never assert a fleet FINAL from a hosted CI fixture, a healthy Native Core, an unbound profile, or the user's general go-ahead.
- **Continuation contract.** At each new chat resume from this active authority plus the existing Project Brain/Notion P0 and current Git/host evidence; inspect only changed dependencies. Report verified product behavior, the single decisive remaining blocker and the next executable step. Avoid repeated whole-account or branch audits without a new dependency.

Success means **a real owner approves one host/client profile once; permitted tools execute from ChatGPT and authorized local AI across multiple chats and restarts without recurring Commander prompts; explicitly installed native admin service operates with OS-approved privileges; and revoke/rollback work immediately**. This criterion applies before a Stable or Full Access claim, with the full required release gates below still mandatory.
### Current vertical proof boundary — 2026-12-06

The native-host J01 verification bridge and V2-registry atomic signed
receipt implementation exist as source only, scoped to legacy GUI
pointer/keyboard grant semantics. They require independently enrolled
trusted credentials and a host-owned native context resolver. The bridge
generates no approval and no Worker grant. The full signed public
assertion receipt remains auditable after revocation, with no second
permission DB. Locally tested synthetic ES256 evidence must never count
as owner attendance, independent transaction display, real ChatGPT
authorization, system_status approval or production cutover. The next actual product dependency is one persisted owner-approved
client profile, the regular-tool multi-operation grant, and the OS
service approved at installation when elevated Full Access is selected.
The old J01 bridge is an optional strict-action assurance mode.
## Required acceptance

1. Inspect and reconcile every relevant active personal and organizational developer contribution by exact SHA/patch equivalence, retaining unique accepted security and functional changes. Preserve uncommitted changes and distinct history until verified replacement.
2. Run exact-head Windows, Linux and headless CI, source/build/integration tests, official CodeQL with no suppressed real findings, and independent CODEOWNER/security review.
3. Build from the latest **compatible, security-reviewed and pinned** dependencies; qualify Core, Browser/GUI, Control Center, transfer, installer/update/R157, one-time owner enrollment, optional G01/J01, authenticated private TLS, revocable signed Worker, Release Provenance and credential isolation.
4. Verify authenticated installed profiles across all known authorized hosts, positive/negative access control, revocation, actual boot/login health and reversible recovery.
5. Freeze exact approved source tree, build and attest matching Windows/Linux artifacts, publish and read back personal Stable v0.12.1 only when all required gates pass. Synchronize exact accepted artifacts to the organization afterward.

The [release-train manifest](release-train-0.12.json) is the authoritative *machine-readable current state*; [Release Train 0.12](RELEASE_TRAIN_0.12.md) is the human-readable roadmap. Historical PRs/tags/CI receipts are not current install/update authority. Retire obsolete branches or pages only after all unique changes and evidence have been reconciled and removal cannot disrupt dependent systems; immutable Git history is not rewritten merely to reduce UI clutter.
