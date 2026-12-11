# Project Brain — ChatGPT Remote Commander

<!-- RC012-EMAD-FAST-CUTOVER-P0-CHECKPOINT -->
<!-- RC012-OWNER-XML-NS-FIX-20261210 -->
<!-- RC012-OWNER-G01-MTLS-INIT-DEV112-20261210 -->
**2026-12-10 Emad owner Native MCP startup recovery (in-place source dev.112; not yet installed/signed):** Live owner showed exact Native 53202 mTLS diagnostic 13.56–14.36 s vs native Tunnel-client v0.0.15/v0.0.21 2 s startup deadline. Isolated old-client test confirmed that fast 401 also fails MCP initialize with Unauthorized, so denial-only fix is insufficient. Product source now carries a narrowly scoped, frozen and exact-native-validated owner bootstrap witness with at most 15 s startup freshness; only exact mTLS leaf may reuse it for initialize/tools/list/server-discover metadata, while tools/call, owner bind, private status and signed Worker continue to require live owner/PID/Tunnel attestation and native J01. Fresh full attestation renews only short metadata lease; expiry/foreign leaf/tunnel/owner denies. Real ephemeral TLS network E2E PASS ~1.29 s; focused two-test PASS; prior 84 MCP/gateway PASS and 148 Windows-related PASS (1 skipped); package/version/native policy 40 PASS (3 skipped). One-product dev.112 versions aligned in 12 canonical source/product surfaces (not legacy repos or other hosts). Original owner ChatGPT 0.11 port48834, installed signed dev.111 head2256, and owner-pinned cert, Tunnel profile, legacy recovery remain UNCHANGED. Next gates: commit/push owner PR936; exact-head signed hosted candidate & independent reviewer; native GUI-approved dev.112 package upgrade and canary Task source-pin upsert; actual same-chat protected G01 tool, owner J01 and reversible old-client profile switchover only if owner-native proof/readback passes. Stable publication/fleet/autoupdate/legacy removal remain NO_PROMOTE.

**P0 owner security correction (10 Dec 2026; source-only, NO_PROMOTE):** Current canonical owner A PR #936 parent `aa9866aa69df05b39bf88fb3236f05f95d8f0cfd`; reused exact PR #971 source `cf79d792fbaa9736e0fc813818c900730ef7c053`, changing only `tools/universal-install/managed-update-scheduler.mjs` and `test/managed-update-scheduler.test.mjs`. Windows Task Scheduler XML parser accepted a foreign root namespace containing the expected Microsoft URL, and descendant namespace rebinding. With the new hostile cases on old production parser: focused 13 PASS/1 FAIL (RED). With patched source: focused 14 PASS/0 FAIL (GREEN), `npm run test:universal-install` exit0, `node --check` and `git diff --check` PASS. Real owner Windows registered Task XML read-only root: Task with exact Microsoft namespace and zero descendant rebindings. The current Git commit identifies the integrated source; new exact-head hosted CI, CodeQL and independent reviewer approval are still open. Earlier signed `dev.111` Windows installer pinned to parent `aa9866aa` is NOT a source-identical new binary and must not be relabeled; no native install or current-chat-route effect. Native dev109 owner Canary and ChatGPT 0.11 live route preserved. Actual current-chat G01 binding, Native owner consent, J01 Worker grant, installed rollback, Stable/fleet remain OPEN.

**2026-12-10 Windows hosted CI Temp canonicalization — exact parent 9047f69; NO_PROMOTE.** Existing source-static CodeQL PR #967 on parent 9047f69 was five category results_count=0,error empty, 0 exact-ref open alerts, CLOSED WITHOUT MERGE; signed Native NoPromote run #48465650263 six jobs SUCCESS including Sigstore for both NSIS/DEB and actual disposable Windows dev88 -> dev111 -> dev88 rollback preserving owner data. Independently fetched failed hosted Windows logs then exposed one common remaining cause: Server Install Canary on same SHA run #48465243775 job 148875470351 and earlier #48464916049 job 148874353952, plus CI Windows old run #48464916160 job 148874354368 failed at the SAME test/rc012-windows-owner-no-grant-bootstrap.test.mjs existing-primary-alias test. The test originally made a Windows fixture using the raw os.tmpdir() alias; the production 9047 hardening now correctly rejects noncanonical ownerRoot / pairRoot with RC012_WINDOWS_NO_GRANT_DIRECTORY_UNTRUSTED before any credential read. Narrow single-test fix resolves only the new disposable fixture root with fs.realpathSync.native(tempDir) before constructing child paths; the test still deletes only the exact root created by mkdtempSync. Production owner canonical-directory, native ACL, PIN, TLS and J01/Worker rules are UNCHANGED. Real owner Windows scoped source tests including original negative cases: 33/33 PASS, 0 FAIL, node --check and git diff --check PASS, exact preexisting original Windows main source 96 dirty changes preserved. Failure is a supported hosted fixture-canonicality hypothesis, not proof of actual production privilege flaw or a declaration of hosted PASS: revalidate new exact SHA Windows CI and hosted Server Install Canary before closing. Source worktree is one controlled owner checkout and one non-force CAS update on Draft #936 only. Installed Ultimate dev109 Canary / 0.11 ChatGPT legacy route preserved; G01 current ChatGPT authenticated connector FALSE, J01 owner grant FALSE; same-version installed dev109 exact signed rollback not independently admitted. No native package, owner Task, Tunnel, permission or fleet effect from this fixture correction.

**2026-12-10 b5 High CodeQL path-injection finding — owner source corrective action, awaiting new exact-HEAD independent scan.** Scanner-only owner PR #964 (CLOSED WITHOUT MERGE) and its real CodeQL run #48463559133 ran all five language analyses on b5c17dc8567cc8ed9b7e1694d224465f029732b5 successfully, but their security receipt included ONE HIGH js/path-injection #1174 at src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs:122. Earlier GitHub Code Scanning query against the branch returned no alerts and did NOT prove the separately scanned refs/pull/964/head security gate. Remediation in the SAME A #936 isolated source worktree: stop probing fs.lstatSync directly on an env-profile-derived child path; canonicalize the owner-token-derived ownerRoot and pairRoot, enumerate exact existing Dirent inside the trusted pairRoot, reject absent/wrong case/file/symlink, then revalidate canonical pairDir before preexisting native owner ACL, PIN, TLS and Tunnel attestation. Test-only Windows fixture extended for non-directory and mismatched-case denial. Real Emad-PC-Ultimate owner OS resolver returned the expected enrolled default child without reading credentials or changing host. Affected Windows source QA: 22 PASS/0 FAIL across owner no-grant and Canary integration; five owner/connection suites PASS, npm run test:universal-install 319 PASS/49 OS SKIP/0 FAIL and targeted native runtime test PASS; git diff --check PASS. This is NOT a CodeQL clean PASS until exact new source head has independently scanned and returned 0 high/open alerts on its PR ref. The owner-triggered OLD b5 NoPromote run #48463613882 was verified cancelled after this security blocker to avoid signed/staged QA of the now-rejected source; no 0.11, Native dev109, actual Tunnel binding, owner J01/grant or fleet effect. Next: one non-force owner commit on #936, new SHA CodeQL 5/5 + PR-scoped findings query, candidate native signed provenance and actual rollback, then authentic current-ChatGPT G01, native owner consent and reversible cutover. NoPromote remains.

**2026-12-10 Production source modernization checkpoint.** Owner requirement: one fully maintained Commander product rather than version-numbered experimental forks, duplicate Core servers, temporary API names or proliferated QA entrypoints. Work based on Draft PR #936 HEAD cf4aae7016a035799fdbc20c5cb5fb93be45a64e in the one controlled detached Emad Windows worktree C:\Users\Aa.Emad\source\repos\.rc012-product-finalization-worktree. 96 pre-existing dirty changes in original Windows checkout left untouched. Source-only work implemented: one coordinated rename of 33 v012/v101 runtime modules to stable responsibility-based names plus 85 reference-file updates, one generic native connection CLI/transaction and read-only Windows native attestation on installed dev109, dynamic release-train SemVer parser (rather than 0.12 special casing), and exclusion of 19 developer-only QA/test tools from derived Native installer archive. docs/COMMANDER_ARCHITECTURE.md updated in-place with product maintenance policy and first stable v0.12.1. No live owner permissions, automatic installation, same-ChatGPT main-route rebind, source release, stable promotion or fleet change is implied by these source changes. Preserve existing published/persisted schema names until a verified compatibility migration, rather than blindly rewriting them.

**QA scope and next action.** Windows real owner QA: 44 native connection tests PASS; 31 owner/profile/readiness PASS; 52 directly affected test files ran 613 tests (558 PASS, 3 FAIL, 52 SKIP), with one stale renamed-file expectation and two Linux-only fixtures fixed thereafter and rerun 7 PASS/3 SKIP/0 FAIL. Native Installer unified regression 368 cases, 319 PASS/49 expected platform SKIP/0 FAIL. Focused generic release/build archive regression 3 PASS and current train version policy PASS. 116 touched JS sources passed node --check; static source audit 1232 files/1048 code scripts/1594 lexical import references, no new missing production imports; two ambiguous tooling/test string references predated changes. This is SOURCE QA, not release acceptance. Next: commit and non-force publish the ONE coordinated refactor to existing Draft PR #936; independently stage and check committed source Native package archive, add Linux-specific QA, obtain exact-HEAD CI/review, complete genuine G01 current-ChatGPT connector authentication and reversible owner-consented cutover, then host/fleet clean OS tests. Keep no-promote and installed legacy fallback.

## RC012-EMAD-FAST-CUTOVER-P0-CHECKPOINT — active owner priority and resumable execution (2026-12-09)


**2026-12-10 P0 live Canary recovery delta.** On actual Emad-PC-Ultimate owner Windows, existing ChatGPT 0.11.0-dev.23 remained healthy on 48834; Native 0.12.0-dev.109 was installed, but read-only canary HTTP 53201 reported RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_UNAVAILABLE and protected 53202 was absent. The native Tunnel witness on enrolled chatgpt-remote-commander profile independently passed, showing this was a one-shot bootstrap/startup ordering failure rather than a missing permanent owner pair. A bounded Task restart first exposed an orphaned pre-existing canary Core process; its exact executable, commandline, PID/start and STANDARD scope were verified before a pinned-handle stop and restarting ONLY the existing owner canary Task. Afterward 53201 and protected mTLS 53202 were BOTH listening, native owner Witness/--tier-a-ingress-check/--tier-a-qualification all returned exit0 and authenticated owner pair=true, pinned TLS server=true. Original owner Tunnel SHA256 53aa7697ad5e701ca9f070469060a1871e963dbdbd11adbe5240d7e1614f26f5 and other account/0.11 routes were unchanged. Native journal prior transactions remain 16 terminal VERIFIED. **Do not infer accepted G01 current-chat binding**: authenticatedCurrentChatConnectorVerified=false, tierAReady=false, no owner consent, privileged grant, cutover, installed 0.12.0-dev.111, or fleet promotion.

**Same P0 source corrective action (not installed).** On isolated exact #936 head 1f55e799ada0d4d84b8dd3e16317d5698d67c6ae, correct Windows OWNER_PINNED_READ_ONLY_CANARY's lost-startup recovery only for RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_UNAVAILABLE via src/v012-private-ingress-recovery.mjs plus narrow server-v0.3.mjs wiring. Cancel pending retries on shutdown, prevent late listener after stopping, and never retry owner identity/ACL/certificate/consent denial. Focused native Windows source tests: 19 PASS/0 FAIL and 55 PASS/0 FAIL; standalone deterministic helper 6/6 PASS; all success applies solely to isolated source, not packaged live dev109, signed source publication or official current-chat route. Next ready gate: accept the exact coordinated source commit and independently qualified newer native candidate/rollback, then implement the still-missing real authenticated current ChatGPT main-route adapter, actual owner consent/revoke and host/fleet rollback. DRAFT/NO_PROMOTE remains.

**Identity and scope lock.** The active project is **RC / ChatGPTRemoteCommander**, not its GitHub, Skills, Browser, J01 or other subprojects. The project-specific execution lane is named **Emad** at the owner's explicit request: the ChatGPT AI developer/coordinator executing this lane, **not** a claim of being a distinct human named Emad or proof that every historical owner-account commit was authored by this exact AI session. P0 is **fast, genuine, reversible 0.12-family cutover** of the existing ChatGPT connector on an owner-attended Emad Windows host, then Linux, then each mapped fleet profile. Execute direct next eligible code/host gate rather than more repeated audits, micro-PRs or nonessential CI.

**Authority and version precedence.** The owner's most recent explicit goal is above historical snapshots. The single canonical development/release repository is `GOD13emad/ChatGPTRemoteCommander` on personal GitHub, using **one source-owned Native installer/updater and one coordinator/writer per affected root**. Owner normative policy: [RELEASE_AUTHORITY](RELEASE_AUTHORITY.md), and machine release gate: [release-train-0.12.json](release-train-0.12.json). That machine source is `0.12.0-dev.102` (owner-facing `0.12.0.102`), first planned accepted Stable **`v0.12.1`**; old discussion of publishing Stable `v0.12.0` is superseded, but `0.12.0` remains the development target. `publishApproved=false`, `autoupdateApproved=false`, `installedPromotionApproved=false` and `INTEGRATION_CANDIDATE_NOT_FINAL` are binding until fresh evidence changes them. The 2026-12-05 standing unsigned Windows distribution allowance does NOT waive Sigstore/source provenance, OS permissions, review, rollback, CodeQL or acceptance. No organization repository development, duplicate installed product or invented green gate.

**Definition of Done (DoD).** At a single representative owner Windows host: native 0.12-family Core + one real owner/profile Tunnel and protected G01 mTLS endpoint, independent **current ChatGPT connector/conversation identity** evidenced end-to-end through that endpoint (not merely private-pair/health); one owner-visible, revocable host/client enrollment that persists for permitted ordinary tools across calls/chats/reboots without repeated Commander prompts; actual `system_status`, safe `read_text`, permitted `run_shell`, revoke and recovery; for opted-in persistent Administrator/root service use genuine OS install-time privilege confirmation without bypass. Pin exact installed payload and provenance, original/main new Tunnel binding hashes and old route/rollback bundle under ONE durable native journal. Prove real host install/update/route rollback and boot/login. Then same cross-OS source on Linux/Wayland/headless, one clean Windows and one clean Linux OS, and separately observed exact mapped fleet hosts. Signed/provenanced accepted Stable `v0.12.1` from the exact integration source, automatic **APPLY** only after owner enrollment and independent release/rollback policy. Retire obsolete 0.11 installs/routes only **after each host's** verified cutover/rollback. Tier-A read-only authentication is independent of J01; privileges, effects, Worker grants and OS elevation still require applicable owner policy.

**Historical development audit — do not confuse GitHub account history with AI authorship.** As of the 2026-12-09 GitHub read-only 9-page inventory, **890 PRs** are retrievable: **793** under owner account `GOD13emad`, **94** under MMZ/Mohammad account and **3** other accounts; **402 merged**, **469 closed without merge**, **19 open**. These are repository/account PR facts, NOT 793 independently credited AI-written contributions, tests or accepted product deliveries. The Emad-side historical workstream is much broader than latest PR #936:
1. Original Remote Commander releases and 0.10.x native Core, supervisor/Tunnel, router/MCP, Release Sync, Windows/Linux packaging, CI upgrade+rollback and diagnostics (e.g. historic accepted v0.10.15–v0.10.26 work and PRs #180/#258; verify exact release gates before calling any prior Stable current).
2. 0.11.0-dev.23 operational multi-profile, multi-host routes, Tunnel/API health, owner-private DPAPI/Linux credentials, autostart, recoverable job/system management; legacy remains the **current ChatGPT** connector on six reachable hosts.
3. One-product migration from original public history + 0.12 staging history [PR #787] (source bridge; closed unmerged), reviewed dev.98 + main security convergence [merged PR #841], Native Windows NSIS/Linux DEB, owners' installation identity, publisher provenance and rollback gates.
4. Broader RC12 code/QA families present in integrated history: Owner/Worker/J01 and optional phone research [PR #851], Browser/Chromium/GUI/UIA, Control Center, TransferMesh, WorkflowStore/ProjectEngine, local AI/headless compatibility, security/CodeQL and fail-closed fault recovery. Scope/status is per component; work in a PR, a closed unmerged QA draft, and an installed accepted feature are NOT equivalent.
5. Immediate cutover integration chain: Draft [PR #924] → [PR #931] (includes closed-contained #934) → **Draft [PR #936]** nine exact commits from `e4684e7db1a0` through `4a572b9b34b0d0f62fcd6f120c4cb707c30877f6`, 14 changed files (1665 additions/43 deletions at that source), one Native package+Tier-A exact binding/rollback journal, native owner read-only preflight, exact pinned TLSv1.3 MCP `v2_private_status`, same profile/port qualifier, and Linux Wayland no-consent read-only signed Witness fix. These source deltas and scoped actual QA are verified, **not** production cutover.
6. **PR942-INTEGRATED-SOURCE-20261209:** The independent fail-closed installed-Native-payload identity denial from [PR #942] exact SHA `a70aaa94d24dccf642ab7b63c51554e350ee2822` was faithfully integrated into the SAME PR #936 candidate source while preserving its latest Wayland and same-port private Tier-A work. PR #942 itself remains a separate unmerged security-evidence branch; no rebase, force-push or deletion. Until a trusted independent source-bound attestation of the INSTALLED native bytes exists, an already-installed same-version ROUTE-ONLY transition is denied BEFORE route inspection, approval, journal or effects with `UNIVERSAL_NATIVE_TIER_A_INSTALLED_PAYLOAD_IDENTITY_UNVERIFIED`; spoofed adapter receipts, `dpkg --verify` and matching version are insufficient. Preserve this guard, and pursue a separately approved **new-package + route** path or fully attested installed-payload path for rapid Cutover. No owner consent or route switch occurred.

**Observed host acceptance at checkpoint.** Live ChatGPT `system_status` on SIX hosts: `Emad_PC_Ultimate`, `Emad_Labtop`, `Emad_PC_LIte`, `Emad_Server`, `Server_103`, `Server_Amirreza` each **0.11.0-dev.23**; ZERO independently verified current-chat main-route Cutovers. `MMZ_Labtop` and `Saeid_PC` fail current Tunnel delivery (`Tunnel-client has not been seen for 300 seconds`), so are **UNVERIFIED**, not accepted. The owner mapping has eight known host identities in the release-train manifest; inspect account/profile isolation before switching a host. Existing Native: Windows Emad PC Ultimate **0.12.0-dev.101**, protected ingress wired but not final; Emad Laptop Linux DEB **0.12.0~dev.99**, protected owner mTLS on **52933**; Emad PC Lite Linux DEB **0.12.0~dev.98**, `V2_G1_INGRESS_NOT_WIRED`. Windows live protected **53202** and Emad Laptop **52933** passed exact owner-pinned mTLS/MCP `--tier-a-qualification`, but `authenticatedCurrentChatConnectorVerified=false` and `tierAReady=false`. Lite Wayland existing `Emad` PIN/Tunnel owner has valid read-only `host-uid-v2` and control-plane 200/200; exact PR #936 code passed **real transient Ed25519 signed read-only Native Witness**, but operational Core deviceName mismatches pinned Tunnel host ID and persistent signer/ingress are not installed. Do not rewrite an old valid PIN to conceal the mismatch. Preserve current 0.11 routes, their backups, profiles and secrets.

**Latest per-scope evidence (NOT whole product acceptance).** Exact HEAD `4a572...` Linux Labtop selected **83 PASS/0 SKIP/0 FAIL**; real Lite selected **82 PASS/1 environmental SKIP/0 FAIL**, signed ephemeral broker real Tunnel PASS no grants. Prior HEAD `84050d...` common owner-qualified endpoint on Windows **53202** and Linux **52933**, with 98 and 99 PASS respectively in focused tests. On PR #936 exact source at review time the hosted Unified Installer Pilot was SUCCESS; CI Linux successful while Windows running; Windows isolated updater R157 pending. No human GitHub PR #936 approval, no independently accepted real signed stable Release. GitHub Releases inventory from the available API returned 0; do not infer past product release history from that inventory. The separate #942 source recorded exact-SHA CodeQL five suites but it is NOT #936 exact-HEAD security acceptance. Durable receipts and nuanced scope are in [Issue #704](https://github.com/GOD13emad/ChatGPTRemoteCommander/issues/704#issuecomment-7537103670) and the existing [Notion V1-08 Installer & Updater](https://app.notion.com/410d5b4a86f681528cdfcb39fab26771); never replace primary git/host evidence with those narratives.

**PR942-INTEGRATED-SOURCE-20261209 — combined exact-file Windows/Linux QA:** Existing `native-transaction.mjs` and `universal-native-tier-a-cutover.test.mjs` now match the independent PR #942 verified guard SHA1 blobs `5c41fdd1e09acce91db09b1a28a59b3fc86bab0d` and `b5c189766fba64febbd0a80526f6bd08723fc2cd`. The current `packaging/unified/README.md` incorporates the corresponding fail-close text while preserving latest 2026-12-09 Wayland and one owner-profile/one-port qualifications. **Emad Labtop Linux:** 9 selected suites `231 PASS/2 OS-only SKIP/0 FAIL`, exit0, op `e0129c2f-3c85-4bd0-a5b4-47ed69098f8e`, stdout SHA256 `163786c024856482187b0a0a90ac40a58825e1e50ef33e28abaded7076f068a5`; **Emad PC Ultimate Windows:** same 9 suites `224 PASS/9 OS-only SKIP/0 FAIL`, exit0, op `38d29d0d-bd77-4f40-8b35-8dc29ebc08fe`, stdout SHA256 `dd06329257bfbca15cf85428d4e4245057a6170ffaf414e387350a42f2160dab`. Both ran in separate hash-reconciled source scratch roots; NO production package, Tunnel, J01 or main ChatGPT route mutated. This closes only the guard **source regression** gate; no signed INSTALLED-payload attestation, current-chat G01 binding, authorized Cutover, CodeQL or new-HEAD hosted CI is implied.

**Protect concurrent work.** Emad Laptop's old `linux-finalization-20260921` worktree has **618 tracked changed paths** and **48 registered worktrees**; Windows old `fix/v0.10.6-qualification-backoff` worktree has **96 tracked changed paths** at last read. THESE ARE NOT PROVEN DUPLICATES. Never reset/clean/delete/rebase these owner/co-writer worktrees or remove historical commits simply because the owner wants one *installed* product and one coordinated source line. GitHub PR #936/PR #942 branches are source candidates, not production installations.

**Deterministic `ادامه بده` / current execution queue, priority strictly P0 Cutover (not a new audit):**
1. Recover THIS checkpoint, [RELEASE_AUTHORITY](RELEASE_AUTHORITY.md), [release-train manifest](release-train-0.12.json), GitHub #936 and #942 current heads, #931 upstream and one actual owner-host Native/ChatGPT G01 state. Find delta with CAS; avoid replaying accepted tests, CI and historical project inventory. The durable RC012 workflow list on Emad Ultimate/Labtop had no accepted unfinished **RC012 cutover** workflow ID, so do not select an unrelated workflow or create a duplicate scheduler just to store state.
2. **PR #942 guard reconciliation completed in the single #936 source candidate** (two exact source/test blobs + semantic README merge; no co-writer history rewritten). Next close a trusted installed-Native payload/source witness for no-reinstall, OR choose an independently admitted new candidate package; do not pretend existing installed bytes are signed by inspecting OS package metadata/version alone. Do not remerge #942 or rerun closed source tests unless its source changes.
3. Implement and qualify one source-owned **actual owner-native G01 main-chat route adapter** for the EXISTING native transaction + proven exact old/new source binding SHA256, live current ChatGPT connector attestation and tested route-first rollback. `native-cli --apply` currently does NOT inject that adapter; source-only mocks are not a working connector.
4. On **Emad PC Ultimate Windows first**, close once-only native host/client consent and independently authenticated current-chat main-route; run real safe MCP tool call, revoke and actual rollback, retaining 0.11 until proven. OS-admin elevation only through normal native OS mechanism for opt-in privileged service. Continue Linux representative and headless/Wayland without forced phone/Bluetooth or repeat J01 prompts for Tier A.
5. Finish provenance-bound `v0.12.1` stable publisher + independent old package/route rollback, then owner-approved installed **auto-APPLY** update path under one journal (existing `managed-updates.mjs` exposes only `--check`/`--stage`). Freeze one coherent candidate and do necessary exact-HEAD CI, five-language CodeQL and independent security/CodeOwner review ONCE per relevant integrated candidate; rerun only for changed affected input.
6. Candidate-first rollout per approved host/profile, verify actual restart/boot/login, then fresh Windows/Linux OS acceptance and all eight mapped hosts. Retire 0.11 locally only after each exact signed installed payload/current ChatGPT route/recovery PASS and rollback authority remains intact. No fake percentage, invented approval, browser/server GUI on headless, route switch without trusted owner, or premature Stable tag.
7. Semantic upsert this one marked checkpoint in the EXISTING Brain and corresponding #704/Notion pointers, preserving R0 provenance. At next `ادامه بده`, execute first ready unblocked P0 action directly; no question or separate re-audit unless a truly material unrecoverable ambiguity.

**Status:** `P0_CUTOVER_NOT_FINAL`, `DRAFT/NO_PROMOTE`; nearest effective P0 gate **qualify trusted Native installed-payload/source identity or a separately approved new-package route, then implement the real authenticated CURRENT ChatGPT main-route adapter with exact protected owner approval and route-first rollback**. This is a continuation pointer, not a bypass, grant, automated background task, or publication approval.

## RC012-20261201-UNIFIED-PRODUCT-CONTINUITY — current, evidence-scoped

**Product identity:** `ChatGPTRemoteCommander` is one product. `v0.12.0` is the first proposed **integrated Stable** release, not a second application and not the first release in the complete historical GitHub release chronology. Current **canonical historical product/public release repository:** `GOD13emad/ChatGPTRemoteCommander` (repository ID `1374266155`, owner ID `94546844`). The organization `TandemVector-Labs/ChatGPTRemoteCommander` is the review fork; `TandemVector-Labs/ChatGPTRemoteCommander-v012` is retained as historical 0.12 staging source, not a second active product.

**Integration bridge:** [Draft PR #787](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/787); initial two-parent commit `b08bc722c44f292e545c548c18888cd4c35a6b3a` joins original personal `main` `e01fdba4de51c8fabfd817aa2b80ad3d421d4784` (first parent) and 0.12 staging `main` `1b20e11d375b2b4107645da60a4d3fb1b0d6a6ca` (second parent). It preserves both histories and is a source-only branch. Canonical personal-repository rebinding is a subsequent source-only change on this integration branch, requiring independent exact-source and installer/provenance qualification; it does not assert an accepted default-branch merge, installation or public release.

**Verified exact-source staging baseline (not personal repin acceptance):** Linux complete test for staging commit `1b20e11d` on 2026-12-01: 2,009 PASS / 48 SKIP / 0 FAIL, 78 groups, log SHA256 `75903b75b53f9f6f1ad425946b1fa20323014887c931baf934807ea2417f65e5`. The real fleet was earlier observed 8/8 Commander connections on operational `0.11.0-dev.23`, but 0/8 accepted 0.12 host installs. Exact Stable tag, hosted CI/CodeQL, canonical GitHub Sigstore provenance, G1/J01 Native Owner, Signed Worker, positive/negative ingress, rollback and fleet cutover are not accepted. `NoPromote` remains mandatory; no current installed service, recovery state, existing PR or historical Release may be altered as a side effect of this branch.

**Authority and recovery:** Current release admission is [RELEASE_AUTHORITY.md](RELEASE_AUTHORITY.md), [RELEASE_0.12.0.md](RELEASE_0.12.0.md), and [release-train-0.12.json](release-train-0.12.json), with this Brain as a continuity entry and technical Git/CI/receipt evidence as authority for their own scope. The historical records below, including R0 and past hosts/versions, are retained unchanged, not reclassified as current PASS. The separate prior [PROJECT_CONTROL_STATE.md](PROJECT_CONTROL_STATE.md) explicitly declares its own older state historical, and [PROJECT_KNOWLEDGE_EVIDENCE.md](PROJECT_KNOWLEDGE_EVIDENCE.md) preserves earlier engineering findings. Additional old-only release documentation remains recoverable from the unchanged first Git parent; do not delete, flatten, or re-author its immutable history.

**Next ready action:** Finish exact personal-repository identity/binary provenance rebinding, pass cross-OS release/updater/installer regressions, incorporate unique old-only current facts with evidence before default-branch merge, and only then qualify release-specific hosted build/owner/fleet security gates. PR #787 must remain Draft until these admissions are resolved.


## HISTORICAL AUDIT — 2026-10-27: cross-product evidence and architecture

### RC011-WINDOWS-PARSER-20261027 — dev.8 fail-closed repair
Dev.7 source exact `ac5044e66e71f8860bb26c8d6c1034264353878d`: Linux scoped tests 42 PASS/4 Windows-specific SKIP. Hosted Windows R157 failed at native Parser preflight; R173 exited immediately without last-update receipt. Direct Emad Windows disposable exact-head clone and PowerShell ParseFile returned 20 errors beginning at line 982. Root cause: regex replacement in the dev.7 integration inserted JavaScript replacement-template suffix substitution (`$'`) into PowerShell, truncating two route regexes and duplicating text. Dev.8 rebuilds Windows updater from known dev.6 source and safely reapplies bounded native SemVer helper calls + two prerelease route regexes. R157 isolated source postcondition also required only `major.minor.patch`, now strengthened with exact all-false dev manifest admission. CI/root-cause acceptance still PENDING; do not mark R173/R157 PASS until independent Windows hosted checks, and do not mutate any of five production installs.
### RC011-SEMVER-20261027 — dev.7 source correction, scoped acceptance only

CI failure provenance: dev.6 hosted CI and Windows/Linux Server Canary passed; isolated Linux real rollback R170 produced `PROMOTE_CODE=3`, Windows R173 `R185_PROMOTE_NOT_ACCEPTED`, Windows R157 `GATE_FAIL test exit=1`. Precise promotion logs are preserved as GitHub Action artifacts and not fully read in this tool session. Source inspection found Linux `write_update_result` rejected development labels with exit code 3, Linux `version_gt` required three numeric fields, Windows `Test-VersionGreater` used `[version]` and Windows pre-stage route guards rejected prerelease. Dev.7 adds deterministic shared prerelease compare CLI/negative unit tests and fixes these contracts, **without** relaxing latest-public-Stable discovery or any NoPromote manifest flags. This is a repair candidate, not proof that native promotion and rollback now pass. User's five-host actual-work priority remains: do not disrupt 0.10.26 shell/file/browser routes until all hosted and live-host guards pass. No multiuser GUI/OS elevation is granted here.

### RC011-FLEET-OPS-20261027 — five-host work-ready smoke, blocked GUI paths

**User priority:** Make all five existing machines practically useful for work **before** other feature expansion or publishing `0.11`. This is an operations-first acceptance track, not a release override. Date/source: live direct Remote Commander status, shell/file roundtrips and isolated-browser API calls on all five hosts during this conversation (2026-10-27). Event key `RC011-FLEET-OPS-20261027`. Privileged policy remains unchanged.

**Validated current fleet facts:** Each of Emad Windows PC, Emad Linux, Amir Windows Server, Emad Windows Server, and MMZ Linux responded via its distinct Commander MCP endpoint, `system_status version=0.10.26` with profile `FULL_POWER`; on each actual host, `http://127.0.0.1:47831/health` reported `ok=true,version=0.10.26` and isolated `http://127.0.0.1:48011/health` reported `ok=true,version=0.11.0-dev.3`. The developer sidecar is not the currently routed product. All five completed a unique temporary-file write/read/exact-value assertion/cleanup, `node --version`, `git --version` and two local health probes successfully (shell `exitCode=0`). All five also started a **Commander-owned isolated headless browser**, navigated to their own loopback Health endpoint, read a bounded DOM snapshot including `ok=true` and `version=0.10.26`, and successfully closed the borrowed browser session. `userDesktopTouched=false`, no user browser profiles/password stores, no external navigation. Different Windows/Firefox/Chrome backends used; this is usable Browser Automation, not acceptance of independently built CEF Browser Commander.

**Workflow engine:** `workflow_health` returned `ok=true,databaseIntegrity=ok` for all five. Scheduler enabled on all five, `automaticExecution=false` across fleet. Only MMZ Linux has an explicitly configured proposal-only read-text project Runner; others `runnerConfigured=false`. Large Emad PC persisted nonterminal count (807) and Emad Linux count (105) explicitly mean **historical persisted records, NOT 807/105 active jobs**; both have zero current leases. Do not mass-resume/delete these records or enable unattended tool execution without per-project source/authority reconciliation and safe bounded workflow enrollment.

**Interactive GUI exception matrix:**
- Emad Windows PC: GUI monitor available, `windows-user32-gdi` owner delegate in Session 1, `mode=observe-only`; policy `allowMouse=false,allowKeyboard=false`. Cua Driver owner process was previously observed, but the Core's `SYSTEM / Session 0` shell cannot legitimately inject into that user identity. Require authenticated same-user Cua/MCP bridge, explicit limited grant and noninterference/verify E2E. Do not expand named-pipe ACL.
- Emad Linux: `gui_status` reports `GUI_INCIDENT_REVIEW_REQUIRED`, incident `d560c678-a656-457e-8b92-88c503ab8e8f` from an ambiguous `gui_mouse_click` at 2026-10-27 12:40:49 UTC. An `observe` lease and read-only window enumeration (3 windows) succeeded; lease was closed. Input remains blocked pending same-effect reconciliation and owner/target proof. Do not auto-clear latch or blindly replay click.
- MMZ Linux: KDE Wayland portal backend available/input technically available but owner consent not active (`consentRequired=true,consentedSessionActive=false`); an existing lease was present during status. Do not steal lease or circumvent Portal consent; use separate authorized owner session.
- Amir and Emad Windows Servers: `screens=[]`, GUI `available=false`; this is expected for monitorless service design, **not** a reason to add artificial display or interactive RDP session. Confirmed Headless Shell/File/Browser tests on both. Amir service token non-elevated in prior OS audit; privilege-sensitive operations require native local authorization, not blanket Admin grants.

**P0 usability acceptance distinction:** five working Core remote shell/file/git and isolated browser plus healthy persistence are NOW evidenced on 0.10.26. This proves a useful **minimal task subset**, not full cross-account GUI/Browser CEF/Control Center/Transfer/Updater/system-wide privileges. Keep these working routes unchanged until `0.11` updater performs real native rollback; current isolated hosted R170/R173/R157 previously FAILED promotion. No host deployment, git dirty checkout mutation, sidecar switch, junction, account grant, display focus, Stable tag or external publication occurred in this five-host smoke.

**Immediate readiness dependency chain:** P0-OPS1 preserve current working MCP/Shell/File/Headless Browser routing for all five; P0-OPS2 reconcile Emad Linux GUI incident and Windows Cua same-owner bridge with consent, obtain MMZ Wayland Portal user consent; P0-OPS3 implement per-user Worker Grant/Revocation and restricted elevated broker, prioritizing Windows owner account and headless server paths; P0-OPS4 safely enroll only identified read-only workflow/AI tasks with explicit policy and test stop/restart/recovery; P0-OPS5 repair SemVer/native R170/R173/R157 rollback and then stage `0.11` fleet install, verifying all products individually. No stage claims PASS based on source code alone.

### RC011-HOSTED-QA-20261027 — dev.5 failure / dev.6 scoped correction

Source dev.5 `191ab2d5a2fd0a8ab967bb232e30ade8d2797be6` had local negative manifest/release identity/auto-update-contract tests 38 PASS, 4 Windows-only SKIP. Hosted exact-dev.5 R170's hardcoded-version preflight moved from FAIL to PASS (`RC011_DEVELOPMENT_NOPROMOTE_QA_VERSION_ADMITTED_ONLY`), but promotion remained FAILED. Hosted both-platform CI and both Server Canaries then failed because the additional inlined npm `check` / `test` commands exceeded the existing bounded Windows CLI grouping contract (`R157_PHASE_WINDOWS_CMD_LENGTH`), not because the server dev allowlist guard had been fully exercised. Dev.6 restores unchanged full-suite command-string length and moves negative policy unit tests to a separate CI step; native actual R170/R173/R157 and Windows+Linux Canary must be freshly qualified before passing. This is source/CI correction only. One writer used GitHub integration branch; five dirty host source trees and active production routes were not changed.

**Exact-dev.6 runnable follow-up and host fit (2026-10-27):**
- Source SHA `34e39d4c6016bdf4792a50c62db470f824ce064b`: disposable Emad Linux clone of exact branch and source yielded `55 PASS / 7 Windows-only SKIP / 0 FAIL` from combined concurrency, isolated-QA, release-train and auto-update contracts, Bash native script syntax; no OS privilege or source tree mutation. GitHub Linux CI job **PASS** and Ubuntu clean Server Canary job **PASS** at this SHA. Hosted Windows CI and Windows Server Canary were **IN_PROGRESS** when last read; do not infer PASS.
- Hosted R170 and R173 both passed the new **exact development source NoPromote admission**. The real isolated promotion phases then **FAILED**: Linux R170 `PROMOTE_CODE=3`, Windows R173 `R185_PROMOTE_NOT_ACCEPTED`; Windows R157 `GATE_FAIL test exit=1`. These are separate failures, not just the previous 0.10-only source allowlist. Updater Linux `write_result` currently rejects any version not `major.minor.patch` with exit code 3 and `version_gt` excludes prereleases; Windows `Test-VersionGreater` casts to `[version]` and does not support prerelease strings. These are source-identified high-priority SemVer incompatibility candidates, but the **full root-cause attribution for R170/R173 requires their captured promotion stdout/stderr artifacts** and R157's failed test details; do not declare it fixed or promote owner machines.
- Hardware, runtime and deployment fit **read directly on each connected host**: Emad Windows 127.8 GiB RAM / 74.7 GiB available, 582.6 GiB free system disk, RTX3080 10 GiB VRAM, Cua Driver process in owner Session 1; Emad Linux 14.5/7.9 GiB RAM total/available, 214.9 GiB free home, AMD Barcelo iGPU, local Ollama active with `qwen3:4b-instruct`; MMZ Linux 15.3/9.3 GiB RAM, 135.9 GiB free home, RTX4050 6 GiB, Ollama endpoint unavailable; Amir Windows Server 65/56.9 GiB RAM, 85.2 GiB free system disk, VMware SVGA and non-elevated token; Emad Windows Server 65/48.7 GiB RAM, 264.3 GiB free disk, VMware SVGA and Ollama process present. These are **point-in-time resources, not reservations**.
- Resource decision: use existing small local Ollama model first on Emad Linux; evaluate a more capable quantized local planner on Emad Windows only after latency/quality/privacy benchmarking; MMZ 6 GiB VRAM warrants smaller model tier; servers stay headless and should not depend on GPU or a human desktop. Evaluate colibri v2 separately only on systems with adequate RAM/disk/CPU throughput; no speculative model downloads or global GPU assignment. Choose Cua only for owner-attended Desktop Workers, never Windows Session 0 or headless server requirement.
- Official Cua permission contract [Set permissions](https://cua.ai/docs/cua-driver/guides/permissions): `bounded` mode mandates a capability manifest with time limits; unlisted tools and out-of-scope apps denied. Browser origin-restricted profile and generic desktop input should **not be in one runtime**; separate owner-bound Browser and Desktop workers to prevent policy cross-over. Platform mechanisms [How Cua Driver works](https://cua.ai/docs/cua-driver/concepts/how-cua-driver-works) confirm Windows interactive session requirement and Wayland limits. No unrestricted grants, no AGPL perception extension bundling before license review.

### RC011-UPSTREAM-ARCH-20261027 — component-specific last-release decisions

**Event/authority.** Active integration architecture decision and upstream-release research dated 2026-10-27; no external package or privileged service is installed by this record. Primary source: official GitHub repositories/releases read live through connected GitHub; tag refers to the identified component, not a generic monorepo `latest`. Release metadata are **candidate pins to qualify**, not accepted binary digests or auto-update instructions. Before deploy, freeze resolved upstream commit/tree, dependency lockfiles, hashes, licenses/NOTICE, compatibility/perf/security matrix, and offline artifacts. Always evaluate the newest applicable upstream component release available **at the time of admission**, but never auto-track a mutable main/nightly/rolling tag on deployed hosts.

**Architecture frozen for 0.11 testability.** ONE Core/Router/MCP/tool schema, ONE durable Workflow scheduler/journal/verifier and ONE policy/audit/lease authority in Control Center. Per enrolled OS identity, start a least-privileged signed authenticated short-lived User Worker with SID/UID+session binding, per-action allowlist and revocable lease. Worker adapters implement a versioned Observe/Act/Verify/Recover API; Cua Driver preferred for owner-bound native Windows/desktop, UIA/FlaUI fallback, Wayland portal/libei or optional Xpra isolated X11 desktop, Browser CEF + owned Playwright/CDP controls; OS foreground input requires consent and no-retry after uncertain effects. Distinct system-only Headless adapter for monitorless servers. Elevated broker optional and separately OS-authorized with bounded approved actions; never blanket root/Admin, bypass UAC/polkit, DPAPI/cookie sharing or globally enabled unrestricted permission. All adapters deny by default when user login/consent/session identity is absent.

**Runtime and AI.** Local model provider is a separate explicitly configured proposal-only command adapter (dev.4 source `tools/local-ollama-planner.mjs`); it never gains direct GUI/files/shell permissions. The existing Runner runs only explicitly enrolled workflows with validated tool grants, budgets, independent evidence checks, cancellation and recovery; autoTick remains off until a narrowly enrolled workflow has real-model E2E. Ollama is the first practical local provider where installed; colibri is benchmark-only MoE model execution (requires disk/RAM/throughput acceptance), not a second scheduler. Agent-S4 learns/evolves GUI tool interfaces in a sandbox; UFO³ Galaxy is a coordination reference; UI-TARS visual fallback and OpenAdapt repeatable demonstrations/recorded replay stay opt-in and gated. REA is a lawfully authorized research/reverse-engineering diagnostic, not an unrestricted production desktop engine. No new background agent process gets user access just because a repository is installed.

**Official component-specific upstream candidate inventory (last verified 2026-10-27):**

| System role / source | Newest relevant GitHub release or source at audit | License shown | Admission decision |
|---|---|---|---|
| Native GUI [trycua/cua](https://github.com/trycua/cua) | Driver `cua-driver-rs-v0.38.0` (GitHub marks prerelease); Driver `0.38.1-nightly.20261027` is *nightly*, **not** owner stable; Spaces `cua-spaces-v0.16.0` is a different component | MIT for core Driver; optional perception OmniParser AGPL-3.0 | Evaluate 0.38.0 signed artifacts in isolated owner seat first; no automatic nightly or AGPL extension embedding |
| Planner [SIMULAR-AI/Agent-S](https://github.com/SIMULAR-AI/Agent-S) | last public `v0.3.2` (2025-12); S4 on `main` at `0fff0e634869dab72027435b4586e62300185d41` (2026-10-21 commit), **not** presumed included in tag | Apache-2.0 | Research sandbox only; pin exact S4 SHA and independent benchmark |
| Multi-device [microsoft/UFO](https://github.com/microsoft/UFO) | `v3.0.10` | MIT | Evaluate Galaxy/MCP routing ideas; no rival scheduler |
| Visual [bytedance/UI-TARS-desktop](https://github.com/bytedance/UI-TARS-desktop) | `v0.3.1` | Apache-2.0 | Optional visual fallback, model/runtime requirements and focus safety testing |
| Replay [OpenAdaptAI/openadapt](https://github.com/OpenAdaptAI/openadapt) | `openadapt-flow-v2.4.0` and independent `openadapt-desktop-v0.24.0`; monorepo tags are component-specific | MIT | Opt-in deterministic recorded-workflow converter; no secret replay |
| Private Linux X11 [Xpra-org/xpra](https://github.com/Xpra-org/xpra) | `v6.5.5` | GPL-2.0 | External isolated executable only pending GPL/packaging check, not a Wayland portal bypass |
| Analysis [morluto/rea](https://github.com/morluto/rea) | `rea-agents-6.8.0` | MIT | Research/diagnostics only, with application-owner rights |
| Disk-streamed local MoE [JustVugg/colibri](https://github.com/JustVugg/colibri) | `v2.0.0` | Apache-2.0 | Benchmark optional, never assume faster than Ollama; verify RAM/disk costs |
| First local inference [ollama/ollama](https://github.com/ollama/ollama) | `v0.40.11` | MIT | Qualify with actual current model and bind loopback only |
| Native local inference [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) | `v0.7.0` | MIT | Provider fallback only after comparable quality/latency |
| MCP interface [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | `v2.4.0` | GitHub repository SPDX NOASSERTION; inspect package licenses | Protocol conformance; no wholesale Core rewrite |
| Browser selector [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | `v0.0.83` | Apache-2.0 | Owned-profile, bounded permission-aware adapter |
| Browser diagnostics [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | `chrome-devtools-mcp-v1.12.0` | Apache-2.0 | Opt-in local debugging; no remote authenticated CDP |
| Windows native UI [FlaUI/FlaUI](https://github.com/FlaUI/FlaUI) | public GitHub release `v5.0.0`; verify NuGet separately before claiming newer binary | MIT | Owner-session UIA fallback; no Session 0 UI |
| Windows specialist [microsoft/winappCli](https://github.com/microsoft/winappCli) | `v0.7.1` | MIT | Compare UIA API/CLI capability; no dual input controller |
| Workspace [totec448-spec/chat-on-steroids](https://github.com/totec448-spec/chat-on-steroids) | `v2.1.46` | MIT | UX and resume patterns, not independent backend daemon |
| Optional Codex bridge [miuuyy/codex-chatgpt-web](https://github.com/miuuyy/codex-chatgpt-web) | `v6.1.14` | MIT | Context/capability design only; respect existing no-Codex-launch policy |
| Access control [apache/casbin-node-casbin](https://github.com/apache/casbin-node-casbin) | `v5.51.1` | Apache-2.0 | Policy evaluator optional after native user grants/revoke |
| Telemetry [open-telemetry/opentelemetry-js](https://github.com/open-telemetry/opentelemetry-js) | `v3.0.0` | Apache-2.0 | Opt-in redacted local traces with storage limits |
| Binary provenance [sigstore/cosign](https://github.com/sigstore/cosign) | `v3.1.4` | Apache-2.0 | Verify signed release artifacts/provenance |
| Existing product [TandemVector-Labs/remote-commander-browser](https://github.com/TandemVector-Labs/remote-commander-browser) | `v0.8.3-rc.3` newest published prerelease; `v0.8.1` newest Stable | own product license to verify | Pin exact independent Browser commit and assets in 0.11 suite manifest after cross-OS E2E |

**Non-adoption boundary:** optional LangGraph/Temporal/Graphiti/OpenHands are comparison baselines only; adopting them would duplicate an existing working journal or agent UI before 0.11 integration. No wholesale cloning and no auto-upgrade to a prerelease because it sorts newer; use exact version by component after dependency and QA review.

**Real source CI at dev.4 exact SHA `08eb601ef13d47e037f9704fb317e00b0278d63a`:** CI, GTK R32/R35, Windows Control Center R34, Browser Linux canary, R39 UI, Release Sync and historical candidate rollback success. Linux native R170 FAIL, Windows R173 FAIL, Windows updater R157 FAIL and Windows Server Install Canary FAIL. Subset CI PASS does not transfer to the whole suite. The Canary previously confirmed Windows development installation itself PASS, then failed because the historical canary demanded a ProgramData production allowlist that a NoPromote developer installation intentionally does not write. Native R170/R173 reject dev versions in hardcoded 0.10 allowlists. Corrections must retain exact dev-manifest no-promotion and actually rerun full isolated promotion/rollback; never fake a production allowlist or relax guard on owner machines.

**Existing operational constraints:** 5/5 production Core 0.10.26 and isolated dev.3 localhost Candidate 0.11.0-dev.3 were previously observed, with divergent dirty host source roots and a different Browser head on Emad Linux. Dev.4 is source-only; no implied five-host upgrade. Cua Windows owner-hosted and Emad Linux Ollama are observed only in their real machine/session scopes. Whole-suite acceptance remains NOT FINAL. NOTION_SYNC_PENDING from previously rejected write (quota); do not spawn a shadow Brain.


### Increment RC011-LOCAL-AI-20261027 (dev.4; source-only pending exact-head CI)
User provided prior source/host evidence for Cua Driver 0.22.2 under Aa.Emad Session 1, InteractiveToken Git/DPAPI PASS and owner GUI record GUI-BROWSER-OWNER-WORKSPACE-001; these remain historical scoped evidence, not present multi-user/elevated runtime PASS. Current direct five-host shell observations independently confirm Emad Windows core executes NT AUTHORITY\\SYSTEM Session 0, Cua process exists in Session 1 and registered cua-driver-serve Task principal Aa.Emad uses InteractiveToken; actual pipe/control handshake remains untested. Emad Linux user-systemd Ollama active with model qwen3:4b-instruct. MMZ Linux has RTX 4050 6 GiB but local Ollama endpoint unavailable. Emad Windows RTX 3080 10 GiB, the two Windows servers report VMware SVGA 3D and only Emad Server shows Ollama running. The Linux desktops lack Cua/Xpra in PATH. Never infer these observations prove all-user OS elevations or GUI input.
Decision: keep single Commander journal/executor. Cua-first owner-bound GUI worker, Agent-S4 planning/evolution, UFO3 coordination concepts, UI-TARS vision fallback, OpenAdapt replay and Xpra private desktops are separate consent-scoped drivers. REA (morluto/rea) supports lawful evidence-led app/binary analysis; colibri (JustVugg/colibri) supports MoE inference from disk with resource/latency constraints, not a task scheduler. Do not merge independent external full daemons or expose privileged GUI/DPAPI via SYSTEM. No wildcard NOPASSWD and no bulk Administrator grants. New opted-in local Ollama planner adapter returns typed bounded proposals, checks declared tool names, targets localhost, never executes effects or enables autoTick by itself. Owner approval / exact-host permissions and independent end-to-end remain open.


**Current authority and event:** RC011-AUDIT-20261027; this is the current cross-product continuity checkpoint. Older CURRENT labels are historical provenance. Release admission authority remains in RELEASE_AUTHORITY.md, RELEASE_TRAIN_0.11.md and the all-false machine-readable docs/release-train-0.11.json; do not infer owner acceptance from this documentation change.

**Objective / DoD:** deliver one maintainable Remote Commander suite per Windows/Linux host, with Core MCP/Router/Tunnel, separately versioned CEF Browser, Control Center, profiles/permission management, consent-bound GUI, Workflow/Project Engine, bounded workers, Transfer Mesh and reversible Installer/Updater. The user-directed delivery path is v0.11.0 prerelease for five-host qualification followed by v1.0.0 first integrated Stable only after complete native and owner acceptance. No junctions, no destruction of uncommitted work, and no unverified Stable claims.

**Source-history and coverage evidence:** GitHub tree of pinned candidate a06fe7ec510d5629f2a9f45f347d105f8de3bfc6 contains 680 tracked Core files (761 tree entries), untruncated. Independent organization Browser main d04ae5b5b0129b7c2b199ee99a22bda6709edf66 has 107 tracked files. On the Emad Linux pinned Core candidate, a bounded read-only scanner opened and SHA-256 hashed the complete bytes of all 680 git-tracked files (6,471,162 bytes; no read errors), classified 680 paths by subtree/file type and scanned UTF-8 text for TODO/FIXME/HACK/NOT FINAL/UNVERIFIED markers; five recognized binary/image files were not UTF-8. This is exhaustive **byte-level Core candidate coverage**, not line-by-line human/semantic audit, proof that TODOs are defects, all branches/historical revisions, ignored files or whole-fleet disk coverage. The independent Browser GitHub main has 107 tracked paths; Emad Windows canonical Browser matches exact main d04ae5b5 with 107 tracked files, while Emad Linux canonical Browser is on 8eb6512 with 83 tracked files and local tracked/untracked changes. Preserve and compare both Browser trees before migration. Personal and ignored/untracked host files are not included. The earliest verified public Core root is 2026-09-17, Browser root 2026-10-01; neither proves private conversation inception. The shared-project conversation excerpts and connected project documents were used, but no tool exposes an exhaustive account-wide chat transcript/export. Thus ALL_CHATS_REVIEWED=false, ALL_PROJECT_FILES_REVIEWED=false and BRAIN_COVERAGE=INCOMPLETE; do not claim a finished full-history audit.

**Installed / source divergence (2026-10-27):** Five connected endpoints report production Core 0.10.26; five isolated candidate localhost services report developer Core 0.11.0-dev.3. Prior isolated 5/5 doctor checks are limited to Core, not Browser/GUI/Control Center acceptance. Canonical RC_PRODUCTS/DEVELOPMENT/Commander roots differ: Emad-PC head 54bb5a1 with two tracked autostart changes; Emad Linux f1570d7 with two tracked autostart changes; both Windows servers e337f0e with no tracked changes returned; MMZ Linux e337f0e with three tracked docs/test changes. Separate legacy worktrees on Emad-PC and Emad Linux contain uncommitted user changes and must be preserved. Exact source, ownership and process dependency reconciliation precedes any cleanup or in-place overwrite. Browser maintains independent Git source and release authority.

**Exact candidate CI evidence:** Hosted CI, Browser Linux canary, GTK R32/R35, Windows Control Center R34, R39 UI integration, Release Sync and historical candidate scoped rollback jobs succeeded at exact SHA a06fe7ec. Linux R170 native rollback FAILED preflight; Windows R173 rollback FAILED R173_UNSUPPORTED_VERSION; Windows Server clean canary FAILED due missing ProgramData server-install-allowlist.json, while Linux clean canary succeeded. These scoped failures prohibit five-host promotion. PR #409 stays Draft/NoPromote, all manifest release/auto-update/stable approval fields false. Real owner GUI input, independent profile isolation, reliable headless service, full Browser native integration, signed/attested package and whole-suite soak are open.

**Architectural decisions (external sources are candidates, not bundled software):**
- Keep ONE Commander MCP execution/security/router and its existing journal/verifier. The official modelcontextprotocol/typescript-sdk v2 is a protocol-conformance/migration reference; reimplementing Core is not the default.
- Windows interactive GUI: FlaUI and microsoft/winappCli for UIA patterns; execute only in the authenticated user's interactive session, never through SYSTEM Session 0 or secure-desktop bypass. Linux: xdg-desktop-portal RemoteDesktop + libei/EIS after explicit owner consent. Preserve uncertain-outcome no-retry evidence.
- Browser: keep existing CEF/Chromium as the single native renderer and independently versioned repository. Evaluate microsoft/playwright-mcp structured accessibility snapshots and ChromeDevTools/chrome-devtools-mcp diagnostics through separately owned profiles; no production cookie copying or authenticated remote-debugging exposure.
- Workspace/Workers: compare totec448-spec/chat-on-steroids for worker resumption/visible task UX and miuuyy/codex-chatgpt-web for capability-binding patterns, but these are NOT verified installed components and do not grant ChatGPT Web login/session reuse or autonomous Codex invocation. OpenHands Canvas is a control-UI reference. LangGraph/Temporal are deferred benchmarking options, not a second durable engine.
- Mesh: preserve tested Commander/Syncthing transport and consider tus resumable protocol and tus-node-server only where E2E continuity/recovery gains are measurable. Authorization: compare Casbin RBAC/ABAC after current policy contract tests; no broadening of powers. Observability: OpenTelemetry JS for local, redacted trace/metrics. Release: GitHub CodeQL/secret scanning and Sigstore Cosign provenance with exact source/asset SHA. Audit third-party license, dependency and threat model before importing source or building a new daemon.

**Prioritized remaining work:** P0 fix prerelease SemVer/preflight, R170/R173 and Windows Server allowlist; package all 9 required components with exact Browser SHA; qualify one installation per platform and live 5-host routed cutover/rollback while keeping current tunnels and dirty work safe. P1 profile and GUI consent / Browser controller / Transfer + Worker real end-to-end and visible control center. P2 opt-in agent UX, graph memory and external schedulers only if benchmarks justify maintenance cost. The 0.11 machine manifest remains all-false until actual per-gate receipts are verified.

**Notion sync:** previously identified organization project registry page has rejected writes due block quota. Its current synchronization is NOT PROVEN; retain NOTION_SYNC_PENDING until successful write and readback. This public Brain contains no private host configuration, credentials or session data.


## HISTORICAL ADDENDUM — unique 2026-10-21 Browser PR #325 evidence preserved

### 2026-10-21 — Browser Core PR #325: ambiguous multi-tab mutation guard (source-only)

- **Authority and scope:** GitHub [PR #325](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/325) is the pending Browser Core source candidate. Prior exact head `06abf65980f723d05b7b10286ee452f25edd9375` had hosted [Windows+Ubuntu CI PASS](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39639129607) and [Windows R157 NoPromote PASS](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39639129709), but these receipts **do not** qualify subsequent source changes.
- **Verified failure and scoped correction:** In a red-then-green controller regression, an ambiguous `browser_chat_tab_open` error could be followed by an unrelated `browser_snapshot` that cleared the no-retry latch without proving target ownership/effect. The PR worktree now preserves `sessionResetRequired` after ambiguous chat tab open/close until the owned lease is ended; read-only DOM/target observation remains permitted and cannot release that latch. Controller regression covers both open and close, and a fresh owned session is accepted after confirmed end. The original failure was reproduced before the fix.
- **Bounded evidence:** MMZ source-only durable operation `66fc2799-944b-42ee-ad9c-2d9caa3c264e`, exit 0, stdout SHA-256 `776f304e9e073752db7366f69cf40d10c259afa602311a2ddc5efbc4f0da9439`; executed Browser suite, synthetic 12-to-16 tab E2E, Unicode fixture, `check:qualification`, `test:qualification`, and `audit` with `SECURITY_AUDIT_PASS`. No active Commander install, user browser profile, desktop J01 incident or release tag was modified.
- **Unclosed:** **fresh exact-head hosted CI** for the corrected candidate, independent PR approval, actual authenticated chat/profile binding, multi-account cookie/storage isolation, CEF full native build and opt-in canary. Product FINAL not claimed. GitHub PR/commit authority identifies the subsequent exact source head.

## CURRENT POLICY — unified forward-only development train, 2026-10-28

**Owner acceptance:** exactly one centrally governed Commander installation per host, three runtime profiles (Windows Desktop, Linux Desktop, Windows/Linux Headless Server), same Git source/manifest for personal and organizational fork, ChatGPT Chat-owned execution (no ChatGPT Work use or Work credits). `TandemVector-Labs/ChatGPTRemoteCommander` is already the actual GitHub fork of `GOD13emad/ChatGPTRemoteCommander`; its protected `main` must be synchronized via reviewed PR #195, not force-updated.

**Changed development gate:** numbered pre-v1 dev builds run **forward-only**; return-to-legacy `0.10.x` rollback qualification is deferred until `v1.0.0` Stable acceptance. Retain previous fault evidence, source integrity and installed configuration rescue, avoid destructive disconnection, require exact native install/start/function/readback on each host. This does NOT waive native Windows CI, installer safety, data isolation or Security/R157 NoPromote, and does not turn a staged source into a running release. Existing `0.10.26` and side-staged `0.11.0-dev.9`/Cua 0.38.0 are historical verified scope only.

**Single authoritative detailed spec:** [COMMANDER_ARCHITECTURE.md](COMMANDER_ARCHITECTURE.md); development/Stable gate status: [RELEASE_AUTHORITY.md](RELEASE_AUTHORITY.md). **Next critical edge:** validate new exactly-versioned dev build, native Windows/Linux/Server installer with combined components, install on 5 hosts with same live API contract, then dependency-aware retire old executable routes; thereafter Browser Commander and Control Center acceptance and independent v1 Stable. Linux Control Center native distribution and Windows Session 0 owner GUI worker remain OPEN. The user-requested final installation/cleanup is **not** yet verified.

---

## FLEET-CONTROL-20261028 — scope-limited live control acceptance

**User priority:** restore practical Commander system control on all five existing devices before an unqualified 0.11 rollout. Scope is the five connected MCP endpoints only, date 2026-10-28; no general product FINAL, stable or signed release is claimed.

**Exact live verified (5/5):** Core `0.10.26` online on Emad Windows PC, Emad Linux, Amir Windows Server, Emad Windows Server and MMZ Linux; each started a separately owned 60-second Terminal canary with the marker `RC_CONTROL_CANARY_ACTIVE`, returned that marker through `read_terminal`, then `stop_terminal` returned `running=false`. Earlier same-session file Temp roundtrip and isolated owned headless browser `https://example.com` navigation/DOM/read/release PASS on all five. This proves current Shell, filesystem, process lifecycle and browser subset, not full GUI or cross-device project coordination. Final status readback: each `activeOperations=0`, Browser `active=false,leased=false`; no user desktop/owner browser profile changed.

**GUI evidence and strict boundaries:**
- Emad Windows PC: interactive Cua Driver process in OS Session 1; Commander MCP endpoint in `SYSTEM / Session 0`. Delegated GUI `observe` leased/listed 9 windows successfully, but `takeover` explicitly refused `OWNER_GUI_OBSERVE_ONLY`. Verified source `src/gui-owner-delegation.mjs` is a deliberately read-only proxy (tools and mode restricted); never widen SYSTEM/session credentials or fake a user grant. Needed: same-OS-owner worker with independently validated, time-bound native permission and tested revoke/input; source/release gate remains OPEN.
- Emad Linux: read-only GUI lease and window enumeration (3 windows) PASS. `gui-pending-native-input-v1.json` contains incident ID `d560c678-a656-457e-8b92-88c503ab8e8f` for a `gui_mouse_click` with uncertain native effect. Keep fail-closed `GUI_INCIDENT_REVIEW_REQUIRED` until same-effect owner reconciliation, preserve evidence, **no replay or blind deletion**. Two owner-local private Xvfb displays :1960/:1961 respond to read-only X11 geometry queries; attempting shell-driven GUI mutation was correctly blocked by Commander policy, and was NOT repeated.
- MMZ Linux: owner KDE Wayland portal, same-user GUI API observation of one window PASS. A legitimate short `takeover` lease and fresh screenshot produced a native-consented portal stream. Official `gui_mouse_delta` +1 pixel then -1 pixel each returned `ok=true,nativeAcknowledged=true`; cursor readback moved from (716,446) to (717,446) and returned to (716,446). No click, typing or focus change, and lease ended; this is a bounded native input canary, **not** general GUI application acceptance. After lease close portal reports no permanently active consented session, as expected for ephemeral consent.
- Two Windows Servers: Shell/process/Browser headless work PASS; `gui_status.screens=[]`, `available=false`. Windows sessions exist but no available drawable display in those execution contexts. Do not simulate a user desktop or take over another RDP session merely to mark GUI PASS. Dedicated headless server capability is the accepted path; optional isolated virtual GUI has a separate admission gate.

**Status:** operational remote command/task control PASS on 5/5; GUI observation PASS on 3 desktop clients; native input narrowly PASS on MMZ, OPEN on Emad Windows and Emad Linux. Autonomous Workflow execution and cross-device fenced writers remain OPEN. Installed production routes kept at 0.10.26, no host upgrades or restarts. ChatGPT Chat used existing Commander connectors; ChatGPT Work was not invoked.

**Control-stack installation delta — 2026-10-28 (5/5 side-by-side verified; no runtime promotion):** Retrieved official `trycua/cua` `cua-driver-rs-v0.38.0` non-nightly release (upstream marks this component pre-release; newer `0.38.1` builds are Nightly). For each of Emad Windows PC, Emad Linux, Amir Windows Server, Emad Windows Server and MMZ Linux, downloaded the platform-specific x86_64 binary package, compared its SHA256 with the upstream release checksum and placed extracted Cua Driver `0.38.0` under a versioned user-local Commander `adapters/cua-driver/v0.38.0` directory **without overwriting/launching** the existing daemon. All five `--version` checks returned `cua-driver 0.38.0`. Windows binary SHA256 `ffa58d88779ee219304b0c307f4cfa970fe822f830c6ecf9254eda5c29e22bf2` (3/3 Windows); Linux binary SHA256 `bf57b2f3778a0a7daa9388e241f20ce948b32a7a2f4dd102e497f34e54137934` (2/2 Linux). Amir Server's initial directory move failed Access Denied; recovered by verified SHA-identity copy to destination; exact duplicate staging file was removed after independent hash verification. No OS elevation used.

**Cua doctor acceptance boundary:** Windows Emad primary Commander runs in SYSTEM Session 0 (no interactive desktop); its *existing* `0.22.2` Cua process remains in user Session 1, untouched. Linux Emad shell lacks `DISPLAY/WAYLAND_DISPLAY` despite private Xvfb sessions; MMZ reports live Wayland/XWayland + AT-SPI and one visible top-level window. On both Windows Servers, Cua doctor reports input desktop locked/disconnected; Emad Server additionally reported a 4-second UIA enumeration timeout. These are WARN/OPEN GUI activation gates, not proof that the Cua installation failed. Do not launch an unrestricted daemon from Session 0 or bypass owner permission. Cua `0.38.0` installation integrity PASS 5/5; integration with owner-scoped bounded daemon/MCP and actual app GUI input is not accepted on five hosts.

**Core 0.11 source availability, separate from installed Core:** exact source SHA `2a103d1dca913c236bb584b2d68acb924d1f0db6` (main-architecture-reconciled `0.11.0-dev.9`, [PR #414](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/414)) placed in separate read-only-intent `candidates/core-0.11.0-dev.9-2a103d1` on all 5 machines. SHA, `package.json`, development-only release manifest and **four** focused source identity/NoPromote tests per host checked: 5 hosts × 4 = 20 PASS, zero failures. This is staged candidate SOURCE, not an installed running release. Its hosted exact-SHA R170 Linux rollback and CI passed; **R157 and R173 Windows qualification failed**, so do not promote, tag, claim Stable or overwrite healthy `0.10.26` routes. Native device-scope control and browser health still PASS 5/5 after staging (Workflow database `ok`, Browser `available=true`, no outstanding active operations).

**Next validated hardware-dependent action:** same-owner Cua daemon/bridge with bounded permission manifest for Emad Windows Session 1; native consent and incident disposition for Emad Linux; headless capability contract on monitorless servers; qualify and repair Windows R157/R173 prior to any `0.11` fleet cutover. Notion portfolio synchronization remains pending on previous block-quota limit; repository Brain is canonical.

**Next direct dependency:** owner-session input worker with scoped Cua/bridge permission on Emad Windows, and owner disposition of Emad Linux incident with preserved uncertain-effect record. Proceed with headless server and MMZ scoped actions independently. Dev.9 exact-source QA remains separate from fleet installation.

---

## CURRENT ARCHITECTURE DECISION — 2026-10-28 (owner-accepted design; NOT product FINAL)

**Single product for all eligible machines:** the accepted future topology is one Remote Commander product/core/API/capability schema and release manifest, deployed through Windows Desktop, Linux Desktop and Headless Server adapters. Server is a runtime profile, not a separate OS. This supersedes historical *future-topology* proposals for independently operated products; it does not rewrite historical source branches, releases, signed/unsigned admission, tested environments or independent Browser/Control Center provenance.

**Execution owner / quota:** active **ChatGPT Chat** is primary reasoner, tool orchestrator, verifier and deliverer. Use best suitable tools, including a Codex task harness with ChatGPT Web model transport and compatible CoS-style local workers; Codex is **not banned**. **Do not invoke ChatGPT Work or route any project job through it**. The product must expose tool/provider routes and verify no Work invocation; no claim of guaranteed account-side zero billing/limits from an unofficial bridge. Existing security, provider and user-account limitations remain. A local operator's approval does not equate to an authorized new service or automated ChatGPT wake.

**Shared coordination:** multi-user/profile/device, multi-chat and concurrent task support require per-user identity/RBAC, isolated browser secrets, durable task receipts, one **globally fenced** writer per canonical project root (not only machine-local locks), Git worktrees and conflict-safe merge. Browser defaults to owned Chromium/CEF when qualified, with Playwright engines for coverage; desktop control uses safe native adapters plus evaluation of Cua, with headless server capability detection. Retain one WorkflowStore, Brain/roadmap authority and release authority, with no redundant execution engine.

**Canonical architecture specification and implementation DoD:** [COMMANDER_ARCHITECTURE.md](COMMANDER_ARCHITECTURE.md). **Active architecture delivery order:** (A) capability contract/install manifest; (B) authenticated Coordinator/distributed lock; (C) chat-owned Codex-Web/CoS routing without Work; (D) browser; (E) GUI/headless; (F) cross-chat worktree execution; (G) exact-version Windows/Linux/Server canary, rollback and authorized release. All A–G runtime acceptance gates remain **OPEN** as of this decision; the architecture being agreed and documented is **not** proof of implementation, stable qualification or fleet rollout.

**Scoped evidence:** connected `aliemad-Labtop` reported installed `0.10.26` with `automaticExecution=false`, `runnerConfigured=false`, `oneWriterScope=machine`; GitHub source baseline for this architecture branch was `main` `92620bfb350424d50316f396f8f98d049848c5a8`. These are separate observed contexts; no claim that installed runtime equals GitHub head. **Next action:** implement A+B in existing project development flow and qualify independently. Existing tests, older plans, protected reviews and release evidence retain their original scope.

---

## CURRENT — 2026-10-19: single-workspace cleanup and verified lineage

**Role and scope.** This versionless `PROJECT_BRAIN.md` is the project's single current continuity entrypoint and dated history index. Old "CURRENT" labels in the historical checkpoint below are **superseded as decisions**, but their original event evidence is preserved rather than silently rewritten. The immutable Git history, exact PRs and release/tag assets carry detailed source provenance. Security rules, publisher admission and actual version authority remain in [RELEASE_AUTHORITY](RELEASE_AUTHORITY.md) and [RELEASE_CANDIDATE_0.10.25](RELEASE_CANDIDATE_0.10.25.md); they are not parallel Brains. Private account-specific data, credentials, confidential inventions, browser profiles and local machine addresses are intentionally **not** copied into this public file.


### 2026-10-21 — GUI controller source gates and installed-runtime boundary

- **Current source, not an installed release:** Protected Core `main` at `0ea6be101546ce5185ce36feb8ee729380a9b2ec`. [PR #320](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/320) merged the 1500ms **read-only** Windows native mutex wait, never an input queue. [PR #322](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/322) merged one bounded (2500ms) **read-only** JavaScript `GUI_BUSY` waiter with STOP/lease/incident re-admission; mouse, keyboard and focus still reject concurrent execution. PR #322 merge tree `05cb6c4d4e4baf5a391f4f1dfd8aa281917ca0c0` exactly equaled qualified PR head `b37f47e2dcc85238d190236dcbb0b9a41b1c5ff9`.
- **Qualified gates and retained negative result:** Exact-head Windows/Ubuntu [CI](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39611723610), Windows [R157 NoPromote](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39611723672) **attempt 2**, [R170 Linux rollback](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39612564123), [R173 Windows rollback](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39612581028) and [Server Install Canary](https://github.com/GOD13emad/ChatGPTRemoteCommander/actions/runs/39612517555) completed/success. R157 attempt 1 had **one FAILED** `test/deferred-path-http.test.mjs` case out of 492 (477 pass, 14 skip); independent focused execution and attempt 2 passed. Its failure remains provenance, **not** proof the timing root cause was fixed. Post-merge CI `39615960608`, CodeQL `39615965856` and Release Sync `39615960771` all succeeded.
- **Release distinction:** Latest Core Stable remains immutable `v0.10.20`; `v0.10.25` was publicly published as a **version-scoped UNSIGNED Preview** on 2026-10-20 (20 assets; tag peels to `b5cc8bb16876831c829ba7597c27725d80184f5c`). Post-merge Release Sync emitted `R171_POSTTAG_MAIN_SKIP`, correctly preserving that older tag/assets; it did **not** publish `main`. The Windows unsigned exception applies **only** to `v0.10.25`; unsigned `v0.10.26` is not authorized, and policy regression checks 10/10 passed. Never bypass SmartScreen/UAC or represent GitHub provenance as Authenticode signing.
- **Read-only live GUI evidence:** Emad-PC-Ultimate, aliemad-Labtop and mmz-LOQ-15IRX9 each returned a native JPEG screenshot with a frame token; each observe-only lease was explicitly ended and final status was `available=true, leased=false, busy=false`. These are **read-only installed v0.10.25 observations**, not mouse/keyboard, independent private-session or fleet-installed rollback acceptance. On Emad-PC the installed `src/gui-tools-windows.mjs` SHA-256 `EDE158595E1B4DF4560B9E80D40B74CE0028E3D7418C672051C835695B7E6F84` differs from tested source `92D3C47ED0F58D637B3061BB44AE16C8092DC0EBBCE2F1249ECAEDD9C0762EF2`; installed `tools/gui-control.ps1` also differs. Hence GUI fixes are **not installed** there.
- **Independent workspace path and restrictions:** Official Windows desktop semantics allow only one active input desktop in a given interactive window station. Separate OS sessions/VMs or Linux authenticated headless private displays are appropriate candidates, not global mutex removal or SendInput tricks. GNOME user-headless RDP on the two inspected Linux desktops was `inactive/disabled`; Xvfb was not installed. Private X11/Xvfb GUI workers have independent NoPromote tests in [PR #279](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/279) and stacked Drafts, but this is **not deployed** and lacks real ChatGPT conversation attestation. [PR #313](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/313) is source-only NoPromote Windows IPC/SQLite QA pending independent reviewer approval. [PR #301](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/301) explicitly retains a **SECURITY HOLD** on cached private observer-frame access after owner revocation; do not merge without the corresponding [PR #306](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/306) correction, requalification and review.
- **Critical next gates:** Preserve all J01 uncertain-outcome evidence; qualify actual independent workspace owner/observer authorization and private native input without touching physical desktops; obtain explicit exact-version signing/unsigned Preview authorization for a new version; build and attest a distinct immutable tag, then execute opt-in native install/rollback/profile continuity on target hosts. No Stable automatic rollout or whole-product FINAL is established by these source/test passes.

### آغاز قابل‌اثبات و تغییر مسیرها — traceable history

- **2026-09-17 — first retained Core source root:** Git root commit `19dbb27e2a38ded843ecf52c943d0f245f19968f` is dated September 17 and titled *Release v0.1.0*. This is the earliest public source root verified here, **not proof the underlying product idea or private planning began that day**.
- **2026-09-28–30 — controlled execution:** The historical Brain records progressive bounded workflow/runner authorization, journal, Windows qualification and recovery changes through v0.9.21–v0.10.3. Failures and corrected paths belong to the immutable record, not to a set of separately active QA checkouts.
- **2026-10-01 — separate Browser lineage:** The public Browser Git root `d1a697422e0021985daa901b893947aaaea779c6` is dated October 1 and titled *Release v0.7.1: hardened CEF Linux client*. CEF, session/RTL support and native Browser safety became an independently versioned product.
- **2026-10-04–16 — verified releases and lessons:** The earlier Core v0.10.9 milestone, later immutable Core Stable `v0.10.20`, and separately published Browser Stable `v0.8.1` are distinct from source/main and experimental PRs. On October 16, `v0.10.24` received a **version-specific unsigned Windows Preview** concession; that permission does not transfer to later tags.
- **2026-10-19 — release-first, three independent products:** Freeze Core `v0.10.25` features; deliver **Core**, then independently qualified **Browser**, then useful native **Control Center**, followed by version-pinned in-place updates. No experimental GUI broker, unattended agent, browser theme draft or unverified Control Center mutation is silently admitted into Core. This supersedes an all-features-before-any-release strategy.
- **Technical readiness, not publication:** Core [PR #278](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/278) exact head `b8a1f6b7482c486eb7527f3b64cf9240927bdae9` / tree `527c78061852c53a73cfafcb4dbd44e616395f5f` passed five dedicated hosted workflows (Windows/Ubuntu CI, Windows NoPromote, Windows/Linux isolated promotion+rollback, Server Install Canary and Release Sync). Two independent Linux hosts reproduced source QA; the publisher's Windows computer ran a separate safe source-only 47-tool MCP canary. The unsigned 20-asset offline QA set was byte-identical across two hosts (manifest SHA-256 `7aaaf97be6e53d5a47460164f4f34febc7fad1c11fdeb7036a6a5db5e42ad72a`). **No exact-v0.10.25 signed or expressly publisher-authorized Release, human sign-off, approved live-data rollout or final native installed rollback was proven.**

### One development workspace; installations are separate

1. On each enrolled computer the target is **one canonical development parent**, `RC_PRODUCTS/DEVELOPMENT`, with named `Commander`, `Browser`, and `CONTROL` subprojects where applicable. Core and Browser retain **separate Git upstreams** and independent release/tag authority; a shared parent does not combine their histories. Future source updates must modify the same checkout in place after a clean/dirty-state and branch-owner audit, not create more `RC_QA_*` working copies.
2. Each product should have **one active installed runtime per host** with legitimate multi-account/profile instances using that runtime. Distinguish **one installation** from legitimate multiple processes, tunnels or routing profiles. Preserve exactly the minimum verified rollback until native promotion, profile/journal continuity and safe retirement are accepted; deleting an old directory only by its version string is forbidden.
3. Uncommitted tracked changes, unique untracked files, private user state, unresolved GUI effects and not-yet-extracted historical Git refs are **NOT disposable**. For each old directory: check ownership, symlinks, live consumers, Git source/commit/ref coverage, unique files, recoverability and rollback need; then retire only independently proven duplicate Build/QA outputs. No broad `git clean -fdx`, live process kill, credential copy or desktop takeover.
4. A workspace manifest is **not** a deployment receipt. Keep source status, installed route/backend health, user-data preservation and reviewer/publisher decisions separate. The current five-connected-host cohort and unreachable server(s) must be reconciled before fleet FINAL.

### 2026-10-19 consolidation events and open gates

- **Emad Linux:** The original existing `RC_PRODUCTS/DEVELOPMENT/{Commander,Browser,CONTROL}` parent was retained. A validated 20-asset Core QA bundle was moved inside its Commander development area; the redundant clean Core QA clone was retired. An old, clean Browser RC3 source clone (remote-branch SHA `22e708b860f5009161d249d8ad5a9ab5b3538581`) and its rebuildable CEF dependencies were retired after confirming the source lives on GitHub. Existing dirty/active repositories were preserved.
- **MMZ Linux:** One redundant, clean `v0.10.25` QA packaging clone with bit-identical assets was retired. The independently validated source QA tree remained available. Other dirty feature/incident branches require staged preservation, not guessed deletion.
- **Emad Windows:** A canonical Browser checkout under `RC_PRODUCTS/DEVELOPMENT/Browser` was created from the official Browser repository (observed development main `d04ae5b5b0129b7c2b199ee99a22bda6709edf66`). The owned temporary Core source canary/state were retired after receipt verification. Three old clean Browser build checkouts were removed; two were confirmed on their exact remote branch tips, and **seven historical refs** from the third were first imported into the canonical Browser Git object store under `refs/rc-history/cef-final-20261003/` and validated. This local-only archived Git history still needs deliberate disaster-recovery treatment before any future canonical repository retirement.
- **2026-10-20 — MMZ canonical checkout:** A private `RC_PRODUCTS/DEVELOPMENT` parent now contains clean independently cloned `Commander` (official `main`, exact `5cd6ec5`) and `Browser` (official `main`, exact `d04ae5b`). The old MMZ candidate's two local Git refs, including unique source commit `f3da4133`, were imported into `Commander` under `refs/rc-history/mmz-20261019/` and SHA-verified; the `v0.10.25` candidate remote ref `b8a1f6b` is available. The old `RC_RELEASE_FIRST_01025_QA_20261019` directory is **retained** because six user-session DBus/GVFS/portal/keyring processes still hold its cwd; those services were not killed or detached. No installed Core or user profile changed.
- **2026-10-20 — verified Browser build retirement:** On Emad Linux, exact expanded contents of three detached QA runtime directories were streamed and compared **byte-for-byte** against their preserved local tar archives, including complete file-set equality: `RC_BROWSER_R109/stage` (240 files, 1,497 MiB), `RC_BROWSER_CANARY_R73/stage` (240 files, 1,497 MiB) and `_cef_rc3_acceptance/app` (240 files, 1,497 MiB). All three expanded directories were then removed with verified post-delete absence. Their matching tar archives, small QA receipts and separate private self-test states were retained; no active consumer pointed into these expanded directories. About **4,491 MiB of expanded duplicate build data** was retired, not a claim of equivalent disk free-space gain after compression, snapshots or filesystem effects.
## 2026-10-20 additional verified consolidation

- **MMZ history custody and linked worktrees:** The shallow source GUI checkpoint `9303cdd930240b202122dc9c164a3d636ff591be` was imported using Git's explicit shallow-boundary handling into the canonical Commander checkout. All eleven local branches from the separate GUI QA store were SHA-checked after archival under `refs/rc-history/mmz-gui-control-20261019/`. Both clean linked GUI worktrees were detached with `git worktree remove`, rather than deleting their shared Git metadata. The canonical Browser checkout likewise took custody of **15 local feature branch refs and 12 release tags** from the old UI QA store, then the old overlay-preview linked worktree was removed. The installed Core checkout and any GUI worktree with unique changes remain untouched.
- **Emad Linux: only byte-identical old binaries retired:** `RC_BROWSER_LINUX_R1/stage-v0.8.0` and `stage-v0.8.1` each had 240 files identical to their archived release tarball; only the same 8,441-byte `VERIFY_MANIFEST.log` was extra, consolidated to a single retained copy. Both 1,497-MiB extracted directories were removed while their tarballs were retained. `RC_BROWSER_R112/run` (1,488 MiB) matched the separately retained `R109` Browser runtime archive across 231 regular members, including the original bytes of its QA-verified Chrome sandbox payload; deleting the *link* did not modify its separately installed destination. `RC_DEV/BrowserRuntime/package` (1,488 MiB, 233 files) was byte-equivalent to its preserved `artifact.zip` (SHA-256 `5cd1ac35f98f4abe537f5d2ed2e59e8086f8f67b2c3d22b57c94eb6d20a362a2`). All four old expanded runtime trees were removed after full content comparison; their archives, receipts and private test profile state remain. **Approximately 5,970 MiB** of duplicate expansions were retired, not a guaranteed equivalent net filesystem gain.
- **Windows build cache retirement:** On Emad PC and Saeid PC the Git-ignored `.deps` CEF 154 Windows SDK trees (approximately 586 MiB each) were retired separately after verifying their archive SHA-256 `aa1f7ab28005307edcc13f95e3ce5cd9d221894b00458fb5e368c00603204a2a` matches the committed `fetch-cef-windows.ps1` pin. Dirty source/QA branches were retained. Loopback health afterwards still reported active Core `0.10.25`, route commit `d4b9b290c6d5234825befaa247f5bdf598215957`; the separate isolated release candidate `b8a1f6b` is NOT to be assumed the same deployment.
- **Canonical Windows development roots:** Saeid now has clean official `RC_PRODUCTS/DEVELOPMENT/Commander` (`a5f70e5053e0247b5712d3467ca7d37afd92f441`) and `Browser` (`d04ae5b5b0129b7c2b199ee99a22bda6709edf66`) sources. HPC Semnan has the same official Core `a5f70e5` source in its own canonical parent; no unnecessary headless Browser source was created. The existing installed Core and routing were not changed: Saeid `0.10.25` and HPC `0.10.24` by actual backend health. Old dirty/unique branches on other paths still require custody review before retirement.
- **2026-10-20 — reproducible archives retired after official asset custody:** Three old Emad Linux QA tar archives for Browser `v0.8.0`, `v0.8.1` and Preview `v0.8.3-rc.1` were individually verified against the exact **SHA-256 digest and byte size of the still-published GitHub Release assets** in the official Browser repository and then deleted from detached QA paths. Digests respectively: `81f56f62c238002a2845c11d6057572503c9d6e2544c668736afcff251388705`, `8cac4150b844e48c5f6fbf90df84b306d49165bef77f716f5c61d20bad164073`, and `c5283a22dbe8b1f717d1bee5d29c8da7f1e28a3cb5fcc6dfbf404fc2b956aa81`. **1,099,883,334 bytes (~1.02 GiB) of redundant compressed payload** were retired in addition to previously removed extractions, while small QA receipts/manifest, private profile state and actual installed browser contents were preserved. Previous checkpoint statements that these three local tarballs remain retained are superseded as *current state*; their authentic online release copies remain retrievable. The unreleased `v0.8.2` Canary artifact has no matching official tagged Release in this check and was **not** removed.
- **2026-10-20 — no-clone update and renamed Browser repository reconciliation:** MMZ's clean canonical Commander `main` was fast-forwarded **in place** from `5cd6ec545b37dca32d63dc31c462bbe6d1399f3f` to protected main `a5f70e5053e0247b5712d3467ca7d37afd92f441`; all eleven local GUI history refs and the source-only release references remained valid, no installed Core was changed. The Emad Linux Browser's old upstream URL `Usefull-Skills/chatgpt-cef-linux` and canonical `Usefull-Skills/remote-commander-browser` proved to be **the same GitHub repository ID `1399865521`**, not two independent products. Only the `origin` URL was normalized inside the existing canonical Browser checkout, preserving HEAD `8eb6512e00ff0f2e80073bd9277735a48257f114` and **exactly unchanged staged/unstaged/untracked state hash** `98fc9e5058767391de4611d897d0a1a864e088796d5c2d73f99c66eddc8278ac`. The unique dirty Brain, workflow and script content remains pending deliberate integration; it was not cleaned or forced.

- **2026-10-20 — complete retirement of the old MMZ GUI QA worktree family:** Eight remaining linked, source-clean GUI worktrees were checked for cwd consumers and local changes; their only ignored content was small reproducible Python bytecode and legacy-test fixture outputs. All were detached using Git worktree removal after SHA-matching every one of the **11** local GUI branch refs to the canonical Commander `refs/rc-history/mmz-gui-control-20261019/heads/` namespace. The now-single former common Git root was also retired after confirming zero stashes/tags, no external object alternates, **zero unreachable or dangling objects** under `git fsck --no-reflogs --unreachable`, the single known Python cache, and no dependent cwd. **Nine superseded directories removed** in this family; canonical Commander `main=a5f70e5`, archived 11 branch refs, official Browser checkout, live Core `0.10.24`, user profiles and runtime router remain intact. This is source/worktree consolidation, not approval to delete active versioned rollback releases.
- **Concurrency and readiness warning:** The protected Core `main` moved to `a5f70e5` via unrelated accepted source maintenance after this docs branch was cut from `5cd6ec5`. This document-only change must be compared with that live branch before any merge. Neither clean checkout construction nor removal of Build caches proves that the final fleet has one installed version and no backups; version-specific publication, profile/journal continuity, unreconciled devices, and independent owner acceptance remain separate gates.

### 2026-10-20 — Emad Linux source-history retirement (scoped, verified)

- **98 archived refs in one canonical checkout:** The old Emad Linux Core source root contained 98 local branch/tag references. All 98 Git objects were imported and SHA-compared under `refs/rc-history/emad-laptop-legacy-20261020/{heads,tags}/` within the existing `RC_PRODUCTS/DEVELOPMENT/Commander` repository. The original source checkout's dirty 29-file state and the canonical development checkout's dirty 4-file state retained their respective unchanged status fingerprints. The legacy checkout remains in place pending custody of its unique uncommitted changes; this transfer does not authorize overwriting it.
- **Five detached, clean historical worktrees retired:** Five independently pinned detached QA HEAD commits — `380bebb9946a`, `666649da832d`, `674990c743fc`, `2245495e6554` and `31414b65f829` — were imported under the same private canonical Git `refs/rc-history/.../worktrees/` namespace and verified before `git worktree remove --force` retired those five worktree directories. Each checkout had zero tracked/untracked changes. Its only ignored data was the same generated two-file legacy-test fixture and a bounded, separately unique ~2 KB test audit log.
- **Private evidence consolidated, not published:** The five generated audit logs and shared fixtures were retained in one local, owner-private archive `RC_PRODUCTS/HISTORY/historic-core-test-fixture-audits-20261020.zip`, SHA-256 `24205baf408c0a6e72094f59eb1e25a45413a5ab4dd57bb45e87edd54da4bc73`. No audit contents, personal state or credentials were copied to GitHub. The archive and archived refs are local-only continuity evidence, not substitutes for an independently backed-up owner record.
- **New merged Brain source authority:** Documentation PR #282 was merged into protected `main` at `3a3b70a34ff7f2a792ecc662a35ad7ead7bbac59`. The canonical Core development checkout on Saeid PC and on HPC Semnan was separately observed already at that exact source commit (no new Clone or update performed in this verification). Emad Linux/Windows dirty feature checkouts were preserved. MMZ connector and Amirreza server tunnel were unavailable during this particular verification; their live state was not inferred.
- **Open cleanup gates:** Other linked QA worktrees and uncommitted local branches still require the same hash-based custody process. Do not remove the old common Git root, live Core runtime or minimal tested rollback before unique local changes, journal/profile continuity and supported owner-approved release adoption are reconciled. Core candidate PR #278 remains independent, unsigned and unpublished.

- **Saeid Windows and HPC Windows:** Installation/config and many source working copies were inventoried but **not** blindly deleted. Amirreza's tunnel was unreachable during this audit; its current state is not certified.
- **Observed live divergence (date-bound, not an approved release):** The Windows developer routes on Emad PC and Saeid pointed to source `v0.10.25` commit `d4b9b290c6d5234825befaa247f5bdf598215957` and loopback health verified version 0.10.25. This is **not** the separately green `b8a1f6b` release-candidate source above. MMZ Linux, Emad Linux and HPC remained routed to v0.10.24 in the same inventory. Do not assume UI/plugin-reported versions and current routing coincide until refreshed/verified.
- **Next critical path:** reconcile all active route/process/SHA authorities; preserve unique dirty Git content in the canonical workspace; index event provenance once; perform staged source/build retirement. Only after owner acceptance and valid signer or version-scoped unsigned policy should any product receive a tagged install/update with tested native rollback. Subsequent Browser appearance and Control Center releases remain independent.

---

## Archived earlier Brain checkpoints (historical evidence, NOT current operator instruction)


> **HISTORICAL CHECKPOINT — SUPERSEDED AS CURRENT.** The `Status: CURRENT` text below was written for v0.10.9 on 2026-10-04 and is retained verbatim for provenance, not operational authority. For the published Core v0.10.20, separate Browser v0.8.1, and current open release/acceptance gates, use [RELEASE_AUTHORITY](RELEASE_AUTHORITY.md) and the immutable release/tag evidence. Private cumulative account-transfer Brains are not embedded in this public file.

Status: CURRENT — v0.10.9 RELEASED / MMZ LINUX LIVE + FRESH QUALIFICATION PASS / WINDOWS HOSTED TEST-HARNESS DETERMINISM GATE OPEN
Updated: 2026-10-04
Authority: immutable release/tag -> exact live route records -> exact-SHA CI/canary evidence -> project control/evidence records.


## Current accepted baseline — v0.10.9

**Release authority — CONFIRMED / ACCEPTED**

- Annotated tag object: `ef32598f34df99d9c0390ae04749c02088d42ea0`; tag `v0.10.9` peels exactly to product commit `157d2b18c2c2a2d6a144148230a30b0418eea8c4`.
- GitHub release id `402919128` is stable, `draft=false`, `prerelease=false`, `immutable=true`, published `2026-10-04T08:21:50Z`, with exactly 19 assets carrying SHA-256 digests.
- Exact product SHA `157d2b18...` has a successful `main` CI run `37188105744`: Ubuntu full check/test/audit PASS and Windows bounded qualification check/test/audit PASS.
- Exact product SHA also has successful Release Sync run `37188105716`.
- Current `main` is `6f192c96d51efb3eebdad4dfd49ff36df1888d4b`, two commits ahead of the product release SHA; comparison shows the only file delta is the one-shot publisher workflow `.github/workflows/release-v0.10.9-publish-once.yml`. Product release bytes remain bound to `157d2b18...`.

**MMZ Linux host — CONFIRMED / FRESH V&V PASS**

- Remote Commander `system_status` reports version `0.10.9` on `mmz-LOQ-15IRX9`.
- Installed control checkout `/home/mmz/.local/share/ChatGPTRemoteCommander` is detached at exact product commit `157d2b18...`.
- Two tracked Windows scripts appear modified only because CRLF was normalized to LF; `git diff --ignore-space-at-eol --exit-code` is clean for both, so semantic drift is not evidenced.
- Fresh Linux `check:qualification && test:qualification && audit` completed against that exact checkout on 2026-10-04 with process exit `0`. Observed test batches had zero failures; the final audit reported `SECURITY_AUDIT_PASS` and no secret-key, tunnel-id, private-key, bearer-token, GitHub-token, tracked-local-config, or developer-path finding.

**Contradictory evidence — OPEN / UNVERIFIED ROOT CAUSE**

- A second CI run on branch `release/v0.10.9-publisher` at the same product SHA, run `37188394413`, failed the Windows `Run qualification check with bounded Windows file concurrency` step while its Ubuntu job passed.
- Job log isolates the only failure to `test/process-tree-lifecycle.test.mjs`: `start_terminal remains interactive only when explicitly requested with an initial command`, error `interactive terminal did not accept initial command`. The test polls 80 times at 25 ms (~2 s readiness window); the failed instance lasted 2.533 s, while two successful exact-SHA main instances took 0.723 s and 0.698 s. Failure mechanism is therefore **PROBABLE hosted-Windows startup-latency/timing flake**, but root cause remains **UNVERIFIED** because no direct child-start trace proves it. This is one occurrence, so no test relaxation, product patch, or blind rerun is justified.

## Open gates / critical path — current

1. MMZ Linux exact-checkout fresh qualification/audit: **CLOSED / PASS**.
2. Publisher-branch Windows duplicate-run failure is classified **PROBABLE timing/startup-latency flake; ROOT CAUSE UNVERIFIED**. Preserve as a watch gate; do not patch or rerun solely for this first occurrence. If it recurs meaningfully, perform historical/root-cause audit before changing the test or runtime.
3. PR #120 exposed a separate historical fixture-startup family in `retry-http.test.mjs`: same head push CI PASS on Windows/Ubuntu, while PR-event Windows suite failed only before behavior assertions because the copied server missed its legacy ~10 s health window. Historical project evidence already accepts a 30 s elapsed startup deadline plus early child-exit diagnostics for this fixture family. **CURRENT mutation objective:** align this stale harness with that accepted pattern; runtime/product timeout semantics remain unchanged. Focused 10/10 and full MMZ Linux qualification/audit are now PASS; hosted Windows/Ubuntu on the patched head remains the promotion gate.
4. Keep Saeid rollout/connectivity and the separate CEF/Companion qualification outside Commander stable acceptance unless independently evidenced.
5. Preserve durable delivery/history backlog as project state; no mass delete or blind replay.

## Exact next action — current

Push the locally qualified `retry-http.test.mjs` harness alignment and require fresh hosted Windows/Ubuntu PR CI on the exact patched head. Do not merge PR #120 until the required hosted head is green. Keep the accepted v0.10.9 runtime unchanged.

## Previous accepted baseline — v0.10.8

**v0.10.8 — RELEASE ARTIFACT FINAL / ACCEPTED**

Release tag target: `4ca2efe57ceb6d22a75176420fc41ae904666f00`.
Qualified product candidate: `23dea9881f8d60959f499d7e39e78df676d3b8ae`.
Accepted tree shared by candidate and merge commit: `92b628765f5d19a090eddb1654e2d936a0e6775e`.
GitHub release is immutable, stable (not draft/prerelease), published 2026-10-03 with exactly 19 uploaded assets carrying SHA-256 metadata.

v0.10.8 closes the real Windows candidate-first drain deadlock observed while rolling v0.10.7 on HPC-159-17. An old backend could be independently idle while its Commander-owned `tools/browser-control.mjs --server` helper remained alive. The updater now treats that helper as safe only after exact old-backend `browser_status` proves active=false, busy=false, leased=false and uncertain=false. Unknown or conflicting evidence remains fail-closed.

Accepted host readback:
- `aliemad-Labtop` Linux: v0.10.8, exact commit `4ca2efe...`, route generation 117, workflow DB integrity `ok`, active operations 0, current leases 0.
- `HPC-154-66` Windows: v0.10.8, exact commit `4ca2efe...`, route generation 33, workflow DB integrity `ok`, active operations 0, current leases 0.
- `HPC-159-17` Windows: v0.10.8 real regression host; candidate-first update retired the previously blocking verified-idle browser helper path without manual process killing; active operations 0 and current leases 0 at readback.
- Saeid Windows host: MISSING rollout/readback in this session because its tunnel-client has not been seen for 300 seconds. No blind mutation or downgrade is authorized while that connector is offline.

The Saeid Companion/V03/paused-domain/Q5/Browser-R3 sources remain explicitly experimental unless separately qualified. Commander stable acceptance does not promote the CEF companion or Windows private-file guard.

## Open gates / critical path

1. Bring Saeid tunnel-client back online; then perform read-only authority/route audit followed by exact-tag v0.10.8 candidate-first update only if needed.
2. CEF cross-platform preview qualification remains a separate project. Linux runtime is already qualified; Windows native runtime is being qualified independently.
3. Real Commander↔CEF ownership/transport/current-session integration, native Windows private-file ACL guard, and sustained non-interference remain OPEN.
4. Durable-delivery/history backlog on user machines is retained project state, not a release blocker; reconcile only by project authority and never mass-delete or blind-replay UNCERTAIN effects.

## Exact next action

Do not change accepted v0.10.8 hosts. Restore Saeid connectivity before any Saeid mutation. Continue CEF Windows-native qualification from its exact feature head; publish only a prerelease until Windows private-file ownership/ACL and end-to-end Commander binding are independently accepted.

## Final objective

Maintain a cross-platform Remote Commander that safely executes substantial work in the background, survives interruption/update, preserves one-writer/evidence semantics, supports explicit owner-authorized GUI/Codex paths without hidden delegation, and routes relevant separately installed domain Skills without bundling them into Commander Core.

## Accepted current baseline

**v0.9.20 — SCOPED FINAL / ACCEPTED**

Release/tag commit: `cbbc6dc19f63a87e651a8f1af9f429aa7b6a5063`.
Qualified candidate tree: `674990c743fc996d84d0b0c4e008f0255078e44c` with no file diff against the merge commit.

Accepted evidence:
- local Windows exact-SHA full gate PASS;
- local Linux exact-SHA full gate PASS;
- hosted Windows/Ubuntu CI PASS on run `36445899951`;
- disposable Windows Server + clean Ubuntu Server canary PASS on run `36445899940`;
- immutable release verification PASS with 15 assets and 14 verified payload checksums;
- candidate-first live rollout complete on primary Windows, Windows `saeed-emad`, Linux, and HPC Windows;
- all accepted route records point to exact v0.9.20 commit with `previous=null`;
- live Skill routing canaries PASS on Windows/Linux/HPC.

Official separately installed Agent Extensions:
- ansys-modeling v1.1.1
- comsol-modeling v1.1.1
- project-execution-brain v1.0.0
- final-thesis-report v1.0.0

The owner-private video-trend extension remains intentionally outside the official catalog. Domain extensions remain lifecycle-independent from Commander Core and are not bundled by the Commander installer/release.

## Locked decisions

- Background/headless execution is default. Console/terminal windows are not a progress UI.
- Actual task UI or an explicit official progress UI may be foregrounded.
- Domain Agent Extensions are separately installed; Commander owns validation/routing/policy intersection only.
- Explicit trigger evidence dominates weak lexical routing; compatible project-method and domain Skills may layer.
- Hidden/background project runners remain No-Codex. Local Codex launch is only the explicitly authorized owner path defined by policy.
- Immutable releases remain enabled.
- Windows Server bootstrap remains verification/allowlist based; it does not disable Defender/EDR or create AV exclusions.
- Fresh-server qualification is a permanent release gate: Windows Server bootstrap and clean Ubuntu bootstrap.
- Do not mass-cancel durable workflows belonging to unrelated user projects merely to make release dashboards empty.
- No blind rerun after meaningful failure; repeated failure families require root-cause audit and prevention.

## v0.9.20 closure

Root causes closed:
1. fresh Linux bootstrap omitted Python 3 although qualification requires it;
2. headless Linux server qualification incorrectly required native GNOME/PyGObject integration;
3. inherited-stdio async regression mixed hosted scheduling latency with the intended post-ready drain invariant.

Prevention now retained in code/tests:
- Python 3 is installed/required by supported Linux fresh-server paths;
- headless server validation keeps static GUI checks but skips only the native GNOME probe;
- normal Linux GUI qualification still exercises native GNOME integration;
- permanent disposable Windows/Linux server canary;
- async fixture ready-handshake and bounded post-ready assertion window.

A single local Windows full-gate attempt on the final candidate observed one clean fixture-server exit in the HTTP conversation test while several qualification workloads were concurrent. The same exact test then passed 10/10 in isolation, hosted Windows passed, and a clean full Windows exact-SHA rerun passed. Root cause of that one local occurrence is therefore UNVERIFIED; no product patch was made from it.

## Deferred / external — not v0.9.20 blockers

- ChatGPT host/UI stream errors such as Resume stream unavailable are outside Commander transport authority; Commander reduces exposure through durable/background execution but cannot guarantee the host UI stream.
- Historical/other-project durable workflow records are retained when they belong to unrelated projects. Integrity is checked; they are not mass-cancelled for cosmetic cleanup.
- Broader provider expansion, monetary accounting, additional integrations, and equal-model/equal-budget competitive benchmarks are future roadmap items.
- Claims that Commander is universally superior to every external agent/work product remain UNPROVEN without comparable benchmark evidence.
- Dependency-update PRs and legacy historical branches are maintenance/history, not release acceptance evidence.

## Post-release repository closure

Main closure commit: `f0157ccff98da9e42c25e5ea0bd55bc9ee7de0ab`.

Exact closure-head evidence:
- focused Windows fixture-startup stress: 36/36 PASS;
- hosted CI run `36451298406`: Windows PASS, Ubuntu PASS;
- Server Install Canary run `36451298534`: Windows Server PASS, clean Ubuntu PASS;
- Actions pins refreshed to checkout v7.0.1 / setup-node v7.0.0;
- stale/superseded PRs #43, #3, #4 and legacy draft #30 closed without deleting Git history.

No runtime/release bytes changed after immutable v0.9.20 publication.

## Exact next action

No action is required for the accepted v0.9.20 scope. For new work, start from v0.9.20 as the production baseline and open one bounded change set only when a new requirement, reproducible defect, security issue, or evidence-backed improvement is identified.

## History pointers

Detailed append-only evidence: `docs/PROJECT_KNOWLEDGE_EVIDENCE.md`.
Current/release roadmap: `docs/PROJECT_CONTROL_STATE.md`.
Historical snapshots: `docs/history/`.


## Milestone — 2026-09-28 — v0.9.21 owner-authorized runner closure

**Previous accepted state:** GitHub main at 4a93d5475447f751e81ceaa87495b8c684fd1e87, release 0.9.20. Live FULL_POWER Windows configuration explicitly requested a local Codex Project Engine runner, but runtime reported runnerConfigured=false / automaticExecution=false.

**Current delta:** repaired the policy/configuration mismatch so an explicitly configured local Codex runner is preserved only when FULL_POWER, explicit owner authorization, powerMode.codexControl.allowLaunch=true, exact provider kind=codex, and a real Codex executable are all present. All other Codex paths remain default-deny. Planner remains proposal-only under the existing restricted launch contract. Release/version/install/plugin metadata are aligned to 0.9.21.

**Evidence / V&V:** local final gate PASS at 2026-09-28T21:50:18.6502700+03:30. Project Engine 222 pass / 0 fail / 1 environment skip; comprehensive check and test suites completed with zero failures; SECURITY_AUDIT_PASS; source-integrity/runtime/installer/plugin/release-asset gates passed; git diff --check passed. Gate log SHA-256: 406a95addaff1ccc343969c2d4097bf401eac2145b36e5ad18431429108bb569.

**Authority:** the single writer is the clean canonical writer clone on the primary Windows host, on branch finalize/v0.9.21. The legacy dirty checkout remains non-authoritative and untouched.

**Open gates / critical path:** GitHub promotion/CI and live runtime deployment/readback. Native ChatGPT host wake/push remains external. Long-soak qualification is UNPROVEN until elapsed evidence exists.

**Exact next action:** commit and push the clean branch, open/validate GitHub PR, merge only after available CI/status gates, then deploy the immutable promoted revision and verify live Windows/Linux status.


## Milestone delta — 2026-09-28 — Windows hosted qualification correction

Hosted Linux gates on the amended v0.9.21 candidate passed. Two Windows-only qualification failures were isolated to browser lifecycle tests: an 80 ms setup-sensitive timeout and a raw-PID liveness predicate for a profile-owned process. Production browser cleanup remains unchanged. The candidate now uses the fixture-default 1000 ms timeout for the intended timeout-cleanup test and verifies profile-owned descendants by exact browser profile identity rather than numeric PID existence. Promotion remains open pending targeted stress, full local gate, and fresh hosted Windows gates.


## Milestone delta — 2026-09-28 — Local requalification complete

The Windows qualification correction is locally requalified. Browser-process tests are 7/7 PASS and the two previously failing hosted-Windows scenarios passed 20/20 repeated targeted runs. The complete release gate then passed: Project Engine 222 pass / 0 fail / 1 environment skip, full suite 481 pass / 0 fail / 6 environment skips, security audit PASS, and diff-check PASS. Gate-log SHA-256 is 107D33026CD9294B07ED8B7AAB79B0A6B63B5EE325E634A663E184C505FD80DB. Promotion remains open until fresh hosted CI and both server canaries pass on the amended commit.


## Milestone delta — 2026-09-28 — Hosted Windows spawn/PID fixture race

A third meaningful hosted-Windows browser qualification occurrence triggered stop-patching review. The new failure was not cleanup: the fixture marker contained an invalid PID because it serialized child.pid immediately after asynchronous spawn. Primary Node documentation confirms the spawn event as the successful-creation boundary and that pid can be undefined. The fixture now awaits spawn before recording PID on both child-process paths. Production browser lifecycle code is unchanged. Promotion remains blocked pending targeted regression, one final local gate, and fresh hosted gates.


## Milestone delta — 2026-09-28 — Final local candidate requalified

The spawn/PID fixture guard passed targeted validation (browser-process 7/7; affected child-spawn stress 10/10) and the complete release gate then passed. Project Engine: 222 pass / 0 fail / 1 environment skip. Full suite: 481 pass / 0 fail / 6 environment skips. GUI contract: 77/77. Security audit and diff check passed. Final gate marker: 2026-09-28T23:06:39.5908545+03:30; gate-log SHA-256: 0DC03CE86CF73A2847B68ECC566D7CDF916F91F7B3E0D69DB33A51DF8DA5F817. The source candidate is locally accepted but not yet promoted; fresh hosted CI and server canaries remain mandatory.


## Milestone delta — 2026-09-28 — v0.9.21 post-qualification local gate PASS

The Windows qualification blockers were isolated to test predicates/teardown rather than production behavior: browser profile-owned cleanup now verifies exact profile ownership instead of raw PID existence, the timeout-cleanup fixture no longer imposes an unrelated 80 ms setup requirement, and async-continuation teardown uses the repository's established Windows retry policy. Production browser and continuation runtime code remain unchanged by these qualification corrections. Targeted browser qualification stress passed 20/20; targeted async-continuation cleanup stress passed 20/20. The complete local promotion gate then passed at 2026-09-28T23:37:31.6925697+03:30 with zero failures, including security audit and diff check. GitHub hosted CI/canary, merge, immutable deployment, and live runtime readback remain open; native host wake/push and elapsed soak remain external/unproven.


## Milestone delta — 2026-09-28 — v0.9.22 runner-policy rollout repair

v0.9.21 source/hosted gates passed, but live validation exposed a rollout-precedence defect: canonical owner policy had the enabled Codex Project Engine runner while the routed runtime retained the historical `NO_CODEX_VIA_COMMANDER` disabled runner. The v0.9.22 hotfix keeps routed runtime config as the baseline and permits only a narrowly validated runner-policy overlay from canonical local configuration. No unrelated canonical settings are copied. FINAL remains UNPROVEN pending full gates, hosted CI, candidate-first rollout, and live `runnerConfigured=true / automaticExecution=true` readback.


## Milestone delta — 2026-09-29 — v0.9.22 local gate accepted

The narrow Windows runner-policy overlay hotfix passed the complete local promotion gate. The exact gate artifact is `var/final-gate-v0.9.22.log` with SHA-256 `a06b87e9a80be2bd0853207f3a9f33e191d27b12199af16e7cd0de79fe066b7f`. The next authority gates are hosted CI, merge, release publication and live candidate-first rollout. FINAL is still UNPROVEN until the routed runtime reports both runner configuration and automatic execution enabled.


## Milestone delta — 2026-09-29 — Windows hosted starvation control qualified

A Windows-hosted-only test-file concurrency bound of 2 was selected instead of increasing functional timeouts. The exact bounded path, complete CHECK, and full local v0.9.22 promotion gate all passed. Evidence log SHA-256 is `5f2bb611d2e43e921f57695119f1f3692313b4eb5ca6df1a7d71c631c157e87c`. Production runtime semantics are unchanged by this CI control. FINAL remains UNPROVEN pending fresh hosted gates, merge, release, live rollout, and live `runnerConfigured=true / automaticExecution=true` readback.


## Milestone delta — 2026-09-29 — qualification harness stabilized

PR #50's release candidate now uses one generic bounded qualification path (`test:qualification`, concurrency 2) for hosted/install/update qualification while retaining ordinary unbounded `npm test` for development/final-gate detection. Local targeted contracts, the exact qualification path, and the complete unbounded v0.9.22 final gate all pass. The latest final-gate artifact is `var/final-gate-v0.9.22.log`, SHA-256 `1338cc7cd5e3d5b65739342fe4e3b8b0fdeffbd0501fe0d9f514d04196af751c`. Hosted CI and both install canaries on the new commit remain the next authority gates; FINAL remains UNPROVEN until release rollout and live runner readback succeed.


## Milestone delta — 2026-09-29 — v0.9.23 closes the remaining Windows updater qualification gap

v0.9.22 was published successfully, its candidate-only live qualification passed, and its runner-policy repair was confirmed in the candidate. The first promotion safely deferred default while an older route drained and promoted the independent `saeed-emad` profile. After the old default previous backend disappeared, an evidence-backed updater resume exposed the last unbounded qualification path: Windows auto-update still ran raw `npm test` and one isolated workflow HTTP health test starved for ~30 seconds while 482 tests passed. The exact failing file then passed 3/3 in ~2.5 seconds. Official Node documentation confirms CLI test-file concurrency defaults to available parallelism minus one under process isolation. Because this is the third occurrence in the same qualification-starvation family, v0.9.22 remains immutable and v0.9.23 applies the minimum control: Windows auto-update reuses `test:qualification` concurrency=2 and the regression contract now covers that path. FINAL remains UNPROVEN pending v0.9.23 gates, release, and live default runner readback.


## Milestone delta — 2026-09-29 — v0.9.23 local qualification complete

The Windows auto-update qualification hotfix is locally accepted. Focused Project Engine passed 222/0/1 skip; the exact bounded qualification path passed 483/0/6 skips with concurrency=2; and the complete unbounded final gate passed at 2026-09-29T08:44:21.1074309+03:30. Security audit, source integrity, GUI contracts, schema continuity and diff check all passed. Evidence artifact `var/final-gate-v0.9.23.log` has SHA-256 `caf3697d100ab9d6ccdcac913178a2bb424938b5e8cf6dd40dbf684a851b53d5`. The next authority gates are fresh hosted CI and both server-install canaries on the committed hotfix SHA; FINAL remains UNPROVEN pending immutable release and live default runner readback.


## Milestone delta — 2026-09-29 — qualification CHECK starvation gap

PR #51's first head passed Ubuntu CI and both server-install canaries, but Windows hosted CHECK exposed the remaining half of the same qualification-starvation problem: the CHECK script contains its own large unbounded Node test batch, and an isolated MCP conformance server missed the existing 10-second health window under hosted Windows load. The failure carried no runtime error beyond the SQLite experimental warning. The minimum control is to reuse the existing concurrency-2 wrapper as `check:qualification` in hosted/install/update qualification paths while keeping ordinary CHECK unbounded in the local final gate. Merge remains blocked pending a fresh head and fresh hosted evidence.


## Milestone delta — 2026-09-29 — CHECK qualification control locally accepted

The remaining hosted-Windows starvation gap is now locally closed with the minimum control: `check:qualification` reuses the existing bounded Node test wrapper at concurrency 2 only in CI/install/update qualification paths, while ordinary `npm run check` remains unbounded in the complete local final gate. Focused contracts passed; bounded CHECK and TEST qualification passed; and the unbounded final gate passed at 2026-09-29T09:19:39.7374006+03:30. Evidence log `var/final-gate-v0.9.23.log` has SHA-256 `b9e5945c7155a95212d5c2864fadca2acc15680e8e00c896980b62d14486a156`. The next authority gates are fresh hosted CI and both server-install canaries on the new commit SHA.


## Milestone delta — 2026-09-29 — v0.9.23 live FINAL

v0.9.23 is published and live on the Windows default route at merge commit `a1b5368edf33d629111407aecd7f4c6a136a6122`. Candidate-first qualification passed, the live cutover succeeded, and final readback shows Full Power preserved with `runnerConfigured=true` and `automaticExecution=true`. Default route generation 116 has no previous backend. The independent `saeed-emad` profile is also on v0.9.23 while correctly preserving its explicit runner-disabled policy. The old v0.9.21 backend was not killed because it owns a persistent terminal; it was moved to the retained-backend registry and removed from routing authority, so active work is preserved without leaving a drain blocker. `last-update.status=CURRENT`. The v0.9.23 release/rollout objective is FINAL PASS; retained historical backends remain lifecycle-managed preservation state until their terminal descendants exit.


## Milestone delta — 2026-09-29 — live deployment audit and Windows persistence repair

A fresh post-release audit reconfirmed the Windows executable authority as v0.9.23 at `a1b5368edf33d629111407aecd7f4c6a136a6122`; the later repository head was docs-only. Both routed profiles remain healthy on v0.9.23, the installed stable app executable files match the immutable v0.9.23 release bytes for the router/supervisor/updater/server paths audited, and both v0.0.15 tunnel profiles are ready.

Six historical Remote Commander maintenance workflows that were superseded by the accepted v0.9.23 live state were retired through the official revision-guarded workflow control surface without replaying any step. Scheduler pending moved from 811 to 805 and RUNNING from 553 to 547; unrelated electromagnetic-generator and FreeNetHub workflows were explicitly excluded. Workflow SQLite integrity is `ok`, ordinary operation queue is empty, durable delivery has no dead letters or unfinished requests, and accumulated `COMPLETED_UNDELIVERED` items remain classified as durable unacknowledged result state rather than an executing-queue failure.

The Windows logon Run registration was found missing and was repaired with the authoritative `enable-autostart.ps1 -NoStart`; the existing DPAPI credential was reused, no process restart occurred, the Run command is hidden PowerShell 7, and both tunnel readiness endpoints remained healthy. The exact historical cause of the missing registration is unverified; source audit shows only the explicit disable-autostart path removes the value, so no updater defect is asserted without evidence.

A fresh regression against the exact installed release passed: focused lifecycle/delivery/router tests 42/0, `npm run check` exit 0, `npm test` 483 pass / 0 fail / 6 skip, security audit PASS, and doctor PASS with live/expected version 0.9.23. Release/runtime status remains **FINAL PASS**.

One machine-level deployment gate remains separate from the release: the SYSTEM `ChatGPTRemoteCommander-BootRecovery` and `ChatGPTRemoteCommander-UserSessionHandoff` tasks are absent. Two LocalMachine credential artifacts already exist, but the current execution token is not elevated. No UAC bypass was attempted. A bounded local admin runner was prepared to call only the authoritative `enable-boot-recovery.ps1 -NoStart`, verify both tasks/autostart/tunnel readiness, emit `RETURN.json`, and perform no reboot. Therefore boot-before-logon power-loss recovery remains an owner/admin gate, not a v0.9.23 release blocker.


## Milestone delta — 2026-09-29 — v0.10.0 product-finalization candidate locally accepted

The post-v0.9.23 product gap was narrowed to installation/distribution usability rather than a core execution defect. Current OpenAI primary documentation was rechecked before design: Secure MCP Tunnel remains private connectivity; app-backed Plugins reference an already-registered app through .app.json; native compatibility points .codex-plugin/plugin.json apps to ./.app.json; eligible workspace owners/admins may upload Plugin ZIPs through ChatGPT when that option is available. Tunnel credentials do not create the registered ChatGPT app.

The minimum sufficient product change is therefore a thin Setup layer around the already-qualified installers, not an Electron/Tauri/MSI/deb runtime rewrite. v0.10.0 adds stable and versioned Windows/Linux Setup ZIP release assets, interactive Standard/Full/Full+GUI selection, persistent tunnel onboarding, truthful WAITING_APP_ID continuation, and a dependency-free device Plugin packager. The packager derives a stable per-machine/per-profile fingerprint, creates distinct Plugin names/display names/brand colors/icons/logos for multi-computer accounts, binds the exact App ID in both portable and native manifests, and rejects secret-shaped tunnel/runtime credential material.

Fresh Windows candidate evidence: focused setup/plugin tests 7/7 PASS; a real build-device-plugin.ps1 smoke generated a valid device ZIP with normalized App ID and no secrets; Git Bash syntax checks for all new/changed shell paths PASS; setup-wizard.ps1 machine-path smoke PASS against the live v0.9.23 service. The complete local final gate PASSed with full test 490 pass / 0 fail / 6 skip, security audit PASS and diff check PASS. Exact final-gate log SHA-256: 8ede55b433ed03a64f4d6dc536f5daf49fcc053aad4db4613e544e1fe134045a.

Linux live hygiene audit proved the untracked nested app/ checkout was an orphan old commit (981e0b2...) with no live process/systemd/route/config references; only historical audit logs mentioned its path. Before deletion the complete 64 MB tree was archived to local state backups. Archive SHA-256: b21d02f646dda980aa65e2cec1dc39898170c1d28517e12a10536b52c71a0c73; compressed bytes: 30153972. The nested tree was then removed; the outer live v0.9.23 checkout is clean, systemd service remains active and health remains OK.

The CHANGELOG projection gap for v0.9.11-v0.9.23 was repaired from authoritative per-release evidence files without changing historical release records.

Current status: v0.10.0 source candidate is LOCAL PASS. Hosted CI/server canaries, clean Linux exact-tree qualification, immutable publication and live Windows/Linux rollout remain open. Windows SYSTEM BootRecovery/UserSessionHandoff task creation remains a separate owner/admin OS privilege gate; no UAC bypass is introduced.

## Final seal — 2026-09-29 — v0.10.0 released and live

v0.10.0 is now the accepted product release for the audited Windows and Linux targets.

Authoritative release identity:
- tag: v0.10.0
- merge commit: 26b8df90838f449bc61710981fc31b7a467e021d
- qualified candidate commit: 5bb6f541380514daf8924db7cb215d232405a8be
- candidate and merge tree: ef76b567ead34d0ca26c0c8b7c42d9b28cd3eefe
- immutable GitHub Release: published, 19 assets
- downloaded release verification: 19/19 assets present and SHA256SUMS verified.

Hosted acceptance:
- GitHub CI Windows: PASS.
- GitHub CI Ubuntu: PASS.
- Server Install Canary Linux: PASS.
- Server Install Canary Windows: first attempt had one transient interactive-terminal readiness timing failure under hosted contention; no affected runtime code changed. Exact-job rerun PASS, and seven consecutive local repetitions of the exact process-tree test file PASS. No timeout/runtime weakening was introduced.

Live Windows acceptance:
- default route generation 118 -> v0.10.0, commit 26b8df90838f449bc61710981fc31b7a467e021d, previous=null.
- saeed-emad route generation 162 -> v0.10.0, same commit, previous=null.
- last-update.json status=PROMOTED; doctor/hardware/shadowStore/liveStoreCompatibility all PASS for both profiles.
- live status FULL_POWER authority preserved; activeOperations=0, queued=0, lockedKeys=0.
- tunnel chatgpt-remote-commander: ready on local health port 47832.
- tunnel saeed-emad: ready on local health port 47833.
- auto-update log ends with AUTO_UPDATE_PASS version=0.10.0 commit=26b8df90838f449bc61710981fc31b7a467e021d.

Live Linux acceptance:
- default route generation 95 -> v0.10.0, same exact commit, previous=null.
- live status FULL_POWER authority preserved; activeOperations=0, queued=0, lockedKeys=0.
- systemd user service active.
- MCP health on routed port 48832 reports v0.10.0 and matching config identity.
- tunnel chatgpt-remote-commander ready on local health port 47832.
- updater log records check PASS, test PASS, audit PASS, schema continuity PASS, CUTOVER_COMMIT v0.10.0, previous retirement, GUI backend sync, maintenance PASS and supervisor recycle request.

Product delivery:
- stable Windows Setup asset: ChatGPT-Remote-Commander-Windows-Setup.zip.
- stable Linux Setup asset: ChatGPT-Remote-Commander-Linux-Setup.zip.
- complete installer asset: ChatGPT-Remote-Commander-v0.10.0-Installer.zip.
- setup wizard installs/updates Commander, enrolls the private tunnel using local-only credential prompts, verifies readiness, then waits for the registered ChatGPT App ID.
- once the App ID is available after ChatGPT Scan Tools, the local device builder creates a complete app-bound Plugin ZIP with deterministic per-device/per-profile name, icon/logo and provenance; it contains no Runtime API key, Tunnel ID or tunnel credential.
- one account may therefore connect to multiple systems through intentionally distinct Plugin identities.

Remaining external/owner gates are not product defects:
1. Per-device final Plugin ZIP is WAITING_APP_ID on a machine where the ChatGPT surface has not exposed/provided the registered App ID. No ID is fabricated from tunnel credentials.
2. Windows pre-logon BootRecovery SYSTEM/UserSessionHandoff task creation remains an explicit elevated-owner OS action if operation before interactive logon is required. The product does not bypass UAC.

Project status: PRODUCT FINAL PASS for v0.10.0 release/build/install/update/runtime/plugin-generation capability. Project Brain status CURRENT. Exact next action for a new machine: run the OS Setup bundle; after creating/scanning the custom ChatGPT app, provide its App ID to the local wizard to emit that machine's unique Plugin ZIP.


## Owner/admin gate closure — 2026-09-29 — Windows BootRecovery tasks installed

The previously open Windows owner/admin deployment gate was executed after explicit owner approval, without reboot/shutdown/logoff.

- The first elevated run of `enable-boot-recovery.ps1 -NoStart` hit `BOOT_RECOVERY_SYSTEM_PROBE_TIMEOUT`. No completion was claimed from that attempt.
- Read-only diagnosis proved SYSTEM ACL access to the app/var/profile/credential paths and proved that the Microsoft Store PowerShell 7 executable, Windows PowerShell 5.1 and cmd can all launch successfully as SYSTEM.
- One temporary diagnostic wrapper was rejected as non-authoritative after it demonstrated a local quoting defect in its own `Start-Process -ArgumentList` handling of `C:\Program Files\nodejs\node.exe`.
- An exact SYSTEM probe using the same `New-ScheduledTaskAction` argument string as the production boot setup passed in 1.303 seconds with `BootCore=true`, `CredentialScope=LocalMachine`, and both tunnel credentials `credentialReady=true`.
- The production `enable-boot-recovery.ps1 -NoStart` path was then rerun under elevation and returned `ok=true`.

Elevated post-check confirms:
- `ChatGPTRemoteCommander-BootRecovery`: Ready, SYSTEM, Highest, ServiceAccount, enabled BootTrigger, StartWhenAvailable, IgnoreNew, RestartCount 20, RestartInterval 1 minute, unlimited execution time.
- `ChatGPTRemoteCommander-UserSessionHandoff`: Ready, SYSTEM, Highest, ServiceAccount, enabled LogonTrigger for `EMAD-PC-ULTIMAT\Aa.Emad`, StartWhenAvailable, IgnoreNew, RestartCount 12, RestartInterval 1 minute, 12-minute execution limit.
- HKCU logon autostart remains present.
- No reboot was performed.

The historical Handoff `LastTaskResult=76` from 2026-09-27 was actively cleared by one controlled manual task run. Post-run: `LastTaskResult=0`, state Ready, MCP v0.10.0 ready, default tunnel ready, saeed-emad tunnel ready.

Evidence artifact:
`%LOCALAPPDATA%\ChatGPTRemoteCommander\audit\v0100-boot-recovery-20260929\FINAL_BOOT_RECOVERY_ACCEPTANCE.md`
SHA-256: `4817dddef6b497545369758da5be79c940500968b8df7375fb43c892a1ba832a`.

Status: owner/admin installation gate CLOSED / PASS. Real `AtStartup` behavior after an actual reboot/power-loss remains a separate validation event because this change set explicitly performed no reboot/shutdown/logoff.


## Pre-important-task readiness seal — 2026-09-29

Current objective is operational readiness for the owner's next important task, not feature expansion. The authoritative live product remains v0.10.0 / commit 26b8df90838f449bc61710981fc31b7a467e021d.

Windows:
- Doctor PASS, 94 tools, FULL_POWER, activeOperations=0, queued=0, lockedKeys=0, current workflow leases=0.
- default route generation 118 and saeed-emad generation 162 both point to exact v0.10.0 commit with previous=null.
- both Secure MCP Tunnel profiles are ready; HKCU logon autostart is present.
- BootRecovery/UserSessionHandoff owner gate is already closed; Handoff functional validation LastTaskResult=0.
- security audit PASS; GUI contract 77/77 PASS; live GUI backend available and idle.
- browser safety 12/12 PASS; native Chromium background browser PASS with userDesktopTouched=false, passwordStoreExtracted=false, DOM verification PASS; EOF/lifecycle cleanup PASS.
- local readiness artifact: %LOCALAPPDATA%\ChatGPTRemoteCommander\audit\PRE_IMPORTANT_TASK_READINESS_20260929.md
  SHA-256 f1f7ad9c126125d85ef0d5ab8c37d94bad458e2e5c7ed07690a4239e00eea7d4.

Linux:
- Doctor PASS, 94 tools, FULL_POWER, activeOperations=0, queued=0, lockedKeys=0, current workflow leases=0.
- workflow database integrity=ok.
- default route generation 95 points to exact v0.10.0 commit with previous=null.
- systemd user service active+enabled, Linger=yes, Secure MCP Tunnel ready.
- security audit PASS; Linux GUI contract PASS; browser safety 12/12 PASS.
- native Linux browser is not currently runnable: Firefox 156.0.1 is present, but geckodriver/Chromium is absent. apt offers no geckodriver candidate and noninteractive sudo is unavailable. Latest upstream geckodriver v0.37.1 asset is signed with Mozilla subkey 5ECB6497C1A20256, which Mozilla later revoked after an August 2026 key leak. Installing a new user-local executable before the owner's important task was rejected as disproportionate supply-chain risk. This is DEFERRED, not silently treated as PASS.
- Linux automaticExecution=false / runnerConfigured=false and recovery/readiness-only continuation are preserved. No parity change is made immediately before important work.
- local readiness artifact: /home/aliemad/.local/state/chatgpt-remote-commander/audit/PRE_IMPORTANT_TASK_READINESS_20260929.md
  SHA-256 bcca4f4529350c186f2568a0fac389f2c74b101cc3d83b8c943e9e88dc72038f.

Known non-blocking product debt retained for later development:
- durable workflow/delivery lifecycle hygiene and clearer active-vs-historical observability;
- explicit Windows/Linux autonomous-execution parity decision;
- reconcile/test/promote-or-discard the unpromoted v0.10.1 BootRecovery diagnostics work;
- minimal fleet inventory/health/version/tunnel/plugin-identity/policy view;
- optional capability-scoped sandbox/least-privilege execution;
- trusted Linux native browser dependency provisioning;
- macOS/native signed installer/enterprise RBAC only if product scope requires them.

The 20-product benchmark and the above roadmap are recorded in Project Knowledge. Do not mutate live runtime for these deferred items before the owner's important task unless one becomes a direct blocker.

Status: Windows READY/PASS. Linux core runtime READY/PASS; Linux native browser DEFERRED. Project Brain CURRENT.
Exact next action: use the existing v0.10.0 runtime for the important task.

## Milestone — 2026-09-29 — v0.10.1 maintenance candidate locally accepted

Objective: close the remaining current-release maturity gaps without expanding Commander authority or feature scope.

Accepted candidate delta:
- Windows BootRecovery self-test diagnostics now preserve exact profile/integrity exceptions in structured SelfTestOutput and include Task Scheduler state/LastTaskResult when no result file appears. No automatic repair or integrity weakening was added.
- Durable workflow scheduler status now makes the meaning of historical nonterminal records explicit: pending remains backward-compatible, persistedNonterminal exposes the same persisted count, pendingMeaning=PERSISTED_NONTERMINAL_RECORDS_NOT_LIVE_QUEUE, and hasActiveLease distinguishes current root-lease activity. No historical records were deleted or rewritten.
- The inherited-stdio async-operation regression no longer depends on an arbitrary 8-second CI window. The fixture exposes the holder PID, the operation must complete while that holder process is provably still alive, outputComplete remains false, and the holder is explicitly cleaned up afterward. Production operation timeout behavior is unchanged.
- Draft v0.10.1 documentation was corrected to remove an overclaimed BootRecovery root-cause statement. The initial live missing-result event remains precise-cause UNVERIFIED because later production-equivalent SYSTEM probes passed.

Fresh Windows candidate evidence:
- focused maintenance regressions: 44/44 PASS;
- inherited-stdio property stress: 10/10 PASS;
- Project Engine focused suite: 222 pass / 0 fail / 1 skip;
- complete full suite: 493 pass / 0 fail / 6 skip;
- SECURITY_AUDIT_PASS;
- git diff --check PASS;
- final-gate log SHA-256: 50e3bc6acf589884de2d369022e0cb6da89da32f826a4d521a411e501666eee3.

Status: LOCAL PASS / not yet released. Hosted Windows/Ubuntu CI, server-install canaries, clean Linux exact-tree qualification, immutable publication and live Windows/Linux rollout remain open gates.


## v0.10.1 live release seal — 2026-09-29 — one Windows recovery gate remains

Authoritative release:
- main merge commit: `b65c48ff8c2fdacd6fbfe0efef4d90742a9e791c` (PR #68).
- tag: `v0.10.1` annotated tag peels to exact commit `b65c48ff8c2fdacd6fbfe0efef4d90742a9e791c`.
- GitHub Release: published, draft=false, prerelease=false.
- 19 release assets present; all 18 payload assets listed in `SHA256SUMS.txt` independently downloaded and checksum-verified PASS.

Hosted release qualification:
- CI run 36580307031: Ubuntu PASS, Windows PASS.
- Server Install Canary run 36580307099: clean Linux container PASS, Windows server bootstrap PASS.
- local candidate evidence already recorded: focused 44/44 PASS; inherited-stdio stress 10/10 PASS; full suite/security/diff gates PASS.

Windows live:
- runtime version 0.10.1.
- canonical control source HEAD = `b65c48ff8c2fdacd6fbfe0efef4d90742a9e791c`, package=0.10.1.
- default route generation 120 -> exact v0.10.1/main merge commit, previous=null.
- saeed-emad route generation 164 -> exact same commit, previous=null.
- default + saeed-emad tunnels ready.
- Doctor PASS.
- activeOperations=0, queued=0, lockedKeys=0; workflow currentLeases=0, hasActiveLease=false.
- durable scheduler semantics now explicitly report `PERSISTED_NONTERMINAL_RECORDS_NOT_LIVE_QUEUE`.

Linux live:
- runtime version 0.10.1.
- initial final readback found a projection mismatch: routed runtime was v0.10.1 but canonical control checkout remained v0.10.0, causing Doctor expected=0.10.0 / active=0.10.1 FAIL.
- official v0.10.1 `auto-update-linux.sh` maintenance path was run in a retained terminal with exact tag+commit and full qualification; canonical control was promoted to exact `b65c48ff...`.
- postrepair Doctor PASS; package=0.10.1; systemd service active+enabled; Linger=yes; tunnel ready.
- route generation 99 -> exact v0.10.1 commit, previous=null.
- update log records `AUTO_UPDATE_PASS version=0.10.1 commit=b65c48ff...` and supervisor recycle request.
- activeOperations=0, queued=0, lockedKeys=0; workflow currentLeases=0, hasActiveLease=false.

Open Windows recovery gate:
- independent post-release Task Scheduler inventory found `ChatGPTRemoteCommander-BootRecovery` and `ChatGPTRemoteCommander-UserSessionHandoff` absent, despite prior v0.10.0 owner/admin acceptance where both were installed and Handoff was functionally validated.
- source audit found no update/install unregister path for those task names; only explicit `disable-boot-recovery.ps1` intentionally removes them. Precise deletion cause is UNVERIFIED.
- issue #69 records the regression and proposed future persisted-owner-intent/doctor guard.
- official v0.10.1 elevated repair was initiated under prior owner authorization, but Windows UAC returned `operation was canceled by the user`; no repair mutation occurred.
- no blind UAC retry was attempted.
- real reboot/power-return validation remains separately open (#66).

Status:
- v0.10.1 release/publication: FINAL/PASS.
- Windows core runtime/tunnels/routing: PASS.
- Linux core/runtime/control projection: PASS after repair.
- Windows BootRecovery/UserSessionHandoff desired live configuration: OPEN/BLOCKED_BY_OWNER_UAC.
- Project Brain: CURRENT.

Exact next action:
Owner approves the single UAC prompt for the official v0.10.1 `enable-boot-recovery.ps1 -NoStart` repair; then perform elevated task readback + controlled Handoff run, record evidence, and close issue #69. No reboot is required for that repair.


## Milestone delta — 2026-09-30 — retained-backend current-path fix

End-to-end v0.10.1 audit found Windows runtime/routing healthy but retained-backend lifecycle cleanup incomplete while already current. Three dead retained entries remain because `Complete-RetainedBackends` was not called in the CURRENT fast path before release cleanup; a fourth v0.9.10 entry still owns live terminal PID 44432 and must be preserved. The minimum correction has now been patched: run the existing safe reconciler before deferred drains and release cleanup, with ordering guards. Focused updater/registry regression is 15/15 PASS; full regression remains the next gate. No runtime authority, routing, runner, GUI/browser or Linux policy was changed.


## Milestone delta — 2026-09-30 — retained-maintenance local PASS

The Windows CURRENT-path retained-backend maintenance fix passed focused updater/registry tests and the complete local regression. The only production code delta is insertion of the existing safe retained reconciler before deferred-drain/release cleanup. Full test result is 493 pass / 0 fail / 6 platform skips and security audit PASS. Live registry is intentionally unchanged until fresh hosted qualification and merge make the source authoritative.


## Milestone delta — 2026-09-30 — retained liveness refreshed

A fresh Windows read-only audit shows all four retained backend entries now have no live registered terminal PID and no listener. This supersedes the earlier snapshot where one v0.9.10 terminal was still alive, without rewriting history. The existing v0.10.2 retained-maintenance patch remains the minimum safe fix; no manual retained registry edit or process kill is used. Promotion still requires fresh exact-tree regression and hosted gates.


## Milestone delta — 2026-09-30 — v0.10.3 hosted fixture determinism

Current accepted production authority is v0.10.2 on both Windows and Linux at exact immutable release commit `bc126ddf6351e107785096c1eec659cdf2982c1d`. PR #79 is a qualification-only v0.10.3 candidate; production runtime/tool schemas remain unchanged.

Two independent Ubuntu pull-request CI attempts on exact pre-fix head `8e72bed5dd8f42964e4d140af98e02307c67034d` failed the same inherited-stdio regression after about 20 seconds, while Windows CI/server-install canary passed and the exact unpatched Linux regression passed 20/20 isolated repetitions. The test fixture's direct child still depended on an asynchronous stdout callback before exit. The minimum correction is test-only: synchronously write `parent-done` to fd 1, then exit immediately while the detached holder remains alive. Production worker/runtime files are untouched.

Local patched evidence: Linux inherited-stdio 30/30 PASS; Windows 10/10 PASS; Linux full check 262/260 pass/0 fail/2 skip; full test 499/497 pass/0 fail/2 skip; security audit PASS. Exact next gate is fresh hosted Windows+Ubuntu CI plus both server-install canaries on the new committed head. Do not merge or release until those exact-head gates pass.


## Milestone delta — 2026-09-30 — post-merge workflow recovery gate

The first v0.10.3 merge commit `091cfb9e1ef131f5b18f5cf03976f2271ada4b93` is not publishable because post-merge Windows CI exposed a second test-harness timing weakness: workflow restart recovery was observed through a fixed 3-second wait. Exact-commit isolated reproduction passed Windows 15/15 and Linux 20/20, so no production workflow defect is established.

Minimum correction: test-only bounded 30-second elapsed wait plus controller-status failure diagnostics, preserving the automatic `queueMicrotask` recovery property. Production workflow/conversation code remains untouched. Publication stays blocked until fresh exact-head local + hosted qualification succeeds.


## 2026-10-01 — exact-main repository line audit

Audited authority: main ac02b9a0ef33f781d3b8cbd6f70a88fbce92092a, tree 2e06f0c2aa58fb2fbac3037470f7673713b0dfa4. Static coverage: 329 tracked files / approximately 45,975 lines; 165 JS/MJS parse clean; 16 shell scripts parse clean; JSON/YAML parse clean; relative Markdown broken links zero; non-doc TODO/FIXME/HACK/XXX zero; secret-pattern scan zero; workflow actions pinned to full commit SHAs; git fsck and diff-check clean. Exact-head Linux and Windows qualification, security audit and doctor all passed.

Two source defects remain actionable from historical PR audit. PR #75 contains a runtime-marker readiness guard that never reached current main, while current concurrency smoke still reads the marker immediately after HTTP health. The fix is rebased with a bounded 30-second marker-identity wait. Windows updater policy overlay is also generalized from only the default profile to named profiles using the existing narrow merge-primary-policy primitive; active routed runtime state remains authoritative except for explicitly owner-authorized runner policy.

Historical PR #74 is superseded by current deterministic v0.10.3 fixtures and successful bounded-concurrency hosted CI. PR #49 is not adopted wholesale: its canonical-first design has been superseded by guarded active-runtime plus explicit-owner-policy overlay semantics, now applied consistently to named profiles. Storage issues #81, #82 and #83 remain separate product work and are not cosmetically closed by this audit.


## 2026-10-01 — storage hardening #81 candidate

Root cause confirmed: Power Mode `writeAnyFile()` created a complete backup before every append, making a growing file produce quadratic backup bytes. Candidate correction keeps overwrite rollback snapshots but changes append recovery to a small verified journal containing target identity, pre-append byte length/hash and appended length/hash. Recovery is deterministic truncate-to-beforeBytes followed by beforeSha256 verification. File backup retention is per-target and retains the newest N rollback points (default 8; configurable 2–64) only after a new rollback point has been created and verified. Directory backup behavior is unchanged. `power_status.backupPolicy` exposes the effective root, retention count and append recovery mechanism.


## 2026-10-01 — delivery storage hardening #82 candidate

Compaction is deliberately separated from acknowledgement. Eligible completed artifacts may move from plain content-addressed JSON to verified gzip archive storage, but delivery state, attempt, correlation and receipt columns are never mutated. The archive is written to a private temporary file, fsynced, decompressed and hash/size verified, atomically renamed, verified again, and only then is the plain artifact removed. Reads are transparent across live/archive storage and keep exact correlation checks. DELIVERY_PENDING, DEAD_LETTER and non-COMPLETED kinds are excluded. delivery_status.storage reports database/artifact bytes, oldest pending timestamp and archive-candidate bytes.


## 2026-10-01 — storage hardening #83 candidate

Pinned tunnel-client v0.0.15 confirms that `--log.file stdout` is supported and is the safe ownership boundary for rotation. Commander now launches tunnel-client through `tools/tunnel-log-runner.mjs`: the child remains the real tunnel process with unchanged profile/health semantics, while the wrapper owns stdout/stderr persistence. Rotation never renames or truncates a file opened by tunnel-client. The wrapper keeps an 8 MiB current log and up to three gzip archives, retains only a bounded recent tail when migrating an oversized legacy current log, writes atomic `*.log.rotation.json` status, forwards termination on Linux, and Windows readiness-failure cleanup explicitly terminates the exact owned tunnel child before the wrapper to prevent orphaning. The wrapper scrubs control-plane/OpenAI credential variables from its own environment immediately after child spawn.

Acceptance regression forces multiple rotations while one child PID stays alive, reconstructs all stdout/stderr bytes exactly across archives/current file, validates archive count/size/status, and separately proves bounded legacy-tail migration. Linux lifecycle, Windows runtime contract, and source-integrity gates bind both platforms to the same logger architecture.


## 2026-10-01 — post-PR87 Git normalization gate

Fresh Linux checkout of main 219f101291ada1488f6f961e3844b94326770474 exposed a repository hygiene defect: autostart-windows.ps1 and windows-supervisor-runtime.ps1 were stored as CRLF bytes inside their Git blobs while .gitattributes already defines the PowerShell text/eol checkout policy. git add --renormalize . identified exactly those two files, and git diff --ignore-space-at-eol proved semantic content was unchanged. The corrective candidate stores canonical LF blobs while preserving checkout behavior through .gitattributes.

## 2026-10-01 — v0.10.4 release preparation

The post-v0.10.3 maintenance line is intentionally promoted to v0.10.4 rather than leaving main with package identity 0.10.3 plus unreleased runtime/storage changes. Exact release-preparation base is main eaba1122db96f7a47172ee0c1cc5ad96c7840b0e. Release scope is backward-compatible hardening: runtime-marker readiness guard, named-profile owner-policy overlay, bounded Power Mode backup recovery/retention, identity-safe delivery artifact compaction, zero-interruption Commander-owned tunnel log rotation, and canonical Git storage for Windows PowerShell blobs. Production remains v0.10.3 until exact v0.10.4 candidate qualification, hosted CI/canaries, immutable publication and live rollout all pass.


## 2026-10-01 — v0.10.4 clean-Ubuntu canary timing blocker
PR #89 head 8ef7ad3a799c3dc17493d47388e8d391b35fda35 had hosted CI PASS and Windows Server canary PASS. Clean-Ubuntu server canary bootstrapped successfully but one async corruption regression exhausted a generic 10-second pre-corruption terminal wait at about 10.03 seconds. Correction is test-only: that fixture now uses a bounded 30-second terminal/worker-exit window plus last-status/worker diagnostics. Production async operation behavior is unchanged.


## 2026-10-01 — async reconciliation deadline race found by v0.10.4 hosted CI
Updated PR #89 exposed a second 10-second hosted-runner boundary: manager reconciliation could mark an operation UNCERTAIN after reservation deadline+5s even while the owned worker PID was still alive and had only recently begun its own timeout budget. Root cause is mixed clocks: reservation deadline begins before worker scheduling; operation-worker timeout begins at actual child start. Correction makes live-worker finalization authoritative until startedAt+timeoutMs+10s receipt grace, with a bounded 60s scheduling hard guard when startedAt has not yet been persisted. Missing workers after deadline remain UNCERTAIN and no replay is introduced.


## 2026-10-01 — v0.10.4 Windows hosted fixture and release identity closure

PR #89 head 43f4b70f7d51e452fb861a235a6ba1685152b720 passed Ubuntu CI but Windows qualification failed before the inherited-stdio semantic assertion because the holder PID marker path became visible before its asynchronous write bytes were readable. Correction is fixture-only: write PID bytes to a unique temporary file and atomically rename to the ready path. The same change-set completes the four release projections that still referenced v0.10.3 (Windows/Linux public installer defaults, installer contract expectations and final-gate log identity). A second async reconciliation regression proves the new live-worker grace cannot mask a worker forever: once startedAt+timeout+finalization grace is exceeded, status fail-closes to UNCERTAIN without replay.


## 2026-10-01 — v0.10.4 final qualification-harness closure

Post-merge main Windows qualification exposed three load-sensitive failures even though PR #89 exact-head Windows/Ubuntu CI and both server canaries passed the identical source tree. Focused exact-main Windows reruns proved tunnel-log rotation 12/12 and workflow-http 8/8 stable. A subsequent hosted rerun exposed a separate default 10-second async-operation observation boundary. Root cause is qualification file-level scheduler/resource pressure, not production semantics. Final candidate isolates workflow-http, async-operations and tunnel-log-rotation from the large concurrent test-file batch and extends only fixture observation deadlines to 30 seconds. Production timeout/reconciliation/tunnel/workflow behavior is unchanged.


## 2026-10-01 — v0.10.4 hosted Windows final memory-order gate

Post-merge main 2321b887b15b22733a3d2f4a092ad7620bf49290 passed Ubuntu CI but Windows failed only after the large qualification batch, when the already-isolated tunnel-log rotation fixture attempted tiny buffer allocations and Node reported Array buffer allocation failure / heap OOM. The exact fixture and production rotation code had passed focused Windows/Linux qualification and PR canaries. Root cause is residual hosted-runner commit pressure plus ordering: scheduler-sensitive isolated fixtures were moved out of the concurrent batch but still executed after it. Candidate prevention is CI-only ordering: hosted Windows runs tunnel-log-rotation first, then async-operations and workflow-http, each still isolated and concurrency=1, then the bulk qualification command. Package/install/update qualification remains unchanged.


## 2026-10-02 — v0.10.5 stream-resume resilience

A strict comparison against Desktop Commander identified a transferable transport pattern: long work should be detached from one chat response, with persistent process state and bounded paged result reads. The user-observed difference between ChatGPT accounts/plans is recorded as correlation only; plan tier is not accepted as the sole root cause without platform evidence.

The exact v0.10.5 candidate reduces Commander's preventable contribution to host stream expiry:
- direct synchronous command ceiling 10 seconds;
- at most two direct synchronous Commander calls per assistant turn;
- direct run_shell/run_project_command response output capped at 32 KiB;
- read_terminal paged at 32 KiB default / 64 KiB max per stream with explicit continuation offsets and <=5 s bounded wait;
- stale custom-app tool catalogs fall back to one-shot start_terminal + bounded read_terminal rather than increasing sync timeouts;
- durable operation_start/MCP Tasks remain preferred when exposed.

Evidence: targeted 13/13 PASS; broad MCP/transport regression 31/31 PASS; full test qualification final run 483 PASS / 0 FAIL / 6 platform-gated SKIP plus all downstream GUI/source/schema gates PASS. A roughly 16-second test group timed out when held in one direct Commander call but completed through start_terminal + later read_terminal, directly validating the background-handoff mitigation.

Remaining external host gate after rollout: an already-open ChatGPT custom app may retain a stale scanned tool catalog. Refresh/Scan Tools and a fresh chat are required to expose the newest operation/read_terminal schemas when the ChatGPT surface permits it. This is not a reason to widen Commander timeouts or replay uncertain mutations.


## 2026-10-02 — v0.10.6 Saeid release line

Status: RELEASE CANDIDATE / NOT YET PUBLISHED.

Previous accepted baseline: official v0.10.5 commit d6912c750640ca57a67be4a9cc8e6485653eb36c.

Current delta: promote the accepted operation-child lifecycle hardening into the production tree; version Saeid V03 policy/monitor, paused-domain, blocked Q5 private-file and Owned Browser R3 development under experimental/ without production wiring. Browser R3 remains a fixture-only component; Q5 remains STOP/DO NOT RUN. No blocked experimental feature is granted runtime authority.

Evidence before full qualification: operation-child-lifecycle targeted 14/14 PASS; Owned Browser R3 source snapshot 11/11 focused tests PASS after exact dependency packaging; V03 focused suite 100/100 PASS; paused-domain suite 27/27 PASS. Full v0.10.6 Windows/hosted CI/canary/release gates remain open until executed on the exact final tree.

Release DoD: exact-tree parser/static/full qualification + security audit + installer/release contracts + hosted Windows/Ubuntu CI + server-install canaries + immutable tag/release readback. Rollback baseline remains v0.10.5 until those gates pass.


## 2026-10-02 — v0.10.6 exact-tree local qualification

Status: LOCAL_FULL_GATE_PASS / HOSTED_GATES_OPEN.

Exact release workspace baseline: official v0.10.5 commit d6912c750640ca57a67be4a9cc8e6485653eb36c plus production operation-child lifecycle hardening and versioned non-runtime experimental snapshots.

Evidence on Windows saeid / Node 24.19.0:
- production operation-child lifecycle targeted regression: 14/14 PASS;
- Owned Browser R3 packaging-rebound focused tests: 11/11 PASS;
- project-operations V03 focused suite: 100/100 PASS;
- paused-domain policy: 27/27 PASS;
- check qualification: PASS, including 248 tests / 243 pass / 0 fail / 5 Windows-host platform skips, GUI 77/77, schema continuity 9/9, source integrity and runtime contracts PASS;
- test qualification: 489 tests / 483 pass / 0 fail / 6 platform-gated skips, followed by workflow/async/tunnel/browser/GUI/source/schema downstream gates PASS;
- security audit: PASS with no secret/token/private-key/developer-path finding;
- installer check, onboarding plugin check and release asset contract: PASS.

Acceptance boundary: this is local exact-tree qualification only. GitHub hosted Windows/Ubuntu CI, server-install canaries, merge, tag, release assets and downstream update/readback remain OPEN. v0.10.5 remains rollback authority until those gates pass.

Companion preservation delta: PR #99 companion source at 715f99ae229e9e44ccc2e2b4ad6e6c3531b442da is now copied byte-for-byte under experimental/companion-v01 with a manifest. It remains blocked from production because hosted Windows recorded COMPANION_ACL_INVALID; this preserves the development without weakening owner/ACL policy.


## 2026-10-02 — R4 release transport reconciliation

The candidate was reconstructed from immutable Git objects on the publication host. Its complete Git tree matched Saeid tree bdc3175d370f7e4062bea078cec2adede6f12e1b exactly. Source commit f3dba1b177fd53fe58b684c0de16aafa81016cf5 remains provenance. A metadata-only correction updates the packaged Browser R3 client byte count from 3873 to 3822 after its previously tested relative-import rebind; its recorded SHA-256 already matched. Both current component manifests were rechecked for exact hashes and byte counts. Historical source snapshots remain unmodified. Hosted CI/canaries and immutable publication remain required; no host rollout is authorized by a passing source transfer alone.


## 2026-10-02 — R5 repeated Windows failure audit

Prior v0.10.4 CI changes serialized and reordered heavy tests after ArrayBuffer allocation failures. Fresh v0.10.6 Windows run 37059429795/job 111012109746 failed in the FIRST isolated tunnel-log fixture (57.5 s, Array buffer allocation failed), followed by child status 3221225794. This disproves residual pressure from this run's earlier bulk suite as a sufficient explanation. Production logger and fixture bytes are unchanged from baseline. Root cause of the observed allocation failure remains UNPROVEN.

A diagnostic hazard is present: strict deep-equality of two ~917 KiB buffers can format a large binary diff upon mismatch, obscuring the underlying comparison. R5 changes only the test comparator to Buffer.equals with fixed-size length/hash/first-difference diagnostics, preserving exact equality. A one-byte injected mismatch must still fail with under 512 characters of metadata. This is stronger diagnostic coverage, not a product fix or relaxed assertion. Independent stdout/stderr arrival order remains an investigation hypothesis; no ordering assertion is removed in R5.

Primary references checked: Node.js v22 process I/O documentation (https://nodejs.org/docs/latest-v22.x/api/process.html); Node.js Assert documentation (https://nodejs.org/api/assert.html). Exact v22.23.3 assertion source was unavailable from the attempted public URL, so allocation causality is not asserted. No blind rerun or deadline increase. Native fixture/hosted tests must determine the next step.


## 2026-10-03 — v0.10.7 Windows qualification isolation

Status: RELEASE CANDIDATE / NOT YET PUBLISHED.

Emad-PC v0.10.6 update remained rollback-safe on active v0.10.4 while local qualification exposed two host-load issues. One stale browser-process fixture subtree was identity-bound and terminated without touching production; the same browser-process test then passed 7/7 alone. MCP Tasks failed only when embedded in the bulk concurrency=2 batch, then passed 1/1 alone on the exact v0.10.6 candidate in about 18.3 seconds. This establishes qualification contention rather than a runtime defect.

Decision: v0.10.7 isolates MCP Tasks as a sensitive test-file command and automatically prioritizes sensitive fixtures on Windows in the bounded qualification wrapper. Runtime code and authority are unchanged. Acceptance requires hosted Windows/Ubuntu CI, install canaries, exact tag/release, and successful candidate-first Emad-PC rollout.


## 2026-10-04 — CURRENT: Emad-PC kernel-resource recovery gate and bounded-enumeration hardening

**Previous accepted state:** stable Commander v0.10.9 is published and accepted on reachable healthy hosts; Emad-PC remained v0.10.8. CEF rc.2 Windows private-file guard qualification has now been repaired and merged into its rc.2 line, not promoted to stable CEF.

**Current delta / key result:** Emad-PC v0.10.9 promotion was correctly stopped by candidate-first qualification. Deep host audit found approximately 3.326M System PID 4 handles, approximately 3.315M of them File handles, with about 23.1 GB paged pool and 15.2 GB nonpaged pool. wcifs is active on C:/D: and the local signature closely matches current Microsoft issue reports, but local stack-level attribution remains PROBABLE rather than CONFIRMED.

**Containment completed:** unattended auto-update on Emad-PC now honors a reversible pause sentinel before fetch/staging; the stale `fix/windows-lifecycle-qualification` sourceRef pin was removed from future local policy. A direct no-Force updater post-check returned `AUTO_UPDATE_PAUSED` with exit 0. No reboot, System-handle closure, filter unload, workflow replay, or destructive backlog cleanup was performed.

**Source prevention candidate:** clean base `6f192c96d51efb3eebdad4dfd49ff36df1888d4b`. Recursive `list_directory` / `search_files` on a bare Windows volume root is refused; synchronous search now has an explicit 5000-entry visit ceiling in addition to result/time bounds; updater pause sentinel is source-controlled. Focused guard 4/4, targeted compatibility/schema 14/14 and updater sentinel contract 1/1 pass. Full local qualification is intentionally DEFERRED because current host state invalidates it.

**Roadmap → NOW:**
1. **DONE / evidence-backed:** CEF PR #59 qualification-only fixes and rc.2 merge.
2. **DONE / evidence-backed:** Emad-PC host diagnosis to confirmed kernel-resource pathology; wcifs attribution remains high-confidence probable.
3. **DONE / evidence-backed:** unattended updater containment and stale development pin removal.
4. **CURRENT:** clean source hardening, documentation, PR and healthy hosted CI.
5. **OPEN OWNER/HOST GATE:** owner-performed Windows recovery/reboot; no automatic reboot authority is exercised.
6. **OPEN:** post-recovery fresh handle/pool baseline and one exact v0.10.9-or-newer qualification on Emad-PC.
7. **OPEN:** remove pause sentinel only after post-recovery gates; then promote through candidate-first updater and perform live readback.

**Critical path / blocker:** Windows kernel-resource recovery on Emad-PC. Until that occurs, local full qualification and v0.10.9 promotion are UNPROVEN/blocked. Hosted CI can validate the source candidate independently.

**Project Brain status:** CURRENT after this delta. Historical Commander and CEF decisions remain append-only; no prior accepted release claims are rewritten.

**Exact next action:** normalize the clean source change set to intended files only, create a guarded GitHub PR, and use hosted Windows/Ubuntu CI as the next valid product gate while Emad-PC remains paused.

## 2026-10-04 — Integrator reconciliation checkpoint

The parallel Windows recovery/prevention work was independently reconciled on clean base `6f192c96d51efb3eebdad4dfd49ff36df1888d4b`. Live Emad-PC kernel state remains abnormal: System PID 4 = **3,326,455 handles**, paged pool **21.537 GiB**, nonpaged pool **13.948 GiB**. Active LAMMPS thesis computation is the dominant CPU load and is preserved; it is not the kernel-handle root-cause claim.

Accepted source scope is intentionally narrow: bare Windows volume-root recursive native enumeration is refused, synchronous search is entry-visit bounded, updater pause sentinel is source-controlled, and the new regression is wired into standard/qualification scripts. Focused local evidence: guard 4/4 PASS, updater contract 1/1 PASS, MCP/schema 2/2 PASS, diff check PASS. Full local qualification is still **BLOCKED/UNPROVEN** by host kernel state.

**CURRENT →** publish this isolated change through GitHub PR and healthy hosted Windows/Ubuntu CI. Emad-PC rollout remains owner-recovery gated; no automatic reboot authority is exercised.

### 2026-10-04 — v0.10.10 integration ordering checkpoint

PR #120 (authority/readiness evidence) and PR #121 (delivery compaction + v0.10.10 release identity) were accepted only after exact-head hosted gates. They are now on main. #122 has been reconciled onto that main while retaining v0.10.10 package/install identity and its filesystem guard regression.

Post-reconcile focused local evidence: delivery + enumeration **18/18 PASS**, installer check PASS, updater contract 1/1 PASS, diff check PASS. **CURRENT →** push reconciled #122 and gate merge on fresh hosted Windows/Ubuntu CI plus Linux/Windows Server canaries. Emad-PC full qualification/rollout remains owner-reboot gated.

### 2026-10-04 — #122 bounded-enumeration refinement

Deep review found that the initial 5,000-entry search budget still sat above bulk `readdir()`, so one huge directory could be enumerated before the budget fired. #122 now streams recursive directory entries with `opendir(bufferSize:1)`. Guard 6/6, smoke PASS and Project Engine 59/59 all pass locally. This closes the I/O-boundedness gap without widening authority or adding a shell-policy feature.


### 2026-10-04 — CURRENT: v0.10.11 Windows control-promotion maintenance patch

**Previous accepted state:** v0.10.10 was published from exact commit `b570d935466665903a776bcca88ff3e51dcdf088`; Release Sync succeeded and the immutable GitHub release carried 19 uploaded assets. Exact candidate-first qualification on healthy Windows host HPC-154-66 passed check/test/audit, native GUI self-test, doctor, hardware self-test, and `AUTO_UPDATE_CANDIDATE_PASS`.

**Current delta / finding:** production canary cutover on HPC-154-66 successfully activated v0.10.10 at route generation 37, but post-commit maintenance stopped with `CONTROL_TRACKED_DIRTY`. Persistent route evidence points to v0.10.10 / `b570d935...` with no previous backend, while `last-update.json` reports `PROMOTED_MAINTENANCE_REQUIRED`.

**Root cause:** the control checkout remained at v0.10.9 and reported only `enable-autostart.ps1` and `enable-boot-recovery.ps1` dirty. `git diff --ignore-space-at-eol --exit-code` passed, both files are governed by `text eol=crlf`, and a forced restore immediately reproduced the same status. This is a historical EOL-normalization false positive, not an owner content edit.

**Decision / minimum sufficient control:** v0.10.11 changes only `Promote-Control`: staged changes remain forbidden; substantive unstaged changes remain forbidden; a fully unstaged EOL-only tracked diff may proceed after explicit evidence logging. No general dirty-tree bypass is introduced.

**Regression evidence:** focused updater contract and parser gate pass after adding a real historical-CRLF Git fixture; the suite is 16/16 PASS including the Windows Job Object lifecycle regression. Full release qualification is still OPEN.

**Roadmap → NOW:** targeted version/installer/release contracts → full local healthy-host qualification → GitHub PR exact-head hosted gates/canaries → merge → immutable v0.10.11 tag/release → exact-ref canary promotion and maintenance readback.

**Open gates:** Emad-PC remains owner-recovery gated with no automatic reboot; Linux laptop GNOME control-plane/session remains a separate host gate.

**Project Brain status:** CURRENT. v0.10.10 history remains immutable and append-only.

**Exact next action:** finish v0.10.11 identity gates, then run full healthy-host qualification before any PR or tag.


#### 2026-10-04 — v0.10.11 healthy-host full qualification PASS

HPC-154-66 completed the exact v0.10.11 source qualification without rerun or timeout relaxation. `check:qualification` main suite: **260 tests / 255 pass / 0 fail / 5 platform skips**; supplementary FS safety, GUI contract 77/77, Linux GUI contract, headless launch, Windows runtime, source integrity, and schema continuity 9/9 all passed. `test:qualification` main suite: **506 tests / 500 pass / 0 fail / 6 platform skips**; browser cleanup/path encoding, concurrency smoke, FS safety, GUI contract 77/77, Linux GUI contract, headless launch, Windows runtime, source integrity, and schema continuity 9/9 all passed. Security audit ended with `SECURITY_AUDIT_PASS` and no tracked secret/developer-path finding.

**Promotion status:** source candidate is locally ACCEPTED for GitHub PR, not yet released. **CURRENT →** commit the isolated v0.10.11 delta, push, and require exact-head hosted Windows/Ubuntu CI plus Linux/Windows Server install canaries before merge/tag.


### 2026-10-04 — FINAL RELEASE ACCEPTANCE: v0.10.11

**Previous accepted state:** v0.10.11 source was locally qualified on healthy Windows and PR #123 was open, but hosted exact-head gates, immutable publication, and the post-release production maintenance path were still OPEN.

**Current delta / key result:** PR #123 exact head `39b222a8f3b59046326578a7e410ae81aab40524` passed all required hosted gates: Windows CI PASS, Ubuntu CI PASS, Linux clean-container server canary PASS, and Windows Server bootstrap canary PASS. PR #123 merged as `8666c29abe1194b314babe4bed24d06a2b398336`. The merge tree is exactly `2ae494fe55eb318b977762c6c1b76e2056e19270`, byte-identical to the locally qualified tree.

**Immutable release:** annotated tag `v0.10.11` object `c1f6f2d9f2f45fb119adac6f49fa67cf1996e863` peels to merge commit `8666c29...`. GitHub Release `Remote Commander v0.10.11` was published 2026-10-04T17:13:40Z, is neither draft nor prerelease, and contains 19 uploaded assets. Release Sync succeeded.

**Post-release exact-ref production canary:** HPC-154-66 was idle before rollout (0 active operations, 0 queued, 0 workflow leases). Updater was invoked with `SourceRef=v0.10.11` and `ExpectedCommit=8666c29...`. Candidate qualification passed check, test, audit, native GUI self-test, doctor, hardware/shadow-store/live-store compatibility, and schema continuity. Qualification Job Objects ended with zero leaked descendants. Production cutover completed with route generation 39, active port 48832, version 0.10.11, exact commit `8666c29...`, previous=null.

**Maintenance blocker closure:** the exact failure from v0.10.10 is now closed. The updater logged `CONTROL_TRACKED_EOL_DRIFT_ACCEPTED`, then `SUPERVISOR_RECYCLE_PASS`, release cleanup of superseded v0.10.10/v0.10.9 trees, and finally `AUTO_UPDATE_PASS version=0.10.11 commit=8666c29...`. `last-update.json` status is `PROMOTED` with completedAt 2026-10-04T17:23:30.9613047Z.

**Known boundary:** the control checkout is now on HEAD `8666c29...`, but raw `git status` still reports only `enable-autostart.ps1` and `enable-boot-recovery.ps1` dirty because of the historical EOL anomaly. This is not an unproven content mutation: staged diff is empty and the complete unstaged diff passes `git diff --ignore-space-at-eol --exit-code`. v0.10.11 intentionally handles this safe EOL-only state rather than weakening dirty-tree protection generally.

**Roadmap → NOW:**
1. **DONE:** focused regression and full healthy-host local qualification.
2. **DONE:** exact-head hosted Windows/Ubuntu CI and Linux/Windows Server canaries.
3. **DONE:** PR #123 merge with qualified-tree identity preserved.
4. **DONE:** immutable v0.10.11 tag/release and 19-asset publication.
5. **DONE:** exact-ref HPC-154-66 production rollout and post-commit maintenance PASS.
6. **OPEN OWNER/HOST GATE:** Emad-PC kernel-resource recovery/reboot and post-recovery baseline remain separate; no automatic reboot authority was exercised.
7. **OPEN HOST GATE:** Linux laptop GNOME/session issue remains separate from the accepted v0.10.11 runtime.

**Project Brain status:** CURRENT. Remote Commander v0.10.11 is the accepted stable release. Historical v0.10.10 failure evidence remains append-only.

**Exact next action:** keep v0.10.11 as stable baseline; do not patch further without a new evidence-backed blocker. Separately continue Emad-PC owner-recovery and Linux host/session gates.


### 2026-10-04 — CURRENT: v0.10.12 scoped Codex plugin maintenance candidate

**Previous accepted state:** Remote Commander v0.10.11 remains the accepted stable release.

**Finding:** the canonical `linux-project-skills` source is version **1.4.13** while the derived managed Codex cache remains at **1.4.9**. OpenAI Codex **0.157.1** source confirms that local non-curated plugin cache refresh is performed through `plugin/list` with `forceRefetch=true`; `plugin/reconcile` is remote-plugin-only, and app-server startup by itself is not evidence of a local-cache refresh. The current v0.10.11 Commander default-deny Codex policy exposes no narrow administrative route for this supported maintenance operation.

**Decision / minimum sufficient control:** v0.10.12 adds `codex_plugin_refresh`, a fixed short-lived `codex app-server` maintenance sidecar. It requires `confirmCurrentRequest=true`, an explicitly authorized Full-Power profile, shell authority, and process-control authority. It does not enable or modify broad `powerMode.codexControl.allowLaunch`, accepts no prompt or arbitrary command/arguments, cannot invoke `exec`, `review`, turns, threads, agents, or delegation, strips OpenAI/Codex API credential environment variables, and uses one total synchronous deadline capped at eight seconds.

**Local qualification:** `npm run check` PASS; `npm test` PASS; `npm run audit` PASS; `npm run check:qualification` PASS with main batch **265 total / 259 pass / 0 fail / 6 platform skips**; `npm run test:qualification` PASS with main batch **511 total / 505 pass / 0 fail / 6 platform skips**. Supplementary GUI contract **77/77**, Linux GUI contract, filesystem safety, headless process-launch policy, Windows runtime contract, source integrity, and schema continuity **9/9** all PASS.

**Status:** ACCEPTED FOR PR / NOT RELEASED. v0.10.11 remains production authority until hosted exact-head gates, merge-tree identity, immutable publication, candidate-first rollout, and live post-cutover cache refresh are proven.

**Open gates:** exact-head hosted Windows and Ubuntu CI; Linux and Windows Server Install canaries; merge-tree identity; immutable v0.10.12 tag/release; candidate-first exact-ref rollout; live `codex_plugin_refresh`; final verification that managed `linux-project-skills` cache is 1.4.13 and authoritative/cache hashes agree.

**Exact next action:** commit only the isolated intended v0.10.12 delta, excluding the known EOL-only dirty PowerShell files; push a guarded PR and require all exact-head hosted gates before merge.


#### 2026-10-04 — v0.10.12 final-tree hardening requalification

Pre-PR review added two fail-closed transport controls without widening authority: `plugin/list` is now explicitly restricted to `marketplaceKinds=["local"]`, returned marketplace/plugin metadata is hard-bounded, text fields are clipped, and oversized app-server JSONL frames are rejected before parsing. Target-plugin lookup remains available even when the display summary is truncated.

Because this changed executable code after the earlier qualification, the complete qualification was rerun on the final tree. `check:qualification`: **267 total / 261 pass / 0 fail / 6 platform skips**. `test:qualification`: **513 total / 507 pass / 0 fail / 6 platform skips**. GUI contract **77/77**, Linux GUI, filesystem safety, headless launch policy, Windows runtime, source integrity, schema continuity **9/9**, and `SECURITY_AUDIT_PASS` all passed.

**CURRENT:** final local tree is QUALIFIED FOR PR; hosted exact-head gates and release/live E2E remain OPEN.


### 2026-10-04 — CURRENT: v0.10.13 Codex maintenance source observability candidate

**Previous accepted state:** Remote Commander v0.10.12 is released and live on Linux at commit `42a73b9e8db10bad34efb76b62dbd72f8a00f434`.

**Post-rollout finding:** the scoped `codex_plugin_refresh` path works through Codex 0.157.1 and keeps broad Codex launch disabled, but `plugin/list(forceRefetch=true)` reports `linux-project-skills@personal` at **1.4.12** while the canonical local Agent Plugins manifest is **1.4.13** and its Codex overlay is **1.4.13+codex.20261004**. Exact Codex 0.157.1 source confirms `PluginSummary` already carries the concrete `source` object, but v0.10.12 intentionally omitted it from Commander's bounded summary, leaving the concrete listed source unproven.

**Decision / minimum sufficient control:** v0.10.13 adds only bounded source observability to `codex_plugin_refresh`. Returned source types are limited to the official Codex 0.157.1 variants (`local`, `git`, `npm`, `remote`), every string remains capped at 512 characters, and existing JSONL frame / marketplace / plugin count bounds remain unchanged. No new method, prompt, command, argument, thread, turn, review, agent, or delegation surface is introduced.

**Local qualification:** focused maintenance/no-Codex suite **15/15 PASS**; `check:qualification` PASS with main batch **267 total / 261 pass / 0 fail / 6 platform skips**; `test:qualification` PASS with main batch **513 total / 507 pass / 0 fail / 6 platform skips**; GUI **77/77**, schema continuity **9/9**, Linux GUI, FS safety, headless launch, Windows runtime, source integrity, and `SECURITY_AUDIT_PASS` all PASS.

**Status:** ACCEPTED FOR PR / NOT RELEASED. v0.10.12 remains production authority until hosted exact-head gates, immutable release, exact-ref rollout, and live source-path diagnosis pass.

**Open gate after rollout:** run `codex_plugin_refresh` against `linux-project-skills`, record the returned concrete source path/type, and reconcile why Codex lists/materializes 1.4.12 while the canonical source tree is 1.4.13. Do not hand-edit the managed Codex cache.


### 2026-10-04 — CURRENT: v0.10.14 Linux post-cutover maintenance recovery candidate

**Previous accepted state:** Remote Commander v0.10.13 is released and live on the Linux laptop at merge commit `6bdc26f172155cd833c0569083ea34a3d8d64392`. The scoped Codex maintenance E2E now confirms `linux-project-skills@personal` at **1.4.13** from the canonical local path, with source/cache manifest hashes equal. The personal Remote Commander Work/Codex projection was manually reconciled from 0.10.4 to **0.10.13**, preserving its private app binding, and Codex materialized the 0.10.13 cache successfully.

**Finding:** routed runtime cutovers for v0.10.11, v0.10.12 and v0.10.13 succeeded, but the Linux control checkout remained at v0.10.9 and `last-update.json` was not durably completed. Live control status contains only `enable-autostart.ps1` and `enable-boot-recovery.ps1`; the index is clean and `git diff --ignore-space-at-eol --exit-code --` returns zero. Updater logs stop after post-cutover GUI synchronization, proving the maintenance tail was blocked by historical EOL-only dirtiness. This also allowed the personal Work plugin projection to remain stale until manual repair.

**Decision / minimum sufficient control:** v0.10.14 makes Linux control promotion tolerate only proven CR-at-EOL drift while continuing to reject staged and substantive tracked mutation; verifies the promoted exact commit; retains the ERR trap after route commit; and adds an atomic `sync_work_plugin_projection` maintenance step. That step is no-op when the personal plugin is absent, validates the existing app binding without logging it, backs up prestate, stages from the exact immutable candidate template, preserves `.app.json` bytes, applies the same personal interface/app references as the Work installer, atomically swaps with rollback, and post-verifies versions plus binding hash.

**Local qualification:** focused updater contract **17 pass / 0 fail / 1 Windows-only skip**; `check:qualification` **269 total / 263 pass / 0 fail / 6 platform skips**; `test:qualification` **515 total / 509 pass / 0 fail / 6 platform skips**; GUI **77/77**; schema continuity **9/9**; Linux GUI, FS safety, headless launch policy, Windows runtime, source integrity and `SECURITY_AUDIT_PASS` all PASS.

**Status:** ACCEPTED FOR PR / NOT RELEASED. v0.10.13 remains production authority until exact-head hosted gates, merge-tree identity, immutable release and Linux rollout prove the post-cutover maintenance tail end-to-end.

**Open gates:** Windows CI; Ubuntu CI; Linux Server Install Canary; Windows Server Install Canary; immutable v0.10.14 release; exact-ref Linux rollout; control HEAD == release merge commit; durable updater completion state; `WORK_PLUGIN_SOURCE_SYNC_PASS version=0.10.14`; personal Work plugin source/cache == 0.10.14 with binding preserved.

**Exact next action:** stage only the intended v0.10.14 files, exclude the two historical EOL-only PowerShell worktree artifacts, push the branch and require all hosted exact-head gates before merge.


### 2026-10-05 — Scope narrowed to Linux-only

**Authority update:** current owner direction limits continued work to Linux and Linux-specialized components on the active Linux host. Windows implementation, debugging and Windows-specific release acceptance are DEFERRED and are not part of the current DoD.

**Release interpretation:** v0.10.14 remains an exact-commit Linux candidate. Do not merge/tag it as a repository-wide cross-platform release under the current scope. Linux acceptance is based on Linux qualification, source/security integrity, candidate-first exact-commit rollout, control promotion completion, durable updater completion and Work/Codex projection/cache verification on the active Linux host.

**Exact next action:** commit the Linux test-scope correction, close the cross-platform PR to prevent accidental merge, push the Linux candidate branch, then roll out that exact commit on the active Linux machine and verify all Linux post-cutover invariants.


### 2026-10-05 — Linux updater self-termination root cause confirmed

**Fact / live reproduction:** exact-commit v0.10.14 rollout from a Commander-owned terminal passed both qualification gates and cut over runtime to `b8a136f92bf3958dc87945c47b88672fb80f1337`, but the updater process disappeared immediately after `ROUTER_PREVIOUS_RETIRED`. No updater process remained and the same invocation never reached control promotion, Work plugin sync or final PASS. This demonstrates that retiring the backend that owns the invoking terminal can terminate the updater's own process tree.

**Fact / recovery:** a second same-version maintenance invocation on the new runtime logged `CONTROL_EOL_DRIFT_TOLERATED`, promoted control to `b8a136f...`, synchronized the Work plugin to 0.10.14, logged `AUTO_UPDATE_MAINTENANCE_PASS` and requested supervisor recycle. Therefore EOL-only drift is a secondary control-promotion issue, not the complete explanation for the first-pass truncation.

**Change:** the Linux updater now performs a bounded managed-backend ancestry check before acquiring the updater lock. A Commander-owned manual invocation re-execs the exact original arguments in an independent `setsid` session with a one-shot detached marker. Supervisor invocations and self-test remain unchanged. Missing `setsid` fails closed.

**Change / durable completion:** Linux PASS paths now atomically write `last-update.json` before the PASS log. Receipt identity is validated (status, semver, exact commit and bounded source ref), file mode is 0600, and invalid rewrite attempts preserve the previous receipt.

**Qualification on final pre-commit byte-state:** focused Linux updater/installer/schema set **24 pass / 0 fail / 1 platform skip**; `check:qualification` **270/264/0/6**; `test:qualification` **516/510/0/6**; GUI **77/77**; schema continuity **9/9**; `SOURCE_INTEGRITY_PASS`; `SECURITY_AUDIT_PASS`.

**Current gate:** commit/push the exact Linux candidate and prove a new rollout started through Commander completes in one invocation after `AUTO_UPDATE_SELF_DETACH_REQUESTED`, with no same-version recovery run required.


### 2026-10-05 — Linux delivery beacon pollution root cause and candidate fix

**OS/scope authority:** active host was re-verified as Linux before each action. Windows remains out of scope.

**Fact / live evidence:** durable-delivery backlog grew above 420 while `deadLetter=0` and `unfinishedRequests=0`. Read-only SQLite inspection showed every pending row had `attempts=0`, a unique synthetic `transport-<sha256>` correlation, and no delivery-request reservation. Artifact metadata showed the backlog is overwhelmingly internal auto-deferred operations: copy_path 353, delete_path 67, move_path 8, plus 4 run_shell operation receipts; it is not evidence of hundreds of lost chat messages.

**Root cause:** legacy/cached MCP mutation calls without explicit requestId derive a transport idempotency key. For auto-deferred copy/move/delete, that transport key was also reused as the operation delivery correlation. Async reconciliation then published every terminal receipt into durable delivery, and Linux `queue-only` continuation has no authenticated consumer for those synthetic correlations. Retry durability and user-visible delivery were therefore conflated.

**Control:** transport-derived auto-deferred operations persist `deliveryMode=transport-retry-only`; worker/state/idempotency/restart recovery remain durable, but no actionable delivery event is published. Explicit operation/request correlations remain `durable` and preserve normal delivery behavior. Startup reconciliation skips persisted transport-only operations.

**Historical repair:** a new `TRANSPORT_RECEIPT` state and bounded `delivery_reclassify_transport_receipts` tool reclassify only zero-attempt `source=operation` rows with an exact synthetic transport correlation and operation event identity. No artifact is deleted and no acknowledgement is synthesized; default list/beacon excludes these internal receipts while full/history reads remain possible.

**Linux-focused qualification:** state/restart/delivery suite **38/38 PASS**; real HTTP transport regression **2/2 PASS**; combined Linux/core relevant suite **50/50 PASS**; `SOURCE_INTEGRITY_PASS`; `SECURITY_AUDIT_PASS`; `git diff --check` PASS.

**Exact next action:** commit/push this Linux candidate, roll out the exact commit on the active Linux host, back up the live delivery store, reclassify only proven legacy transport receipts, then verify pending drops without artifact loss and that a new transport-derived copy does not increase pending while an explicit-request copy still does.


### 2026-10-05 — Linux delivery identity stabilization across routed updates

**Previous accepted state:** live v0.10.14 commit `9fb2dacc96ee86b4e662de050e02d309aa11a85f` separates internal transport retry receipts from actionable delivery. After bounded legacy repair and exact-ID fallback-smoke cleanup, the active Linux delivery store reports `pending=0`, `deadLetter=0`, `unfinishedRequests=0`, and a live transport-derived `copy_path` completed with `deliveryMode=transport-retry-only` without increasing pending.

**New finding / read-only inventory:** the historical default delivery root contains **1790 SQLite scope directories**, **313 empty scopes**, **20,974 total rows**, and **20,531 historical pending rows**. The largest obsolete scopes contain hundreds of rows. The current scope formula includes the absolute runtime `configPath`; routed candidate config paths rotate on updates and qualification/test configs therefore create separate scope identities. These old databases are not the active queue, but the fragmentation obscures durable continuity and pollutes per-user state.

**Decision / minimum sufficient control:** do not mass-delete or mass-ack historical databases. Preserve backward compatibility for ad-hoc legacy configs, while making managed Linux candidate configs carry an explicit stable delivery identity. `deliveryLocation` now honors an explicit validated `durableDelivery.scope`; the candidate builder pins the currently active directory+scope when an existing config is supplied. A fresh managed install derives one stable scope from device identity + profile and stores it explicitly. Linux diagnostic candidates receive a dedicated delivery shadow and diagnostic scope; the final candidate preserves production delivery identity. Thus hardware/self-test effects cannot write into the production delivery queue while routed config-path rotation no longer fragments production state.

**Qualification on final byte-state:** shared delivery/async/candidate/schema suite **49/49 PASS**; Linux GUI/installer/tunnel suite **11/11 PASS**; targeted Linux updater contract **1/1 PASS**; `bash -n auto-update-linux.sh` PASS; `git diff --check` PASS; `SOURCE_INTEGRITY_PASS`; `SECURITY_AUDIT_PASS`. A minimal Linux installer fixture initially missed the new builder dependency (`src/delivery-store.mjs` + `src/platform.mjs`); the fixture was aligned with the actual repository dependency graph and all Linux installer isolation tests then passed. Windows remains outside the acceptance scope.

**Historical-state boundary:** the 1790 historical directories remain untouched and forensically recoverable. Before any cleanup, enumerate all current Linux routing/profile/config references, protect every referenced explicit or legacy scope, then archive unreferenced scope directories with a manifest and no deletion.

**Exact next action:** commit/push only the Linux delivery-identity files, roll out the exact commit, verify the active config contains the same production delivery directory+scope as pre-rollout with `pending=0`, and verify the diagnostic candidate used its shadow store. Only then archive unreferenced historical delivery scopes.


### 2026-10-05 — Cross-platform product-shell Access & Operations milestone

**Previous accepted state:** cross-platform candidate baseline `383393d` combines the current Windows product shell with the v0.10.14 Linux stabilization changes. Production Windows is still v0.10.13; promotion is not implied.

**Current delta / confirmed:** per-capability permission changes now reach the existing guarded capability migration path. Primary-profile edits are scoped through the qualified updater with `TargetProfile`; isolated profiles retain transactional reconfigure/rollback. Profile UI now exposes explicit access controls and authoritative inventory rather than treating stale version labels as profiles. The live Windows inventory remains `default` + `saeed-emad`; `10.04` is not a live profile.

**Admin design:** current-user Task Scheduler `Interactive + Highest` is the selected minimum-sufficient elevation boundary. Registration requires one UAC, then an elevated probe/readback must PASS before the legacy HKCU Run launcher is disabled. No password/S4U credential is stored; removal/activation have rollback/fallback paths. Source/contract is complete; live task registration is still OPEN.

**Monitoring:** workflow CLI wiring was repaired to consume full Commander config correctly and expand environment roots. It opens the real production SQLite store. Current live scheduler is recovery/readiness-only: `automaticExecution=false`, `runnerConfigured=false`, `persistedNonterminal=807`, `currentLeases=0`. Persisted RUNNING rows are explicitly not presented as live processes.

**UI/package:** Dashboard now exposes Profiles & Access, Operations Monitor and Admin Runtime. Desktop build includes all three scripts; installer defines four Start Menu shortcuts using the product icon. Windows self-contained publish PASS, v0.10.14 executable SHA-256 `7af21bbaa8036906b0483eca89154460cd8b10219cd13e6615fcb475a655ea5b`; candidate dashboard runtime window observed.

**Regression:** focused contracts **31/31 PASS**; `test:update` **78 pass / 0 fail / 2 platform skips** plus MCP Tasks **1/1 PASS**.

**Status:** CURRENT candidate / not yet FINAL. Exact-head full qualification, commit/push/hosted CI, live Windows install/readback, Linux laptop and Amirreza Server acceptance, and a separate truthful timed-scheduler/same-chat-continuation change set remain open.

**Exact next action:** exclude the two proven EOL-only checkout artifacts from staging, commit this Access & Operations change set with exact evidence, run exact-head qualification, then exercise the same commit on Windows/Linux/Amirreza before promotion.


### 2026-10-05 — Hosted Windows interactive-terminal root cause and prevention

**Previous accepted state:** product/access commit `263589c6381bfa9a0a62c430584b824b61bcd799` passed local bounded Windows qualification, Linux exact-head acceptance, Desktop v0.10.14 installation and live UI smoke. PR #129 then supplied independent hosted evidence.

**Hosted finding / reproduced failure:** Ubuntu CI and Linux clean-container canary passed, but both Windows CI and Windows Server bootstrap independently failed the same contract: `start_terminal remains interactive only when explicitly requested with an initial command`. This repeated failure supersedes the earlier load-only interpretation. A local diagnostic rerun reproduced the semantic race: the interactive PowerShell prompt appeared, while the immediately-written startup statement had not executed.

**Root cause:** Windows interactive terminal startup used plain `pwsh.exe -NoLogo -NoProfile` with piped stdin, then wrote the initial command immediately. That relies on implicit interactive-console stdin behavior and is not a stable redirected-stdin contract. Microsoft `about_Pwsh` documents `-Command -` as the explicit standard-input statement mode and `-NoExit` as keeping the process alive after startup commands.

**Minimum sufficient fix:** Windows interactive sessions now launch `pwsh.exe -NoLogo -NoProfile -NoExit -Command -`. Initial command and later `send_terminal` messages share the same explicit stdin statement channel. One-shot sessions are unchanged. Linux interactive behavior is unchanged. Regression now verifies both `INTERACTIVE_READY` and a follow-up `INTERACTIVE_FOLLOWUP` before cleanup.

**Focused evidence:** `test/process-tree-lifecycle.test.mjs` **7/7 PASS** on Windows after the implementation fix, including descendant termination, one-shot lifecycle, paged reads, bounded wait, interactive startup, follow-up input, and cleanup.

**Status:** fix locally verified; full bounded qualification, final-head hosted CI/canaries and final-head cross-host acceptance remain OPEN. No merge or core promotion until those gates pass.


**Post-fix full bounded qualification:** `npm run check:qualification` PASS on Windows; main batch **277 total / 270 pass / 0 fail / 7 platform skips**, with supplemental browser/GUI/installer/source/security gates completing under exit code 0. This supersedes the focused 7/7 evidence for local promotion readiness; hosted final-head gates remain authoritative for merge.

### 2026-10-05 — PR #129 Windows terminal-readiness blocker repaired locally

**Previous accepted state:** candidate `263589c` had Windows local bounded qualification PASS and Linux laptop exact-SHA acceptance PASS, but hosted Windows CI and Server Install Canary each failed the same interactive-terminal readiness test. Ubuntu CI and Linux clean-container canary were PASS.

**Current delta:** root cause was narrowed to Windows interactive PowerShell startup/readiness semantics, not Access/Admin/Monitor logic. Windows interactive initial commands now execute through PowerShell argv (`-NoExit -Command <command>`) instead of being written to stdin before shell readiness; follow-up stdin remains supported. The regression waits across multiple bounded read chunks and uses a 15 s readiness ceiling justified by observed loaded-host startup variance. Three sequential targeted local runs are **6/6 PASS**.

**Cross-platform evidence:** Linux laptop exact `263589c` acceptance PASS: 44 executed tests PASS + 1 Windows-only skip, Linux GUI contract PASS, source integrity PASS, security audit PASS; no live runtime mutation.

**Status:** CURRENT candidate, not FINAL. Hosted Windows/Server gates must pass on the new commit, then Amirreza Server exact-head acceptance and exact-head full bounded qualification must pass before merge/promotion.

**Exact next action:** commit only the Windows terminal-readiness repair + evidence, run `check:qualification` on that exact commit, push PR #129, then require hosted CI + Server Install Canary PASS and exact-head Amirreza acceptance before any runtime/release promotion.

### 2026-10-05 — CURRENT authority moved to v0.10.15 hotfix

**Previous accepted state:** `main` merged PR #129 as `b91fa45` and tagged `v0.10.14`; that tree equals PR head `db5053e`. The later terminal-readiness repair was not in main.

**Current delta:** clean hotfix worktree `_rc_hotfix_v01015_20261005` is based on `b91fa45`; `42b4031` carries exactly the five-file repair/evidence delta. Release metadata is being bumped to `0.10.15` / `v0.10.15`. The overlapping recurring finalization task is paused, leaving this worktree as the sole writer.

**Status:** CURRENT candidate, not FINAL. Do not rewrite `v0.10.14`. Exact-head Windows/Linux/Amirreza + hosted CI/canary + merge/tag/release/post-install gates remain OPEN.

**Exact next action:** commit the narrow release-metadata bump, qualify that exact SHA, push the hotfix branch, open a dedicated PR, then require all cross-host/hosted gates before merge and release.

### 2026-10-05 — v0.10.15 local qualification PASS

**Key result:** candidate code `b6cdeec` completed bounded Windows qualification with **270 pass / 0 fail / 7 platform skips**, plus installer/onboarding/release/browser/GUI supplemental PASS gates.

**Failure converted to guard:** the preceding `09f4e27` attempt failed because current-release contracts still pinned v0.10.14. Release identity is now treated as one atomic surface spanning package/runtime/installers/server installers/plugin templates/contracts/docs/final-gate naming.

**Roadmap ← now:** local Windows qualification PASS ← **CURRENT**; hosted PR CI/server canary, Linux laptop exact-head acceptance, Amirreza exact-head acceptance, merge, immutable v0.10.15 tag/release and post-release readback remain OPEN.

**Exact next action:** push the hotfix final documentation head, open the v0.10.15 PR, require exact-head hosted and cross-host PASS before merge/promotion.

### 2026-10-05 — v0.10.15 FINAL release milestone

**Previous accepted state:** v0.10.14 was immutable production; v0.10.15 candidate had local + hosted + cross-host qualification PASS but release and live rollout were still OPEN.

**Current delta:** PR #130 merged as `4438b546035da192999954dd40e78ddbb6a9e7bd`; annotated tag `v0.10.15` points to that exact merge commit; official release-sync published verified immutable assets. Live readback confirms v0.10.15 on the primary Windows PC, its isolated `saeed-emad` profile, the Linux laptop and Amirreza Server, all with healthy runtime responses.

**Roadmap ← now:** code qualification PASS → hosted CI/canary PASS → cross-host acceptance PASS → merge PASS → immutable release PASS → live rollout/readback PASS ← **CURRENT / FINAL for v0.10.15 software release**.

**Open / deferred:** physical AC-loss/reboot validation remains a distinct hardware/operations test; it is not inferred from software health and remains UNPROVEN until intentionally exercised.

**Exact next action:** no further v0.10.15 software mutation. Preserve `v0.10.15` immutably; future product changes start from current `main` under a new change set/version.

### 2026-10-06 — CURRENT v0.10.16 single-product Windows installer candidate

**Previous accepted state:** v0.10.15 is immutable production. Windows Commander runtime is healthy, but the installed Desktop shell/Start Menu packaging exposed internal tools as multiple applications. Remote Commander Browser is a separate pre-release line.

**Current delta:** Start Menu was repaired to one public Commander shortcut plus the independently installed Browser shortcut. The candidate now implements one Windows Setup executable with `Core` and `Control & Monitoring` modes, multi-profile post-install onboarding, a correct per-user/UAC boundary, secure in-memory API-key handoff, a standards-compliant multi-size icon, and release automation for the Setup EXE. The conditional Browser component compiles but is intentionally hidden unless a verified standalone Browser installer is supplied.

**Evidence:** both Inno compile branches PASS without warnings; focused installer/product contracts 9/9 PASS; update regression 83 pass / 0 fail / 2 platform skips plus MCP Tasks 1/1 PASS. Live runtime remains v0.10.15 and was not promoted by candidate testing.

**Authority / boundary:** accepted production remains `v0.10.15`. v0.10.16 is **CURRENT candidate / UNPROVEN for release** until exact-head full qualification + hosted CI/canary + Linux laptop + Amirreza Server acceptance + merge/tag/release + post-release readback. Browser v0.8.0-rc.4 is not promoted into the Commander release and fully bidirectional integration remains OPEN.

**Critical path ← CURRENT:** release-identity closure → exact-head qualification → hosted/cross-host gates → merge → immutable v0.10.16 tag/release with single-file Setup → live rollout/readback. Production Authenticode signing is an external certificate gate and is not fabricated with self-signing.

**Exact next action:** complete the v0.10.16 release-identity/documentation delta, qualify the exact commit, then push and require hosted/cross-host evidence before promotion.

### 2026-10-06 — Commander v0.10.16 single-shell change set locally PASS

**Key result:** Windows bounded qualification finished with **275 pass / 0 fail / 7 skips**. Single public shell, Core vs Control+Monitoring component split, multi-profile enrollment and fresh-Windows prerequisite bootstrap are verified locally.

**Authority:** branch base still equals current `origin/main 54bb5a1`; no writer overlap detected.

**← CURRENT:** commit this qualified single-shell/monitoring/profile change set. Browser rc.5 release is the only dependency before the next Commander mutation: pin/verify/embed the released Browser Setup, then rerun exact-head Windows/Linux/Amirreza/hosted gates.

### 2026-10-06 — Commander PR #132 Windows fixes locally PASS

**Root causes closed:** clean bootstrap no longer loses verified process-only Git/Node paths; Project Engine early-timer regression now models real wall-clock semantics instead of assuming scheduler punctuality.

**Evidence:** focused affected fixtures 15/15 PASS across five consecutive iterations; full bounded Windows qualification again PASS with **275 pass / 0 fail / 7 skips** in the main batch.

**← CURRENT:** commit/push exact fix head to PR #132 and require fresh hosted Windows CI + Windows clean Server canary. Browser rc.6 release remains the dependency before Commander release wiring and merge.

### 2026-10-06 — v0.10.16 conversation handoff gate locally PASS

**Previous delta:** bootstrap PATH and Project Engine deadline harness fixes at `8d40495` closed clean-server bootstrap and earlier scheduler timing failures. Push Windows CI and both server canaries were PASS, but PR-event Windows exposed one independent polling flake in `workflow-conversation.test.mjs`.

**Current delta:** test now waits on the controller's existing serialized `drainPromise` rather than polling store state. No delivery/runtime timeout or retry behavior changed. Focused regression: 10/10 PASS. Full Windows `check:qualification + test:qualification + audit`: exit 0, main bounded batch 275 PASS / 0 FAIL / 7 skips.

**Benchmark result:** Browser/profile ownership is aligned with Playwright MCP's persistent/isolated model. Remote hosted OAuth/device revocation is a future architecture option, not a current owner-bound release blocker. Windows publisher signing remains MISSING/EXTERNAL and must not be claimed FINAL without a real certificate/signing service.

**← CURRENT:** commit/push the deterministic drain test fix from the isolated worktree, require fresh hosted PR CI on exact head, then pin the immutable Browser rc.6 release asset into Commander Setup and rerun release gates. Original dirty worktree remains untouched.

### 2026-10-06 — v0.10.16 final release integration

**Previous accepted state:** PR #132 exact head `c00e379` had Windows/Linux CI and Server Install Canary PASS, single-shell Windows Setup implementation, profile enrollment, deterministic conversation drain and optional Browser compile hook. Browser bundling was deferred because no immutable standalone Browser Setup dependency had been published.

**Current delta:** Browser v0.8.0-rc.8 is now a qualified immutable release. Commander release CI pins its Setup SHA-256 `c1f04ff74bf3f7caf8b192bc35c4bf4d08f1149a890a164df511bcdfd16893c3`, verifies the download before bundling, uses the verified portable Inno 6.7.3 bootstrap, runs the real Setup build on relevant PRs, and includes latest main Companion admission changes.

**← CURRENT:** run local dependency fetch + contract tests + actual bundled Setup compile; then push the final exact head to PR #132 and require fresh hosted CI, Windows Server canary and Release Sync PR build PASS before marking ready/merging. After merge, tag `v0.10.16`, require immutable release publication and live asset readback.

### 2026-10-06 — local bundled Setup mechanics PASS

Browser rc.8 download/hash verification, pinned Inno acquisition, desktop payload build and actual Commander Setup compilation all PASS locally. The resulting Setup reports `browserBundled=true`. This is pre-push validation only because the worktree is intentionally dirty during the Change Set.

**← CURRENT:** run full local suite, commit only intentional release-integration files, push to existing PR #132, then require fresh exact-head hosted gates including the new Release Sync PR build.

### 2026-10-06 — local qualification anomaly disposition

Full local `check:qualification` was not promoted to PASS: one unrelated Windows temp-directory after-hook cleanup returned EPERM. All fixture descendant PIDs were already dead, the directory deleted successfully once the runner exited, and a single targeted regression passed 1/1. No code patch was justified.

**Gate:** fresh hosted exact-head CI/Server Canary/Release Sync must all PASS; otherwise stop promotion and investigate the hosted failure.

### 2026-10-06 — Release Sync blocker: clean guard aligned with qualified Windows EOL policy

**Failure:** exact-head Release Sync `37457196824` fetched and verified Inno + Browser successfully, then stopped because the Setup clean guard saw one tracked Windows checkout drift entry.

**Root cause:** raw porcelain status rejected historical CRLF-only normalization already tolerated by the project's qualified control-promotion classifier.

**Fix:** reject untracked, staged and substantive unstaged changes; allow only EOL-only tracked drift with an audit marker. No `-AllowDirty` in hosted release. **← CURRENT:** local no-AllowDirty compile, push fresh head, require all hosted gates PASS.

### 2026-10-06 — clean-guard local V&V complete

Negative regression rejected substantive unstaged drift; positive regression on the committed fix accepted only the single known EOL-only tracked drift and completed the Browser-bundled Setup build without `-AllowDirty`.

**← CURRENT:** publish the superseding exact head to PR #132 and require fresh hosted Release Sync + CI + Server Canary PASS before promotion.


### 2026-10-06 — v0.10.17 diagnostics finalization candidate

**Previous accepted state:** immutable v0.10.16 release at 46655c5ae7d5504956959dfc7f2126fcc6824b6a. One unattended Windows exact-release qualification failure retained lifecycle metadata but not child stdout/stderr.

**Current delta:** candidate v0.10.17 contains the qualified diagnostics tree from PR #134 while preserving Job Object containment, timeout, cleanup, backoff and fail-closed exit semantics. Release identity advances without modifying the immutable v0.10.16 tag.

**Historical failure audit:** three attempts of the superseded local release runner incorrectly required a cherry-picked commit SHA to equal the source commit SHA. Git records a new commit for a cherry-pick; content equivalence is therefore guarded by exact tree identity. The superseded runner is DO NOT RUN.

**Current gate:** focused local qualification open; no tag or live runtime mutation has occurred.

**Exact next action:** qualify this exact candidate on Windows/Linux and hosted gates, merge only if green, then tag/publish v0.10.17 and perform candidate-first fleet rollout/readback.

### 2026-10-06 — v0.10.17 hosted Windows Job Object harness latency

Exact-head CI run 37496855550 failed only the pre-existing Job Object containment test with missing report at 15.046s. The test outer spawnSync killed pwsh at exactly 15000ms before the runner finally/report path could complete. Local Windows full qualification, Linux cross-host, Ubuntu hosted CI, new qualification-output tests, and Release Sync were already PASS. Mutation is test-only: give the outer wrapper a bounded minimum 30s budget, detect early wrapper exit, and emit explicit timeout diagnostics; production Job Object, child timeout, cleanup and exit semantics are unchanged. Promotion remains blocked pending targeted stress, full local requalification and fresh hosted exact-head Windows CI.


### 2026-10-07 — stable Browser dependency admitted for v0.10.17

Remote Commander Browser v0.8.0 is published non-draft/non-prerelease and immutable. Stable tag peels to Browser merge commit `239a171eebb0f673f3bd57f59de80cf9229b3df6` with qualified tree `a203fbe8b0d3809de21c6647138dc5fbeca3ed98`. Official Setup asset is `Remote-Commander-Browser-Setup-v0.8.0.exe` size 136253241 bytes, SHA-256 `61fd810130845815dd20073f72051aec3b42c1a89b9577b3457f2190bd9b1a5e`. Commander v0.10.17 now pins that exact stable dependency. No user Browser profile/session authority changes.

**Current gate:** real dependency download/hash + bundled Setup compile, then fresh exact-head hosted/cross-host qualification.
### 2026-10-07 — deterministic conversation handoff test closure

**Failure:** push-CI run `37533283937` failed only `conversation-continuation.test.mjs` while Windows Job Object/output-retention tests and Ubuntu CI passed. The acknowledged-handoff fixture polled for only 1500 ms and asserted false after hosted scheduler delay; production controller already exposes its serialized `drainPromise`.

**Root cause / prevention:** stale test polling was replaced by `await controller.drain()` before deterministic state assertions. Production `src/conversation-continuation.mjs` remained byte-identical, SHA-256 `FC2472B024A73AA86655ECF03FD6A9C17C0F7323B946C126C45B00489F0715A3`; no delivery timeout, retry, acknowledgement or runtime behavior changed.

**V&V:** patched test SHA-256 `A7BABA1732CF0A46CD9E4AD134F2AE223699E37B7CB1A62317B1CFAE203BADEA`; 10 independent executions passed 8/8 tests each, zero failures. Stable Browser v0.8.0 dependency bundling is independently PASS on exact parent `a58e2ff` with official Browser Setup SHA-256 `61fd810130845815dd20073f72051aec3b42c1a89b9577b3457f2190bd9b1a5e`.

**Current gate:** commit this harness-only closure and run full exact-head qualification plus fresh hosted CI/Release Sync/Server Canary before merge/tag.
### 2026-10-07 — Windows Job Object ownership-predicate closure

**Failure audit:** exact-head local qualification failed the wrapper-termination fixture after both recorded descendant PIDs were confirmed gone because a raw TCP connect still succeeded on the previously reserved numeric port. This was the third recurrence in the Windows Job/fixture family, so blind timeout/predicate patching stopped and historical + primary-source review was performed.

**Primary semantics:** Microsoft Job Objects documentation states that child processes are associated with the parent job by default unless breakaway limits are enabled, and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminates all associated processes when the last job handle closes. The production runner uses `CreateJobObject`, sets only KILL_ON_JOB_CLOSE, creates the root suspended, assigns it before resume, and exposes no breakaway flag. Microsoft `Get-NetTCPConnection` exposes `OwningProcess`, allowing listener identity rather than raw port occupancy to be tested. Sources: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects and https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection .

**Root cause:** regression predicate conflated numeric port occupancy with original grandchild ownership. A different process may bind the freed port after the Job-owned process exits. Production runner behavior was not changed.

**Mutation / prevention:** test helper now resolves listeners via `Get-NetTCPConnection -LocalPort <port> -State Listen`, captures owning PID + command line, and rejects only the original grandchild identity. When the port is free after cleanup, the test deliberately rebinds it from the test process and proves that foreign reuse is not misclassified as a Job leak.

**V&V:** patched test SHA-256 `019DF03440600C6431F2BD14CE4D1088FF580F073906EA75A9BE5CE5FFB1AB52`; production runner SHA-256 remains `500882E264368794D6155B232991D94CC33EA73C47ABFF01970091280A501E74`. Five independent targeted Windows runs PASS 1/1 each, zero failures; operation `b1989854-4ad5-4361-a14b-70d4fe7e9c1e` completed exit 0. Previous raw-listener predicate is SUPERSEDED—DO NOT RUN.

**Related release state:** Remote Commander Browser v0.8.0 is published immutable/non-prerelease; official Setup SHA-256 `61fd810130845815dd20073f72051aec3b42c1a89b9577b3457f2190bd9b1a5e`. Emad Browser stable rollout PASS preserved 1821 profile files/501 profile directories and old rc.4 rollback; Saeed stable install was reconciled after wrapper timeout from authoritative post-state: version 0.8.0, package `f624fb89136718e99e52cce35d811b2ca96a5c2ff01f5223405e24c3cc367768`, no Browser process auto-launched and no profile created.

**Current gate:** full exact-head Commander qualification after this test-only correction; then fresh hosted CI/Release Sync/Server Canary on one final SHA, merge/tag/publish and fleet rollout.
### 2026-10-07 — Linux updater tunnel-readiness false-negative root cause / v0.10.18 hotfix candidate

**Previous accepted state:** Remote Commander v0.10.17 is immutable/released and Windows Emad default+saeed-emad are live/current on exact merge `8541e33f1d9dd1e63738e4c005106122990ad43c`. Linux v0.10.17 qualification repeatedly passed linux-gui-safety/check/test/audit, candidate doctor/hardware selftest and schema continuity, but failed before CUTOVER_COMMIT at `tunnel readiness failed`, preserving the v0.10.16 route.

**Historical Failure Audit / raw live evidence:** `tunnels_ready()` required every matching tunnel profile `/readyz` body to equal `ready`. The Linux `saeed-emad-laptop` tunnel on health port 47833 returned `/healthz=live` but `/readyz` reported an OAuth-discovery connection-refused message for local 47831. At the same timestamps that tunnel service journal repeatedly recorded `dispatcher forwarded command to MCP server` for the active ChatGPT Remote Commander calls. Its `/metrics` exposed `commands_poll_last_successful_timestamp_seconds` with age 0 seconds; the primary 47832 tunnel exposed the same successful-poll metric with age about 10 seconds. Existing accepted supervisor logic already uses that exact metric for control-plane freshness instead of treating `/readyz` as sole proof of upstream connectivity.

**Root cause:** updater readiness conflated one local OAuth-discovery readiness subcheck with actual tunnel/control-plane operability. This was a false-negative gate; candidate/runtime health was not the failure. Repeated blind reruns are superseded.

**Minimum safe mutation:** retain native `/readyz=ready` as the fast path. Only when readyz is non-ready, require `/healthz=live` AND a present positive `commands_poll_last_successful_timestamp_seconds` no older than bounded `REMOTE_COMMANDER_TUNNEL_STALE_SECONDS` (default 90 s). Missing metrics, zero metric, stale metric, or non-live health all fail closed. The fallback remains before `CUTOVER_COMMITTED=1`; no tunnel restart, credential change, route promotion, or user-session mutation is added.

**Focused V&V:** updater SHA-256 `F9386861D4F27E0BBED47EAFBA9E40282C03CCF0763429A8F126DCBD786FEF6C`; executable regression SHA-256 `06AE6EBAC61965F42B88C7D0EEF54AF2719ACEBB720AB177FF7A1E6FF70D406E`. Six readiness tests PASS: native-ready accept; live+fresh fallback accept; stale metric reject; missing metric reject; non-live reject; fail-closed/pre-cutover contract. Existing Linux updater contract PASS, Linux tunnel lifecycle 5/5 PASS, Security Audit PASS. An initial test-harness PATH error and an initial optional-env `set -u` error were caught before commit; the source default now matches the supervisor `${REMOTE_COMMANDER_TUNNEL_STALE_SECONDS:-90}` pattern.

**Status:** source fix VERIFIED locally but not yet published or promoted. v0.10.17 remains immutable. Exact next action: commit/push this single blocker fix, validate the exact commit on Linux against live metrics without route mutation, then prepare a separate v0.10.18 release-identity revision and run full hosted/local release gates.
### 2026-10-07 — v0.10.18 release-identity candidate

The single-blocker Linux tunnel-readiness fix is carried forward as a separate release-identity revision. v0.10.17 remains immutable and is not rewritten. Current candidate identity is v0.10.18; Browser dependency remains immutable stable v0.8.0 with its existing exact hash pin.

**Gate:** release-identity focused contracts, then exact-head full Windows/Linux and hosted qualification. No live v0.10.18 mutation is accepted before those gates.


### RC012-V102-TIER-RECHECK-20261109 — canonical integration forward-port (NoPromote)

Canonical writer: `integration/v012-core-20261108`. Restored the exact two-file configured-tier ceiling regression from commit `34f826f41b8165535674ee76cc3b6105bc1941cc` as commit `1a890ab8de2e3758097fa98b6eee9b5af4d55ef6`; this closes a regression in the candidate where a FULL_POWER configured profile could accept a higher FULL_ACCESS owner decision. The V102 runtime/test forward-port and hybrid G1 Keycloak/Auth0-broker source adapter were committed together as `7c6c0e8ffa468c8b66f8718fdb386843277d408b` (`44 files`, `1173 insertions`, `161 deletions`). This is a source integration commit only; it does not certify full qualification, live IdP wiring, installation or release promotion.

Focused three-tier + V102/worker + HTTP tests: 64 tests, 60 pass, 4 platform skips, 0 fail. Focused G1/V1-01/V1-07/JWKS/native owner-session/tunnel-attestor/worker-grant tests: 98/98 pass. Syntax checks for six affected runtime/worker files and `git diff --check`: PASS.

Post-commit, two follow-on worktree edits appeared in `tools/run-bounded-test-script.mjs` and `test/ci-test-concurrency.test.mjs`; they were preserved and excluded from commit `7c6c0e8`. Their latest focused run: 20 pass, 3 platform skips, 0 fail; syntax and `git diff --check`: PASS. These follow-on changes are not a full `check:qualification` result. The attempted full `check:qualification` durable operation exceeded its 30s operation deadline and was terminated before completion (partial output reached test 252); `test:qualification` and full audit were not run. Do not treat the interrupted full run as PASS.

Protected V2 ingress remains intentionally NOT wired to the canonical HTTP listener. Actual OAuth issuer/JWKS metadata, ChatGPT mTLS ingress deployment certificate/private key, native OS owner/session provider, owner consent callbacks, native device/key/tunnel attestors and worker grant provisioning are still not configured. Current local Commander is still `0.11.0-dev.23` with effective `FULL_POWER`, not root. No host profile, config, service, process, installation, release manifest or public release was changed.

**Hybrid identity decision (2026-11-09):** Keycloak is the sole Commander OAuth/OIDC authorization server and the only issuer trusted by the resource server. Auth0 is configured as an upstream OIDC Identity Provider inside Keycloak's broker; Auth0 tokens are never accepted directly by Commander and Auth0 is not advertised as a second `authorization_servers` entry. This keeps one issuer at the ChatGPT callback and avoids introducing a multi-authorization-server OAuth Mix-Up surface. Keycloak uses Authorization Code + PKCE S256, the exact Commander resource audience, a stable HTTPS realm issuer/JWKS and a pinned token header type. Its custom client scope `commander.workflow` must be marked `Include in OpenID Provider Metadata` and assigned to the Commander client; an Audience protocol mapper must place the exact Commander resource URI into the token's `aud` claim. Prefer `at+jwt`; Keycloak 26.2.5 exposes the RFC 9068 toggle but defaults to `JWT`, so the verifier must match the actual configured type exactly. Auth0 upstream client credentials stay in Keycloak's secret store, never in Commander config or project docs.

**Source implementation:** `src/v2-oauth-jwks.mjs` supports operator-pinned `at+jwt` (default) or `JWT`, verifies the configured audience as a string or bounded unique array, and returns the exact configured resource audience after verification. `src/v2-oauth-provider-preflight.mjs` validates and returns the selected token type. New `src/v2-oauth-provider-discovery.mjs` performs pinned Keycloak OIDC discovery over HTTPS with redirect rejection, bounded 64 KiB response, 5-second default timeout, exact issuer match, S256 PKCE and endpoint validation; `createV2OAuthProviderBootstrap` composes discovery with the pinned JWKS verifier. It does not claim Host/chat/owner-consent or listener integration. `package.json` now includes the new checks/tests in the standard `check` and `test` scripts. Focused combined OAuth/G1/V1-01/V1-07/native owner-session/grant/tunnel/HTTP suite: **109/109 PASS**, zero skips/failures; dedicated `npm run test:v1-01-hybrid-oauth`: **26/26 PASS**; V1-02 runtime/worker qualification: **62/62 PASS**; `npm run check:v1-02`: **PASS**, including `SECURITY_AUDIT_PASS` over 34,424,660 Git-history bytes; `npm run test:v1-01-worker-grants`: exit 0; syntax and `git diff --check`: PASS.

**Deployment observation:** no OAuth/Auth0/Keycloak settings or secrets exist in local Commander config. Read-only checks found no running Keycloak or configured IdP. Emad_Server has Java 17 but no Keycloak, Docker/Podman, PostgreSQL, reverse proxy, tunnel binary/service or existing identity listener; MMZ_Labtop has Java 25 but no Keycloak, PostgreSQL, reverse proxy, tunnel or identity listener. Server_Amirreza has no Java/Keycloak/container runtime. Existing project docs classify Secure MCP Tunnel as private connectivity/testing, not a stable public HTTPS identity endpoint. No realm, tenant, client, issuer, metadata, TLS certificate, owner consent, service or profile was created or changed.

**Next:** provision a stable public HTTPS identity hostname and protected secret storage; then configure the Keycloak realm/client and Auth0 OIDC upstream, fetch live discovery/JWKS metadata and verify real tokens. After that, connect the trusted Host/bootstrap callbacks and separately staged direct-mTLS listener. Do not bind to production routing until positive/negative authentication and native owner-consent tests pass. Keep release manifest NoPromote.

### RC012-PRIVATE-CORE-WIRING-20261112 — Source-only verified (NO_PROMOTE)

Branch `feature/v012-owner-pinned-private-pair-attestor`, baseline `4ce090bc99917fdb3df3a663f2cae6ef229eeb16`. Implemented `src/v012-private-core-runtime.mjs` and opt-in `REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE` in `src/server-v0.3.mjs` for owner-local One Tunnel / One Plugin mTLS → native J01 → signed Worker exact-action grant → machine-global lease/receipt → actual Core dispatcher. No public OAuth or second tunnel. Bootstrap requires an explicit absolute local owner module; normal public config remains unchanged. Missing/malformed local bootstrap fails closed, legacy privileged HTTP remains quarantined. Owner-specific TLS credentials/attestation, durable worker enrollment and lease must be provisioned before any live call. `protectedIngress.wired` only reflects listening TLS; `ready` stays false until production J01/action acceptance is proven. No Full Access/elevation is inferred.

Windows source validation: isolated protected-gateway test 32/32 PASS (including new end-to-end composition with real `readText`, prior-native-bind denial, at-most-once replay and grant revocation). `node tools/run-v012-source-regression.mjs`: 12/12 batches PASS. Owner-local canary/access tests 32/32 PASS. `node --check` Core and composition PASS; `git diff --check` PASS. Both connected Windows and Linux plugins report active `0.11.0-dev.23`, `FULL_POWER` with GUI/Browser flags enabled; Linux Debian 0.12 package presence is not the plugin runtime version. No live service, tunnel, plugin identity, API key, installed binary or Router cutover was changed. Public Stable, full native admin, GUI/Browser E2E on installed 0.12, updates and fleet migration remain NOT ACCEPTED. Next: owner-provisioned bootstrap/mTLS-to-existing-tunnel staging, verify genuine J01 + signed worker/machine-global lease, then transactional NSIS install and rollback, Linux active-runtime parity and per-host acceptance.

**2026-11-12 continuation delta — Security downgrade, unsigned provenance, installed Linux canary:** The opt-in protected Core bootstrap is now included in `legacyPrivilegedMcpQuarantine` even when the configured tier is STANDARD. Invalid/missing owner bootstrap denies legacy `/mcp` with `403 trusted_transport_required` rather than silently failing open; the real spawned STANDARD-mode denial regression passed. The new read-only `packaging/unified/owner-pinned-provenance.mjs` verifies an independently owner-pinned SHA-256 manifest, exact source HEAD, candidate bytes and distinct rollback bytes, refusing mismatches/symlinks/changed inputs. `migration-preflight.mjs` now supports owner-pinned digests as an alternative to commercial publisher signatures; missing provenance and rollback evidence still block migration. Verified focused security/provenance/migration tests: **20/20 PASS** (operation `97f237d4-c5f2-4023-9638-a2b6c2dd14fa`). The mandatory Source Regression expanded to include the new owner-pinned/downgrade tests. The initial one-shot 12-batch run hit the 30 s operation transport ceiling after batches 1–11; no source test failure was observed and that interrupted run is NOT a full PASS. The runner now supports exact `--batch-range=1-6` / `--batch-range=7-12` to avoid operation timeout. Both segmented runs finished SUCCEEDED, exit 0, **all 12/12 batches PASS** (operations `b7c610fe-b8c9-43b6-82c0-594e00e14c57` and `77ef3b3f-5de4-4cde-96b4-5bf86ab2ab22`). On current Linux host, the installed Native Debian 0.12.0~dev1-2 package's ACTUAL Node/Core served a disposable owner-local STANDARD HTTP canary with `read_text`, `write_text`, `run_project_command` all PASS, disposable process/config removed (operation `56a711a9-b186-4038-ab33-4ba5d727a9dd`, exit 0); this is installed-package functional smoke but **not** privileged protected J01/GUI/Browser or active-plugin migration. Independent `mcp__Emad_PC_LIte__system_status` after this canary still reports live `0.11.0-dev.23`. Windows read-only preflight from current route still shows Owner-managed PowerShell, plaintext Tunnel→Router 47831→Core 48834 0.11.0-dev.23, NO_PROMOTE exit 2 (operation `97fa90c8-084d-4a10-8de7-ceae89820af6`). GitHub exact `8c33b22` hosted CI `43252659018`, R157 `43252658948`, and two-OS Native Unified Installer Pilot `43252659015` all completed SUCCESS; new current changes require their own SHA checks after push. No Router/Tunnel/Plugin/API-key/service/installed package/persistent Full Access or credential was modified. Next: provision verified owner-native mTLS pair+worker trust, genuine per-action J01 grants and global lease, then live staged Canary and reversible one-native-install cutover.

### RC012 — one-tunnel owner-local mTLS provisioning and CI Windows repair (2026-11-12)

Accepted topology remains one exclusive ChatGPT-plugin Secure MCP Tunnel per (account, host) pair, reused for all Core/GUI/Browser/Workflow capabilities, NOT a separate tunnel for protected ingress. Authoritative `tunnel-client v0.0.15` runtime `run --help` and official source docs expose `mcp.client_cert`, `mcp.client_key`, `mcp.server_urls` HTTPS and `ca_bundle`. Control-plane certificates are **different** and not used for this private MCP hop. No OAuth-public path is forced.

On Windows Emad_PC_Ultimate and Linux Emad_PC_LIte, separate fresh owner-local root CA, server cert/key with SAN IP 127.0.0.1, client cert/key with clientAuth EKU were staged for the `default` pair. Linux path `$HOME/.config/chatgpt-remote-commander/private-pair/default` is mode 0700 with private keys mode 0600; Windows path `%APPDATA%\ChatGPTRemoteCommander\private-pair\default` was created with the current owner SID access only by icacls during staging. Neither set is in Git, logs or Notion. No existing Tunnel, Plugin, active Router, API key or service was changed. Client DER SHA256 Linux `67d24c6540eac7a1789abb5306ec862f663635b6794cad4ae6fa045ddda3d231`; Windows `67ac92731f58119daec6a841a7ba0f0ece0c4b433fe35d829615be52cabb5c70`. Windows OpenSSL default config was missing, corrected by a temporary local `OPENSSL_CONF` for provisioning, no administrator bypass.

`tools/probe-owner-pair-mtls.mjs` is a non-persistent TLS 1.3 owner-local cert verification with a loopback listener and negative unauthenticated-client case. Windows real staged certs PASS, and the existing `tunnel-client.exe` (real program path obtained from running process, not a second daemon) reported `MCP_TLS_REACHABLE` against a synthetic-profile local mTLS listener. Linux's real `tunnel-client doctor` with staged cert, synthetic tunnel ID/API key and ephemeral OpenSSL mTLS listener had no `mcp_target` or `mcp_server_reachable` failures; full Doctor reported expected `oauth_metadata` and `health_listener` failures for that synthetic transport fixture. Thus only local TLS transport readiness was accepted, NOT live Secure MCP Tunnel routing, ChatGPT identity, Native J01 per-action grants, OS elevation, or any installed production v0.12 Full Access.

Hosted CI at `1d6a3c0` failed because `test/ci-test-concurrency.test.mjs` hardcoded 19 instead of the now-covered 21 source fixtures; this cardinality contract was fixed and pushed as `a007d098da9826e14a8555f1e9244cea506750ed`. Its Linux CI and Unified Installer Pilot PASS, but Windows CI failed because `O_NOFOLLOW` alone did not reject symlinks on Windows in `owner-pinned-provenance.mjs`, exposed by actual hosted assertion at line 60. A cross-platform pre/post `lstat` + canonical realpath alias rejection and same-file check has been patched; focused Windows tests for concurrency + unsigned provenance **28 PASS, 1 Linux-only SKIP, 0 fail**, and source regression batch 12/12 **8/8 PASS** (operation `79e36086-3df3-4709-b491-118fce52f75f`). The R157 check passed on `a007d09`, then full test failed; the root-failure category remains unverified until exact new head. `tools/diagnose-updater-gate-r470.ps1` now emits only previously sanitized bounded failed spec/TAP test labels from its private diagnostic file; PowerShell parser PASS. No blind retry or release claim.

Next critical path: existing live pair Tunnel profile HTTPS/mTLS rebind with **verified native attestor**, real J01 binding in OS owner seat, signed worker identity enrollment/revocable exact grants, machine-global lease, protected core observed through the same installed one-tunnel interface; then transactional owner-managed PowerShell→NSIS on Windows and Native Debian active-service migration on Linux with rollback and per-tool smoke. Do not promote from staged cert or TLS Doctor alone.

### RC012-CI-AUDIT-SYNTHETIC-TUNNEL-20261112 — regression repair (SOURCE ONLY, NO_PROMOTE)

On exact pushed SHA `633acfa7d5251538bea86e9e2464820c37de50f8`, hosted Linux qualification reached `npm run audit` and failed because `tools/probe-owner-pair-mtls.mjs` contained a fixed **synthetic** `tunnel_` plus 32-hex identifier, detected by the current-tree and complete Git-history audit. Windows isolated updater R157 at the same SHA reached `GATE_FAIL audit`, not installer cutover. Fixed the fixture source to synthesize the label at runtime and added a **single exact historic QA synthetic value** exemption in `test/security-audit.mjs`; other 32-hex IDs (including prefix extensions and adjacent real ID) remain positive controls. This preserves Git history rather than rewriting it. `node test/security-audit.mjs` on real Windows worktree returned `SECURITY_AUDIT_PASS`, complete current and history scan, and `tools/probe-owner-pair-mtls.mjs` with installed actual tunnel-client still returned `RC012_OWNER_PAIR_MTLS_LOOPBACK_PASS`, `MCP_TLS_REACHABLE`, anonymous client denied; no actual tunnel routing changed. Regression rerun in bounded ranges `--batch-range=1-6` and `--batch-range=7-12`: **12/12 batches PASS** operations `1fec6710-2230-4f6a-8ff7-6a78e297b39e`, `b5223b22-ebfb-4267-bcbe-396e49611bc9`, exit 0. `tools/verify-native-owner-seat.mjs` read-only native Windows WTS snapshot passes with owner identity hash but does not request J01/OS elevation. On Linux, owner loginctl Wayland seat was independently validated as active `seat0`/`linux-logind-3` with correct user bus and UID; passing a verified session environment to the existing native provider yielded `RC012_LINUX_NATIVE_OWNER_SEAT_PASS`, **not** a user consent or Full Access grant. Actual connected Windows/Linux plugins remain `0.11.0-dev.23`; on-host mTLS certificates are private and per-device, not in source. After committing this delta, exact-head hosted CI/R157 must be revalidated, then actual owner-pinned production bootstrap/worker and one-Tunnel transactional cutover are still required.

### RC012-PROTECTED-FULL-CATALOG-REAL-CANARY-20261112 — verified source, no operational promotion

The Windows owner-local ephemeral `tools/owner-pair-private-source-canary.mjs` now launches actual `src/server-v0.3.mjs` (`0.12.0-dev.1`) with the **real full Core tool catalog** and `FULL_POWER` intent, using the owner-local TLS 1.3 server/client certs in the existing private owner certificate directory. The opt-in private bootstrap starts the actual HTTPS/mTLS G1 pair ingress on loopback, while **intentionally denying** independent tunnel identity, signed Worker and Native J01 action grants; it neither shares/creates a Tunnel nor modifies the active installed service. The canary verified `protectedIngress.wired=true`, `ready=false`, configured/effective tier `FULL_POWER`, authenticated TLS client connectivity, rejected anonymous client, and `403` for legacy plaintext privileged `/mcp`. The child and temporary configuration/grants are cleaned up; no credential material is committed. Windows operation `f8a70593-c9c5-4c3c-b37b-cbd2076f454a` SUCCEEDED exit 0. A generated ephemeral-cert regression was added to the existing `test/v2-private-tunnel-https-gateway.test.mjs`: **33/33 PASS** including the new true-full-catalog canary (`afb97586-c740-420d-a5e4-23ffd8b24ccb`). This is NOT a production native owner approval or current-ChatGPT identity assertion; privileged protected tool routing remains NOT ACCEPTED.

Native Windows current pair Tunnel process (specific profile `chatgpt-remote-commander`) is separately verified to be exactly one of three distinct configured profile processes, not a shared Tunnel: PID- and loopback-listener-bound health on port `47832`, same OS owner SID as the Worker, HTTP Health/Ready both `200` and recent authenticated control-plane poll; observed executable SHA256 `1946de55a038313a9b9b2458d05fe1719fa9cf1f20a94dd5f38fc26a98bfdd42`, which still needs independent upstream/owner release pin verification before it is production authority. No sensitive profile or API key was read into output. The owner pair's active Tunnel is still routed through the old HTTP Stable Router/Core `0.11.0-dev.23`. On exact SHA `e178bf9b4b4daa6bc2916c106d02b2ac8cf2fa91`, GitHub Windows isolated updater R157 and two-OS Unified Installer Pilot completed SUCCESS, but hosted Windows CI failed in `owner-pinned-provenance.test.mjs` with `RC012_PROVENANCE_FILE_ALIAS` for a valid Windows runner file spelling. Root cause: comparing OS-canonicalized target path with the caller-supplied spelling, instead of comparing the canonical path before and after file reading; Windows extended-length paths/junction spelling may differ. A precise fix keeps `lstat` linked-leaf rejection, independently pins bytes and metadata and now compares canonical destination stability across reads. Focused Windows tests of native unsigned provenance including equivalent extended-length spelling and `migration-preflight` passed 18/18 (operation `b235eea9-ad33-403e-ae72-1c8a346ce799`); staged change still requires exact-head hosted Windows CI acceptance. Current source branch after the real Core test was pushed as `803873389518a877dd74371294ebbf180cf5a8d1`; this latest provenance patch is not yet committed. Native J01/registered Ed25519 Worker, real app account pair trust, machine-global lease, installed Native `0.12` cutover and rollback remain distinct release gates. The subsequent exact SHA `b5a6f3afd8ecc534456d99da9cf409f493f50acf` hosted Ubuntu CI and Unified Pilot passed, but Windows CI and isolated updater R157 both failed due the *same* native WTS fact: headless Windows GitHub runner has no live interactive native owner seat; `RC012_PROTECTED_INGRESS_FAILED_NATIVE_OWNER_WINDOWS_SNAPSHOT_FAILED` is the expected fail-closed native bootstrap rejection, not a production defect or authority grant. The native regression now probes the real WTS seat before test invocation; if absent, it accepts **only** this exact refused native bootstrap with exit 1 and empty stdout; with a real interactive Windows owner, it still requires actual successful full-catalog protected TLS boot and explicit denial of ungranted tools. Local real-seat Windows unit test `33/33 PASS`, full source `12/12` batches, Git-history security audit `SECURITY_AUDIT_PASS`. The next exact-head CI/R157 must verify this branch behavior before any claimed release PASS.

An owner-account-specific, read-only single-Tunnel HTTPS/mTLS cutover plan is now implemented in `tools/plan-owner-private-tunnel-cutover.mjs` and `tools/inspect-owner-private-tunnel-cutover.mjs`. No new Tunnel/plugin/API key; the existing `main` MCP destination is changed *only in a temporary in-memory candidate*, with additive local `mcp.client_cert`, `mcp.client_key`, and `ca_bundle` paths. The global CA bundle is additive to outbound TLS trust for all destinations (per upstream tunnel-client docs), so deploy only owner-generated private CA after independent risk approval. The source scanner rejects duplicate or ambiguous main channels, existing TLS overrides, invalid cert paths and unsupported schemes, and emits only SHA-256, port, profile and status (never YAML/API key/Tunnel ID). On real Windows profile `chatgpt-remote-commander`, offline inspector PASS, legacy main 47831, protected target plan 47999, source and candidate hashes, `activeTunnelChanged=false`. On real Linux profile `Emad`, verified private directory ownership 0700 and certificate/profile files 0600; the Linux offline inspector path is now implemented, with actual execution pending verified pinned source delivery. Source unit/CLI regression `18/18 PASS`; no live profile has been edited.

**RC012 CI Windows adaptive team deadline, 2026-11-12:** On exact source `df4e14ff072c977e575e3bd3828c6b7063f998bb`, GitHub `Unified Installer Pilot` #43280188104 and Windows isolated updater R157 #43280188149 completed **SUCCESS**, Ubuntu CI #43280187924 PASS, but Windows CI #43280187924 failed in `project-adaptive.test.mjs` team reservation after 9.4 s elapsed vs a 6 s fixture watchdog (`testTimeoutFailure`), not an authorization, service, installer or transport failure. The test asserts worker reservation before coordinator side effects, no untrusted worker execution, correct SQLite calls and durable completion; its 6 s wall-clock cap was not an explicit performance DoD and Windows shared runner stalls were variable. An isolated cold Windows run with bounded 20 s watchdog keeps all the same steps/assertions, no skip, plus existing candidate-first fail-closed tests. Focused local `project-adaptive.test.mjs` **20/20 PASS** operation `a8b8bd3f-bef9-4d5c-b413-ae7b9d1fce6a`, `ci-test-concurrency.test.mjs` **26 PASS + 1 Linux-only SKIP** operation `75c522a7-3c83-4b21-8622-6a6c85f8b521`, protected mTLS real source canary **33/33 PASS** operation `194b665f-d3e9-46bf-91be-e5826abce8b6`. All 8 current connected hosts (`Emad_PC_Ultimate`, `Emad_PC_LIte`, `Emad_Labtop`, `Emad_Server`, `MMZ_Labtop`, `Saeid_PC`, `Server_103`, `Server_Amirreza`) responded with live Core **0.11.0-dev.23** and Full Power configured. Thus v0.12 fleet migration and J01 production binding remain incomplete, unchanged; this is source QA repair, not a Stable/cutover gate.

**RC012 owner-DPAPI profile recovery, 2026-11-12:** After a read-only Windows preflight on live owner-managed PowerShell 0.11 (Operation `689fccdb-9170-4c8b-8d18-b53b842d23fd`, expected exit 2/`NO_PROMOTE`), an exact user-local **encrypted** recovery capsule was implemented in `packaging/unified/owner-dpapi-profile-recovery.ps1`. Windows account `CurrentUser` DPAPI encrypts exactly six private small files: the active `tunnel-client/chatgpt-remote-commander.yaml` (may include API Key reference/secret) and five owner-local mTLS CA/client/server certificate and key files. Private ACL, same owner SID, immutable source SHA-256, 512 KiB total limit, atomic stage, idempotent reuse, and tamper detection are enforced. The real Windows owner profile backup Stage returned `RC012_WINDOWS_OWNER_DPAPI_BACKUP_STAGE_PASS files=6`, subsequent Verify and repeated Stage returned successful proof without overwriting the baseline. `-Mode TestRestore` re-decrypted all six files to a disposable, owner-restricted recovery tree, confirmed their digests, and removed that tree; it returned `RC012_WINDOWS_OWNER_DPAPI_RESTORE_SIMULATION_PASS`, no active profile modified. Disposable synthetic test validated Stage/Verify/TestRestore/reuse, rejected source mutation, and rejected tampered ciphertext; standalone **1/1 PASS** (Operation `019f7a69-417c-47de-8888-c65ab46c9016`). Pin `test/owner-dpapi-profile-recovery.test.mjs` in source regression; Linux must skip Windows-only test rather than pretending DPAPI works. This proves *only* the existing Windows Tunnel profile + five certs were recoverable within the same OS owner, not installed Core data, credential-manager secrets, a different Windows owner, Native NSIS rollback, or Linux service migration. `PROFILE_BACKUP_NOT_VERIFIED` remains a whole-migration blocker until all relevant owner-managed runtime data are inventoried and real native restore/cutover is accepted. No Tunnel, Plugin, OS service, API Key or live Core changed.

**RC012 Linux native recovery/one-install readiness, 2026-11-12:** Current connected hosts were rechecked: all eight `Emad_PC_Ultimate`, `Emad_PC_LIte`, `Emad_Labtop`, `Emad_Server`, `MMZ_Labtop`, `Saeid_PC`, `Server_103`, `Server_Amirreza` still expose Core `0.11.0-dev.23` under authorized `FULL_POWER`. On Emad Linux, installed dpkg `chatgpt-remote-commander 0.12.0~dev1-2` exists, but `chatgpt-remote-commander.service` ExecStart still targets owner-managed dev23 autostart, not verified v0.12 Native unified Core. New `packaging/unified/owner-systemd-creds-profile-recovery.sh` reuses existing `systemd-creds encrypt --user --with-key=host` (tested 259 on Emad Linux) to protect exact existing private Tunnel `Emad.yaml` and local CA/client/server mTLS assets, source six files; owner-only 0700/0600 capsule, no plaintext archive persisted, idempotent reuse, verified user-local digest and temporary isolated dry restore, tampered archive and mutated source rejected, no Tunnel/service/config modification. Real owner Emad Linux Stage/Verify/TestRestore/reuse returned PASS (Operation `d9a5f53f-d186-4c23-b67e-92b56c0f6b28`) and isolated native Linux test 1/1 PASS (`b10523d6-8908-42da-80ac-c70c533f4fca`). This is same-host/UID recovery only, not actual live one-installer restore or release. The latest user priority shifts to 0.12 as **one canonical install/update lineage** on Emad Windows and Linux first and GitHub-based auto-updates for other hosts once published and accepted, using existing code/repos instead of greenfield work. Keep Full Access configured vs effective OS tier distinct; never disable owner J01, native OS confirmation, TLS ingress security, audit or rollback for an apparent easy rollout. Newly verified current 0.11 GUI status on Windows and Emad Linux is usable as owner session, but this is not v0.12 GUI activation. `NO_PROMOTE` and live route remain unchanged until tested single-instance cutover.

**RC012 Windows hosted DPAPI owner mismatch, 2026-11-12:** At exact `12857cdbab98b1910cf437663eca10c6ebf16b3a`, hosted Windows CI #43287812202 failed inside native DPAPI backup fixture with `RC012_DPAPI_BACKUP_OWNER_CHANGED` on newly created temporary backup directory; Ubuntu CI, Windows R157 and Unified Pilot passed on that SHA. The root cause is that a hosted elevated Windows runner may create directories with group `BUILTIN\\Administrators` as the default owner instead of the current runner user. Existing script always verified that backup directories are owned by current user SID, so it correctly rejected the group ownership. Narrow fix: set current user SID as directory owner on newly created backup directory with a separate `icacls /setowner`, then disable ACL inheritance and grant only that SID; existing directories are still never modified to force validation. Local fixed current-user directory owner/ACL commands succeeded individually. Focused native DPAPI fixture PASS 1/1 (and Linux-only fixture skipped) plus bounded v0.12 source regression batch 12/12 and full Git-history security audit PASS. A new hosted Windows exact-head CI must still confirm; DO NOT treat earlier Windows hosted FAIL as PASS. This fix neither bypasses owner identity nor disables ACL enforcement.

**RC012 Native J01 Linux systemd service seat recovery + hosted Windows CI timing, 2026-11-12 (follow-up to a57e400):** Hosted exact-SHA `a57e400f16501b5d6149c4a531522d5436aaf89e`: Unified Installer Pilot #43292154629 **SUCCESS**, Windows isolated R157 #43292154747 **SUCCESS**, Ubuntu CI **PASS**, Windows CI #43292154868 **FAIL** only `project-adaptive.test.mjs` team reservation watchdog 20s, observed 25.9s in loaded Windows runner; another original unchanged fixture took 79.6s. This is file-system/SQLite timing under hosted runner load, not a proven code assertion failure. Isolated local `project-adaptive` 20/20 PASS (`246c9f32-4db1-4fea-92a1-61b5c984eebd`). Source correction sets the one test's watchdog to bounded **120s** to match the preexisting fixture project-run maxDurationMs without skipping team reservations, authorization, coordinator exclusivity or mutations. CI contracts updated and local 26 PASS/1 OS-only SKIP (`b8b6e93a-7f2c-4e90-8608-1469ef3434fb`). New hosted exact-SHA CI remains required; no Stable or promotion implied.
**Native Linux owner J01 root cause/fix:** Emad Linux Commander user-service process has no `XDG_SESSION_ID`, while same-owner active graphical logind session is `seat0`/Wayland (verified real `loginctl show-session auto`: Id 3, User 1000, Active=yes, Remote=no, Class=user, State=active). Previously `createLinuxNativeOwnerSessionProvider.getOwnerSessionSnapshot()` demanded process-local XDG_SESSION_ID, so native J01 could never bind when called from the headless user service. Official systemd loginctl manual permits `show-session auto` for current-user graphical session fallback. **Fix:** when XDG_SESSION_ID truly absent, and only with exact same-UID user@UID.service cgroup, `XDG_RUNTIME_DIR=/run/user/UID`, verified same-user DBUS session bus and graphical XDG type, call `loginctl show-session auto`; re-check exact numeric Id, UID, active local user Seat, not remote, class, type, session leader, display before native owner consent. No automatic grant or identity spoofing. Missing/foreign session, wrong UID/bus/cgroup, remote or display mismatch deny. Windows native seat probe PASS via `tools/owner-native-seat-readiness.mjs`. **Real Linux** patched native provider loaded isolated from source as disposable scripts under `/tmp/rc012-owner-j01-seat-test` returned `RC012_LINUX_NATIVE_OWNER_SERVICE_SEAT_PASS` and `noUserEnvSession=true`, with no visible consent dialog/tool grants or Tunnel mutation. Installed `/usr/bin/zenity` is present, current runtime UID's GUI bus belongs to same owner. Source focused Linux owner-provider+CI **67 PASS/1 skip**, regression batch 9 **18 PASS/1 skip**, batch 12 **50 PASS/1 skip**, complete security audit PASS. `test/native-owner-session-provider-linux.test.mjs` is pinned in 24-file v0.12 QA; exact release/migration remains incomplete. This resolves native **seat discovery**, not native owner permission/J01 production pair enrollment or signed worker grant. No live services/Plugin/API Keys changed.

**RC012 existing llama.cpp owner-local planner reuse, 2026-11-12:** New owner requirement remains a *single* v0.12 install path with all available trusted capabilities and automatic update from GitHub, first on Emad Windows/Linux, not a second local AI product. The existing Linux `commander-local-ai-llama.service` was discovered **already active** running `llama-server` on loopback 127.0.0.1:8080 with alias `qwen3-06b-q8`, using an owner-local protected API key. Official llama.cpp server supports OpenAI-compatible `/v1/chat/completions` with JSON response_format. Instead of a new server/dependency, existing `tools/local-ollama-planner.mjs` now accepts `--backend llama.cpp --model qwen3-06b-q8`, sends bounded zero-temperature one-proposal requests exclusively to that loopback, reads the exact same-user 0600 credential through `O_NOFOLLOW` and an owner-only `secrets/` directory (no keys in argv, Git or logs), validates catalog tool scope, and downscopes model refusals to zero-effect `block`. Existing `src/project-planner.mjs` now allows only fixed missing/untrusted-key failure codes, never arbitrary stderr. Actual Linux owner model invocation `e61ff4f9-c235-4184-b4bd-7c834d8b6ed9` returned `{"action":"block","tool":"","argumentsJson":"{}","summary":"No evidence is available to proceed with the inspection."}` with exit 0; no workflow tool executed or external request. Two negative dry calls initially exposed the correct fixed key path `~/.config/commander-local-ai/secrets/llama-api-key` and its base64 encoding; no actual secret was displayed. The `secrets` directory was owner-owned but mode 0775 and contained one owner-only 0600 key, so its permission was narrowly changed to mode 0700; the active model user service remained running and same-owner API worked after correction. Windows local `local-ollama-planner` + generic Project Planner 38/38 PASS, source-regression batch 12 60 PASS/1 Windows-only Linux SKIP, CI contract 26 PASS/1 Linux-only SKIP, complete security audit PASS. Model is 0.6B and can reliably return *blocked* proposals in this one fixture; self-healing autonomous coding, model policy selection, scheduled Runner activation, owner J01 binding, live 0.12 and stable auto-update are still **UNPROVEN**. No public config, Plugin, Tunnel or running Core changed in this scope.

**RC012 hosted Windows elevated DPAPI ACL root cause and fix, 2026-11-13:** Exact previous SHA `a26f39a68d59ffea2f90ba1805006176abd1b88c` Windows CI #43296997098 FAILED only at native DPAPI owner-capsule QA with `RC012_DPAPI_BACKUP_EXTRA_ACL`; Ubuntu CI PASS, Unified Installer Pilot #43296996852 PASS and Windows isolated updater #43296996780 PASS. Root cause independently reproduced on owner Windows: a newly created Windows directory inherited **six** non-owner Allow ACEs; `icacls /grant:r *<ownerSID>` only replaced that owner's ACE but did not purge pre-existing explicit ACEs after `/inheritance:r`. Narrow production fix in `packaging/unified/owner-dpapi-profile-recovery.ps1`: for **only newly created** recovery/stage/temp directories, `Get-Acl` → exact CurrentUser SID owner → `SetAccessRuleProtection(true,false)` → remove every Access Rule → add exactly one CurrentUser FullControl inheritable rule → `Set-Acl`; existing directories keep strict validation and are NOT silently repermissioned. Real Windows disposable ACL reproduction yielded ownerCorrect=true, inheritProtected=true, nonOwnerAllow 6→0, totalRules=1. Full native DPAPI fixture Stage/Verify/TestRestore/reuse/source drift/ciphertext corruption PASS, and new negative fixture injected explicit built-in Users Allow ACE to an existing capsule; both Verify and Stage denied `RC012_DPAPI_BACKUP_EXTRA_ACL`, test 1/1 PASS. Focused v0.12 source regression batch12 and security audit PASS before final negative assertion; final native test + `git diff --check` PASS. Live owner backup, tunnel, OS service and any real v0.11 installation unchanged. Hosted CI must be re-run on new exact commit; this is not Stable release or completed migration.

**RC012 Linux canonical owner-Tunnel visibility and fleet preflight, 2026-11-13:** Source-only `packaging/unified/migration-preflight.mjs` previously always emitted `ownerTunnelProfileDetected=false` on Linux although the exact current owner has a unique private `~/.config/tunnel-client/Emad.yaml` and owner-local private mTLS files. Narrow diagnostic repair: `readLinuxOwnerTunnelBinding()` discovers exactly ONE owner-private regular `.yaml` file of a safe name under a same-owner 0700 directory, validates owner 0600 source, symlink/hardlink bounds, detects concurrent inode/mtime replacement, parses ONLY the 127.0.0.1 main-channel URL, never prints name/key/YAML, and supplies actual main-loopback Core health version. Ambiguous or incorrectly permissioned profile is marked invalid, not silently chosen. The platform-independent NoPromote report now denies unknown private owner profile instead of missing this fact. **Real Emad Linux** read-only preflight from the exact in-worktree source (copied only to a disposable /tmp script for testing) returned `ownerTunnelProfileDetected=true`, `ownerTunnelTargetPort=47831`, `ownerTunnelHttpsConfigured=false`, `ownerTunnelTargetRuntimeVersion=0.11.0-dev.23` and `PRIVATE_TUNNEL_HTTPS_MTLS_ROUTE_REQUIRED`, correct `NO_PROMOTE` exit 2; active Linux package `0.12.0~dev1-2` remains unused by the old user-managed 0.11 service. Linux synthetic user-owned 0700 dir/0600 one-profile test passed and denied 0644 or duplicate profiles (`--test-name-pattern` exact). Windows full preflight regression 18 PASS/1 OS-only Linux SKIP; Windows read-only preflight likewise confirmed current PowerShell→NSIS gap, single existing Tunnel HTTP main port 47831 through stable Router to 0.11 backend 48834. This is **read-only discovery only**, no credentials surfaced, no installed service, Tunnel, key or plugin modified. A real protected J01-bound and signed worker activation plus transactional installed cutover/rollback is still required before any fleet update.

### RC012-NATIVE-PAYLOAD-PARITY-20261113 — exact installed Linux Core readiness, not version-string readiness

Owner's accepted primary goal remains one real v0.12 installation per host with the existing exclusive account+host Tunnel/Plugin, native J01, guarded Full Power/Access, GUI/Browser/Workflow/Async and reversible GitHub-based updates; **Stable and fleet cutover are not yet accepted**. On Emad Linux, read-only dpkg inspection proved package `chatgpt-remote-commander 0.12.0~dev1-2` is byte-intact (`dpkg -V` PASS), but **missing** `src/v012-private-core-runtime.mjs`, `src/v101-private-pair-native-owner-stack.mjs` and the new protected runtime paths. The **running** owner user service still executes legacy `0.11.0-dev.23`; the single owner-private `Emad.yaml` still targets `http://127.0.0.1:47831/mcp`. This is a critical parent cause of false readiness: a good-looking 0.12 package version is not a live Protected Core or safe cutover.

Repaired the already-canonical `packaging/unified/migration-preflight.mjs` (no second installer, no secret access) to inspect exact required dpkg-owned protected Core/J01/Worker modules and native Node/Tunnel, reject missing/empty/symlinked files, validate exact `app/package.json` source version, and run read-only `dpkg -V chatgpt-remote-commander`. Reports separate `nativeProtectedCoreFilesPresent` and `nativePackageIntegrityVerified`; a genuinely incomplete native payload fails with `NATIVE_PROTECTED_CORE_FILES_NOT_INSTALLED` and `NATIVE_RUNTIME_TUNNEL_SERVICE_CONTINUITY_UNPROVEN`, while a changed installed package fails with `NATIVE_INSTALLED_PACKAGE_INTEGRITY_UNVERIFIED`. The one real owner Tunnel destination is now also explicitly reported as `OWNER_TUNNEL_STILL_TARGETS_LEGACY_OR_UNKNOWN_CORE`. Actual Emad Linux updated preflight: `nativeProtectedCoreFilesPresent:false`, `nativePackageIntegrityVerified:true`, `NO_PROMOTE`, exit 2. `tools/build-native-linux-package.sh` now rejects any missing trusted protected Core/J01/Worker module **before** creating a native DEB; reuses the existing Git-archive/Node/Tunnel SHA-pinned single-package builder. No new runtime, second Tunnel, OS service, public OAuth, credential or auto-update channel was created.

Native payload test includes real filesystem fixture, complete files PASS, missing module/type/symlink rejection, wrong source version, integrity failure and explicit package builder coverage. Windows test initially hit host `EPERM` on optional symlink creation; corrected Windows negative case to use wrong file type (no administrator required), Linux negative case tests actual symlink, not a runtime error. Windows `unified-migration-preflight` PASS, Linux owner temporary isolated two selected cases 2/2 PASS, `bash -n` native builder PASS; full 12/12 source regression batches 1–6 and 7–12 PASS on this modified worktree and full Git-history security audit PASS. **Actual installed package advancement (2026-11-13):** GitHub exact-head `4782b9aa1a6803777103b5252da9caa8b66b4e67` built both installer targets; unified Linux DEB QA was downloaded through the authenticated GitHub artifact flow, ZIP SHA `360fe5f7b81c3ff0134e0ebc14c6bf1a696c5a5eff969a59fdf8c55f73bef6d3` and inner DEB SHA `29a331bcc9c552909269bf166d3c86290ec485f6790f5322ff62415a1aaaf1b9` verified with embedded source identity. Native polkit-authorized `dpkg --install` **succeeded**, upgrading the SAME package name on Emad Linux to `0.12.0~dev.1`, with actual protected Core/J01/signed Worker modules present and `dpkg -V` clean. A user-local official dpkg-repack/fakeroot rollback DEB of the original version `0.12.0~dev1-2` is retained, mode 0600, independently hashed `46e4c22bc045f30b2fdf85c3b952cfad6553fd2f13558eb75beea2cdad641f2c`, and its server byte identity was checked against the original installed server. **Rollback restoration has not yet been exercised**. The installed Core itself passed the owner-local ephemeral real HTTPS/mTLS canary and rejects anonymous clients and privileged legacy HTTP without native grants; Linux + Windows native owner-seat readiness probes PASS, but NO live J01 action grant was issued. The old user-managed service and its one Tunnel still target `0.11.0-dev.23`; full operational cutover is pending.

**Preflight size-bound root-cause correction (same active gate):** After installing the correct package, `inspectLinuxNativeCorePayload` falsely returned `false` because it applied a 48 MiB max to the official bundled Node binary, which is 124902584 bytes. The targeted source correction uses 256 MiB only for `runtime/node`, 128 MiB for `tunnel/tunnel-client`, and 48 MiB for remaining source files, with the existing `dpkg -V` byte-integrity check retained. Sparse-fixture tests confirm 125 MiB allowed and 257 MiB denied; Windows 19 PASS/1 Linux-only SKIP and Linux 2/2 targeted tests PASS. Real read-only Emad Linux preflight from the corrected source now reports `nativeProtectedCoreFilesPresent:true`, `nativePackageIntegrityVerified:true`, still `NO_PROMOTE` because one Tunnel `main` is plaintext to old Core. The existing protected candidate port 49912 is occupied by a prior source candidate and was NOT touched. Port 49913 was free and a **single offline** 0600 owner-only replacement `Emad.yaml` was safely staged under the existing owner-recovery directory (not in the active tunnel-client directory), original YAML SHA `84fc7955d66b0b19663d959b20d77344bc770288b162f0a2a3e7a5fa38065f26`, exact candidate SHA `1de5ad6e07d52b110e762b0abe7960e5c09276d98ad030eeaa24c6e8cfe5c57f`; no keys, certificates, YAML or server secrets printed. Actual bundled `tunnel-client` doctor over a disposable TLS 1.3 endpoint reports `MCP_TLS_REACHABLE`, authenticated leaf accepted, anonymous denied, no live tunnel changed. This proves **transport-readiness only**. The next hard dependency is genuine installed protected host identity mapping + native J01/Worker exact-action grant + reversible cutover of the one active main URL, not duplicate Tunnel or anonymous HTTP. This gate does **not** assert Full Access, Stable release, operational auto-update or completed fleet migration.


**2026-11-13 real owner Tunnel observer + native J01 pair-binding advancement (same active gate):** New `src/native-tunnel-client-observer-linux.mjs` composes existing `src/native-tunnel-attestor.mjs` with ONE actual owner-run `Emad` tunnel-client PID: exact OS UID, executable path and SHA-256, `--profile Emad` args and process start time from `/proc`, a loopback health socket inode owned by that same PID, `/healthz=200`, `/readyz=200`, `/health?details=true` live/ready/instance/start-time and `/health/control-plane` last successful authenticated polling within 120 s. All samples are bound to the native owner hash and rechecked before and after an async health probe. JSON health reads have a strict 64 KiB bound (including streamed/chunked responses), 2.5 s timeout, and fail closed on malformed/oversized/degraded/future/stale data; no secrets, YAML, API key or Tunnel ID are read from the profile or printed. The read-only **real Emad Linux** observation `RC012_NATIVE_TUNNEL_REAL_OWNER_STREAM_BOUND_PASS` verified native attestation, current poll and 60 s epoch, denied a wrong local port even with forged HTTP response and denied a mismatched executable digest. `test/native-tunnel-client-observer-linux.test.mjs` includes owner-poll/start/instance negatives and bounded JSON cases, pinned exactly once in the existing `tools/run-v012-source-regression.mjs` and `test/ci-test-concurrency.test.mjs`; Windows focused 4/4, Linux focused 4/4, source batches 1–6 and 7–12 **12/12 PASS**, history security audit PASS. The exact executable SHA used for this QA observation came from a fresh *observed* process, not an independently enrolled production owner trust record: it remains an **integration smoke only**, not production acceptance.

A second, owner-local **genuine** Linux J01 proof used the *existing* one Tunnel's runtime attestation plus the real staged owner's private TLS client/server certificates and `createV2OwnerPinnedPrivatePairAttestor` + `createV101PrivatePairNativeOwnerStack` in a disposable loopback server/SQLite directory. The owner approved the actual Zenity Native J01 dialog; result `RC012_REAL_NATIVE_J01_PAIR_BINDING_CANARY_PASS`, receipt operation `70ade191-8ae5-49c3-9836-af47dbe4c523`. Same Pair reused one approved J01 epoch without a duplicate prompt. The Grant Registry was checked empty and ephemeral files disposed on process exit. **No worker enrolled, no signed action grant created, no Core tool executed and no operational ChatGPT session or Tunnel route changed.** This proves real local TLS+OS owner approval only, NOT the actual end-to-end production Plugin binding. Next: owner-enroll and independently pin the existing Tunnel identity/executable; implement native signed Worker/key/grant administration with exact route, durable machine-global lease and receipt, integrate an authentic Core-tool read/write smoke and revocation tests, then perform one-Tunnel transactional installation cutover with tested rollback and activate auto-update. Neither deleting old service nor toggling Full Access bool is an acceptable shortcut.


**RC012_CURRENT_UNIFIED_PRIVATE_MIGRATION_20261121 (same active migration gate, SOURCE QA, NO_PROMOTE):** On Emad Laptop, currently installed Debian identity `0.12.0~dev.6` exceeds historical candidate `0.12.0~dev.1`, so old candidate install is a downgrade and was refused. One canonical v0.12 source train now advances to `0.12.0-dev.7` in Core, GUI/lock, private Plugin templates, desktop identity, and runtime; hosted source-pinned native/GUI packaging derives version from that authority. `dpkg --compare-versions` confirms newer candidate than dev.6. Exact user-local real-host read-only migration preflight reports `candidateNativePackageVersionVerified=true`, `candidateNativePackageDowngrade=false`, `candidateNativePackageSameVersion=false` but still `NO_PROMOTE` for protected live Tunnel/Core route, owner J01 and full installed rollback. Linux/Windows three-profile private encrypted six-file backup and TestRestore checks previously passed; these are not full Core rollback. Private topology remains exactly one exclusive Plugin/Tunnel per account+host pair with one host install and no mandatory public OAuth. No real services, credentials, profile bindings or fleet entries changed by this source-level version advance. Acceptance remains zero installed fleet promotions; require new exact-dev7 CI package and reversible canary, not dev1 build re-labeling.

Same active 2026-11-21 gate delta: source v0.12.0-dev.8 now corrects the shared preflight's outdated YAML-only backup acceptance: it validates the existing same-owner encrypted six-file per-(account,host) native systemd-creds capsule with source hashes, sealed ciphertext/receipt, owned ACLs and the original native disposable Verify/restore procedure; no replacement recovery authority or duplicate backup is created. On real Emad Laptop all three profiles (chatgpt-remote-commander, mmz-emad-laptop, saeed-emad-laptop) were independently Verify + TestRestore PASS, live source preflight profileBackupCurrentVerified=true for all three and still NO_PROMOTE on the remaining *real* protected live-route/J01/installed rollback blockers. Full native Debian dev6 rollback package was copied once into the existing owner-only recovery directory, SHA256 52c587a8994b1b2aa9adebe6cb7f9d42511230850fec6cb3b98eed7753effc7d validated, and active service/package remained dev23 Core / dev6 dpkg with unchanged PID. Three actual owner-local dev7 private TLS full-Catalog canaries, unique cert doctor and trusted current native owner Tunnel process attestations PASS; three ephemeral signed Unix-socket witness packets bound each current Tunnel PID/poll/owner session and were verified with no grants or process/profile mutations. Native owner J01 logind seat0/X11 readiness PASS, but a real diagnostic native dialog did NOT receive owner approval; do not infer a signed Worker grant or actual ChatGPT conversation identity. Prior dev7 PR486 24/24 hosted CI SUCCESS, one-composed DEB old/new/old rollback sandbox, native Linux dev6 -> dev7 APT simulation, SHA-pinned Windows NSIS and Linux DEB artifacts remain exact-commit historical evidence. All new dev8/source-Preflight qualifications require their own hosted SHA-pinned CI before any distribution or live deployment. This is ONE universal installer train, not per-machine installer patching; stable publication, auto-promotion, privileged cutover and fleet acceptance remain false/open.


### RC012-OWNER-PAIR-J01-THREE-PROFILES-20261121 — owner-local J01 positive gate, no production grant

Primary user order is v0.12 single native installer and all-host migration,
then v0.13 through v1.0, then Commander 2. Source reference: PR #486,
baseline 30456c279ae78ba9e2d0f9f3889f4fc32fd7afb8 (the CI fix that
moved universal-install tests into a single standalone CI step). The exact
baseline hosted Unified Installer Pilot completed three required jobs:
Ubuntu native source-pinned installer PASS, Windows native source-pinned
installer PASS, dependent exact Windows/Linux Core-file hash parity PASS.
These prove packaging parity ONLY; existing active services remain older.

Real shared root-cause: the otherwise verified Linux private mTLS
OWNER_ENROLLED_NO_GRANT bootstrap deliberately set resolveOwnerRoute to
DENY, preventing legitimate owner-visible J01 consent, even with a signed
live Tunnel-owner witness. Implemented one canonical private pair handle
derivation in the existing native owner stack and reused it to map precisely
one verified owner/tunnel pair to a native desktop-seat/current-owner binding.
No MCP body, arbitrary conversation label, second Tunnel, worker or shell
may invent that identity. Updated Windows/Linux native owner prompts to
say when the request authenticates an account+host pair, NOT an individual
ChatGPT conversation. Signed Worker, exact tool-route, registry, lease and
Core dispatch remain DENY in this staging bootstrap. Added an opt-in,
not default, actual owner-visible J01 probe in the transient Linux canary.

Measured owner-host evidence, 2026-11-21: Emad Laptop preserved unchanged
production chatgpt-remote-commander.service and exact owner-private
certificates/Tunnel. Three independent transient systemd-run canaries passed
on Core profile / Tunnel profile / QA-only port:
- default-v012 / chatgpt-remote-commander / 59919
- MMZ-v012 / mmz-emad-laptop / 59920
- saeed-emad-v012 / saeed-emad-laptop / 59921

For each: pinned TLS 1.3 client MCP tools/list = 200; anonymous TLS
handshake rejected; explicit native v2_private_owner_bind through mTLS
returned HTTP 200; ungranted Core tool rejected HTTP 503; receipt
RC012_ACTUAL_V012_PRIVATE_CORE_TLS_NO_GRANT_PASS with
workerGrantIssued=false and installedCoreToolDispatched=false.
Original owner MainPID remained 1566984 across all three. Durable ops:
2ec06501-fe3d-48d4-acf3-85e4c8485015,
cfc8c866-e668-4fea-99e2-40db0e902cfe,
8af3296c-e39a-466a-84f2-363c5159386d.
No-consent no-grant baseline op f1de8d77-8595-4a35-b033-3876be2bbb47
PASS. Source focused Linux tests: 47 PASS, 7 OS skips, zero failures;
bash and JS syntax checks passed.

Next gate OPEN: independently owner-approved durable Ed25519 Signed Worker
registration, exact revocable tool grants, machine-global execution lease,
protected ingress in actually installed Core with real ChatGPT Plugin route;
then independently witnessed single native installer migration, full Core
restoration, boot/login and fleet cutover. Transient owner-binding expires
at Core teardown. No v0.12 Stable tag/release, service restart, active Tunnel
remap, credential change or deployment is authorized by these QA receipts.


**RC012 source-level native-owner → Signed Worker integration seam (2026-11-21):** The canonical protected Core
src/v012-private-core-runtime.mjs now accepts two mutually exclusive trusted
bootstrap modes: the existing explicitly supplied Worker/grant/lease callbacks,
or a synchronous owner-local bindWorkerToNativeOwner({ownerStack,identity})
factory invoked AFTER the real Native J01 stack and its V2GrantRegistry exist.
The factory is forbidden alongside any direct Worker callbacks and must return
the full independently authorized callbacks; missing/ambiguous returns fail
closed and close the owner stack. It does not create Worker keys, identity,
consent, grants or OS rights. The Windows protected HTTPS mTLS real Core
read_text integration now exercises this post-J01 owner-stack factory and
resolves its exact current native route; pre-binding request DENY, owner-bound
signed envelope path, reuse and revocation tests remain mandatory.
Linux focused source tests for private TLS + durable Worker authority:
38 PASS, 2 Windows-only SKIP, zero FAIL; real installed Linux source canary
on exact existing owner Tunnel default-v012: pinned TLSv1.3 discovery 200,
anonymous denied, unsigned tool 503, original service PID 1566984 unchanged.
Native Windows test and exact-head hosted CI remain separately required.
The protected src/v012-private-core-runtime.mjs is now explicitly in the
native Windows/Linux installer pilot trigger list, with the existing source
qualification assertion extended to prevent untested changes to this Core.
The production Signed Worker provider and its encrypted owner-controlled key,
durable registration/administration, machine-global lease and actual Plugin
operation route are STILL NOT INSTALLED or PROMOTED by this factory.


**RC012 native one-Tunnel OAuth-free Signed Worker adapter (2026-11-21):** The original V1-01 Worker grant adapter requires a
bearer/OAuth bridge and cannot be silently repurposed as a trusted ChatGPT
conversation identity for the approved exclusive pair-Tunnel model. Added
src/v012-private-native-worker-adapter.mjs as an OWNER-PROVISIONED, source-only
adapter for the existing native mTLS pair/J01 owner stack; no OAuth, second
Tunnel, new service or arbitrary chat identity. It verifies the independently
native owner SID and current pair owner epoch, pinned Tunnel hash, canonical
native route, durable worker enrollment+per-tool grants, exact owner-selected
operation route and owner-supplied argument policy twice across awaits; fails
closed on owner/session switch, grant expiry/revocation, tool mismatch, unsafe
input and target drift. It exports only callbacks for the already-existing
createWorkerIdentityAuthority, not an enrollment API or a default privilege.
Its isolated real Ed25519 key signing + WorkflowStore append-only registered
identity + V2GrantRegistry authorization + revoke exercise passed; mocked
admin consent and device/Tunnel observations in this test are explicitly
synthetic QA fixtures, NEVER evidence of an installed live Worker.
Source-regression roster now pins this new fixture exactly once (28 files,
15 bounded batches); final affected Linux batch 15/15 completed 60 PASS,
0 FAIL. Unified native Windows/Linux Installer Pilot PR filters include
both protected Core and this private owner/worker adapter. Existing installed
Emad Laptop protected Core, actual API key, active Tunnel, profiles and owner
credential store were not modified by this source-only validation.
Actual Linux native owner PIN migration (2026-11-21):
The existing general tools/migrate-owner-tunnel-pin-linux-v2.mjs verified
that the two separately active owner-Tunnel profiles mmz-emad-laptop and
saeed-emad-laptop had intact namespace-v1 pins. Both real native graphical
owner consents APPROVED; the two pins migrated to host-UID v2 with original
private owner-recovery baselines. Durable operations:
68c0e1bb-ef67-4766-833f-5343620221df (MMZ);
47d41eca-bd1c-4ea2-af9b-00246529ead9 (Saeed).
Three independent read-only preflights, then three native actual
PID/control-plane Tunnel re-attestations PASS, including already-v2
chatgpt-remote-commander. Live service PID 1566984, API keys and all Tunnel
processes unchanged. This closes ONLY the 3-profile Linux owner PIN gate.

Native Linux Ed25519 key provider passed actual transient systemd-creds
--user LoadCredentialEncrypted proof, with original Core untouched.
The source-only general tools/provision-owner-worker-key-linux.mjs is
an owner-GUI-gated, per-existing-profile encrypted Worker key capsule engine.
It requires the LIVE stable host-UID-v2 Tunnel and native owner session,
rechecks before/after consent, writes an owner-only encrypted Ed25519 seed
and bounded key ID receipt atomically, verifies decryption/read-back, and
rejects bad ACLs, symlinks, different owner/Tunnel, key mismatch and duplicate
or changed capsules. Preflight on all 3 real Linux profiles PASS with
credentialProvisioned=false; isolated synthetic verifier and CLI negative
tests PASS. This tool is NOT automatically run by installer, grants NO
Worker access or OS privilege, and cannot re-create keys over an existing
capsule. Source regression roster now 29 pinned fixtures and both the
script and tests trigger the native cross-OS installer pilot.
Real persistent key enrollment still needs positive native owner approval.

Next independent acceptance: provision owner-held real Ed25519 key through
native credential provider, approve exact machine-global Worker grants
under real J01, establish durable lease+real Plugin ingress, verify a
genuine protected Core effect and reversible one-install cutover per host.
