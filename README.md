# ChatGPT Remote Commander

> **Single personal development candidate: `0.12.0.122`** (`0.12.0-dev.122` for npm/Electron/Plugin). **NoPromote:** first planned Stable is `v0.12.1`, not accepted or published. All developer integration, CodeQL, CI and release work occurs in the personal repository first; the organization is README-only until personal Stable acceptance. [Owner authority](docs/RELEASE_AUTHORITY.md) · [Roadmap](docs/RELEASE_TRAIN_0.12.md) · [Release manifest](docs/release-train-0.12.json).

**[TandemVector Labs](https://github.com/TandemVector-Labs)** · [Maintainers and publisher information](docs/PUBLISHER_AND_MAINTAINERS.md)

![ChatGPT Remote Commander icon](assets/plugin-icon.png)

Cross-platform Windows + Linux MCP server for controlled remote project and machine access from ChatGPT through OpenAI Secure MCP Tunnel.

> **Giving this repository to ChatGPT for installation? Start with [START_HERE.md](START_HERE.md).** It is the single current source of truth for Standard/Full mode selection, install/update, Secure MCP Tunnel, persistent enrollment, ChatGPT custom app creation, Plugin packaging/install, icon use, real tool testing, autostart, stop/start, and FINAL PASS. For ChatGPT Work/Codex orchestration, also use [WORK_SETUP.md](WORK_SETUP.md).

**Setup guides in 10 languages:** [English](docs/SETUP.en.md) · [فارسی](docs/SETUP.fa.md) · [العربية](docs/SETUP.ar.md) · [Türkçe](docs/SETUP.tr.md) · [Español](docs/SETUP.es.md) · [Français](docs/SETUP.fr.md) · [Deutsch](docs/SETUP.de.md) · [Русский](docs/SETUP.ru.md) · [简体中文](docs/SETUP.zh-CN.md) · [日本語](docs/SETUP.ja.md)

[Product architecture](docs/COMMANDER_ARCHITECTURE.md) · [Documentation](docs/README.md) · [Universal native installer](docs/UNIVERSAL_INSTALLER_V012.md) · [Current release roadmap](docs/RELEASE_TRAIN_0.12.md)

## Installation and updates

The 0.12 architecture targets one native installation per host: Windows NSIS and Linux DEB, with a shared transaction and update authority. Platform builds, exact-source verification, owner consent and installed acceptance are separate gates.

- [Native installer architecture and development qualification](docs/UNIVERSAL_INSTALLER_V012.md)
- [Release plan and remaining admission gates](docs/RELEASE_TRAIN_0.12.md)
- [Assisted setup and connection guide](START_HERE.md) and [ChatGPT Work setup](WORK_SETUP.md)

Do not install or update to an unadmitted candidate, substitute a CI artifact for a public release, or assume the repository's current Latest channel is the 0.12 installer. Existing profiles, private credentials and recovery state must be preserved. Never paste keys into chat or disable OS protections.

## Features

Remote Commander is **ChatGPT-first**. Hidden/background project runners never use Codex, and local Codex launch remains default-deny. A trusted `FULL_POWER` owner profile may explicitly opt in to local Codex launch for a current request that explicitly asks for Codex; this does not create automatic delegation authority. External Work/Codex handoff still requires the user to choose between **Move to Work/Codex** and **Continue in this chat with Remote Commander**; continuing here is the default. [Durable input requests](docs/PROJECT_ENGINE_DECISIONS.md) let an enrolled project ask for a decision and resume from an explicit answer without resetting its budgets or changing its acceptance criteria.

[The opt-in project execution engine](docs/PROJECT_ENGINE.md) adds bounded planner proposals, journaled execution, durable budgets, pause/cancel controls, fresh observations after restart and independent evidence-bound finalization. It is disabled unless explicitly configured and does not automatically enroll existing workflows. See the [development roadmap](docs/PROJECT_ENGINE_ROADMAP.md) for remaining capabilities and comparative qualification.

Optional [adaptive planning and proposal teams](docs/PROJECT_ENGINE_ADAPTIVE.md) add journaled prerequisite insertion, parallel worker advice, one coordinating executor and persistent provider-call budgets. Opt-in bounded artifact workers whose receipt-bound output can enter the project only through the normal journaled coordinator path. Acceptance criteria and execution authority remain immutable within a run. The design protects that boundary with exact delegated-step binding, canonical contained imports, end-to-end bounded 64 KiB artifact envelopes, and qualified fail-closed Codex CLI 0.156.1 diagnostics.

- Loopback-only MCP server by default (`127.0.0.1:47831`)
- Configurable allowed filesystem roots
- Directory listing and UTF-8 text reads
- Text writes with automatic backup and optional SHA-256 precondition
- Allowlisted direct executable execution without a shell wrapper
- Cross-platform Power Mode shell: PowerShell 7 on Windows, Bash-compatible shell on Linux
- JSONL audit log and recoverable file mutation backups
- Multi-account / multi-device Secure MCP Tunnel workflow
- Concurrent-chat path locking for mutating operations
- Windows and Linux persistent supervisors

## Background browser — zero-interference web automation

Windows and Linux hosts with Chromium/Chrome use owned headless Chromium over CDP; Linux hosts without Chromium can use an existing Firefox + geckodriver WebDriver backend. Both paths use Commander-owned persistent or isolated profiles and remain background-first. It does **not** move the user's mouse, change foreground focus, type into the user's browser window, reuse the user's normal browser profile, or expose cookies/password-store contents.

Long-running command work is also background-first: `operation_start` returns a durable operation ID quickly, `operation_status` polls bounded state, `operation_result` returns bounded tails plus evidence metadata, and `operation_cancel` stops only the exact Commander-owned operation. Stable request IDs make lost acknowledgements idempotent and uncertain effects are never blindly replayed.

The intended order for web work is: **background first → approval only when genuinely required → temporary same-profile foreground interaction → return to background**. If the background page encounters MFA, WebAuthn, CAPTCHA, or a site that rejects background operation, `browser_foreground_requirement` returns an explicit approval boundary instead of seizing the desktop. After approval, `browser_foreground_begin` temporarily exposes the same Commander-owned profile visibly; after the minimum GUI step, `browser_foreground_end` returns that same session to headless background operation. Existing user-browser saved passwords are never extracted or copied. See [Background browser and foreground approval](docs/BACKGROUND_BROWSER.md).

This path is deterministic local browser automation and does **not require Codex**. Codex is not a Commander Project Engine provider; any local Codex launch is a separate explicit owner-authorized path, never an automatic browser or project-runner dependency.

## GUI Control — Windows and GNOME/Wayland Linux

Remote Commander exposes **built-in GUI Control** on Windows and GNOME/Wayland Linux. The MCP returns screenshots as image content and exposes bounded mouse, keyboard, window-focus and coordination tools. Zero-interference is invariant: observe-only is the default, and foreground mutation requires an explicit current user request plus a fresh single-use frame.

Safe visual-control loop:

```text
gui_status
→ gui_session_begin
→ gui_screenshot(lease)
→ one gui_* action(lease + single-use frame)
→ gui_screenshot(lease)
→ verify visible result
→ gui_session_end
```

A frame is short-lived and single-use. A second chat cannot take the active desktop lease. GUI actions are never considered successful merely because input was submitted; a fresh screenshot must verify the visible result.

Enable GUI Control only through applicable, owner-authorized native configuration. See the [native installer contract](docs/UNIVERSAL_INSTALLER_V012.md).

After enabling, refresh/re-scan the ChatGPT custom app tools. The owner can stop GUI input locally at any time by holding **Escape** or creating `var\GUI_STOP`; the assistant must not remove that stop file remotely.

Limits remain explicit: Windows Secure Desktop/UAC prompts, the lock screen, anti-cheat/protected-input paths, software that rejects synthetic input, and high-speed real-time gameplay are not bypassed. Different trust levels also require separate OS sessions/authorization; multiple tunnel profiles alone are not security isolation.

## Requirements

- Windows 10/11 with PowerShell 7, or a modern Linux distribution
- Node.js 22+
- Git
- OpenAI Secure MCP Tunnel client and a configured ChatGPT custom plugin/app

## Manual/developer start (optional)

Normal users should follow the admitted native installer when the release gate is closed; [START_HERE.md](START_HERE.md) describes assisted setup. For source-level development only:

1. Clone the repository.
2. Review `config.json`; `%USERPROFILE%` is expanded at runtime.
3. Run `npm run check`.
4. Run `npm test`; expected result: `SMOKE_PASS`.
5. Start the MCP server with `npm start`.
6. Verify `http://127.0.0.1:47831/health`.

The MCP endpoint is `http://127.0.0.1:47831/mcp`.
## Connect ChatGPT

Use one distinct ChatGPT app and Secure MCP Tunnel per authorized account/device pair. The protected native route requires the applicable owner-approved binding and Signed Worker admission. Keep credentials in their local protected stores, never in the repository or chat.

See the [assisted setup guide](START_HERE.md), [native installer contract](docs/UNIVERSAL_INSTALLER_V012.md), [Plugin setup](docs/PLUGIN_SETUP.md) and [Work setup](WORK_SETUP.md). These guides do not independently establish a successful live cutover.

## Tools

Core tools: `system_status`, `list_directory`, `read_text`, `write_text`, `run_project_command`. Power Mode can also expose the direct-session background browser tools (`browser_status`, session begin/renew/end, navigate, snapshot, screenshot, fill, click, wait, foreground-requirement coordination, and explicit same-profile foreground begin/end). These browser tools are not part of autonomous workflow execution. Power Mode adds `power_status`, `file_info`, `read_file`, `write_file`, `create_directory`, `copy_path`, `move_path`, `delete_path`, `search_files`, `run_shell`, `system_info`, `list_processes`, `kill_process`, and persistent terminal tools (`start_terminal`, `read_terminal`, `send_terminal`, `stop_terminal`).

## Owner-directed persistent project roadmap

ChatGPT and Remote Commander can manage one durable end-to-end project map
without inventing another Project Brain or moving work to ChatGPT Work.
The native roadmap interface exposes accepted goal/criteria, ordered step IDs,
dependencies, blockers and next ready step through `workflow_roadmap`.
An approved new step can be placed with `workflow_plan_insert` and user
priority among independent pending steps can be changed with
`workflow_plan_prioritize`. Pending task labels may also be edited with
`workflow_plan_edit` without changing IDs or dependencies.
Replays return receipts; unchanged edits are
NO_OP and stale/conflicting edits are rejected. The existing
`workflow_revise` handles goal/criteria changes.

This is the **current ChatGPT + Commander conversation**, not a new Work app.
If runnerConfigured=false, unattended execution is unavailable; ChatGPT
can work through authorized ready steps with Commander, verify effects and
advance the persistent plan. Full Power does not grant root, consent or
cross-account authorization. See
[Owner-directed workflow roadmap](docs/OWNER_ROADMAP.md). For strictly
bounded, trusted non-Codex steps with actual native scheduler readback,
see [ChatGPT + Commander automatic execution](docs/RUNNER_CHAT_COMMANDER_ONLY.md).

## Security

Filesystem containment is enforced, but command execution is **not an OS sandbox**. An allowlisted executable or project script may itself access resources beyond the configured roots. Treat command execution as privileged. See [SECURITY.md](SECURITY.md) and the point-in-time [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

## Validation

Run source qualification from clean, isolated Windows and Linux checkouts of the same commit. Keep each checkout and its test logs separate from installed profiles and credentials. Use a patched Node release for the installer fixtures (22.23.4+, 24.22.1+, or 26.12.1+ within those major versions). Make OpenSSL available for the TLS fixtures.

- **Windows**. Verify the pinned Job Object runner before running the suites with `pwsh -NoProfile -File tools/windows-job-runner/verify-windows-job-runner.ps1 -Ensure`. Use a runner matching the checked-in SHA-256 or the exact .NET SDK required by the verifier.
- **Ubuntu**. Make `python3-gi`, `gir1.2-gdkpixbuf-2.0` and `gnome-shell-common` available in the QA environment for the GNOME fixtures.

Run each command after the previous one succeeds.

```text
git rev-parse HEAD
node --version
node tools/run-bounded-test-script.mjs --script check --concurrency 1
node tools/run-bounded-test-script.mjs --script test --concurrency 1
node test/security-audit.mjs
```

Record the commit, OS, Node version, exit codes, skipped tests and SHA-256 of the retained logs in the pull request. For owner-admission changes, also run `npm run test:v012-owner-worker-admission`.

The [0.12 admission record](docs/RELEASE_0.12.0.md) specifies the hosted CI, provenance and installed acceptance required for Stable. Installed verification covers the account-specific Tunnel, owner-approved permissions, GUI checks, tool discovery and real tool calls.

## License

MIT — see [LICENSE](LICENSE).

## Power Mode security model

Power Mode is an explicit Full-Control mode for trusted machines. The runtime automatically prefers `config.local.json` when present; this file is gitignored. The public `config.json` remains safe-by-default with Power Mode disabled.

On a trusted host, Power Mode can enable full filesystem access, direct PowerShell execution, process control, binary file I/O, recursive search, recoverable delete, and persistent terminal sessions. Existing files are backed up before Power Mode overwrite/move/delete operations. In explicit Full Power, permanent delete is enabled unless filesystem.permanent_delete is explicitly disabled in the persisted capability profile.

Explicit Full Power does not retain a hidden Commander shell-pattern denylist: shell capability is unrestricted unless shell.unrestricted or shell.execute is explicitly opted out. Runtime ownership checks, protected-process checks, operation journaling and OS permissions still apply. Full Power is intentionally privileged and is not an OS sandbox; expose it only to trusted accounts.

`FORBIDDEN: This conversation does not support developer MCPs` is a ChatGPT conversation-surface gate that occurs before requests reach this server; server code cannot bypass it. Use a fresh MCP-capable chat when that platform gate appears.

### Local private configuration

Copy the public configuration to `config.local.json`, enable only the Power Mode capabilities you want, and keep that file private. `config.local.json`, audit logs, backups, Runtime API keys, and tunnel credentials must never be committed.

## Multiple ChatGPT accounts on one PC

One MCP server can serve multiple authorized ChatGPT accounts. Each account gets its own Secure MCP Tunnel profile. Health ports are auto-selected; no manual IP/port management is required.

**Canonical per-account/per-system connection:** For each `(ChatGPT account, target computer)` pair, create **one distinct ChatGPT Plugin/App connection and one exclusively dedicated Secure MCP Tunnel**. No Tunnel ID may be reused by a different user or for another computer. Enroll a **separate Runtime API key by default**; the same user may deliberately reuse **their own** Runtime API key across their own computers, but every pair still has its own Plugin/App and Tunnel. Never reuse another person's key. The local supervisor keeps these account/device profiles separate and forwards each authorized tunnel to **one shared Commander installation on that host**. **Core, Desktop/GUI, Browser, Plugin functionality, and other MCP tools all use that same per-pair connection**; do not create additional tunnels for individual capabilities. The same Plugin can expose enabled Full Access tools when explicitly authorized by the local owner and policy; a Tunnel/API key alone does not grant OS Administrator privileges or bypass GUI consent. **Separate Keycloak/Auth0/public OAuth is not mandatory for the ordinary private-tunnel setup.**
