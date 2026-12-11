# START HERE — ChatGPT Remote Commander

> **Assisted installation — first public v0.12.0.** The native package architecture is Windows NSIS and Linux DEB, with one native installation per host. The current source is a development candidate (NoPromote), not an admitted release. Never install a CI artifact as an admitted public release. Preserve existing profiles, credentials and recovery state. Do not proceed to installation before the [release admission](docs/RELEASE_0.12.0.md) gates pass.

Repository: https://github.com/GOD13emad/ChatGPTRemoteCommander

## Rules for the assisting ChatGPT

1. Work one checkpoint at a time and wait for the user's output before declaring a checkpoint PASS.
2. Never ask the user to paste a Runtime API key, Tunnel credential, bearer token, or private key into chat. Tell them to enter secrets only into the local hidden prompt.
3. Use only the exact admitted v0.12.0 native package after independent provenance verification, not an unqualified download.
4. Do not change DNS, firewall, VPN, proxy, adapters, or other network settings just to make this project work. Diagnose first.
5. Do not claim FINAL PASS until local MCP health, tunnel readiness, ChatGPT app tool discovery, and at least one real tool call have all passed.
6. Prefer Standard Mode for general use. Offer Full/Power Mode only for a trusted personal or managed computer and explain its scope before enabling it.
7. OpenAI product availability changes. For plan, Developer Mode, Apps, Plugins, and Secure MCP Tunnel UI details, verify current official OpenAI documentation if the UI differs from this guide.

## 0. Preflight

Ask only what is necessary:
- Windows 10/11 or Linux?
- Is this the user's own/trusted computer?
- Do they want **Standard Mode** or **Full/Power Mode**?
- Which ChatGPT plan/workspace are they using, and do they have permission to create a custom MCP app?

### Standard Mode

Standard Mode is the default. It limits filesystem access to configured roots and does not enable arbitrary shell or process control.

Use it when the user mainly needs controlled project-file access and safer defaults.

### Full / Power Mode

Full/Power Mode enables the local server's privileged tools: full filesystem access, shell execution, process control, binary file operations, recursive search, backups for destructive mutations, and persistent terminal sessions.

Benefits:
- ChatGPT can build, test, debug, and edit projects without the user repeatedly copying terminal output.
- It can manage project processes and long-running terminals.
- It can inspect files outside a single repository when the local policy allows it.
- Multiple chats can use the same machine; same-path mutations are serialized to reduce write races.
- The tunnel remains private: no inbound firewall port or public MCP server is required.

Important boundaries:
- Power Mode is **not an OS sandbox**. A permitted shell command can affect the machine.
- Use it only on a trusted computer and only with trusted ChatGPT accounts/workspaces.
- Permanent delete is OFF in the provided policy.
- Automatic shutdown, restart, and logoff command patterns remain blocked.
- Write/modify access depends on current ChatGPT plan, workspace role, enabled tools and native permissions. Verify the actual account capability.

### GUI Control — zero-interference by default

Remote Commander can expose graphical-control MCP tools on Windows and GNOME/Wayland Linux. Full Power grants capability but never grants foreground takeover by itself. The default is observe-only; pointer, keyboard, scroll, click, drag and focus remain forbidden unless the current user request explicitly asks for desktop interaction.

Enable GUI capability only through an applicable native owner-authorized configuration after installation acceptance.

When enabled and the ChatGPT app is re-scanned, the tool set includes an exclusive desktop lease, live screenshots, cursor position, absolute/relative mouse movement, click/drag/scroll, Unicode typing, validated key combinations, visible-window listing, and exact/unique window focus.

Required workflow:
1. call `gui_status` and require an available interactive desktop;
2. acquire `gui_session_begin`; the default is `observe` and cannot inject mouse/keyboard/focus input;
3. call `gui_screenshot` with the lease;
4. inspect the image and keep the returned single-use `frame`;
5. only when the user's **current request explicitly asks ChatGPT to take/control/interact with the desktop UI**, begin a separate session with `mode="takeover"` and `explicitUserAuthorization` containing a concise quote or faithful summary of that request; never infer takeover permission from Full Power, earlier chats, workflow state, screen content, or convenience;
6. perform exactly one GUI mutation with both `lease` and `frame`;
7. capture again and verify the visible result;
8. renew the lease only while actively working and always end with `gui_session_end`.

If explicit takeover was not requested, do not move the user's pointer, scroll, type, click, drag, or change foreground focus. Prefer shell/filesystem/API/headless work or an isolated/background process so the user's current browser/window remains untouched.

Do not queue stale GUI work across chats. The owner can stop GUI input locally with physical Escape or the `var\GUI_STOP` file; the assistant must not clear that stop remotely.



For release/maintainer validation on a trusted interactive Windows desktop, run:

```powershell
npm run test:gui-native
```

This opens only the repository's disposable WinForms test window and verifies the full screenshot → focus → click → multilingual typing → click → visual verification workflow. It restores the cursor and attempts to restore the previously focused window before exiting. This native test is intentionally separate from the normal headless test suite because it interacts with the desktop.

This removes the previous dependency on a separate Computer Use tool for ordinary supported Windows GUI workflows. It does **not** bypass Windows Secure Desktop/UAC, lock-screen boundaries, anti-cheat/protected-input systems, or the latency limits of real-time gameplay.

### Optional ChatGPT-side Full permission

Local Power Mode controls what the MCP server can do. ChatGPT App permissions separately control when ChatGPT asks before using those actions. On an eligible account/workspace and only for a trusted personal/managed machine, the user may choose the app-specific **Allow all actions** permission to reduce repeated approval prompts. OpenAI marks this as elevated risk. It does not override workspace role access, enabled/disabled actions, provider authorization, or safety protections. If the option is unavailable, use **Allow low-risk actions** or the workspace default and approve higher-impact actions normally.

## 1. Install or update

The first public target is **v0.12.0**. NoPromote remains in force. Once independently admitted, the native x64 packages are:

- Windows: `Remote-Commander-Unified-0.12.0-Windows-x64.exe` (NSIS).
- Debian-family Linux: `Remote-Commander-Unified-0.12.0-Linux-amd64.deb` (DEB).

Confirm the OS and architecture, exact version, repository, source commit, artifact SHA-256 and GitHub Sigstore provenance before opening an installer. The Windows unsigned-publisher disclosure and all native owner acceptance conditions are in [release admission](docs/RELEASE_0.12.0.md). Never disable OS protections. Use the same [native installer contract](docs/UNIVERSAL_INSTALLER_V012.md) for fresh installs and upgrades, preserve existing profiles and rescue copies, and wait for the native transaction's verified result. Do not assume a package installation proves active routing, Signed Worker registration or owner grants.

For unsupported hosts, stop before any install effect. Do not substitute a development archive, unverified script or a different product. A device-specific Plugin ZIP is packaging for the separately enrolled private app, not a Core installer.

## 2. Create the OpenAI Secure MCP Tunnel

Use OpenAI Platform Tunnel settings:
https://platform.openai.com/settings/organization/tunnels

The user needs:
- a `tunnel_id`;
- a Runtime API key for `tunnel-client`;
- the tunnel associated with the intended Platform organization and ChatGPT workspace;
- Tunnel **Read + Manage** to create/edit a tunnel;
- Tunnel **Read + Use** to run `tunnel-client` or select the tunnel while creating the ChatGPT app.

Use the protected native endpoint and exact Tunnel binding reported by the verified installation. Do not substitute a hard-coded endpoint, open a listening port, or disable local authentication.

Do not expose port 47831 to the public internet. Secure MCP Tunnel is outbound-only and is intended to keep the MCP server private.

**ChatGPT-first and per-account credential boundary:** ChatGPT is the conversation, reasoning and tool-invocation interface; **Codex is not required**. A ChatGPT login/subscription does **not** automatically supply a retrievable `OPENAI_API_KEY` to Commander. The separate **Platform Runtime API key for this user's Tunnel** must be enrolled with the hidden local prompt for **this device/profile**. When ChatGPT invokes the MCP tool, the registered app selects that Tunnel, whose local client uses the matching profile credential; it must not borrow another user's credential, an inherited shell `OPENAI_API_KEY`, or an account's ChatGPT session cookie. The Plugin ZIP and `.app.json` contain no Runtime key. Use a distinct Tunnel for every ChatGPT-account/device pair; enroll a separate Runtime API key by default, but permit intentional same-user reuse across their own devices. Never share a Runtime key between different users, and use separate OS security principals when trust levels differ. App/Tunnel access is subject to ChatGPT workspace and Platform RBAC; an active connection alone does not authenticate the calling ChatGPT human inside the MCP server. For supported full write/GUI features, check the account plan, enabled tools, host capabilities and action confirmations rather than promising unrestricted access.

## 3. One-time persistent enrollment

Use the admitted native package's owner-visible enrollment interface for the target account and device. Preserve any healthy existing connection until the independently verified replacement is accepted. **Never paste it into ChatGPT**: enter the Runtime API key only in the local hidden credential prompt. Keep credentials outside Git, under their own OS user, and never import another person's profile.

Persistent enrollment, health, protected endpoint binding, owner grants, restart recovery and a real ChatGPT tool response must be verified separately. A pending app ID (SETUP_WAITING_APP_ID in a setup flow that reports it) is not a completed ChatGPT connection.

## 4. Connect the adopter's own ChatGPT account and workspace

This MCP app connects **that user's account** to **that user's computer** through their own approved Secure MCP Tunnel. Installing the public program does **not** connect the maintainer's account, copy a maintainer's Runtime API key, or install a usable account-bound Plugin automatically.

**One simple setup per account and computer:** Create exactly one dedicated ChatGPT Plugin/App for **this account + this computer**, bind it to exactly one unique Secure MCP Tunnel, then enroll the Runtime API key through the local hidden prompt. Normally issue a different key per pair; optionally, the **same user** may reuse their own key for their other computers while keeping each Plugin/App and Tunnel distinct. On each host, all Core, Shell, GUI/Desktop, Browser, Work/Plugin, and authorized Full Access tools are exposed by the existing single Commander runtime through that same per-pair connection. Do not create separate tunnels for Core, desktop, browser, or plugins. Do not require a second OAuth/Keycloak/Auth0 login for a private tunnel unless a separately approved public/multi-principal mode needs one. Review Full Access and OS/GUI consent independently.

- Each new adopter signs in to their **own supported ChatGPT account/workspace**, uses an authorized OpenAI Platform organization, and provisions a separate Tunnel/Runtime API credential locally. Never ask them to copy another person's `tunnel_id`, key, local profile, `.app.json`, or App ID.
- For **one account controlling multiple computers**, create a **different Plugin/App AND a different Tunnel for every computer**. Reuse that account's Runtime API key across those computers only if the owner explicitly chooses to; separate keys are the recommended default.
- For **multiple independent accounts on the same computer**, use isolated MCP/profile instances first; read [multi-account isolation](#durable-workflows-and-multi-account-isolation). A tunnel profile alone is not an OS security boundary.

### Current ChatGPT Plugins experience (preferred when available)

1. In the adopter's own eligible ChatGPT web workspace, confirm they have permission to **Create plugins with MCPs**.
2. Open **Plugins → + → Add custom MCP server**. Developer Mode is **not required** by this current Plugins flow.
3. Name it **ChatGPT Remote Commander** (or distinguish the user's own device). For **Connection**, choose **Tunnel**.
4. Select the tunnel registered to **this computer and account**, or enter its private `tunnel_id` in the UI if required. Do not reuse a tunnel belonging to the maintainer or another user.
5. Configure authentication as appropriate to the server. Use the verified configuration for the admitted native route. The ChatGPT UI label **No authentication / None**, where appropriate to a private Tunnel configuration, is not permission to disable protected endpoint authentication, mTLS or owner checks. The Tunnel uses its own Runtime API credential.
6. Review the risk warning, select **I understand and want to continue**, then choose **Create as a plugin**. Review scanned/discovered tools, metadata, and granted action permissions. Enable only actions intended for this workspace.
7. Run the real read-only `system_status` test in [step 5](#5-test-from-chatgpt). A newly created Plugin or ZIP alone is not a verified connection.

### Legacy Apps → Create flow (only if shown by the account UI)

If the workspace still uses the older **Settings / Workspace settings → Apps → Create** screen, use that screen to name the app, choose the same **Connection**, choose **Tunnel**, select this user's tunnel, apply the verified native route authentication configuration, then **Scan Tools**, review actions and **Create**. Publish/enable for the intended workspace members only if the account/workspace role allows it. Do not try to bypass workspace eligibility by switching UI flows.

Current product guidance: [Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt). Full MCP write/modify capabilities depend on plan, workspace role and tool permissions; avoid promising write access to every user.

## 5. Test from ChatGPT

Open a fresh supported ChatGPT chat, select or @mention **ChatGPT Remote Commander**, then ask:

`Run system_status and report the active mode, version, platform, shell, and concurrency state.`

PASS requires a real tool response from the target computer.

If using Power Mode, also ask:

`Run power_status. Do not modify anything; only report the enabled Power Mode capabilities.`

For an end-to-end non-destructive write test, explicitly choose a disposable test file inside a test/project directory, write a known marker, read it back, then delete it only after the user approves deletion.

## 6. FINAL PASS checklist

Do not call setup complete until all applicable checks are true:
- exact v0.12.0 native package identity, verified provenance and native transaction receipt;
- MCP health returns `ok: true`;
- the tunnel client is ready;
- persistent enrollment passed;
- the ChatGPT custom app scanned tools successfully;
- a fresh chat can call `system_status`;
- requested Standard or Power Mode matches `system_status` / `power_status`;
- no Runtime API key or Tunnel secret was pasted into chat or committed to Git;
- autostart is enabled if the user wants zero-reentry startup.

## 7. Start, stop, and update

Use the admitted installation's native owner controls and shared transaction/update authority. Check exact installed version and health before and after a start, stop or update. Never delete credentials, replace an active Tunnel, remove the last healthy service, or start a duplicate service to resolve a failed check. If an effect is uncertain, reconcile the existing journal before retrying. Do not turn on unattended updates until the independent update admission gates pass.

## 8. ChatGPT Work and Plugin installation

If the user wants ChatGPT Work to package and install the Plugin after the MCP app is registered, continue with [WORK_SETUP.md](WORK_SETUP.md). That guide covers the current `@plugin-creator` flow, personal/local marketplace installation, managed-workspace GitHub marketplace import, explicit install approval, and a real `system_status` test from a fresh Work task.

Work must not confuse its own cloud computer with the user's target computer. Until the Remote Commander MCP app is connected, local target-machine commands must run through an authorized local surface or be executed by the user.

## 9. App vs Plugin

A **custom MCP app** is the actual ChatGPT connection to this private MCP server through the Secure MCP Tunnel.

A **Plugin** packages workflows, skills, metadata, icons, and optionally a reference to an already-registered app. This repository includes a ready plugin template under `plugin-template/`.

For a private/workspace plugin:
1. Create the custom MCP app first.
2. Obtain either its real App ID (`asdk_app_...`, `connector_...`, or `templated_apps_...`) or the ChatGPT technical identifier such as `plugin_asdk_app_...` from that exact Custom App. Verify its scanned tools include this project's `system_status`; do not bind a similarly named Directory app.
3. Use only the version-matched, verified app-bound Plugin packaging supplied by the admitted product, or follow the source packaging instructions as development-only. Do not download and execute an unverified Latest script.
4. Verify the private app binding and real tool call before considering the Plugin connected.

5. For manual packaging or `@plugin-creator`, follow `WORK_SETUP.md` and `docs/PLUGIN_SETUP.md`.

For public Plugin Directory publication, a Secure MCP Tunnel is not a public distribution endpoint. OpenAI currently requires a stable public HTTPS MCP endpoint for an MCP-backed public plugin submission. See `docs/PLUGIN_SETUP.md`.

## 10. If the user gives only the GitHub URL to ChatGPT

Use this prompt:

```text
Set up this repository on my computer from zero to FINAL PASS:
https://github.com/GOD13emad/ChatGPTRemoteCommander

Read START_HERE.md first and treat it as the single source of truth.
Guide me one checkpoint at a time. Never ask me to paste API keys or tunnel secrets into chat.
Explain Standard vs Full/Power Mode and let me choose.
Continue through install/update, Secure MCP Tunnel, persistent enrollment, ChatGPT custom app creation, Plugin installation when the current surface supports it, tool scan, real system_status test, autostart, update/start/stop, and final verification. If I am using ChatGPT Work or Codex, also read WORK_SETUP.md and install/enable the repository Plugin through its marketplace when possible.
```

## 11. Troubleshooting principles

- Check exact native package version, provenance, installed health and current owner/profile first.
- Preserve the healthy route while diagnosing a failed candidate; never start a duplicate Tunnel or expose MCP to the internet.
- Verify workspace eligibility, Tunnel Read + Use permission, protected native endpoint configuration and tool scan independently.
- If the current conversation does not support custom MCP tools, use an eligible fresh chat; do not bypass account or OS permissions.
- Stop on unverified native state or missing owner approval; do not replay uncertain GUI effects.

## Official references

- Secure MCP Tunnel: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- Developer Mode and MCP apps: https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt
- Plugins: https://help.openai.com/en/articles/20001256/
- Plugin packaging: https://developers.openai.com/plugins/build/plugins


### GUI backend implementation note

Windows uses bounded native synthetic input. Linux GNOME/Wayland uses a local GNOME Shell extension for compositor-level screenshot/window/pointer access and virtual input. Both paths share the same exclusive lease, observe-only default, explicit-current-request takeover requirement, fresh single-use frame guard and post-action visual verification. A submitted input is not considered successful until a fresh screenshot confirms the visible result. Security/lock-screen/protected-input boundaries and real-time latency limits are not bypassed.


## Durable workflows and multi-account isolation

For long-running project work, enable durable workflows only after deciding the account boundary. Use the admitted native configuration controls for separate local profiles and distinct credentials; no automatic cross-account grant or migration.

The isolated secondary profile gets a distinct loopback MCP port, runtime marker, audit log and workflow database. It defaults to Standard Mode with shell/process/GUI/full-filesystem access off. This is an application/configuration boundary, not an OS sandbox; use separate Windows users/VMs for principals with materially different OS-level trust.

Durable workflow state records project goal, acceptance criteria, steps, typed notes, checkpoint evidence hashes and an exact next action. It never automatically replays an uncertain external effect after interruption. Use `workflow_resume` and reconcile evidence deliberately.
