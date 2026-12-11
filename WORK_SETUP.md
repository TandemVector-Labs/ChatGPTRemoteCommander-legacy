# WORK_SETUP — ChatGPT Work / Codex guided setup

Use this file when the user gives ChatGPT Work or Codex the repository URL and asks it to complete setup, create/install the Plugin, and reach a real FINAL PASS.

Repository:
https://github.com/GOD13emad/ChatGPTRemoteCommander

## Mandatory handoff choice

This guide is used **only after the user explicitly chooses Work/Codex for the current task**. Remote Commander never silently moves a task out of the current ChatGPT conversation. Local Codex launch is a separate, default-deny path permitted only when an explicitly authorized Full-Power owner policy is active and the current user request explicitly asks for Codex.

If an assistant working through Remote Commander believes Work or Codex would materially help, it must ask in the current chat before any handoff:

1. **Move to Work/Codex**
2. **Continue in this chat with Remote Commander**

The default is to continue in the current chat. Full Power, an installed/logged-in Codex CLI, old Project Engine configuration, prior approval on another task, or silence is not handoff consent. If the user selects Work/Codex, the handoff happens outside Remote Commander; Commander still does not spawn Codex.

## Authority

Read `START_HERE.md` first. It is the machine/tunnel/app source of truth. This file adds the Work/Plugin path.

Do not confuse Work's cloud computer with the user's target computer. Until the Remote Commander MCP app is connected, target-machine commands must run through an authorized local surface or be executed by the user.

Never request Runtime API keys, tunnel credentials, bearer tokens, or private keys in chat. Secrets are entered only in local hidden prompts.

## 1. Complete machine + tunnel + app setup

Work should:
1. explain Standard versus Full/Power Mode and let the user choose;
2. follow the exact native v0.12.0 package and release admission in `START_HERE.md`; current source is NoPromote;
3. verify package provenance, native transaction receipt, MCP health, and requested mode;
4. guide Secure MCP Tunnel creation and persistent enrollment;
5. create the ChatGPT custom MCP app with Connection = Tunnel;
6. use the verified protected native endpoint authentication configuration; never disable mTLS or owner checks;
7. run Scan Tools;
8. verify a real `system_status` call from a fresh supported chat/Work task.

Full/Power Mode is for a trusted computer. It enables full filesystem access, shell execution, process control, binary operations, recursive search, backups, and persistent terminals. It is not an OS sandbox.

### GUI Control in Work

When Windows GUI Control is enabled and the custom MCP app has been re-scanned, Work can control the authorized desktop through Remote Commander itself.

Work must use the coordination protocol: `gui_status → gui_session_begin → gui_screenshot(lease) → one action(lease+frame) → gui_screenshot(lease) → verify → gui_session_end`. `gui_session_begin` is observe-only by default. Mouse/keyboard/scroll/focus actions require `mode="takeover"` plus `explicitUserAuthorization`, and Work may request that mode only when the user's current request explicitly asks it to take/control/interact with the desktop UI. Work must not decide on its own to take the user's mouse or foreground browser/window; prefer headless, shell/API, filesystem, or isolated/background alternatives. Frames are short-lived and single-use; never replay an action after a timeout or uncertain native result. If another chat holds the lease, report the busy state rather than stealing or polling aggressively.

A separate Computer Use capability is no longer required for ordinary supported Windows GUI workflows. Keep native Computer Use as an optional fallback only when it actually reaches the same authorized computer. Never clear `var\GUI_STOP` remotely, and do not claim success for Secure Desktop/UAC, lock screen, anti-cheat/protected input, or real-time gameplay without visible evidence.

For the least-friction trusted-machine workflow, explain that local Power Mode and ChatGPT App permissions are separate. If the account/workspace exposes an app-specific **Allow all actions** option, the user may explicitly choose it to reduce repeated confirmations. Treat it as elevated risk; do not select it silently. Workspace/action/safety controls still apply.

## 2. Repository Plugin bootstrap

This repository includes:
- `.agents/plugins/marketplace.json`
- `plugin-template/`
- `.codex/config.toml`

For explicitly authorized local ChatGPT Desktop / Codex development only, the source marketplace is a development path, not the admitted public installer:

```bash
codex plugin marketplace add GOD13emad/ChatGPTRemoteCommander --ref main
```

Then install the repository Plugin from that marketplace with:

```bash
codex plugin add chatgpt-remote-commander@chatgpt-remote-commander
```

You can verify it with `codex plugin list`. Reload ChatGPT Desktop if required; the Plugin then appears under the **ChatGPT Remote Commander** marketplace/source. The repository policy marks the local Plugin installed by default and the trusted-project Codex config enables it. Product/workspace policy and explicit user/admin confirmation still take precedence.

## 3. Create the app-bound Plugin in Work

After the registered MCP app exists and its tool scan passes, obtain its technical identifier from the ChatGPT developer/plugin UI.

For the Work `@plugin-creator` workflow, OpenAI currently documents using the technical identifier shown as `plugin_asdk_app_...`.

In ChatGPT Work, run:

```text
@plugin-creator create a plugin for ChatGPT and Codex using my MCP server.
Use REGISTERED_PLUGIN_ASDK_APP_ID and name it ChatGPT Remote Commander.
Use the workflow skill and icon/logo assets from:
https://github.com/GOD13emad/ChatGPTRemoteCommander/tree/main/plugin-template
Include a personal marketplace entry so I can install and test it locally.
Keep the existing MCP app connection and authentication settings unchanged.
Do not include any Runtime API key, tunnel credential, bearer token, or private key.
```

Replace `REGISTERED_PLUGIN_ASDK_APP_ID` with the actual `plugin_asdk_app_...` identifier for the already-registered MCP app.

Work should review the generated package:
- `.app.json` maps to the correct registered app;
- the plugin manifest references `./.app.json`;
- the Remote Commander skill is included;
- icon/logo assets are included;
- no secret is embedded.

## 4. Device-specific Plugin ZIP for direct workspace upload

For the simplest multi-computer deployment, after the custom app exists run the local device builder on each computer. It creates a complete ZIP whose plugin name, display name, brand color and generated icon/logo are stable for that machine/profile and different from other computers.

Windows: `build-device-plugin.ps1 -AppId "asdk_app_..."`

Linux: `build-device-plugin.sh --app-id asdk_app_...`

The ZIP contains no Runtime API key or Tunnel ID. It references the already-registered custom app only through `.app.json`. Eligible workspace owners/admins can upload it from **Admin → Plugins → Add → Upload plugin** when that control is available. App access/authorization remains separate from Plugin installation.

If the same ChatGPT account is connected to multiple computers, create/scan one tunnel-backed custom app per target and run the builder on each target. The resulting Plugins are intentionally distinct so the user can choose the correct computer without ambiguous identical names or icons.

## 5. Install the generated Plugin

If plugin-creator created a personal marketplace entry:
1. reload ChatGPT if required;
2. open Plugins;
3. select the personal/local marketplace source;
4. select **ChatGPT Remote Commander**;
5. select **Install plugin**.

If Work surfaces an install control in the conversation, it may present that control directly after the user explicitly asked for installation. Do not bypass the product's install confirmation, workspace policy, administrator approval, or app authorization.

After installation, open a fresh Work task and ask:

`@ChatGPT Remote Commander run system_status and report version, mode, platform, shell, and concurrency state.`

For Full/Power Mode, also run read-only `power_status`.

## 6. Managed workspace GitHub marketplace

An eligible workspace admin can import this repository:

1. Workspace settings → Plugins.
2. Add → Import marketplace.
3. Source: `https://github.com/GOD13emad/ChatGPTRemoteCommander`
4. Path: leave empty because `.agents/plugins/marketplace.json` is at repository root.
5. For the public first release, pin the admitted `v0.12.0` tag. Development source sync is not release acceptance.
6. Import the marketplace.
7. Review the imported Plugin and configure installation policy for intended roles.
8. Ensure the custom Remote Commander MCP app is enabled for the same roles.
9. Use **Sync now** when an immediate GitHub refresh is needed.

GitHub marketplace import syncs Plugin content. It does not create the Secure MCP Tunnel, create the MCP app, grant app access, or authenticate users. Workspace import also applies workspace policy rather than blindly trusting repository policy values.

## 7. Preferred one-command app-bound Plugin install

After the custom MCP app exists, use the ID from that exact registered **ChatGPT Remote Commander** app: either its underlying App ID or the technical `plugin_...` identifier shown by ChatGPT. Do not substitute a fuzzy Plugin Directory search result or another remote-control app. Before binding, verify the selected app is the one whose tool scan exposed this project's `system_status`/Remote Commander tools. The installer normalizes `plugin_asdk_app_...` to the underlying `asdk_app_...` required by `.app.json`.

Use the version-matched, independently verified local Plugin template and packaging tools from the admitted product or an exact source-pinned development checkout. NoPromote blocks public installation of the current source. The native Core release contains only the two OS packages; do not assume an additional release ZIP or script is available.

The optional local `install-work-plugin.ps1/.sh` tools require an explicit verified local template source, not an automatic Latest download. They are for the separately approved Work/Codex path only; do not run them as a Core installer or infer permission to launch Codex. Preserve the exact private app ID, owner and profile.

If only manual binding is desired, copy `plugin-template/` privately and run `bind-app.ps1 -AppId "asdk_app_YOUR_ID"` or `bind-app.sh asdk_app_YOUR_ID`.

Do not commit a workspace-specific `.app.json` into this public repository unless that mapping is intentionally public. OpenAI requires the underlying app ID in `.app.json`; a `plugin_asdk_app_...` URL/technical identifier represents the corresponding `asdk_app_...` app.

## 8. Work operating rules after installation

When Full/Power Mode is active, Work can perform substantial tasks such as builds, tests, debugging, project edits, process management, and persistent terminal workflows.

Work must still:
- inspect state before mutation;
- preserve unrelated files;
- use normal product confirmations for important actions;
- avoid DNS/firewall/VPN/network changes unless explicitly requested;
- avoid reboot/shutdown/logoff unless explicitly requested and supported;
- run regression checks after mutation;
- report evidence, not unsupported PASS claims.

## FINAL PASS in Work

Do not stop at Plugin creation. Confirm:
- exact admitted native package and transaction PASS;
- MCP health PASS;
- tunnel ready PASS;
- persistent enrollment PASS;
- custom MCP app Scan Tools PASS;
- repository/plugin package validation PASS;
- Plugin installed, or the product presents the final explicit user/admin install approval;
- a fresh Work task invokes real `system_status`;
- Power users can invoke read-only `power_status`;
- no secrets were pasted into chat or committed;
- update and stop/start flows are documented.

If the current surface cannot complete an install/admin action, state exactly which UI approval remains and complete everything else.

The optional Tunnel MCP Codex Plugin reported by `tunnel-client doctor` is separate from ChatGPT Remote Commander. A `codex_plugin SKIP` does not block this project's Plugin or its Secure MCP Tunnel. Do not make FINAL PASS depend on that optional integration.

Official references:
- https://help.openai.com/en/articles/20001256/
- https://help.openai.com/en/articles/20001504
- https://developers.openai.com/plugins/build/plugins
- https://developers.openai.com/plugins/quickstart


## Durable workflows and multi-account isolation

Use the admitted native configuration authority to establish distinct local profiles and credentials before enabling durable workflows. No automatic cross-account grant or migration.

The isolated secondary profile gets a distinct loopback MCP port, runtime marker, audit log and workflow database. It defaults to Standard Mode with shell/process/GUI/full-filesystem access off. This is an application/configuration boundary, not an OS sandbox; use separate Windows users/VMs for principals with materially different OS-level trust.

Durable workflow state records project goal, acceptance criteria, steps, typed notes, checkpoint evidence hashes and an exact next action. It never automatically replays an uncertain external effect after interruption. Use `workflow_resume` and reconcile evidence deliberately.
