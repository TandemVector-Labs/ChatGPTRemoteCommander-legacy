# Prompt for ChatGPT Work

Paste the block below into ChatGPT Work after opening the GitHub repository.

```text
Set up and finalize ChatGPT Remote Commander from:
https://github.com/GOD13emad/ChatGPTRemoteCommander

Read START_HERE.md first and use it as the single source of truth.
Also read WORK_SETUP.md before packaging or installing the Plugin.

Work checkpoint-by-checkpoint until FINAL PASS.
Explain Standard versus Full/Power Mode and let me choose.
Never ask me to paste Runtime API keys, tunnel credentials, bearer tokens, or private keys into chat.
Use the exact admitted v0.12.0 native package and independently verified provenance. The current source is NoPromote; stop before a live install if release admission is incomplete.
Do not make network, firewall, VPN, DNS, reboot, shutdown, or logoff changes unless I explicitly request them.
For live GUI tasks on Windows, first check whether the registered app exposes `gui_status` and `gui_screenshot`. If present, use Remote Commander's built-in screenshot/mouse/keyboard GUI tools and verify outcomes with screenshots. If absent, use native Computer Use only as an available fallback. Do not claim success for protected or real-time targets without visual evidence.

After the MCP app is registered and system_status works:
1. if you have an authorized command path to the target computer, use the independently verified local template and version-matched install-work-plugin.ps1/.sh only if Work/Codex installation is separately approved, with the exact registered plugin_asdk_app... technical ID; never fetch unqualified Latest assets;
2. otherwise use @plugin-creator with the registered plugin_asdk_app... technical ID;
3. name the Plugin ChatGPT Remote Commander and include the supplied skill/icon/logo assets;
4. create or use a personal marketplace entry;
5. validate that .app.json contains the underlying asdk_app_/connector_/templated_apps_ ID, never the plugin_ wrapper;
6. offer/install the Plugin through the normal ChatGPT install flow;
7. open a fresh Work task and verify system_status through the installed Plugin/app.

Do not call the job complete until the machine, tunnel, app, Plugin, installation, and real tool invocation all pass.
```
