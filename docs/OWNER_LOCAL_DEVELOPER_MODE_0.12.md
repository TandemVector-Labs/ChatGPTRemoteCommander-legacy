# Core 0.12 — owner-local FULL_POWER development (dev.54)

This path supports developing all local Core tools before production
Tunnel/J01/Worker cutover. It uses the host owner's already-authorized
FULL_POWER configuration.

- Linux non-root only, HTTP host must be 127.0.0.1.
- Explicit owner-pinned config opt-in: "ownerLocalDevelopmentIpc": {"enabled": true}, in the OS-owner-controlled configuration file. Ambient REMOTE_COMMANDER_OWNER_LOCAL_DEV_IPC is no longer an authorization source and cannot enable the socket.
- Unix socket: /run/user/<uid>/rc012-owner-dev-<profile>.sock.
- Same-UID private socket permissions 0600, private user runtime directory.
- Calls use normal Core tools/list and tools/call: schema/capability/OS-token
  gates remain. Mutating tool calls need unique requestId values.
- Privileged legacy TCP /mcp stays quarantined (403).
- No public/Tunnel endpoint, OS elevation, worker auto-grant, signer override,
  native owner impersonation or fleet promotion.
- Normal stop removes only its own inode-checked socket. Crash restart
  recovers only an already-dead same-UID Unix socket.
- Self-contained real Linux host acceptance:
  tools/qa-owner-local-full-power-dev-linux.sh.
  It launches a disposable Core and verifies the real tool catalog,
  system_status, a benign run_shell, and TCP denial.

This is a LOCAL developer transport, not proof that the production Core is
cut over. Production requires authenticated signed/revocable Worker policy,
release checks and real first-host acceptance before fleet migration.
