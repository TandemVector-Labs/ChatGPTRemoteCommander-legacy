// CodeQL js/regex-injection: never compile an owner/config-derived regex
// with native RegExp. Preserve the source-reviewed legacy shutdown matchers;
// accept literal terms with linear-time matching. Unknown regex syntax fails
// closed rather than silently removing a configured command restriction.
const SHUTDOWN_WORDS = /(^|\s)(reboot|poweroff|halt)(\s|$)/i;
const SYSTEMCTL_SHUTDOWN = /systemctl\s+(reboot|poweroff|halt)/i;
const LITERAL_POLICY = /^[A-Za-z0-9][A-Za-z0-9 _/:-]{0,127}$/;

export function assertAllowedShellCommand(command, patterns) {
  if (typeof command !== 'string' || !command.trim()) {
    throw new Error('command is required');
  }
  if (!Array.isArray(patterns)) throw new Error('SHELL_BLOCKED_POLICY_INVALID');
  for (const raw of patterns) {
    if (typeof raw !== 'string' || raw.length === 0 || raw.length > 128) {
      throw new Error('SHELL_BLOCKED_POLICY_INVALID');
    }
    let blocked;
    if (raw === '.*') blocked = true;
    else if (raw === '(^|\\s)(reboot|poweroff|halt)(\\s|$)') {
      blocked = SHUTDOWN_WORDS.test(command);
    } else if (raw === 'systemctl\\s+(reboot|poweroff|halt)') {
      blocked = SYSTEMCTL_SHUTDOWN.test(command);
    } else if (LITERAL_POLICY.test(raw)) {
      blocked = command.toLowerCase().includes(raw.toLowerCase());
    } else {
      // Unrecognized legacy patterns require explicit safe-policy migration.
      // Denying all commands is preferable to ignoring an intended block.
      throw new Error('SHELL_BLOCKED_POLICY_UNSUPPORTED_PATTERN');
    }
    if (blocked) throw new Error('command blocked by policy: '+raw);
  }
  return command;
}
