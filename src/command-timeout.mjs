// Reject malformed execution policy before a process is spawned.
// Node timers coerce values above 2^31-1 to 1 ms; keep a conservative cap.
const MAX_NATIVE_COMMAND_MS = 1_800_000;
export function boundedCommandTimeout(requested, configured, fallback = 300_000) {
  const policy = configured == null ? fallback : configured;
  if (!Number.isSafeInteger(policy) || policy < 1_000) throw new Error('COMMAND_TIMEOUT_POLICY_INVALID');
  const policyMs = Math.min(policy, MAX_NATIVE_COMMAND_MS);
  if (requested == null) return policyMs;
  if (!Number.isSafeInteger(requested) || requested < 1_000) throw new Error('COMMAND_TIMEOUT_INVALID');
  return Math.min(requested, policyMs);
}
