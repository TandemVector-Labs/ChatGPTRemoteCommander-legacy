import {isVerifiedSyntheticNotionBearer,isVerifiedHistoricalPrivateKeyLiteral}
  from './security-audit-history.mjs';

export const MAX_HISTORY_LINE_BYTES = 16 * 1024 * 1024;

// Scan complete Git history without buffering the entire potentially multi-GB patch.
// Lines are bounded; anything above the bound fails closed instead of being skipped.
export function makeHistoryScanner(rules,{lineLimit=MAX_HISTORY_LINE_BYTES}={}) {
  const hits = new Set();
  let pending = '', pendingBytes = 0, preceding = '', currentCommit = null, currentFile = null;
  if (!Number.isSafeInteger(lineLimit) || lineLimit < 1 || lineLimit > MAX_HISTORY_LINE_BYTES)
    throw new Error('SECURITY_AUDIT_HISTORY_LIMIT_INVALID');
  function scanLine(line) {
    // Git emits immutable commit boundaries and per-file diff headers.
    // Keep provenance while streaming; never buffer full history or raw hits.
    const commit = /^commit ([0-9a-f]{40})(?:\r?\n|$)/.exec(line);
    if (commit) { currentCommit = commit[1]; currentFile = '(commit metadata)'; }
    const changedFile = /^diff --git a\/(.+?) b\/(.+?)\r?\n?$/.exec(line);
    if (changedFile) {
      const candidate = changedFile[2];
      currentFile = /^[a-zA-Z0-9._/-]{1,128}$/.test(candidate)
        ? candidate : '(nonstandard path)';
    }
    const sample = preceding + line;
    for (const [name, pattern] of rules) {
      const flags = pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g';
      const finder = new RegExp(pattern.source, flags);
      // A PEM header marker has no cross-line tokens; evaluating the current
      // line avoids re-reporting a fingerprinted literal from the lookbehind.
      const scanText=name==='Private key block'?line:sample;
      for (const match of scanText.matchAll(finder)) {
        const origin={commit:currentCommit,file:currentFile};
        if (isVerifiedSyntheticNotionBearer(name, match[0], origin)) continue;
        if (isVerifiedHistoricalPrivateKeyLiteral(name,line,origin)) continue;
        hits.add(name);
      }
    }
    preceding = sample.slice(-512);
  }
  return {
    write(text) {
      if (typeof text !== 'string')
        throw new Error('SECURITY_AUDIT_HISTORY_CHUNK_INVALID');
      let cursor = 0;
      while (cursor < text.length) {
        const lf = text.indexOf('\n', cursor);
        const end = lf < 0 ? text.length : lf + 1;
        const units = end - cursor;
        // Reject before copying or scanning a complete newline-terminated line.
        // UTF-8 bytes are at least the number of UTF-16 code units.
        if (pendingBytes + units > lineLimit)
          throw new Error('SECURITY_AUDIT_HISTORY_LINE_TOO_LONG');
        const part = text.slice(cursor, end);
        const bytes = Buffer.byteLength(part, 'utf8');
        if (pendingBytes + bytes > lineLimit)
          throw new Error('SECURITY_AUDIT_HISTORY_LINE_TOO_LONG');
        pending += part;
        pendingBytes += bytes;
        if (lf >= 0) {
          scanLine(pending);
          pending = '';
          pendingBytes = 0;
        }
        cursor = end;
      }
    },
    finish() {
      if (pending) { scanLine(pending); pending = ''; pendingBytes = 0; }
      return hits;
    }
  };
}
