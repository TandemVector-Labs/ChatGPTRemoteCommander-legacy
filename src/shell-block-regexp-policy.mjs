/**
 * Deterministic owner Shell deny-policy matchers with no dynamic RegExp.
 *
 * Existing owner default command denies are precompiled as static patterns.
 * Plain case-insensitive literals and simple ^ / $ anchors are supported
 * without a regular expression engine. Any other legacy regex syntax fails
 * closed, rather than evaluating a potentially exponential user pattern.
 *
 * This deliberately narrows the accepted configuration grammar. A custom
 * complex regex owner policy requires explicit review/migration; on unknown
 * syntax the command must not run.
 */
const MAX_PATTERN_CHARS=256;
const MAX_COMMAND_BYTES=8192;
const REGEX_SPECIAL='\\^$.*+?()[]{}|';
const REBOOT_TOKEN=/(^|\s)(reboot|poweroff|halt)(\s|$)/i;
const SYSTEMCTL_POWER=/systemctl\s+(reboot|poweroff|halt)/i;
const ONE_CHAR=/./;

function reject(){throw new Error('SHELL_BLOCK_PATTERN_UNSAFE');}

export function commandWithinPatternLimit(command){
  return typeof command==='string'
    && Buffer.byteLength(command,'utf8')<=MAX_COMMAND_BYTES;
}

function checkedMatcher(predicate){
  return Object.freeze({
    test(command){
      if(!commandWithinPatternLimit(command))
        throw new Error('SHELL_BLOCK_COMMAND_TOO_LONG');
      return predicate(command);
    }
  });
}

export function compileBoundedShellBlockPattern(raw){
  if(typeof raw!=='string'||!raw||raw.length>MAX_PATTERN_CHARS)reject();

  // These two exact, historically supported policy patterns are static and
  // linear time; dynamic lookalikes are NOT interpolated into a regex.
  if(raw==='(^|\\s)(reboot|poweroff|halt)(\\s|$)')
    return checkedMatcher(command=>REBOOT_TOKEN.test(command));
  if(raw==='systemctl\\s+(reboot|poweroff|halt)')
    return checkedMatcher(command=>SYSTEMCTL_POWER.test(command));
  if(raw==='.*'||raw==='^.*$')
    return checkedMatcher(()=>true);
  if(raw==='.+ '||raw==='^.+ $') reject();
  if(raw==='.+'||raw==='^.+$')
    return checkedMatcher(command=>ONE_CHAR.test(command));

  const start=raw.startsWith('^'),end=raw.endsWith('$');
  const literal=raw.slice(start?1:0,end?-1:undefined);
  if(!literal)reject();
  for(const ch of literal)if(REGEX_SPECIAL.includes(ch))reject();
  const folded=literal.toLowerCase();
  return checkedMatcher(command=>{
    const value=command.toLowerCase();
    if(start && end)return value===folded;
    if(start)return value.startsWith(folded);
    if(end)return value.endsWith(folded);
    return value.includes(folded);
  });
}
