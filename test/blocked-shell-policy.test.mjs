import test from 'node:test';
import assert from 'node:assert/strict';
import {assertAllowedShellCommand} from '../src/blocked-shell-policy.mjs';

test('trusted literal and legacy shutdown patterns retain required blocks',()=>{
 const patterns=['shutdown','Restart-Computer','Stop-Computer','logoff',
  '(^|\\s)(reboot|poweroff|halt)(\\s|$)',
  'systemctl\\s+(reboot|poweroff|halt)'];
 for(const command of ['shutdown -h now','RESTART-computer -Force','logoff',
  'echo safe; reboot now','sudo systemctl poweroff']){
   assert.throws(()=>assertAllowedShellCommand(command,patterns),/command blocked by policy/);
 }
 for(const command of ['git status --short','printf hello','echo safe && ls']){
   assert.equal(assertAllowedShellCommand(command,patterns),command);
 }
});
test('restricted policy wildcard denies all shell commands',()=>{
 assert.throws(()=>assertAllowedShellCommand('git status',['.*']),/command blocked by policy/);
});
test('unknown patterns and invalid data fail closed, never silently grant shell',()=>{
 for(const pattern of ['(a+)+$', '^shutdown$', 'hello(?=world)', '', 'x'.repeat(200), 7]){
   assert.throws(()=>assertAllowedShellCommand('git status',[pattern]),/SHELL_BLOCKED_POLICY_/);
 }
 assert.throws(()=>assertAllowedShellCommand('git status',{}),/SHELL_BLOCKED_POLICY_INVALID/);
});
test('literal policies are case-insensitive and do not evaluate regex metacharacters',()=>{
 assert.throws(()=>assertAllowedShellCommand('git Protected', ['protected']),
   /command blocked by policy/);
 assert.equal(assertAllowedShellCommand('git status',['other-command']),'git status');
 assert.throws(()=>assertAllowedShellCommand('fooXbar',['foo.bar']),
   /SHELL_BLOCKED_POLICY_UNSUPPORTED_PATTERN/);
});
