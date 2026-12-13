import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compileBoundedShellBlockPattern, commandWithinPatternLimit } from '../src/shell-block-regexp-policy.mjs';

test('existing owner deny patterns keep matching semantics', () => {
  for (const [pattern, command] of [
    ['shutdown','SHUTDOWN /s'],
    ['Restart-Computer','Restart-Computer -Force'],
    ['(^|\\s)(reboot|poweroff|halt)(\\s|$)','sudo reboot -f'],
    ['systemctl\\s+(reboot|poweroff|halt)','systemctl   poweroff'],
    ['.*','anything']
  ]) assert.equal(compileBoundedShellBlockPattern(pattern).test(command), true, pattern);
  assert.equal(compileBoundedShellBlockPattern('^shutdown').test('echo shutdown'),false);
});

test('potentially catastrophic, unsupported and invalid patterns fail closed', () => {
  for (const raw of [
    '^(a+)+$','(a|aa)+$','a*a*$','^(?:a+)+$', '(?=a)a+', '(a)\\1',
    '[','foo.*bar','x'.repeat(257),'',null,{},['a'],123
  ]) assert.throws(()=>compileBoundedShellBlockPattern(raw),/SHELL_BLOCK_PATTERN_UNSAFE/);
});
test('large commands never enter owner regex evaluator',()=>{
  assert.equal(commandWithinPatternLimit('pwd'),true);
  assert.equal(commandWithinPatternLimit('x'.repeat(8193)),false);
  assert.equal(commandWithinPatternLimit(Buffer.alloc(30)),false);
});
test('both Power Mode paths use fail-closed shared helper',()=>{
  for(const f of ['src/power-tools.mjs','src/power-tools-v0.3.mjs']){
    const s=readFileSync(new URL('../'+f,import.meta.url),'utf8');
    assert.match(s,/compileBoundedShellBlockPattern\(raw\)/);
    assert.match(s,/commandWithinPatternLimit\(command\)/);
    assert.doesNotMatch(s,/new RegExp\(raw, 'i'\)/);
  }
});


test('bounded shell deny policy compiles only static matchers, never user-derived RegExp', () => {
  const code=readFileSync(new URL('../src/shell-block-regexp-policy.mjs',import.meta.url),'utf8');
  assert.doesNotMatch(code,/new RegExp\s*\(/);
  assert.equal(compileBoundedShellBlockPattern('shutdown').test('SHUTDOWN /s'),true);
  assert.equal(compileBoundedShellBlockPattern('^shutdown$').test('shutdown'),true);
  assert.equal(compileBoundedShellBlockPattern('^shutdown$').test('echo shutdown'),false);
  assert.equal(compileBoundedShellBlockPattern('^shutdown').test('shutdown /s'),true);
  assert.equal(compileBoundedShellBlockPattern('shutdown$').test('echo shutdown'),true);
  assert.equal(compileBoundedShellBlockPattern('shutdown$').test('shutdown /s'),false);
  assert.throws(()=>compileBoundedShellBlockPattern('^(shutdown|halt)$'),/SHELL_BLOCK_PATTERN_UNSAFE/);
  assert.equal(compileBoundedShellBlockPattern('.*').test(''),true);
  assert.equal(compileBoundedShellBlockPattern('.+').test(''),false);
});
