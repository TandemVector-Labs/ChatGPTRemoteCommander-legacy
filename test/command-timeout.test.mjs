import test from 'node:test';
import assert from 'node:assert/strict';
import { boundedCommandTimeout } from '../src/command-timeout.mjs';
test('execution timeout honors policy and timer limits', () => {
  assert.equal(boundedCommandTimeout(undefined, undefined),300000);
  assert.equal(boundedCommandTimeout(undefined, 4000),4000);
  assert.equal(boundedCommandTimeout(5000, 4000),4000);
  assert.equal(boundedCommandTimeout(1000, 4000),1000);
  assert.equal(boundedCommandTimeout(undefined, 2**31),1800000);
  assert.equal(boundedCommandTimeout(2**31, 2**31),1800000);
});
test('malformed policy or request fails before process spawn', () => {
  for (const value of [NaN, Infinity, '300000', -1, 0, 1.5, 999]) {
    assert.throws(()=>boundedCommandTimeout(undefined,value),/COMMAND_TIMEOUT_POLICY_INVALID/);
    assert.throws(()=>boundedCommandTimeout(value,300000),/COMMAND_TIMEOUT_INVALID/);
  }
});
