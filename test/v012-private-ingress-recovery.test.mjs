import test from 'node:test';
import assert from 'node:assert/strict';
import {createProtectedIngressRecovery} from '../src/private-ingress-recovery.mjs';

function fixture(attempt,shouldRetry=()=>true){
  const pending=[],cancelled=[];
  const recovery=createProtectedIngressRecovery({
    attempt,shouldRetry,
    schedule:(callback,ms)=>{
      assert.equal(ms,30000);
      const entry={callback,unrefCount:0,unref(){this.unrefCount++;}};
      pending.push(entry);
      return entry;
    },
    cancel:entry=>cancelled.push(entry)
  });
  return {recovery,pending,cancelled};
}
test('transient missing owner Tunnel gets exactly one controlled retry and recovers',async()=>{
  let count=0;
  const f=fixture(async()=>++count===2);
  assert.equal(await f.recovery.start(),false);
  assert.equal(count,1);
  assert.equal(f.pending.length,1);
  assert.equal(f.pending[0].unrefCount,1);
  assert.equal(f.recovery.status().pending,true);
  assert.equal(await f.pending.shift().callback(),true);
  assert.equal(count,2);
  assert.equal(f.recovery.status().pending,false);
  assert.equal(f.pending.length,0);
});
test('non-transient identity/ACL/consent denial never retries',async()=>{
  const f=fixture(async()=>false,()=>false);
  assert.equal(await f.recovery.start(),false);
  assert.equal(f.pending.length,0);
});
test('stop cancels the sole retry without another effect',async()=>{
  let calls=0;
  const f=fixture(async()=>{calls++;return false;});
  await f.recovery.start();
  const entry=f.pending[0];
  f.recovery.stop();
  assert.equal(f.recovery.status().stopped,true);
  assert.deepEqual(f.cancelled,[entry]);
  assert.equal(await entry.callback(),false);
  assert.equal(calls,1);
  assert.equal(f.recovery.status().pending,false);
});
test('stop during in-flight bootstrap never schedules another attempt',async()=>{
  let release;
  const f=fixture(()=>new Promise(resolve=>{release=resolve;}));
  const pending=f.recovery.start();
  assert.equal(f.recovery.status().running,true);
  f.recovery.stop();
  release(false);
  assert.equal(await pending,false);
  assert.equal(f.pending.length,0);
  assert.equal(f.recovery.status().running,false);
});
test('unexpected callback failure stays closed, without an unhandled retry',async()=>{
  const errors=[];
  const recovery=createProtectedIngressRecovery({
    attempt:async()=>{throw Error('UNEXPECTED');},shouldRetry:()=>true,
    onUnexpectedError:error=>errors.push(error.message)
  });
  assert.equal(await recovery.start(),false);
  recovery.stop();
  assert.deepEqual(errors,['UNEXPECTED']);
  assert.equal(recovery.status().pending,false);
});
test('invalid scheduler parameters cannot disable the recovery bound',()=>{
  for(const ms of [0,999,60001,NaN,Infinity,'30000']){
    assert.throws(()=>createProtectedIngressRecovery({
      attempt:async()=>false,shouldRetry:()=>true,delayMs:ms
    }),/V012_PRIVATE_INGRESS_RECOVERY_CONFIG_INVALID/);
  }
});
