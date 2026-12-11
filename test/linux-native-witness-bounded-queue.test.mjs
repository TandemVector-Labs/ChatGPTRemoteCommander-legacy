import test from 'node:test';
import assert from 'node:assert/strict';
import {createBoundedNativeWitnessQueue}
  from '../src/linux-native-witness-bounded-queue.mjs';
test('native witness bounds pending callers and serializes owner proofs without changing identity checks',async()=>{
 const q=createBoundedNativeWitnessQueue({maxPending:3}),order=[];
 let firstRelease,secondRelease;
 const first=q.run(async()=>{order.push('begin1');
   await new Promise(resolve=>{firstRelease=resolve;});
   order.push('end1');return 1;});
 const second=q.run(async()=>{order.push('begin2');
   await new Promise(resolve=>{secondRelease=resolve;});
   order.push('end2');return 2;});
 const third=q.run(async()=>{order.push('begin3');return 3;});
 await assert.rejects(q.run(async()=>4),{code:'RC012_NATIVE_WITNESS_BUSY'});
 await new Promise(resolve=>setImmediate(resolve));
 assert.deepEqual(order,['begin1']);
 firstRelease();assert.equal(await first,1);
 await new Promise(resolve=>setImmediate(resolve));
 assert.deepEqual(order,['begin1','end1','begin2']);
 secondRelease();assert.equal(await second,2);assert.equal(await third,3);
 assert.deepEqual(order,['begin1','end1','begin2','end2','begin3']);
 assert.equal(await q.run(async()=>5),5);
});
test('failed native trust proof releases queued owner witness capacity',async()=>{
 const q=createBoundedNativeWitnessQueue({maxPending:2});
 const a=q.run(async()=>{throw Object.assign(Error('signature rejected'),
   {code:'RC012_BROKER_SIGNATURE_INVALID'});});
 const b=q.run(async()=>17);
 await assert.rejects(a,{code:'RC012_BROKER_SIGNATURE_INVALID'});
 assert.equal(await b,17);
 assert.equal(await q.run(async()=>18),18);
});
test('native witness pending budget is finite and disallows arbitrary work',async()=>{
 assert.throws(()=>createBoundedNativeWitnessQueue({maxPending:0}),
   {code:'RC012_NATIVE_WITNESS_QUEUE_CONFIG_INVALID'});
 assert.throws(()=>createBoundedNativeWitnessQueue({maxPending:100}),
   {code:'RC012_NATIVE_WITNESS_QUEUE_CONFIG_INVALID'});
 const q=createBoundedNativeWitnessQueue();
 await assert.rejects(q.run(null),
   {code:'RC012_NATIVE_WITNESS_QUEUE_WORK_INVALID'});
});
