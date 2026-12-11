// Owner-local native Tunnel witness: bounded fair admission for concurrently
// validated Linux callers. Every queued request still independently performs
// all existing PIN, OS owner, Tunnel-process and signed-nonce checks.
const fail=code=>{throw Object.assign(new Error(code),{code});};
export function createBoundedNativeWitnessQueue({maxPending=4}={}){
  if(!Number.isSafeInteger(maxPending)||maxPending<1||maxPending>16)
    fail('RC012_NATIVE_WITNESS_QUEUE_CONFIG_INVALID');
  let pending=0,tail=Promise.resolve();
  return Object.freeze({
    async run(work){
      if(typeof work!=='function')
        fail('RC012_NATIVE_WITNESS_QUEUE_WORK_INVALID');
      if(pending>=maxPending)
        fail('RC012_NATIVE_WITNESS_BUSY');
      pending++;
      let release;
      const next=new Promise(resolve=>{release=resolve;});
      const previous=tail;
      tail=next;
      try{
        await previous;
        return await work();
      }finally{
        pending--;
        release();
      }
    }
  });
}
