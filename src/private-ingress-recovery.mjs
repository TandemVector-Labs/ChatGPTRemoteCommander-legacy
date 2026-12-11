// Recover only an owner-selected transient read-only Native ingress bootstrap.
// The caller owns OS/profile authentication and explicitly chooses the narrow
// retryable failure. This helper never grants access or changes a Tunnel route.
const INVALID='V012_PRIVATE_INGRESS_RECOVERY_CONFIG_INVALID';
export function createProtectedIngressRecovery({
  attempt,shouldRetry,schedule=setTimeout,cancel=clearTimeout,delayMs=30_000,
  onUnexpectedError=()=>{}
}={}){
  if(typeof attempt!=='function'||typeof shouldRetry!=='function'
    ||typeof schedule!=='function'||typeof cancel!=='function'
    ||typeof onUnexpectedError!=='function'
    ||!Number.isSafeInteger(delayMs)||delayMs<1000||delayMs>60000)
    throw Object.assign(Error(INVALID),{code:INVALID});
  let timer=null,stopped=false,running=false;
  async function run(){
    if(stopped||running)return false;
    running=true;
    let passed=false,unexpected=null;
    try{passed=(await attempt())===true;}
    catch(error){unexpected=error;}
    finally{running=false;}
    if(unexpected!==null){onUnexpectedError(unexpected);return false;}
    if(!passed&&!stopped&&shouldRetry()&&timer===null){
      timer=schedule(()=>{
        timer=null;
        return run();
      },delayMs);
      // A server whose HTTP listener has closed must not stay alive solely
      // because the temporary owner Tunnel is disconnected.
      timer?.unref?.();
    }
    return passed;
  }
  return Object.freeze({
    start:run,
    stop(){
      stopped=true;
      if(timer!==null){cancel(timer);timer=null;}
    },
    status:()=>Object.freeze({stopped,pending:timer!==null,running})
  });
}
