// A verified new native Tunnel epoch invalidates the old Witness and Core
// session. Recycle through the OS service manager, never re-enroll an owner
// pin, silently refresh grants, or restart on a transient health failure.
const fail=c=>{throw Object.assign(new Error(c),{code:c});};
const ROTATED='RC012_LINUX_OWNER_TRUST_TUNNEL_INSTANCE_CHANGED';

export function isVerifiedPinnedTunnelRotation(error){
  try{return error?.code===ROTATED;}catch{return false;}
}

export function createNativeWitnessRotationGuard({
  probe,shutdown,intervalMs=30000,
  setTimer=setInterval,clearTimer=clearInterval
}={}){
  if(typeof probe!=='function'||typeof shutdown!=='function'
    ||typeof setTimer!=='function'||typeof clearTimer!=='function'
    ||!Number.isSafeInteger(intervalMs)||intervalMs<5000||intervalMs>60000)
    fail('RC012_NATIVE_WITNESS_ROTATION_GUARD_INVALID');
  let timer=null,started=false,checking=false,closed=false;
  function stop(){
    closed=true;
    if(timer!==null){clearTimer(timer);timer=null;}
  }
  function requestRestart(error){
    if(closed||!isVerifiedPinnedTunnelRotation(error))return false;
    stop();
    shutdown();
    return true;
  }
  async function poll(){
    if(closed||checking)return false;
    checking=true;
    try{await probe();return false;}
    catch(error){return requestRestart(error);}
    finally{checking=false;}
  }
  function start(){
    if(started||closed)fail('RC012_NATIVE_WITNESS_ROTATION_GUARD_REUSED');
    started=true;
    timer=setTimer(()=>{void poll();},intervalMs);
    timer?.unref?.();
  }
  return Object.freeze({start,poll,requestRestart,stop});
}
