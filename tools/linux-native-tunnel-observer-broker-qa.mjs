// Isolated QA entry point; it cannot redirect the production Witness.
import {runLinuxNativeTunnelObserverBroker} from './linux-native-tunnel-observer-broker-core.mjs';
runLinuxNativeTunnelObserverBroker({qa:true}).catch(error=>{
  console.error(error?.code??'RC012_OWNER_NATIVE_WITNESS_START_FAILED');
  process.exitCode=2;
});
