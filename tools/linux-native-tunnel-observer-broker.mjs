// Production entry point. The mode is a code constant, never an environment
// or command-line path selector.
import {runLinuxNativeTunnelObserverBroker} from './linux-native-tunnel-observer-broker-core.mjs';
runLinuxNativeTunnelObserverBroker({qa:false}).catch(error=>{
  console.error(error?.code??'RC012_OWNER_NATIVE_WITNESS_START_FAILED');
  process.exitCode=2;
});
