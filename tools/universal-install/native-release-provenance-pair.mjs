// Native Stable pair verification CLI: always enforce the release identity gate.
// Business logic remains importable without invoking CLI side effects.
import {verifyTaggedNativePair} from './native-release-provenance-core.mjs';

try{
  if(process.argv.length!==6)throw Error('RC012_NATIVE_RELEASE_PAIR_PROVENANCE_DENIED');
  const [version,tag,expectedCommit,directory]=process.argv.slice(2);
  const receipt=await verifyTaggedNativePair({version,tag,expectedCommit,directory});
  process.stdout.write(JSON.stringify(receipt)+'\n');
}catch{
  console.error('RC012_NATIVE_RELEASE_PAIR_PROVENANCE_DENIED');
  process.exitCode=2;
}
