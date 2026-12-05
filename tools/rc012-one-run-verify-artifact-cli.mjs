// Dedicated artifact-verification command; importing helpers has no side effects.
import {verifyCurrentDirectory} from './rc012-one-run-verify-artifact.mjs';
try{verifyCurrentDirectory();}catch(e){
  process.stderr.write('RC012_SOURCE_VERIFY_BLOCKED '+
    String(e?.code??'SOURCE_VERIFICATION_FAILED')+'\n');
  process.exitCode=2;
}
