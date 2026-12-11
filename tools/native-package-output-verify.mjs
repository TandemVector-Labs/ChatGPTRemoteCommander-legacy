// Independent verification entrypoint: the build admission CLI has no verify-mode bypass.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {verifyNativePackageOutput} from './native-package-output-guard.mjs';

if(import.meta.url===pathToFileURL(path.resolve(process.argv[1]??'')).href){
  const [root,requested,expectedSha256]=process.argv.slice(2);
  if(process.argv.length!==5||!root||!requested||!expectedSha256)
    throw Error('NATIVE_PACKAGE_VERIFY_ARGUMENTS');
  console.log(verifyNativePackageOutput(root,requested,expectedSha256));
}
