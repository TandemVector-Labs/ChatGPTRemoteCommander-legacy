// Strict version+tag publication admission CLI. No user-controlled dispatch mode.
import {readFileSync} from 'node:fs';
import {verifyV012Publication} from './v012-publish-readiness-core.mjs';
try{
  if(process.argv.length!==4)throw Error('EXPECTED_VERSION_AND_TAG');
  const [version,tag]=process.argv.slice(2);
  const manifest=JSON.parse(readFileSync('docs/release-train-0.12.json','utf8'));
  console.log(verifyV012Publication(version,tag,manifest));
}catch{
  console.error('V108_V012_PUBLICATION_DENIED');
  process.exitCode=2;
}
