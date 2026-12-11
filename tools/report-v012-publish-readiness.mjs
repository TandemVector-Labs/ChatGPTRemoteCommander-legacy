// Read-only readiness diagnostics cannot select publication admission modes.
import {readFileSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {summarizeV012Readiness} from './v012-publish-readiness-core.mjs';

if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==2)throw Error('EXPECTED_NO_REPORT_ARGUMENTS');
    const manifest=JSON.parse(readFileSync('docs/release-train-0.12.json','utf8'));
    console.log(JSON.stringify(summarizeV012Readiness(manifest)));
  }catch{
    console.error('V108_V012_READINESS_REPORT_DENIED');
    process.exitCode=2;
  }
}
