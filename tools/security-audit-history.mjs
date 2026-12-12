// Fail-closed historical audit provenance. Two exact known Notion fake-vault
// bearer assertion is not credentials. Do not widen this exception to an
// entire branch, file, token class, or unrelated commit.
const notionFixtureCommits=new Set([
  '7b28ae4ffbfc3094c70647fd1ad8c4c491ba7bf5',
  '7602330376070ca3681838e49bf7f932179a04d9'
]);
const notionFixtureFile='test/notion-mcp-engine.test.mjs';
const notionFixtureHeader='Bearer ' + 'FIXTURE_PRIVATE_ACCESS';

// Four immutable old-source JavaScript STRING LITERALS containing a PEM
// header, not PEM blocks or private keys. Match full diff-line SHA256 AND
// exact historical commit/file; never exempt a branch, file or key class.
// The raw strings or possible secret material are deliberately not stored.
import {createHash} from 'node:crypto';
const literalMarkerCommit='eea2acb9b1c24e6417692b0cac23f32a5298e271';
const historicalLiteralLineDigests=new Map([
  ['test/security-audit.mjs',new Set([
    '6ddf937084740cde5222705897656ac2c41fdc84e77f6baec6533668e4a3e029'
  ])],
  ['test/v101-linux-v2-candidate-host.test.mjs',new Set([
    '7cebd60574fa2d40fdf124f8fdc3814daae2067f40f26e3f905d1d5281f6e6fc',
    'fa4687719919ae2be8e863786f86d72e619add8ee647cc85e08c7799fd373586'
  ])],
  ['vendor/jose/dist/webapi/key/import.js',new Set([
    'ab506fa93dea915497ad0dec31c667a6802c4335f56c80bb55dfc3f11e5c5959'
  ])]
]);

export function isVerifiedHistoricalPrivateKeyLiteral(type,sourceLine,origin){
  if(type!=='Private key block' ||
     origin?.commit!==literalMarkerCommit ||
     typeof sourceLine!=='string' ||
     !/^[+-](?![+-])/.test(sourceLine))return false;
  const allowed=historicalLiteralLineDigests.get(origin?.file);
  return !!allowed?.has(createHash('sha256').update(sourceLine,'utf8').digest('hex'));
}

export function historyMatchProvenance(history,index){
  if(typeof history!=='string'||!Number.isSafeInteger(index)||index<0||index>history.length)
    throw Error('HISTORY_PROVENANCE_INPUT_INVALID');
  const before=history.slice(0,index);
  const marker=before.lastIndexOf('\ncommit ');
  const section=before.slice(marker<0?0:marker+1);
  const commit=/^commit ([0-9a-f]{40})/m.exec(section)?.[1]??'unknown';
  const diff=[...section.matchAll(/^diff --git a\/(.+?) b\/(.+)$/gm)];
  const candidate=diff.at(-1)?.[2]??'(commit metadata)';
  const file=candidate==='(commit metadata)'?candidate:(/^[a-zA-Z0-9._/-]{1,128}$/.test(candidate)?candidate:'(nonstandard path)');
  return {commit,file};
}

export function isVerifiedSyntheticNotionBearer(type,matched,origin){
  return type==='Bearer token literal' &&
    matched===notionFixtureHeader &&
    notionFixtureCommits.has(origin?.commit) &&
    origin?.file===notionFixtureFile;
}
