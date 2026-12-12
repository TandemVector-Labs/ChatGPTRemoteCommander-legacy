import test from 'node:test';
import assert from 'node:assert/strict';
import {historyMatchProvenance,isVerifiedSyntheticNotionBearer,isVerifiedHistoricalPrivateKeyLiteral} from '../tools/security-audit-history.mjs';

const commit='7b28ae4ffbfc3094c70647fd1ad8c4c491ba7bf5';
const earlierFixtureCommit='7602330376070ca3681838e49bf7f932179a04d9';
const file='test/notion-mcp-engine.test.mjs';
const synthetic='Bearer '+'FIXTURE_PRIVATE_ACCESS';
const history='commit '+commit+'\nAuthor: fixture-only\n' +
  'diff --git a/'+file+' b/'+file+'\n' +
  '+assert.equal(mock.Authorization,'+JSON.stringify(synthetic)+');\n';

test('audit permits only the exact known historical fake-vault OAuth assertion',()=>{
  const offset=history.indexOf(synthetic);
  assert.ok(offset>0);
  const provenance=historyMatchProvenance(history,offset);
  assert.deepEqual(provenance,{commit,file});
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,provenance),true);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:earlierFixtureCommit,file}),true);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:earlierFixtureCommit,file:'src/notion-mcp-engine.mjs'}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal','Bearer '+'OTHER_UNKNOWN_CREDENTIAL_0987654321',{commit:earlierFixtureCommit,file}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit,file:'src/notion-mcp-engine.mjs'}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,{commit:'0'.repeat(40),file}),false);
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal','Bearer '+'REAL_TOKEN_1234567890123456',provenance),false);
  assert.equal(isVerifiedSyntheticNotionBearer('GitHub token',synthetic,provenance),false);
});
test('historical provenance never promotes a commit-message match to a changed file',()=>{
  const source='commit '+commit+'\n    '+synthetic+'\n';
  const index=source.indexOf(synthetic);
  assert.equal(historyMatchProvenance(source,index).file,'(commit metadata)');
  assert.equal(isVerifiedSyntheticNotionBearer('Bearer token literal',synthetic,historyMatchProvenance(source,index)),false);
});
test('reject malformed provenance offsets',()=>{
  assert.throws(()=>historyMatchProvenance('',-1),/HISTORY_PROVENANCE_INPUT_INVALID/);
  assert.throws(()=>historyMatchProvenance('',5),/HISTORY_PROVENANCE_INPUT_INVALID/);
});


test('exact historical JavaScript PEM marker literal is not key material',()=>{
  const historical='eea2acb9b1c24e6417692b0cac23f32a5298e271';
  const marker='-----BEGIN '+'PRIVATE KEY-----';
  const line="+  '"+marker+"',\n";
  const origin={commit:historical,file:'test/security-audit.mjs'};
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',line,origin),true);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',line,{...origin,commit:'0'.repeat(40)}),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',line,{...origin,file:'src/security-audit.mjs'}),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('GitHub token',line,origin),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',line.slice(1),origin),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',line.replace("',\n","' ,\n"),origin),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block','+'+marker+'\n',origin),false);
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block','+'+marker+'\n'+('+'.repeat(60))+'\n',origin),false);
});

test('historic PEM markers never waive a new legitimate key header',()=>{
  const marker='-----BEGIN '+'RSA PRIVATE KEY-----';
  const actualPemLike='+'+marker+'\n+'+'MIIE'.repeat(20)+'\n';
  assert.equal(isVerifiedHistoricalPrivateKeyLiteral('Private key block',actualPemLike,{
    commit:'eea2acb9b1c24e6417692b0cac23f32a5298e271',
    file:'test/security-audit.mjs'
  }),false);
});
