import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeLocalAiArtifactEvidence,localAiArtifactEvidenceDigest,
  matchesLocalAiArtifactProof,localAiArtifactEvidenceSummary
} from '../src/local-ai-artifact-evidence.mjs';

function evidence(overrides={}){
  return {schema:1,provider:'colibri',modelId:'qwen3.6-colibri',
    binarySha256:'a'.repeat(64),modelSha256:'b'.repeat(64),
    cudaSha256:'c'.repeat(64),launcherSha256:'d'.repeat(64),pythonSha256:'e'.repeat(64),
    binaryPath:'C:\\test\\qwen36.exe',modelPath:'C:\\test\\model.gguf',
    binarySizeBytes:42,modelSizeBytes:239,binaryMtimeUtc:'2026-11-07T00:00:00Z',
    modelMtimeUtc:'2026-11-07T00:00:00Z',runtimeVersion:'2.1.0',backend:'cuda',...overrides};
}
test('Ollama retains its existing process-owner-only compatibility while other engines require exact evidence',()=>{
  assert.equal(normalizeLocalAiArtifactEvidence(undefined,'ollama'),null);
  assert.equal(localAiArtifactEvidenceDigest(null),'none');
  assert.throws(()=>normalizeLocalAiArtifactEvidence(undefined,'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_REQUIRED'});
  assert.throws(()=>normalizeLocalAiArtifactEvidence(undefined,'llama-cpp'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_REQUIRED'});
});
test('valid local artifact evidence is normalized, frozen and digestible',()=>{
  const normalized=normalizeLocalAiArtifactEvidence(evidence(),'colibri');
  assert.equal(Object.isFrozen(normalized),true);
  assert.equal(normalized.modelId,'qwen3.6-colibri');
  assert.equal(normalized.binarySha256,'a'.repeat(64));
  assert.equal(normalized.modelSha256,'b'.repeat(64));
  assert.match(localAiArtifactEvidenceDigest(normalized),/^[a-f0-9]{64}$/);
});
test('unknown keys, accessors, invalid hashes and non-local paths are rejected',()=>{
  assert.throws(()=>normalizeLocalAiArtifactEvidence(evidence({unexpected:true}),'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_INVALID'});
  const accessor=evidence();
  Object.defineProperty(accessor,'modelPath',{enumerable:true,get(){return 'C:\\test\\model.gguf';}});
  assert.throws(()=>normalizeLocalAiArtifactEvidence(accessor,'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_INVALID'});
  assert.throws(()=>normalizeLocalAiArtifactEvidence(evidence({binarySha256:'x'}),'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_INVALID'});
  assert.throws(()=>normalizeLocalAiArtifactEvidence(evidence({modelPath:'relative\\model.gguf'}),'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_INVALID'});
});
test('binary/model file size and modification times are mandatory for non-Ollama providers',()=>{
  for(const patch of [
    {binarySizeBytes:0},{modelSizeBytes:null},{binaryMtimeUtc:'invalid'},
    {modelMtimeUtc:undefined},{binaryPath:null},{modelPath:'C:\\test\\bad\nmodel.gguf'}
  ])assert.throws(()=>normalizeLocalAiArtifactEvidence(evidence(patch),'colibri'),
    {code:'LOCAL_AI_ARTIFACT_EVIDENCE_INVALID'});
});
test('attestation matches only the exact provider, model, runtime and model SHA-256 evidence',()=>{
  const normalized=normalizeLocalAiArtifactEvidence(evidence(),'colibri');
  const digest=localAiArtifactEvidenceDigest(normalized);
  const proof={provider:'colibri',modelId:normalized.modelId,binarySha256:normalized.binarySha256,
    modelSha256:normalized.modelSha256,cudaSha256:normalized.cudaSha256,
    launcherSha256:normalized.launcherSha256,pythonSha256:normalized.pythonSha256,
    artifactEvidenceSha256:digest};
  assert.equal(matchesLocalAiArtifactProof(proof,normalized,digest),true);
  for(const patch of [
    {provider:'ollama'},{modelId:'other'},{binarySha256:'f'.repeat(64)},
    {modelSha256:'f'.repeat(64)},{cudaSha256:'f'.repeat(64)},
    {launcherSha256:'f'.repeat(64)},{artifactEvidenceSha256:'0'.repeat(64)}
  ])assert.equal(matchesLocalAiArtifactProof({...proof,...patch},normalized,digest),false);
});
test('artifact digest changes when any pinned file or runtime provenance changes',()=>{
  const base=normalizeLocalAiArtifactEvidence(evidence(),'colibri');
  const digest=localAiArtifactEvidenceDigest(base);
  for(const patch of [
    {binarySha256:'f'.repeat(64)},{modelSha256:'f'.repeat(64)},
    {modelPath:'C:\\test\\other.gguf'},{runtimeVersion:'2.2.0'},
    {backend:'vulkan'},{modelMtimeUtc:'2026-11-08T00:00:00Z'}
  ]){
    const changed=normalizeLocalAiArtifactEvidence(evidence(patch),'colibri');
    assert.notEqual(localAiArtifactEvidenceDigest(changed),digest);
  }
});
test('public evidence summary reports hashes without exposing host file paths',()=>{
  const summary=localAiArtifactEvidenceSummary(normalizeLocalAiArtifactEvidence(evidence(),'colibri'));
  assert.equal(summary.artifactAttestation,'EXACT_HASHES_REQUIRED');
  assert.equal(summary.modelId,'qwen3.6-colibri');
  assert.ok(!JSON.stringify(summary).includes('C:\\test'));
});
