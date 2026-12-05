#!/usr/bin/env node
// CI-only, bounded, verified diagnostic. Never echo raw logs or arbitrary paths.
import {readPinnedFileSync} from '../src/pinned-file-read-sync.mjs';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
const codePattern = /^[A-Z][A-Z0-9_]{3,95}$/;
const redact=/token|secret|password|bearer|api.?key|private|credential/i;
const safeName=value=>{
  const result=String(value).replace(/[^A-Za-z0-9 .():_/-]/g,'?').slice(0,96);
  return redact.test(result)?'[REDACTED]':result;
};
// The diagnostic is CI-only: a caller cannot choose which filesystem tree to
// inspect by supplying a matching basename and a known SHA-256. Bind the input
// to the same fixed rollback log root constructed by the Windows CI job.
function approvedQualificationLog(filename) {
  const temp=process.env.RUNNER_TEMP;
  if(process.env.CI!=='true'||typeof temp!=='string'||!path.isAbsolute(temp)
    ||typeof filename!=='string'||!path.isAbsolute(filename))throw Error('INVALID_INPUT');
  const same=(a,b)=>process.platform==='win32'
    ?a.toLowerCase()===b.toLowerCase():a===b;
  const root=fs.realpathSync.native(temp);
  if(!same(root,path.resolve(temp)))throw Error('INVALID_INPUT');
  let parent=root;
  for(const item of ['remote-commander-rollback-v025w','STATE',
    'ChatGPTRemoteCommander','update-logs']){
    parent=path.join(parent,item);
    const st=fs.lstatSync(parent,{bigint:true});
    if(!st.isDirectory()||st.isSymbolicLink()
      ||!same(fs.realpathSync.native(parent),parent)
      ||(process.platform!=='win32'&&
        (st.uid!==BigInt(process.getuid())||(st.mode&0o022n)!==0n)))
      throw Error('INVALID_INPUT');
  }
  const name=path.basename(filename);
  if(!/^qualification-output-qualification-test-[A-Za-z0-9-]+\.stdout\.log$/i.test(name)
    ||!same(path.normalize(filename),path.join(parent,name)))throw Error('INVALID_INPUT');
  return path.join(parent,name);
}
function run(filename, digest) {
  if(!/^[A-Fa-f0-9]{64}$/.test(digest||''))throw Error('INVALID_INPUT');
  const approved=approvedQualificationLog(filename);
  const meta=fs.lstatSync(approved,{bigint:true});
  if(!meta.isFile()||meta.isSymbolicLink()||meta.size<1n||meta.size>2097152n)throw Error('INVALID_FILE');
  const bytes=readPinnedFileSync(approved,2097152,meta,'INVALID_FILE');
  if(crypto.createHash('sha256').update(bytes).digest('hex').toLowerCase()!==digest.toLowerCase())
    throw Error('HASH_MISMATCH');
  const lines=bytes.toString('utf8').replace(/\x1b\[[0-9;]*m/g,'').split(/\r?\n/);
  const failed=[],tokens=[],subtests=[],counts=[];
  let lastPhaseStarted=null,lastPhasePassed=null;
  for(const line of lines){
    let match;
    if((match=line.match(/^RC_QUAL_PHASE_(START|PASS)_([0-9]{2})$/))){
      if(match[1]==='START')lastPhaseStarted=match[2];
      else lastPhasePassed=match[2];
    }
    if((match=line.match(/^\s*not ok \d+ - (.+)$/))&&failed.length<8)failed.push(safeName(match[1]));
    if((match=line.match(/^\s*# Subtest: (.+)$/))&&subtests.length<8000)subtests.push(safeName(match[1]));
    if((match=line.match(/^\s*# (tests|pass|fail|cancelled|skipped) (\d+)\s*$/)))counts.push([match[1],match[2]]);
    if((match=line.match(/^([A-Z][A-Z0-9_]{3,95})(?=[:\s]|$)/))
      &&/(?:FAIL|ERROR|BLOCK|TIMEOUT)/.test(match[1])&&codePattern.test(match[1]))
      tokens.push(match[1]);
  }
  const lastSubtests=subtests.slice(-3);
  console.log('R252_DIAG_HASH_PASS bytes='+meta.size+' lines='+lines.length);
  if(lastPhaseStarted!==null)console.log('R252_LAST_PHASE_STARTED='+lastPhaseStarted);
  if(lastPhasePassed!==null)console.log('R252_LAST_PHASE_PASSED='+lastPhasePassed);
  if(lastPhaseStarted!==null&&lastPhaseStarted!==lastPhasePassed)
    console.log('R252_UNFINISHED_PHASE='+lastPhaseStarted);
  for(const [key,value] of counts.slice(-5))console.log('R252_TAP_'+key.toUpperCase()+'='+value);
  for(const n of failed)console.log('R252_FAILED_TEST='+n);
  for(const n of lastSubtests)console.log('R252_LAST_SUBTEST='+n);
  for(const n of [...new Set(tokens)].slice(-8))console.log('R252_FAILURE_TOKEN='+n);
  if(!failed.length&&!tokens.length)console.log('R252_NO_TYPED_FAILURE markers=0');
}
try {run(process.argv[2],process.argv[3]);}
catch {console.error('R252_DIAG_FAIL_CLOSED');process.exitCode=3;}
