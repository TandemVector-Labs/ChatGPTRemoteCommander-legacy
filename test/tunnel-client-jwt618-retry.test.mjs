import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const source=fs.readFileSync(fileURLToPath(new URL('../tools/install-tunnel-client-linux.sh',import.meta.url)),'utf8');
const helper=source.match(/^curl_release_fetch\(\) \{[\s\S]*?^\}/m)?.[0];

test('tunnel client retry keeps immutable GitHub origin and SHA enforcement',()=>{
  assert.ok(helper,'the exact pinned release fetch function must exist');
  assert.match(source,/https:\/\/github\.com\/openai\/tunnel-client\/releases\/download\/\$RELEASE_TAG/);
  assert.match(helper,/--proto '=https' --proto-redir '=https'/);
  assert.match(helper,/TUNNEL_CLIENT_UNEXPECTED_RELEASE_RESOURCE/);
  assert.match(helper,/rc012_asset_retry=/);
  assert.match(source,/ACTUAL_SUMS_SHA.*sha256sum/);
  assert.match(source,/ACTUAL_ASSET_SHA.*sha256sum/);
  assert.match(source,/BINARY_ACTUAL_SHA.*sha256sum/);
});

test('GitHub Release expired-618 retries are bounded, pinned and fail-closed',{
  skip:process.platform!=='linux'
},()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-tunnel-618-'));
  const mock=path.join(tmp,'curl');
  const counter=path.join(tmp,'attempts'),urls=path.join(tmp,'urls');
  const output=path.join(tmp,'SHA256SUMS.txt');
  const base='https://github.com/openai/tunnel-client/releases/download/rc012-fixed-qa-tag';
  const lines=[
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    'url="";out=""',
    'while (($#)); do',
    '  case "$1" in',
    '    -o) out="$2"; shift 2;;',
    '    https://*) url="$1"; shift;;',
    '    *) shift;;',
    '  esac',
    'done',
    'n=0; if [[ -f "$RC_COUNTER" ]]; then n="$(cat "$RC_COUNTER")"; fi',
    'n=$((n+1)); printf "%s" "$n" > "$RC_COUNTER"',
    'printf "%s\n" "$url" >> "$RC_URLS"',
    'if [[ "$RC_MODE" == always403 ]]; then printf 403; exit 22; fi',
    'if [[ "$RC_MODE" == always618 || ( "$RC_MODE" == one618 && "$n" -eq 1 ) ]]; then',
    '  printf partial > "$out"; printf 618; exit 22',
    'fi',
    'printf verified-fixture > "$out"; printf 200'
  ];
  try{
    fs.writeFileSync(mock,lines.join('\n')+'\n',{mode:0o700});
    const program=[
      'set -euo pipefail',
      'BASE="'+base+'"',
      'ASSET=fixture.zip',
      'TMP="$RC_TMP"',
      helper,
      'curl_release_fetch "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt"'
    ].join('\n');
    // The intentional source-controlled fixture travels on stdin, not in shell argv.
    // Negative-origin cases alter the isolated QA program, not production paths.
    const run=(mode,code=program)=>spawnSync('/bin/bash',['--noprofile','--norc','-s'],{
      input:code+'\n',encoding:'utf8',timeout:10000,
      env:{...process.env,PATH:tmp+path.delimiter+process.env.PATH,
        RC_MODE:mode,RC_COUNTER:counter,RC_URLS:urls,RC_TMP:tmp}
    });
    for(const [mode,expectedExit,expectedAttempts] of [
      ['one618',0,2],['always618',22,3],['always403',22,1]
    ]){
      fs.rmSync(counter,{force:true});fs.rmSync(urls,{force:true});fs.rmSync(output,{force:true});
      const result=run(mode);
      assert.equal(result.status,expectedExit,mode+': '+result.stderr);
      assert.equal(Number(fs.readFileSync(counter,'utf8')),expectedAttempts,mode);
      const values=fs.readFileSync(urls,'utf8').trim().split('\n');
      assert.equal(values[0],base+'/SHA256SUMS.txt');
      for(const value of values.slice(1))
        assert.match(value,new RegExp('^'+base.replaceAll('.','[.]')+'/SHA256SUMS[.]txt[?]rc012_asset_retry=[0-9a-f]{32}$'));
      assert.equal(new Set(values).size,values.length,'every expired redirect gets a fresh origin URL');
      if(expectedExit===0) assert.equal(fs.readFileSync(output,'utf8'),'verified-fixture');
      else assert.equal(fs.existsSync(output),false,'incomplete output must be discarded');
    }
    fs.rmSync(counter,{force:true});fs.rmSync(urls,{force:true});fs.rmSync(output,{force:true});
    const unauthorized=run('one618',program.replace(
      'curl_release_fetch "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt"',
      'curl_release_fetch "https://evil.invalid/other" "$TMP/SHA256SUMS.txt"'));
    assert.equal(unauthorized.status,2);
    assert.equal(fs.existsSync(counter),false,'no network attempt for arbitrary origin');
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});
