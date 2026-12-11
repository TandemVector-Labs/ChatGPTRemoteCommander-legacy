import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const source=path.join(root,'tools/install-cua-driver-windows.ps1');
const script=fs.readFileSync(source,'utf8');
const pwsh=process.platform==='win32'?'pwsh.exe':'pwsh';
const found=spawnSync(pwsh,['-NoLogo','-NoProfile','-Command','$PSVersionTable.PSVersion.Major'],{encoding:'utf8',timeout:3000});
const native={skip:found.error?.code==='ENOENT'};
const harness=String.raw`
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:RC_CUA_TEST_SOURCE,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SOURCE_PARSE_FAILURE'}
$fn=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Receive-PinnedCuaReleaseAsset'},$true))
if($fn.Count -ne 1){throw 'PINNED_DOWNLOADER_MISSING'}
. ([scriptblock]::Create($fn[0].Extent.Text))
$script:tries=0;$script:uris=@()
function Invoke-WebRequest {
 [CmdletBinding()]param([string]$Uri,[string]$OutFile,[int]$TimeoutSec)
 $script:tries++; $script:uris+= $Uri
 if($env:RC_CUA_TEST_MODE -eq 'permanent403') {
   throw [System.Net.Http.HttpRequestException]::new('HTTP 403',$null,[System.Net.HttpStatusCode]403)
 }
 if($env:RC_CUA_TEST_MODE -eq 'permanent618' -or ($env:RC_CUA_TEST_MODE -eq 'one618' -and $script:tries -eq 1)) {
   throw [System.Net.Http.HttpRequestException]::new('jwt:expired',$null,[System.Enum]::ToObject([System.Net.HttpStatusCode],618))
 }
 [IO.File]::WriteAllText($OutFile,'NONPRODUCTION_FIXTURE')
}
$base='https://github.com/trycua/cua/releases/download/cua-driver-rs-v0.38.0'
$asset='NONPRODUCTION_ZIP_FIXTURE'
$uri="$base/SHA256SUMS"
$denied=$false
try { Receive-PinnedCuaReleaseAsset -Name 'SHA256SUMS' -Destination $env:RC_CUA_TEST_DEST } catch { $denied=$true }
$expected=if($env:RC_CUA_TEST_MODE -eq 'permanent403'){1} elseif($env:RC_CUA_TEST_MODE -eq 'permanent618'){3} else {2}
if($script:tries -ne $expected){throw 'RETRY_COUNT_MISMATCH'}
if($script:uris[0] -cne $uri){throw 'PINNED_URL_CHANGED'}
for($i=1;$i -lt $script:uris.Count;$i++){
 if($script:uris[$i] -notmatch '^https://github[.]com/trycua/cua/releases/download/cua-driver-rs-v0[.]38[.]0/SHA256SUMS[?]rc012-refresh=[0-9a-f]{32}$') {throw 'RETRY_HOST_OR_PATH_CHANGED'}
 if($script:uris[$i] -ceq $script:uris[$i-1]) {throw 'REUSED_SIGNED_URL'}
}
if($env:RC_CUA_TEST_MODE -eq 'one618'){
 if($denied -or [IO.File]::ReadAllText($env:RC_CUA_TEST_DEST) -cne 'NONPRODUCTION_FIXTURE') {throw 'RECOVERY_FAILED'}
}else{
 if(-not $denied){throw 'INVALID_NETWORK_ERROR_WAS_ACCEPTED'}
 if([IO.File]::Exists($env:RC_CUA_TEST_DEST)){throw 'UNEXPECTED_FILE_WRITTEN'}
}
Write-Output ('CUA_PINNED_RETRY_CONTRACT_PASS mode='+$env:RC_CUA_TEST_MODE)
`;
test('all network recovery remains inside pinned SHA checks and fixed GitHub origin',()=>{
 assert.match(script,/https:\/\/github\.com\/trycua\/cua\/releases\/download\/\$releaseTag/);
 assert.match(script,/Receive-PinnedCuaReleaseAsset -Name 'SHA256SUMS' -Destination \$sums/);
 assert.match(script,/Receive-PinnedCuaReleaseAsset -Name \$asset -Destination \$zip/);
 for(const name of ['CUA_DRIVER_SHA256SUMS_PIN_MISMATCH','CUA_DRIVER_RELEASE_ASSET_PIN_MISMATCH','CUA_DRIVER_ASSET_SHA_MISMATCH','CUA_DRIVER_BINARY_SHA_MISMATCH','CUA_DRIVER_VERSION_MISMATCH']) assert.ok(script.includes(name),name);
});
for(const mode of ['one618','permanent618','permanent403']) test('bounded release retry: '+mode,native,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-cua-jwt-test-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const dest=path.join(dir,'output.bin');
 const result=spawnSync(pwsh,['-NoLogo','-NoProfile','-NonInteractive','-Command',harness],{
  // Hosted Linux CI may start pwsh under heavy parallel test load. Bound
  // only this disposable fixture's lifetime; the production retry budget,
  // signed URL policy and package-verification deadlines remain unchanged.
  encoding:'utf8',timeout:45000,windowsHide:true,
  env:{...process.env,RC_CUA_TEST_SOURCE:source,RC_CUA_TEST_DEST:dest,RC_CUA_TEST_MODE:mode}
 });
 assert.equal(result.error,undefined,String(result.error));
 assert.equal(result.status,0,(result.stderr||'')+'\n'+(result.stdout||''));
 assert.match(result.stdout,new RegExp('CUA_PINNED_RETRY_CONTRACT_PASS mode='+mode));
});

const linuxCuaSource=fs.readFileSync(fileURLToPath(new URL('../tools/install-cua-driver-linux.sh',import.meta.url)),'utf8');
const linuxCuaHelper=linuxCuaSource.match(/^cua_release_fetch\(\) \{[\s\S]*?^\}/m)?.[0];

test('Linux CUA GitHub Release retry retains HTTPS and all pinned SHA checks',()=>{
  assert.ok(linuxCuaHelper,'bounded Linux release recovery is missing');
  assert.match(linuxCuaSource,/https:\/\/github\.com\/trycua\/cua\/releases\/download\/\$RELEASE_TAG/);
  assert.match(linuxCuaHelper,/--proto '=https' --proto-redir '=https'/);
  assert.match(linuxCuaHelper,/CUA_DRIVER_UNEXPECTED_RELEASE_RESOURCE/);
  assert.match(linuxCuaHelper,/rc012_cua_retry=/);
  for(const name of ['CUA_DRIVER_SHA256SUMS_PIN_MISMATCH',
    'CUA_DRIVER_RELEASE_ASSET_PIN_MISMATCH','CUA_DRIVER_ASSET_SHA_MISMATCH',
    'CUA_DRIVER_BINARY_SHA_MISMATCH','CUA_DRIVER_VERSION_MISMATCH'])
    assert.ok(linuxCuaSource.includes(name),name);
});

test('Linux CUA HTTP618 recovery retries only the pinned asset and discards partial bytes',{
  skip:process.platform!=='linux'
},()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-cua-618-'));
  const mock=path.join(tmp,'curl'),counter=path.join(tmp,'attempts'),urls=path.join(tmp,'urls');
  const output=path.join(tmp,'download','SHA256SUMS');
  const base='https://github.com/trycua/cua/releases/download/cua-driver-rs-v0.38.0';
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
    'printf fixture-verified > "$out"; printf 200'
  ];
  try{
    fs.mkdirSync(path.dirname(output));
    fs.writeFileSync(mock,lines.join('\n')+'\n',{mode:0o700});
    const program=[
      'set -euo pipefail',
      'BASE="'+base+'"',
      'ASSET=fixture.tar.gz',
      'STAGE="$RC_STAGE"',
      linuxCuaHelper,
      'cua_release_fetch SHA256SUMS "$STAGE/download/SHA256SUMS"'
    ].join('\n');
    // The intentional source-controlled fixture travels on stdin, not in shell argv.
    // Negative-origin cases alter the isolated QA program, not production paths.
    const run=(mode,code=program)=>spawnSync('/bin/bash',['--noprofile','--norc','-s'],{
      input:code+'\n',encoding:'utf8',timeout:10000,
      env:{...process.env,PATH:tmp+path.delimiter+process.env.PATH,
        RC_MODE:mode,RC_COUNTER:counter,RC_URLS:urls,RC_STAGE:tmp}
    });
    for(const [mode,expectedExit,expectedAttempts] of [
      ['one618',0,2],['always618',22,3],['always403',22,1]
    ]){
      fs.rmSync(counter,{force:true});fs.rmSync(urls,{force:true});fs.rmSync(output,{force:true});
      const result=run(mode);
      assert.equal(result.status,expectedExit,mode+': '+result.stderr);
      assert.equal(Number(fs.readFileSync(counter,'utf8')),expectedAttempts,mode);
      const values=fs.readFileSync(urls,'utf8').trim().split('\n');
      assert.equal(values[0],base+'/SHA256SUMS');
      for(const value of values.slice(1))
        assert.match(value,new RegExp('^'+base.replaceAll('.','[.]')+'/SHA256SUMS[?]rc012_cua_retry=[0-9a-f]{32}$'));
      assert.equal(new Set(values).size,values.length);
      if(expectedExit===0) assert.equal(fs.readFileSync(output,'utf8'),'fixture-verified');
      else assert.equal(fs.existsSync(output),false,'incomplete artifact must not survive failure');
    }
    fs.rmSync(counter,{force:true});fs.rmSync(urls,{force:true});fs.rmSync(output,{force:true});
    const denied=run('one618',program.replace(
      'cua_release_fetch SHA256SUMS "$STAGE/download/SHA256SUMS"',
      'cua_release_fetch "https://evil.invalid/other" "$STAGE/download/SHA256SUMS"'));
    assert.equal(denied.status,2);
    assert.equal(fs.existsSync(counter),false);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});
