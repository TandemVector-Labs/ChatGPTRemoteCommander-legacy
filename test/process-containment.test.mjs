import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { randomUUID, createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { readPinnedFileSync } from '../src/pinned-file-read-sync.mjs';
import {
  isTrustedProcessCessationProof,
  isSerializedProcessCessationProof,
  serializeProcessCessationProof,
  runContainedProjectCommand,
  processContainmentAvailable,
  stripWindowsJobReportForDisplay,
  encodePinnedWindowsJobRunner
} from '../src/process-containment.mjs';

test('contained child receives exact bounded stdin without command-line payload transport', {timeout:30000}, async t=>{
  if(!(await processContainmentAvailable()))return t.skip('native containment provider unavailable');
  const f=fixture();
  try{
    const input=Buffer.from([0,255,10,13,92,34,195,169,0,127]);
    const code="const c=[];process.stdin.on('data',b=>c.push(b));process.stdin.on('end',()=>process.stdout.write(require('node:crypto').createHash('sha256').update(Buffer.concat(c)).digest('hex')+'\\n'));";
    const result=await runContainedProjectCommand({
      program:process.execPath,args:['-e',code],cwd:f.root,
      timeoutMs:10000,outputLimit:4096,env:process.env,binding:f.binding,input
    });
    assert.equal(result.stdout.trim(),createHash('sha256').update(input).digest('hex'));
    assert.equal(isTrustedProcessCessationProof(result.processCessationProof,f.binding),true);
  }finally{fs.rmSync(f.root,{recursive:true,force:true});}
});

function fixture(){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-contained-command-'));
  const operationId=randomUUID();
  const binding={
    workflowId:'flowproof',stepId:'prove',operationId,
    rootFingerprint:createHash('sha256').update(root).digest('hex'),
    revision:7,
    leaseId:createHash('sha256').update('lease:'+operationId).digest('hex'),
    fencingToken:19
  };
  return {root,binding};
}
test('trusted cessation proofs cannot be minted through public module exports',async()=>{
  const api=await import('../src/process-containment.mjs');
  assert.equal(Object.hasOwn(api,'issueTrustedProcessCessationProof'),false);
  const {root,binding}=fixture();
  try{
    const fabricated={
      schema:1,...binding,provider:'test-provider',runId:binding.operationId,
      activeProcesses:0,verified:true,outcome:'fabricated',cleanupRequired:false,
      completedAt:new Date().toISOString(),proofDigest:'0'.repeat(64)
    };
    assert.equal(isTrustedProcessCessationProof(fabricated,binding),false);
    assert.equal(serializeProcessCessationProof(fabricated),null);
    assert.equal(isSerializedProcessCessationProof(fabricated,binding),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('Windows Job Object PID-list parser matches the Win32 DWORD header and pointer-sized PID array',()=>{
  const runner=fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..','tools','run-owned-process-tree-windows.ps1'),'utf8');
  assert.match(runner,/int headerBytes=8;/);
  assert.match(runner,/UInt32 assigned=unchecked\(\(UInt32\)Marshal\.ReadInt32\(mem,0\)\)/);
  assert.match(runner,/UInt32 count=unchecked\(\(UInt32\)Marshal\.ReadInt32\(mem,4\)\)/);
  assert.match(runner,/Marshal\.ReadIntPtr\(mem,headerBytes\+\(i\*IntPtr\.Size\)\)/);
  assert.match(runner,/count!=assigned \|\| count>\(UInt32\)capacity/);
});

test('Linux systemd ExitType=cgroup waits for detached descendants before issuing proof', {
  timeout:20000
}, async t=>{
  if(process.platform!=='linux' || !(await processContainmentAvailable())) return t.skip('host-local systemd cgroup provider unavailable');
  const {root,binding}=fixture();
  try{
    const marker=path.join(root,'descendant-completed.txt');
    const command=`setsid /bin/sh -c 'sleep 1; printf completed > "${marker}"' </dev/null >/dev/null 2>&1 & printf main-complete`;
    const result=await runContainedProjectCommand({
      program:'/bin/bash',args:['-c',command],cwd:root,timeoutMs:10000,
      outputLimit:32768,env:process.env,binding
    });
    assert.equal(result.exitCode,0,JSON.stringify(result));
    assert.equal(result.isError,false,JSON.stringify(result));
    assert.equal(result.containment.verified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.activeProcesses,0);
    assert.equal(fs.readFileSync(marker,'utf8'),'completed','the contained runner must wait for the detached descendant');
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
    const persisted=serializeProcessCessationProof(result.processCessationProof);
    assert.ok(isSerializedProcessCessationProof(persisted,binding));
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Linux timeout cleanup kills detached descendants and still proves an empty cgroup', {
  timeout:20000
}, async t=>{
  if(process.platform!=='linux' || !(await processContainmentAvailable())) return t.skip('host-local systemd cgroup provider unavailable');
  const {root,binding}=fixture();
  try{
    const marker=path.join(root,'must-not-appear.txt');
    const command=`setsid /bin/sh -c 'sleep 3; printf leaked > "${marker}"' </dev/null >/dev/null 2>&1 & printf main-exited`;
    const result=await runContainedProjectCommand({
      program:'/bin/bash',args:['-c',command],cwd:root,timeoutMs:1000,
      outputLimit:32768,env:process.env,binding
    });
    assert.equal(result.timedOut,true,JSON.stringify(result));
    assert.equal(result.containment.verified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.activeProcesses,0);
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
    await new Promise(resolve=>setTimeout(resolve,3200));
    assert.equal(fs.existsSync(marker),false,'a killed descendant must not perform a delayed mutation');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('Windows Job Object waits for detached descendants before issuing proof', {
  timeout:25000
}, async t=>{
  if(process.platform!=='win32' || !(await processContainmentAvailable())) return t.skip('host-local Windows Job Object provider unavailable');
  const {root,binding}=fixture();
  try{
    const marker=path.join(root,'descendant-completed.txt');
    // Keep the positive drain fixture below the existing 2s security grace.
    // PowerShell child cold-start can exceed that bound on a busy Windows host;
    // the separate long-lived descendant test still exercises forced cleanup.
    const childScript=path.join(root,'short-descendant.cjs');
    fs.writeFileSync(childScript,
      'const fs=require("node:fs");setTimeout(()=>fs.writeFileSync('+
      JSON.stringify(marker)+',"completed"),250);\n');
    const nodeExe=process.execPath.replaceAll("'","''");
    const childArg=childScript.replaceAll("'","''");
    const parentScript=`Start-Process -FilePath '${nodeExe}' -ArgumentList '"${childArg}"' | Out-Null; Write-Output 'parent-done'`;
    const result=await runContainedProjectCommand({
      program:'pwsh.exe',args:['-NoProfile','-NonInteractive','-Command',parentScript],
      cwd:root,timeoutMs:10000,outputLimit:32768,env:process.env,binding
    });
    assert.equal(result.exitCode,0,JSON.stringify(result));
    assert.equal(result.isError,false,JSON.stringify(result));
    assert.equal(result.containment.verified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.cleanupVerified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.activeAfterCleanup,0);
    assert.equal(fs.readFileSync(marker,'utf8').trim(),'completed');
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('Windows Job Object terminates a descendant that outlives an exited parent before proof', {
  timeout:25000
}, async t=>{
  if(process.platform!=='win32' || !(await processContainmentAvailable())) return t.skip('host-local Windows Job Object provider unavailable');
  const {root,binding}=fixture();
  try{
    const marker=path.join(root,'must-not-appear-after-parent-exit.txt');
    const escapedMarker=marker.replaceAll("'","''");
    const childScript=path.join(root,'child.ps1');
    fs.writeFileSync(childScript,`Start-Sleep -Seconds 4\nSet-Content -LiteralPath '${escapedMarker}' -Value 'leaked'\n`);
    const childArgs=`-NoProfile -NonInteractive -File "${childScript}"`;
    const parentScript=`Start-Process -FilePath 'pwsh.exe' -ArgumentList '${childArgs}' | Out-Null; Write-Output 'parent-done'`;
    const result=await runContainedProjectCommand({
      program:'pwsh.exe',args:['-NoProfile','-NonInteractive','-Command',parentScript],
      cwd:root,timeoutMs:10000,outputLimit:32768,env:process.env,binding
    });
    assert.equal(result.timedOut,false,JSON.stringify(result));
    assert.equal(result.exitCode,125,JSON.stringify(result));
    assert.equal(result.isError,false,JSON.stringify(result));
    assert.equal(result.containment.status,'DESCENDANT_LEAK_CLEANED',JSON.stringify(result.containment));
    assert.equal(result.containment.cleanupRequired,true,JSON.stringify(result.containment));
    assert.equal(result.containment.cleanupVerified,true,JSON.stringify(result.containment));
    assert.ok(result.containment.activeBeforeCleanup>0,JSON.stringify(result.containment));
    assert.equal(result.containment.activeAfterCleanup,0);
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
    await new Promise(resolve=>setTimeout(resolve,4300));
    assert.equal(fs.existsSync(marker),false,'a descendant outliving its parent must be terminated before proof');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Windows Job Object timeout kills every owned descendant before proof', {
  timeout:25000
}, async t=>{
  if(process.platform!=='win32' || !(await processContainmentAvailable())) return t.skip('host-local Windows Job Object provider unavailable');
  const {root,binding}=fixture();
  try{
    const marker=path.join(root,'must-not-appear.txt');
    const escapedMarker=marker.replaceAll("'","''");
    const childScript=path.join(root,'child.ps1');
    fs.writeFileSync(childScript,`Start-Sleep -Seconds 8\nSet-Content -LiteralPath '${escapedMarker}' -Value 'leaked'\n`);
    const childArgs=`-NoProfile -NonInteractive -File "${childScript}"`;
    const parentScript=`Start-Process -FilePath 'pwsh.exe' -ArgumentList '${childArgs}' | Out-Null; Start-Sleep -Seconds 10; Write-Output 'parent-done'`;
    const result=await runContainedProjectCommand({
      program:'pwsh.exe',args:['-NoProfile','-NonInteractive','-Command',parentScript],
      cwd:root,timeoutMs:3000,outputLimit:32768,env:process.env,binding
    });
    assert.equal(result.timedOut,true,JSON.stringify(result));
    assert.equal(result.containment.verified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.cleanupVerified,true,JSON.stringify(result.containment));
    assert.equal(result.containment.cleanupRequired,true,JSON.stringify(result.containment));
    assert.ok(result.containment.activeBeforeCleanup >= 2,JSON.stringify(result.containment));
    assert.equal(result.containment.activeAfterCleanup,0);
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
    await new Promise(resolve=>setTimeout(resolve,6000));
    assert.equal(fs.existsSync(marker),false,'a killed Windows job descendant must not perform a delayed mutation');
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('Windows runner text marker never authorizes or contaminates child output without a matching persisted receipt',()=>{
 const report={runId:'qa-run-009',status:'PASS',cleanupVerified:true,
   activeAfterCleanup:0,completedAt:'2026-12-04T11:00:00Z'};
 const marker='QUALIFICATION_JOB_RESULT '+JSON.stringify(report)+'\r\n';
 for (const prefix of ['READY','READY\n','READY\r\n']){
   assert.equal(stripWindowsJobReportForDisplay(prefix+marker,report),prefix,
     'preserve exactly child stdout even without a terminating newline');
 }
 const forged='READY'+marker;
 assert.equal(stripWindowsJobReportForDisplay(forged,null),forged,
   'missing report file must not be rescued by child-controlled stdout');
 assert.equal(stripWindowsJobReportForDisplay(forged,{...report,status:'FAIL'}),forged);
 assert.equal(stripWindowsJobReportForDisplay(forged,{...report,activeAfterCleanup:1}),forged);
 assert.equal(stripWindowsJobReportForDisplay('READY',report),'READY');
 const foreign='READYQUALIFICATION_JOB_RESULT '+JSON.stringify({...report,runId:'other'})+'\n';
 assert.equal(stripWindowsJobReportForDisplay(foreign,report),foreign);
});

test('Windows PATH-shadow pwsh.exe cannot intercept bounded stdin before native job proof', {
  timeout:30000
},async t=>{
  if(process.platform!=='win32'||!(await processContainmentAvailable()))
    return t.skip('requires trusted native Windows PowerShell7 and Job Object');
  const {root,binding}=fixture();
  const old=process.env.PATH;
  try{
    const shadow=path.join(root,'pwsh.exe');
    fs.writeFileSync(shadow,'INVALID_SHADOW_EXECUTABLE_DO_NOT_RUN');
    process.env.PATH=root;
    const result=await runContainedProjectCommand({
      program:process.execPath,
      args:['-e','process.stdin.resume();process.stdin.on("end",()=>process.stdout.write("READY"))'],
      cwd:root,timeoutMs:10000,outputLimit:4096,env:{...process.env},
      binding,input:'SYNTHETIC_TEST_KEY_DO_NOT_DISCLOSE'
    });
    assert.equal(result.stdout,'READY');
    assert.equal(result.exitCode,0);
    assert.ok(isTrustedProcessCessationProof(result.processCessationProof,binding));
    assert.equal(fs.readFileSync(shadow,'utf8'),'INVALID_SHADOW_EXECUTABLE_DO_NOT_RUN');
  }finally{
    if(old===undefined)delete process.env.PATH;else process.env.PATH=old;
    fs.rmSync(root,{recursive:true,force:true});
  }
});

// Regression for CodeQL #1068: a script replaced after lstat must never
// have its replacement bytes accepted as the inspected Windows job runner.
test('pinned Windows job script read rejects replacement after inspected snapshot',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-job-script-pin-'));
  const target=path.join(dir,'runner.ps1'),old=path.join(dir,'retained-original.ps1');
  const staged=path.join(dir,'preopened-replacement.ps1');
  const expected=Buffer.alloc(4096,0x41),replacement=Buffer.alloc(4096,0x42);
  fs.writeFileSync(target,expected,{mode:0o600});
  fs.writeFileSync(staged,replacement,{mode:0o600});
  // Hold a descriptor to the replacement BEFORE inspecting the original inode;
  // later verification never reopens the mutable target pathname.
  const replacementFd=fs.openSync(staged,'r');
  // Snapshot the original file through its opened descriptor; deliberately
  // swap the pathname later to prove the production reader rejects it.
  const inspectedFd=fs.openSync(target,'r');
  let inspected;
  try{inspected=fs.fstatSync(inspectedFd,{bigint:true});}
  finally{fs.closeSync(inspectedFd);}
  const originalOpen=fs.openSync;
  let swapped=false;
  try{
    t.mock.method(fs,'openSync',function(file,...args){
      if(file===target&&!swapped){
        swapped=true;
        fs.renameSync(target,old);
        fs.renameSync(staged,target);
      }
      return originalOpen.call(fs,file,...args);
    });
    assert.throws(()=>readPinnedFileSync(target,65536,inspected,
      'PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT'),
      {code:'PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT'});
    assert.equal(swapped,true);
  }finally{
    t.mock.restoreAll();
    assert.deepEqual(fs.readFileSync(old),expected);
    // The pre-opened replacement descriptor follows the same inode after rename.
    try{assert.deepEqual(fs.readFileSync(replacementFd),replacement);}
    finally{fs.closeSync(replacementFd);}
    fs.rmSync(dir,{recursive:true,force:true});
  }
});


test('Windows Job wrapper executes pinned in-memory bytes, never reopens a replaced script path',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc-job-after-hash-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const source=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..','tools','run-owned-process-tree-windows.ps1');
  const staged=path.join(dir,'runner.ps1');
  fs.copyFileSync(source,staged);
  const bytes=fs.readFileSync(staged);
  const hash=createHash('sha256').update(bytes).digest('hex');
  assert.equal(hash,'f4fa1c8564b87d45bc0844384816810bebb578b3a815ff87bcc0b4055871f99c');
  const invocation=encodePinnedWindowsJobRunner(bytes,{
    program:'C:\\test\\owner.exe',args:['hello','with "quote" and \u0027single\u0027'],
    cwd:'C:\\owner workspace',runId:'owner-proof-123',
    timeoutMs:5000,reportPath:'C:\\private\\report.json'
  });
  assert.deepEqual(invocation.slice(0,3),['-NoProfile','-NonInteractive','-EncodedCommand']);
  assert.ok(!invocation.includes('-File'),'there must be no second path-based executable read');
  fs.writeFileSync(staged,'Write-Output "attacker replacement"\n');
  assert.notEqual(createHash('sha256').update(fs.readFileSync(staged)).digest('hex'),hash);
  const encoded=Buffer.from(invocation[3],'base64').toString('utf16le');
  const match=encoded.match(/\$raw=\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
  assert.ok(match,'launcher must embed pinned compressed bytes');
  assert.deepEqual(gunzipSync(Buffer.from(match[1],'base64')),bytes,
    'late replacement must not affect the executed script block');
  assert.match(encoded,/& \$runner -Program /);
  assert.match(encoded,/-WorkingDirectory \$payload\.cwd/);
  assert.match(encoded,/-ReportPath \$payload\.reportPath/);
  assert.throws(()=>encodePinnedWindowsJobRunner(fs.readFileSync(staged),{
    program:'x',args:[],cwd:'x',runId:'x',timeoutMs:1000,reportPath:'x'
  }),{workflowCode:'PROCESS_CONTAINMENT_UNTRUSTED_SCRIPT'});
});


test('PowerShell smart quotes remain inert payload data, never script source',()=>{
  const helper=path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    '..','tools','run-owned-process-tree-windows.ps1');
  const bytes=fs.readFileSync(helper);
  const hostile="’$(Write-Output RC_UNSAFE_SENTINEL)’";
  const values={
    program:'C:\\test\\owner'+hostile+'.exe',
    args:['literal'+hostile,'prefix‘$(Write-Output RC_UNSAFE_SENTINEL)’suffix',"apostrophe'and\\backslash",'\u2028Unicode'],
    cwd:'C:\\work\\'+hostile,runId:'rid-'+hostile,
    timeoutMs:5000,reportPath:'C:\\private\\'+hostile+'.json'
  };
  const argv=encodePinnedWindowsJobRunner(bytes,values);
  assert.deepEqual(argv.slice(0,3),['-NoProfile','-NonInteractive','-EncodedCommand']);
  const script=Buffer.from(argv[3],'base64').toString('utf16le');
  assert.ok(!script.includes('RC_UNSAFE_SENTINEL'),
    'untrusted smart quotes or subexpressions may not become executable PowerShell source');
  assert.match(script,/\$payloadJson=/,
    'launcher must decode the data payload rather than quote user values in PowerShell');
  const data=script.match(/\$payloadJson=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)\)/);
  assert.ok(data,'authenticated parameters must cross as Base64 JSON data');
  const restored=JSON.parse(Buffer.from(data[1],'base64').toString('utf8'));
  assert.deepEqual(restored,{
    program:values.program,cwd:values.cwd,
    argsJson:JSON.stringify(values.args),runId:values.runId,reportPath:values.reportPath
  });
});


test('native PowerShell parser accepts encoded data without evaluating smart-quote payloads',t=>{
  if(process.platform!=='win32')return t.skip('requires native Windows PowerShell7 parser');
  const ps='C:\\Program Files\\PowerShell\\7\\pwsh.exe';
  if(!fs.existsSync(ps))return t.skip('pinned PowerShell7 executable unavailable');
  const helper=path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    '..','tools','run-owned-process-tree-windows.ps1');
  const hostile='‘$(Write-Output RC_UNSAFE_SENTINEL)’';
  const values={
    program:'C:\\Owner\\'+hostile+'.exe',
    args:['literal'+hostile,"x'and'"+hostile,'line\r\nUnicode\u2028'],
    cwd:'C:\\Work\\'+hostile,runId:'qa-'+hostile,
    timeoutMs:5000,reportPath:'C:\\Private\\'+hostile+'.json'
  };
  const argv=encodePinnedWindowsJobRunner(fs.readFileSync(helper),values);
  const source=Buffer.from(argv[3],'base64').toString('utf16le');
  const payloadMatch=source.match(/\$payloadJson=\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)\)/);
  assert.ok(payloadMatch,'opaque payload required');
  const probe=[
    "$ErrorActionPreference='Stop'",
    "$scriptText=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"+argv[3]+"'))",
    "$tokens=$null;$errors=$null",
    "$null=[System.Management.Automation.Language.Parser]::ParseInput($scriptText,[ref]$tokens,[ref]$errors)",
    "if($errors.Count -ne 0){throw 'PS_AST_PARSE_ERROR'}",
    "$payloadJson=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+payloadMatch[1]+"'))",
    "$payload=ConvertFrom-Json -InputObject $payloadJson -AsHashtable",
    "[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload -Compress -Depth 10))))"
  ].join('\n');
  const result=spawnSync(ps,['-NoProfile','-NonInteractive','-Command','-'],{
    input:probe,encoding:'utf8',timeout:12000,windowsHide:true,maxBuffer:16384
  });
  assert.equal(result.error,undefined,result.error?.message);
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(JSON.parse(Buffer.from(result.stdout.trim(),'base64').toString('utf8')),{
    program:values.program,cwd:values.cwd,
    argsJson:JSON.stringify(values.args),runId:values.runId,reportPath:values.reportPath
  });
  assert.doesNotMatch(result.stdout,/RC_UNSAFE_SENTINEL\s*$/);
});
