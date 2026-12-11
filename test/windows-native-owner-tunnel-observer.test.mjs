import test from 'node:test';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {createWindowsNativeOwnerTunnelObserver} from '../src/windows-native-owner-tunnel-observer.mjs';
const winTest=process.platform==='win32'?test:test.skip;
const stamp=Date.parse('2026-12-06T03:40:00.000Z');
const pin=Object.freeze({
  schema:1,kind:'windows-owner-private-one-tunnel',
  hostId:'rc012-qa-host',profileId:'synthetic-profile',
  ownerSidHash:'a'.repeat(64),expectedExecutablePath:'C:\\Tools\\Tunnel\\tunnel-client.exe',
  expectedExecutableSha256:'b'.repeat(64),expectedClientLeafDerSha256:'c'.repeat(64),
  healthPort:48335
});
function fixture({owner=pin.ownerSidHash,changedPid=false,badHealth=false,listenerAddresses=['127.0.0.1'],
  processPid=111,processStartedAtMs=stamp-20000,clientInstanceId='rc012-synthetic-fixture-instance-12345',
  selectedPin=pin}={}){
  let count=0;
  const inspectProcess=async()=>({
    schema:1,source:'windows-native-owner-cim-tcp',profileId:selectedPin.profileId,
    pid:changedPid&&count++>0?222:processPid,startedAtMs:processStartedAtMs,
    healthPort:selectedPin.healthPort,processOwned:true,socketOwned:true,matchCount:1,
    listenerAddresses,
    executablePath:selectedPin.expectedExecutablePath,executableSha256:selectedPin.expectedExecutableSha256
  });
  const fetchImpl=async url=>{
    const data=url.endsWith('/health?details=true')?{
      live:true,ready:true,runtime:{
        started_at:new Date(processStartedAtMs).toISOString(),
        instance_id:clientInstanceId
      }
    }:url.endsWith('/health/control-plane')?{
      component:'control-plane',status:'ok',state:'polling',limited:false,
      details:{consecutive_failures:0,
        last_success:new Date(stamp-(badHealth?130000:1000)).toISOString()}
    }:{};
    return new Response(JSON.stringify(data),{status:200});
  };
  return createWindowsNativeOwnerTunnelObserver({
    pin:selectedPin,resolveOwnerSidHash:async()=>owner,hostname:()=>selectedPin.hostId,
    inspectProcess,fetchImpl,now:()=>stamp
  });
}
winTest('accepts a pinned native Windows process with fresh control-plane evidence',async()=>{
  const obs=fixture(),first=await obs.enrollSnapshot();
  assert.equal(first.authenticated,true);
  assert.equal(first.source,'native-tunnel-attestor');
  assert.equal(first.profileId,pin.profileId);
  assert.match(first.tunnelIdHash,/^[a-f0-9]{64}$/);
  const next=await obs.resolveTransportIdentity();
  assert.equal(next.tunnelIdHash,first.tunnelIdHash);
  assert.ok(next.expiresAtMs>stamp);
});
winTest('durable owner pair identity survives a freshly attested Tunnel restart',async()=>{
  const original=await fixture().enrollSnapshot();
  const restarted=await fixture({processPid:2222,
    processStartedAtMs:stamp-8000,
    clientInstanceId:'rc012-synthetic-fixture-instance-67890'}).enrollSnapshot();
  assert.equal(restarted.tunnelIdHash,original.tunnelIdHash);
  assert.equal(restarted.authenticated,true);
  // A changed PID *during* any single proof is still refused. Persistence
  // never substitutes for the native socket and owner-process checks.
  await assert.rejects(fixture({changedPid:true}).enrollSnapshot(),
    /RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_CHANGED/);
});
winTest('pinned certificate, executable and owner rotation changes durable pair identity',async()=>{
  const original=await fixture().enrollSnapshot();
  for(const rotated of [
    {...pin,expectedClientLeafDerSha256:'d'.repeat(64)},
    {...pin,expectedExecutableSha256:'e'.repeat(64)},
    {...pin,ownerSidHash:'f'.repeat(64)}
  ]){
    const newPair=await fixture({selectedPin:rotated,
      owner:rotated.ownerSidHash}).enrollSnapshot();
    assert.notEqual(newPair.tunnelIdHash,original.tunnelIdHash);
  }
});
winTest('rejects wildcard or extra listeners on the owner health port',async()=>{
  for(const addresses of [
    ['127.0.0.1','0.0.0.0'],
    ['127.0.0.1','::'],
    ['0.0.0.0'],
    ['::']
  ]){
    await assert.rejects(fixture({listenerAddresses:addresses}).enrollSnapshot(),
      /RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_MISMATCH/);
  }
});
winTest('owner-pinned Windows native observer rejects mismatched host and invalid scope',()=>{
  assert.throws(()=>createWindowsNativeOwnerTunnelObserver({
    pin,hostname:()=> 'different-host',resolveOwnerSidHash:async()=>pin.ownerSidHash
  }),/RC012_WINDOWS_NATIVE_OBSERVER_HOST_MISMATCH/);
  assert.throws(()=>createWindowsNativeOwnerTunnelObserver({
    pin:{...pin,profileId:'../wrong'},hostname:()=>pin.hostId,
    resolveOwnerSidHash:async()=>pin.ownerSidHash
  }),/RC012_WINDOWS_NATIVE_OBSERVER_CONFIGURATION_REQUIRED/);
});
winTest('observer never authenticates before native initialization',async()=>{
  await assert.rejects(fixture().resolveTransportIdentity(),
    /RC012_WINDOWS_NATIVE_OBSERVER_NOT_INITIALIZED/);
});
winTest('owner switch, process drift, and stale control-plane all deny',async()=>{
  await assert.rejects(fixture({owner:'d'.repeat(64)}).enrollSnapshot(),
    /RC012_WINDOWS_NATIVE_OBSERVER_OWNER_CHANGED/);
  await assert.rejects(fixture({changedPid:true}).enrollSnapshot(),
    /RC012_WINDOWS_NATIVE_OBSERVER_PROCESS_CHANGED/);
  await assert.rejects(fixture({badHealth:true}).enrollSnapshot(),
    /NATIVE_TUNNEL_HEALTH_UNVERIFIED/);
});

import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const sourceDir=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../src');
winTest('native Win32 owner SID and IPv4+IPv6 listener proof denies all competing addresses and PIDs',()=>{
 const helperPath=path.resolve(sourceDir,'..','tools','inspect-owner-tunnel-process-windows.ps1');
 const helper=fs.readFileSync(helperPath,'utf8');
 const embedded=helper.match(/\$nativeCode=@'\r?\n([\s\S]*?)\r?\n'@/);
 assert.ok(embedded,'native Win32 source must be embedded in the installed helper');
 const command=[
  "$ErrorActionPreference='Stop'",
  "$nativeCode=@'",
  embedded[1],
  "'@",
  "Add-Type -TypeDefinition $nativeCode -ErrorAction Stop",
  "$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
  "if([Rc012OwnerTunnelSnapshotWin32]::UserSid([int]$PID) -cne $me){throw 'NATIVE_OWNER_SID_MISMATCH'}",
  "$wrongSidDenied=$false",
  "try{$null=[Rc012OwnerTunnelSnapshotWin32]::UserSid(0)}catch{$wrongSidDenied=$true}",
  "if(-not $wrongSidDenied){throw 'INVALID_PID_ACCEPTED'}",
  "$id=[string]$PID",
  "$ok='2|127.0.0.1|'+$id",
  "if(-not [Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]@($ok),[int]$PID)){throw 'EXACT_LISTENER_REFUSED'}",
  "foreach($bad in @(('2|0.0.0.0|'+$id),('23|::|'+$id),('23|::1|'+$id),'2|127.0.0.1|999999')){",
  " if([Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]@($bad),[int]$PID)){throw 'WILDCARD_OR_WRONG_PID_ACCEPTED'}",
  "}",
  "if([Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]@($ok,('23|::|'+$id)),[int]$PID)){throw 'EXTRA_LISTENER_ACCEPTED'}",
  "if([Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]@(),[int]$PID)){throw 'MISSING_LISTENER_ACCEPTED'}",
  "$loop=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)",
  "$loop.Start()",
  "try{",
  " $rows=@([Rc012OwnerTunnelSnapshotWin32]::ListenerRows([int]$loop.LocalEndpoint.Port))",
  " if(-not [Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]$rows,[int]$PID)){throw 'REAL_LOOPBACK_NOT_PINNED'}",
  "}finally{$loop.Stop()}",
  "$wild=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Any,0)",
  "$wild.Start()",
  "try{",
  " $rows=@([Rc012OwnerTunnelSnapshotWin32]::ListenerRows([int]$wild.LocalEndpoint.Port))",
  " if($rows.Count -lt 1 -or @($rows|Where-Object {$_ -like '2|0.0.0.0|*'}).Count -ne 1){throw 'REAL_WILDCARD_INVISIBLE'}",
  " if([Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]$rows,[int]$PID)){throw 'REAL_WILDCARD_ACCEPTED'}",
  "}finally{$wild.Stop()}",
  "if([Net.Sockets.Socket]::OSSupportsIPv6){",
  " $v6=[Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Any,0)",
  " $v6.Server.DualMode=$false",
  " $v6.Start()",
  " try{",
  "  $rows=@([Rc012OwnerTunnelSnapshotWin32]::ListenerRows([int]$v6.LocalEndpoint.Port))",
  "  if($rows.Count -lt 1 -or @($rows|Where-Object {$_ -like '23|*'}).Count -lt 1){throw 'REAL_IPV6_INVISIBLE'}",
  "  if([Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener([string[]]$rows,[int]$PID)){throw 'REAL_IPV6_ACCEPTED'}",
  " }finally{$v6.Stop()}",
  "}",
  "Write-Output 'RC012_NATIVE_SID_IPV4_IPV6_FAILCLOSED_PASS'"
 ].join("\n");
 const output=execFileSync('C:\\Program Files\\PowerShell\\7\\pwsh.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-Command',command],
  {encoding:'utf8',timeout:15000,windowsHide:true,maxBuffer:4096});
 assert.match(output,/RC012_NATIVE_SID_IPV4_IPV6_FAILCLOSED_PASS/);
});
test('native observer on slow owner hosts preserves bounded PowerShell timeout contract',()=>{
 const files={observer:fs.readFileSync(path.join(sourceDir,'windows-native-owner-tunnel-observer.mjs'),'utf8'),bootstrap:fs.readFileSync(path.join(sourceDir,'rc012-owner-enrolled-no-grant-bootstrap-windows.mjs'),'utf8')};
 assert.match(files.observer,/timeout:15000,windowsHide:true,maxBuffer:4096/);
 assert.match(files.bootstrap,/createWindowsNativeOwnerSessionProvider\(\{snapshotTimeoutMs:10000\}\)/);
 assert.match(files.observer,/if\(before\.pid!==after\.pid\|\|before\.startedAtMs!==after\.startedAtMs\)/);
 const helper=fs.readFileSync(path.resolve(sourceDir,'..','tools','inspect-owner-tunnel-process-windows.ps1'),'utf8');
 assert.match(helper,/GetExtendedTcpTable/);
 assert.match(helper,/OpenProcessToken/);
 assert.match(helper,/GetTokenInformation/);
 assert.match(helper,/ListenerRows\(\$HealthPort\)/);
 assert.match(helper,/ExactlyOneOwnerLoopbackListener/);
 assert.match(helper,/listenerAddresses=@\('127\.0\.0\.1'\)/);
 assert.equal(helper.includes('Get-NetTCPConnection'),false);
 assert.equal(helper.includes('Invoke-CimMethod'),false);
});
