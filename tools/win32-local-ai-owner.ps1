param(
  [Parameter(Mandatory=$true)][ValidateRange(1,65535)][int]$Port,
  [Parameter(Mandatory=$true)][ValidateLength(3,256)][string]$ExpectedOwner
)
# V1-09 read-only Windows IP Helper/WMI owner proof. No elevated action or policy change.
$ErrorActionPreference='Stop'
try {
$code=@'
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
public static class RcV109TcpPidProof {
 [DllImport("iphlpapi.dll")]
 static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
 public static int[] Query(int port) {
  int size=0; uint r=GetExtendedTcpTable(IntPtr.Zero,ref size,true,2,3,0);
  if(size<4||size>4194304)throw new Exception("BOUND");
  IntPtr p=Marshal.AllocHGlobal(size);
  try {
   r=GetExtendedTcpTable(p,ref size,true,2,3,0);
   if(r!=0)throw new Exception("IPHELPER");
   int count=Marshal.ReadInt32(p,0);
   if(count<0||count>100000||count*24L+4>size)throw new Exception("ROWS");
   var pids=new List<int>();
   for(int i=0;i<count;i++){
    int o=4+i*24;
    int raw=Marshal.ReadInt32(p,o+8);
    int localPort=IPAddress.NetworkToHostOrder(unchecked((short)(raw&65535)))&65535;
    if(localPort!=port)continue;
    uint addr=unchecked((uint)Marshal.ReadInt32(p,o+4));
    string ip=new IPAddress(BitConverter.GetBytes(addr)).ToString();
    if(ip!="127.0.0.1")throw new Exception("NON_LOOPBACK_LISTENER");
    int owner=Marshal.ReadInt32(p,o+20);
    if(owner<=0)throw new Exception("UNKNOWN_OWNER");
    pids.Add(owner);
   }
   return pids.Distinct().ToArray();
  } finally {Marshal.FreeHGlobal(p);}
 }
}
'@
Add-Type -TypeDefinition $code -ErrorAction Stop
$pids=[RcV109TcpPidProof]::Query($Port)
if($pids.Count -ne 1){throw 'AMBIGUOUS_OWNER'}
$targetPid=[int]$pids[0]
$proc=Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId="+$targetPid) -ErrorAction Stop
if($null -eq $proc -or $proc.ProcessId -ne $targetPid){throw 'PROCESS_NOT_FOUND'}
$owner=Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
if($null -eq $owner -or $owner.ReturnValue -ne 0 -or -not $owner.User -or -not $owner.Domain){throw 'PROCESS_OWNER_UNKNOWN'}
$ownerName=$owner.Domain+'\'+$owner.User
if($ownerName -ine $ExpectedOwner){throw 'WRONG_OWNER'}
if(-not $proc.ExecutablePath -or [System.IO.Path]::GetFileName($proc.ExecutablePath) -ine 'ollama.exe'){throw 'WRONG_BINARY_NAME'}
$p=Get-Process -Id $targetPid -ErrorAction Stop
if($null -eq $p -or $p.Id -ne $targetPid){throw 'PROCESS_EXITED'}
# Recheck the socket->PID mapping after confirming the process owner.
# This still cannot pin the listener beyond the observation instant.
$again=[RcV109TcpPidProof]::Query($Port)
if($again.Count -ne 1 -or [int]$again[0] -ne $targetPid){throw 'LISTENER_CHANGED'}
@{
 verified=$true
 scope='OWNER_PROVIDER'
 endpoint=('http://127.0.0.1:'+$Port)
 osPrincipalId=$ownerName
 pid=$targetPid
 observedAtMs=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
} | ConvertTo-Json -Compress -Depth 3
} catch {
 @{verified=$false; reason='OWNER_PROCESS_NOT_ATTESTED'} | ConvertTo-Json -Compress
}
