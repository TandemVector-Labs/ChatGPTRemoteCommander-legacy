# Exact read-only Windows owner Tunnel-client process/loopback health-port proof.
# No credentials, environment, private key, API requests or process mutation.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')][string]$Profile,
 [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$HealthPort
)
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$all=@(Get-CimInstance Win32_Process -Filter "Name='tunnel-client.exe'")
$matched=@()
foreach($p in $all){
 $matchesProfile=[regex]::Matches([string]$p.CommandLine,'(?:^|\s)--profile\s+["'']?([A-Za-z0-9._-]+)')
 if($matchesProfile.Count -ne 1){continue}
 if($matchesProfile[0].Groups[1].Value -cne $Profile){continue}
 $matched+=,$p
}
if($matched.Count -ne 1){throw 'RC012_WINDOWS_TUNNEL_PROCESS_AMBIGUOUS'}
$p=$matched[0]
# Single compiled, read-only Win32 snapshot: process token SID and both
# IPv4/IPv6 listener tables. No CIM GetOwnerSid or NetTCP provider latency.
# A native API failure denies; never silently fall back to weaker admission.
$nativeCode=@'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class Rc012OwnerTunnelSnapshotWin32 {
 [DllImport("iphlpapi.dll", SetLastError=true)]
 static extern uint GetExtendedTcpTable(IntPtr buffer, ref int length, bool ordered, int addressFamily, int tableClass, uint reserved);
 [DllImport("kernel32.dll", SetLastError=true)]
 static extern IntPtr OpenProcess(uint desiredAccess, bool inherit, uint processId);
 [DllImport("advapi32.dll", SetLastError=true)]
 [return:MarshalAs(UnmanagedType.Bool)]
 static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);
 [DllImport("advapi32.dll", SetLastError=true)]
 [return:MarshalAs(UnmanagedType.Bool)]
 static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr buffer, int length, out int needed);
 [DllImport("kernel32.dll", SetLastError=true)]
 [return:MarshalAs(UnmanagedType.Bool)]
 static extern bool CloseHandle(IntPtr handle);

 // TOKEN_QUERY and PROCESS_QUERY_LIMITED_INFORMATION only; never grant a permission.
 public static string UserSid(int pid) {
  if(pid<1)throw new Exception("INVALID_PID");
  IntPtr process=OpenProcess(0x1000,false,(uint)pid);
  if(process==IntPtr.Zero)throw new Exception("PROCESS_TOKEN_UNAVAILABLE");
  IntPtr token=IntPtr.Zero, data=IntPtr.Zero;
  try {
   if(!OpenProcessToken(process,0x0008,out token)||token==IntPtr.Zero)
    throw new Exception("PROCESS_TOKEN_UNAVAILABLE");
   int needed=0;
   GetTokenInformation(token,1,IntPtr.Zero,0,out needed);
   if(needed<8||needed>65536)throw new Exception("TOKEN_BOUNDS");
   data=Marshal.AllocHGlobal(needed);
   if(!GetTokenInformation(token,1,data,needed,out needed))
    throw new Exception("TOKEN_USER_UNAVAILABLE");
   IntPtr sid=Marshal.ReadIntPtr(data);
   if(sid==IntPtr.Zero)throw new Exception("TOKEN_USER_UNAVAILABLE");
   return new SecurityIdentifier(sid).Value;
  } finally {
   if(data!=IntPtr.Zero)Marshal.FreeHGlobal(data);
   if(token!=IntPtr.Zero)CloseHandle(token);
   CloseHandle(process);
  }
 }

 // Query BOTH IPv4 and IPv6 owner-PID LISTENER tables, not only prefiltered
 // loopback rows. Unexpected or additional listeners must remain visible.
 public static string[] ListenerRows(int port) {
  if(port<1024||port>65535)throw new Exception("INVALID_PORT");
  var rows=new List<string>();
  foreach(int family in new[]{2,23}) {
   int length=0;
   uint code=GetExtendedTcpTable(IntPtr.Zero,ref length,true,family,3,0);
   if((code!=122&&code!=0)||length<4||length>4194304)
    throw new Exception("TCP_TABLE_BOUNDS");
   IntPtr buffer=Marshal.AllocHGlobal(length);
   try {
    code=GetExtendedTcpTable(buffer,ref length,true,family,3,0);
    if(code!=0)throw new Exception("TCP_TABLE_UNAVAILABLE");
    int count=Marshal.ReadInt32(buffer),stride=family==2?24:56;
    if(count<0||count>100000||4L+(long)count*stride>length)
     throw new Exception("TCP_ROW_BOUNDS");
    for(int i=0;i<count;i++) {
     int offset=4+i*stride, portOffset=family==2?8:20;
     int raw=Marshal.ReadInt32(buffer,offset+portOffset);
     int observedPort=IPAddress.NetworkToHostOrder(unchecked((short)(raw&65535)))&65535;
     if(observedPort!=port)continue;
     int state=Marshal.ReadInt32(buffer,offset+(family==2?0:48));
     if(state!=2)throw new Exception("TCP_ROW_NOT_LISTENING");
     string address;
     if(family==2) {
      uint ipv4=unchecked((uint)Marshal.ReadInt32(buffer,offset+4));
      address=new IPAddress(BitConverter.GetBytes(ipv4)).ToString();
     } else {
      var ipv6=new byte[16];
      Marshal.Copy(IntPtr.Add(buffer,offset),ipv6,0,ipv6.Length);
      address=new IPAddress(ipv6).ToString();
     }
     int ownerPid=Marshal.ReadInt32(buffer,offset+(family==2?20:52));
     if(ownerPid<1)throw new Exception("TCP_OWNER_INVALID");
     rows.Add(family.ToString()+"|"+address+"|"+ownerPid.ToString());
    }
   } finally { Marshal.FreeHGlobal(buffer); }
  }
  return rows.ToArray();
 }
 public static bool ExactlyOneOwnerLoopbackListener(string[] rows,int expectedPid) {
  return expectedPid>0 && rows!=null && rows.Length==1 &&
   String.Equals(rows[0],"2|127.0.0.1|"+expectedPid.ToString(),
    StringComparison.Ordinal);
 }
}
'@
Add-Type -TypeDefinition $nativeCode -ErrorAction Stop
$actualSid=[Rc012OwnerTunnelSnapshotWin32]::UserSid([int]$p.ProcessId)
if($actualSid -cne $me){throw 'RC012_WINDOWS_TUNNEL_OS_OWNER_MISMATCH'}
# Reject every extra listener, wildcard, IPv6 listener or different PID.
# The separate owner observer checks process/PID/start and health a second time.
$listenerRows=@([Rc012OwnerTunnelSnapshotWin32]::ListenerRows($HealthPort))
if(-not [Rc012OwnerTunnelSnapshotWin32]::ExactlyOneOwnerLoopbackListener(
 [string[]]$listenerRows,[int]$p.ProcessId)){
 throw 'RC012_WINDOWS_TUNNEL_HEALTH_SOCKET_NOT_PINN'
}
$listenerAddresses=@('127.0.0.1')
$exe=[string]$p.ExecutablePath
if(-not [IO.Path]::IsPathRooted($exe)){throw 'RC012_WINDOWS_TUNNEL_EXE_UNAVAILABLE'}
$file=Get-Item -LiteralPath $exe -ErrorAction Stop
if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){
 throw 'RC012_WINDOWS_TUNNEL_EXE_UNTRUSTED'
}
$sha=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$started=([DateTimeOffset]$p.CreationDate).ToUnixTimeMilliseconds()
if($started -le 0){throw 'RC012_WINDOWS_TUNNEL_STARTED_AT_INVALID'}
[pscustomobject]@{
 schema=1; source='windows-native-owner-cim-tcp'; profileId=$Profile
 pid=[int]$p.ProcessId; startedAtMs=[long]$started
 executablePath=$file.FullName; executableSha256=$sha
 healthPort=$HealthPort; socketOwned=$true; processOwned=$true
 matchCount=1; listenerAddresses=@($listenerAddresses)
} | ConvertTo-Json -Compress -Depth 3
