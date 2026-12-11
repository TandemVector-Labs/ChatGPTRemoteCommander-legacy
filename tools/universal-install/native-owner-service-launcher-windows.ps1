#requires -Version 5.1
# Windows unified Native Owner read-only canary launcher, packaged with Core.
# No install, Task registration, key provisioning, grant, UAC, or Tunnel switch.
# Task Scheduler uses a limited Interactive owner token; Electron runs as Node.
[CmdletBinding()]
param([ValidateSet('Canary')][string]$Mode='Canary',
  [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')][string]$TunnelProfile='chatgpt-remote-commander')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Fail([string]$code){throw $code}
if(-not [Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
  [Runtime.InteropServices.OSPlatform]::Windows)){Fail 'RC012_WIN_OWNER_LAUNCHER_WINDOWS_REQUIRED'}
if($Mode -ne 'Canary'){Fail 'RC012_WIN_OWNER_LAUNCHER_SCOPE_DENIED'}
if($TunnelProfile.Contains('..') -or $TunnelProfile -imatch '^(?:default|CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' -or
  $TunnelProfile.EndsWith('.') -or
  ($TunnelProfile -ieq 'chatgpt-remote-commander' -and $TunnelProfile -cne 'chatgpt-remote-commander')){
  Fail 'RC012_WIN_OWNER_LAUNCHER_PROFILE_INVALID'
}
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not $me.User){Fail 'RC012_WIN_OWNER_LAUNCHER_SESSION_REQUIRED'}
$session=[Diagnostics.Process]::GetCurrentProcess().SessionId
if($session -lt 1){Fail 'RC012_WIN_OWNER_LAUNCHER_SESSION_REQUIRED'}
$local=[Environment]::GetFolderPath('LocalApplicationData')
$roaming=[Environment]::GetFolderPath('ApplicationData')
if([string]::IsNullOrWhiteSpace($local) -or [string]::IsNullOrWhiteSpace($roaming)){
  Fail 'RC012_WIN_OWNER_LAUNCHER_KNOWN_FOLDERS_REQUIRED'
}
$install=Join-Path $local 'Programs\remote-commander-unified'
$core=Join-Path $install 'resources\core'
$expectedScript=Join-Path $core 'tools\universal-install\native-owner-service-launcher-windows.ps1'
if(-not [IO.Path]::GetFullPath($PSCommandPath).Equals(
    [IO.Path]::GetFullPath($expectedScript),[StringComparison]::OrdinalIgnoreCase)){
  Fail 'RC012_WIN_OWNER_LAUNCHER_INSTALLED_ONLY'
}
$manifestPath=Join-Path $core 'source-manifest.json'
$exe=Join-Path $install 'Remote Commander.exe'
$entry=Join-Path $core 'src\server-v0.3.mjs'
$bootstrap=Join-Path $core 'src\rc012-owner-native-scoped-canary-bootstrap-windows.mjs'
$profileDir=if($TunnelProfile -ceq 'chatgpt-remote-commander'){'default'}else{$TunnelProfile}
$configPath=Join-Path (Join-Path $roaming 'ChatGPTRemoteCommander\unified-profiles') ($profileDir+'\config.json')
# No aliases/reparse files or ambiguous aliases may execute through the Task.
foreach($target in @($expectedScript,$manifestPath,$exe,$entry,$bootstrap,$configPath)){
  $item=Get-Item -LiteralPath $target -Force -ErrorAction Stop
  if($item.PSIsContainer -or $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){
    Fail 'RC012_WIN_OWNER_LAUNCHER_FILE_UNTRUSTED'
  }
}
foreach($directory in @($install,$core,(Split-Path $configPath -Parent))){
  $item=Get-Item -LiteralPath $directory -Force -ErrorAction Stop
  if(-not $item.PSIsContainer -or $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){
    Fail 'RC012_WIN_OWNER_LAUNCHER_ROOT_UNTRUSTED'
  }
}
$manifest=Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8|ConvertFrom-Json
if($manifest.schema -ne 2 -or [string]$manifest.head -cnotmatch '^[0-9a-f]{40}$' -or
   $manifest.count -lt 100 -or $null -eq $manifest.files){
  Fail 'RC012_WIN_OWNER_LAUNCHER_SOURCE_MANIFEST_UNTRUSTED'
}
$hashed=@(
  @('tools/universal-install/native-owner-service-launcher-windows.ps1',$expectedScript),
  @('src/server-v0.3.mjs',$entry),
  @('src/rc012-owner-native-scoped-canary-bootstrap-windows.mjs',$bootstrap)
)
foreach($pair in $hashed){
  $property=$manifest.files.PSObject.Properties[$pair[0]]
  if($null -eq $property -or [string]$property.Value -cnotmatch '^[0-9a-f]{64}$' -or
     (Get-FileHash -LiteralPath $pair[1] -Algorithm SHA256).Hash.ToLowerInvariant() -cne
     [string]$property.Value){
    Fail 'RC012_WIN_OWNER_LAUNCHER_SOURCE_DIGEST_MISMATCH'
  }
}
$config=Get-Content -LiteralPath $configPath -Raw -Encoding UTF8|ConvertFrom-Json
$native=$config.nativeOwnerService
$corePort=[int]$config.port
$httpsPort=[int]$native.httpsPort
$expectedCoreProfile=if($TunnelProfile -ceq 'chatgpt-remote-commander'){'default'}else{$TunnelProfile}
if($config.host -cne '127.0.0.1' -or
  ($null -ne $config.instance -and $config.instance.profile -cne $expectedCoreProfile) -or
  # OS native DNS hostname matches Node os.hostname(): COMPUTERNAME/Environment
  # MachineName may be silently truncated to the 15-character NetBIOS alias.
  $config.deviceName -ine [System.Net.Dns]::GetHostName() -or
  $config.requireTrustedIngress -ne $true -or
  $config.autoUpdate.enabled -ne $false -or
  $config.powerMode.enabled -ne $false -or
  $native.schema -cne 'rc012-windows-owner-canary-v1' -or
  $native.sourceHead -cne $manifest.head -or
  $native.tunnelProfile -cne $TunnelProfile -or
  $corePort -lt 49152 -or $corePort -gt 65535 -or
  $httpsPort -lt 49152 -or $httpsPort -gt 65535 -or
  $httpsPort -eq $corePort){
  Fail 'RC012_WIN_OWNER_LAUNCHER_CONFIG_NOT_QUALIFIED'
}
$env:ELECTRON_RUN_AS_NODE='1'
$env:REMOTE_COMMANDER_CONFIG=$configPath
$env:REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE=$bootstrap
$env:RC012_OWNER_BOOTSTRAP_SCOPE='OWNER_PINNED_READ_ONLY_CANARY'
$env:RC012_OWNER_TUNNEL_PROFILE=$TunnelProfile
$env:RC012_OWNER_PRIVATE_HTTPS_PORT=[string]$httpsPort
$env:NODE_OPTIONS=''
$env:COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS='1'
# A fixed installed executable and Core entry; never call a shell-supplied path.
# The Core itself validates native WTS, PIN, ACL, Tunnel identity and mTLS.
# Windows PowerShell 5.1 can return immediately from a GUI-subsystem .exe
# even when ELECTRON_RUN_AS_NODE makes that GUI binary run Node Core. The
# Task would report Ready/LastTaskResult=1 while leaving an unowned Core PID.
# Start-Process -Wait binds the native Task lifetime to the full child tree.
# The pinned installed paths and owner-scoped environment remain unchanged.
$child=Start-Process -FilePath $exe -ArgumentList ('"'+$entry+'"') -WorkingDirectory $core -WindowStyle Hidden -PassThru -Wait -ErrorAction Stop
if($null -eq $child -or $null -eq $child.ExitCode){
  Fail 'RC012_WIN_OWNER_LAUNCHER_CHILD_EXIT_UNKNOWN'
}
exit ([int]$child.ExitCode)
