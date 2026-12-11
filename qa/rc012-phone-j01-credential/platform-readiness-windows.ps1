# Source-only, read-only Windows Hello platform capability probe.
# Never launches a consent dialog, registers a credential, or grants privileges.
# Output deliberately contains no user/account/device identity or secrets.
$ErrorActionPreference='Stop'
$schema='rc012-native-platform-readiness-v1'
function Emit([string]$status,[bool]$available,[object]$hresult) {
  [pscustomobject]@{
    schema=$schema
    status=$status
    available=$available
    hresult=$hresult
  } | ConvertTo-Json -Compress -Depth 2
}
if(-not $IsWindows) {
  Emit 'UNSUPPORTED_OS' $false $null
  return
}
try {
  $definition=@'
using System.Runtime.InteropServices;
public static class Rc012NativePlatformAuthProbe {
  [DllImport("webauthn.dll",
    EntryPoint="WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable",
    ExactSpelling=true, PreserveSig=true)]
  public static extern int Check(out int isAvailable);
}
'@
  Add-Type -TypeDefinition $definition -ErrorAction Stop | Out-Null
  [int]$nativeAvailable=0
  [int]$hr=[Rc012NativePlatformAuthProbe]::Check([ref]$nativeAvailable)
  if($hr -ne 0) { Emit 'API_ERROR' $false $hr }
  elseif($nativeAvailable -eq 1) { Emit 'AVAILABLE' $true 0 }
  else { Emit 'UNAVAILABLE' $false 0 }
} catch {
  # No error text, user/host identity, private data, or sensitive fallback.
  Emit 'API_ERROR' $false $null
}
