function Initialize-WindowsSupervisorRuntime(
  [string]$Root,
  [string]$OwnerUserProfile,
  [bool]$BootCore
) {
  if ([string]::IsNullOrWhiteSpace($OwnerUserProfile)) { $OwnerUserProfile = $env:USERPROFILE }
  $OwnerUserProfile = [IO.Path]::GetFullPath($OwnerUserProfile)
  $local = Join-Path $OwnerUserProfile 'AppData\Local'
  $roaming = Join-Path $OwnerUserProfile 'AppData\Roaming'
  if ($BootCore) {
    $env:USERPROFILE = $OwnerUserProfile
    $env:LOCALAPPDATA = $local
    $env:APPDATA = $roaming
    $env:HOME = $OwnerUserProfile
  }
  return [pscustomobject]@{
    OwnerUserProfile=$OwnerUserProfile
    CredDir=(Join-Path $local 'ChatGPTRemoteCommander\credentials')
    ProfileDir=(Join-Path $roaming 'tunnel-client')
    InstanceRoot=(Join-Path $local 'ChatGPTRemoteCommander\instances')
  }
}

function Test-RcProfileName([string]$Name) {
  return ($Name -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -and $Name -notmatch '\.\.' -and $Name -notin @('.','..'))
}

function Get-RcProfileHealthPort([string]$ProfileFile) {
  $text=Get-Content -LiteralPath $ProfileFile -Raw
  $m=[regex]::Match($text,'listen_addr:\s*["'']?127\.0\.0\.1:(\d+)')
  if($m.Success){return [int]$m.Groups[1].Value}
  return 0
}

function Get-RcProfileMcpPort([string]$ProfileFile) {
  $text=Get-Content -LiteralPath $ProfileFile -Raw
  $m=[regex]::Match($text,'url:\s*["'']?https?://127\.0\.0\.1:(\d+)/mcp')
  if($m.Success){return [int]$m.Groups[1].Value}
  return 0
}

# The private Native ingress is independently owner-enrolled; the Tunnel
# supervisor only recognizes an exact local HTTPS origin as main instead of
# accidentally launching a second instance of the old Core.
function Get-RcProfileNativeHttpsMcpPort([string]$ProfileFile) {
  $text=Get-Content -LiteralPath $ProfileFile -Raw
  $m=[regex]::Match($text,'url:\s*["'']?https://127\.0\.0\.1:(\d+)/mcp')
  if($m.Success){return [int]$m.Groups[1].Value}
  return 0
}

function Get-RcNativePrimaryHttpsPort([string]$OwnerUserProfile,[string]$Profile) {
  if($Profile -cne 'chatgpt-remote-commander'){return 0}
  $configPath=Join-Path $OwnerUserProfile 'AppData\Roaming\ChatGPTRemoteCommander\unified-profiles\default\config.json'
  if(-not(Test-Path -LiteralPath $configPath -PathType Leaf)){return 0}
  try {
    $file=Get-Item -LiteralPath $configPath -Force -ErrorAction Stop
    if($file.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){return 0}
    $config=Get-Content -LiteralPath $configPath -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    $port=[int]$config.nativeOwnerService.httpsPort
    if($config.instance.profile -cne 'default' -or
       $config.host -cne '127.0.0.1' -or
       $config.requireTrustedIngress -ne $true -or
       $config.nativeOwnerService.tunnelProfile -cne $Profile -or
       $port -lt 49152 -or $port -gt 65535){return 0}
    return $port
  }catch{return 0}
}

# Reuse one verified owner-local Native HTTPS endpoint for the main Tunnel.
# Other profiles retain their existing, separate legacy instance routing.
function Get-RcQualifiedProfileInstance(
  [string]$OwnerUserProfile,[string]$Profile,[int]$McpPort,[string]$ProfileFile
) {
  if($McpPort -eq 47831){return $null}
  $nativePort=Get-RcNativePrimaryHttpsPort $OwnerUserProfile $Profile
  if($nativePort -ge 49152 -and $McpPort -eq $nativePort -and
     (Get-RcProfileNativeHttpsMcpPort $ProfileFile) -eq $nativePort){return $null}
  $record=Get-InstanceRecord $Profile
  if(-not $record -or $record.Port -ne $McpPort){
    throw "profile instance missing/mismatched $Profile"
  }
  return $record
}

function Get-RcCredentialPath([string]$CredDir,[string]$Profile,[string]$CredentialScope) {
  $suffix=if($CredentialScope -eq 'LocalMachine'){'.machine.dpapi'}else{'.dpapi'}
  return Join-Path $CredDir ($Profile+$suffix)
}

function Read-RcCredentialPlainText([string]$Path,[string]$CredentialScope) {
  $raw=(Get-Content -LiteralPath $Path -Raw).Trim()
  if($CredentialScope -eq 'CurrentUser'){
    $secure=ConvertTo-SecureString $raw
    try{return [System.Net.NetworkCredential]::new('',$secure).Password}
    finally{$secure=$null}
  }
  $cipher=[Convert]::FromBase64String($raw)
  $clear=[Security.Cryptography.ProtectedData]::Unprotect(
    $cipher,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
  try{return [Text.Encoding]::UTF8.GetString($clear)}
  finally{
    if($cipher){[Array]::Clear($cipher,0,$cipher.Length)}
    if($clear){[Array]::Clear($clear,0,$clear.Length)}
  }
}

function Test-RcCredential([string]$Path,[string]$CredentialScope) {
  if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){return $false}
  $plain=$null
  try{
    $plain=Read-RcCredentialPlainText $Path $CredentialScope
    return -not [string]::IsNullOrWhiteSpace($plain)
  }catch{return $false}
  finally{$plain=$null}
}

function Start-RcTunnelWithRotatingLog(
  [string]$Node,
  [string]$Runner,
  [string]$TunnelExe,
  [string]$WorkingDirectory,
  [string]$Profile,
  [string]$ProfileDir,
  [string]$LogFile,
  [string]$StatusFile,
  [string]$ApiKey
) {
  foreach($pair in @(
    @('node',$Node),@('runner',$Runner),@('tunnel',$TunnelExe)
  )){
    if(-not(Test-Path -LiteralPath $pair[1] -PathType Leaf)){throw "$($pair[0]) executable/file missing for tunnel log runner"}
  }
  $psi=[Diagnostics.ProcessStartInfo]::new()
  $psi.FileName=$Node
  $psi.WorkingDirectory=$WorkingDirectory
  $psi.UseShellExecute=$false
  $psi.CreateNoWindow=$true
  # Pin the Node logger's own Windows runtime root; inherited SystemRoot is
  # ambient and must not select the child process search root.
  $windowsRoot='C:\Windows'
  if(-not(Test-Path -LiteralPath $windowsRoot -PathType Container)){throw 'WINDOWS_SYSTEM_ROOT_UNAVAILABLE'}
  $psi.Environment['SystemRoot']=$windowsRoot
  $psi.Environment['WINDIR']=$windowsRoot
  foreach($arg in @(
    $Runner,
    '--log-file',$LogFile,
    '--status-file',$StatusFile,
    '--profile',$Profile,
    '--max-bytes','8388608',
    '--max-files','3',
    '--',
    $TunnelExe,'run',
    '--profile',$Profile,
    '--profile-dir',$ProfileDir,
    '--log.file','stdout'
  )){[void]$psi.ArgumentList.Add([string]$arg)}
  $psi.Environment['CONTROL_PLANE_API_KEY']=$ApiKey
  foreach($name in @('NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_V8_COVERAGE',
    'LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT','LD_DEBUG','DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH','DYLD_FRAMEWORK_PATH','DYLD_FALLBACK_LIBRARY_PATH')){
    [void]$psi.Environment.Remove($name)
  }
  [void]$psi.Environment.Remove('OPENAI_API_KEY')
  return [Diagnostics.Process]::Start($psi)
}

function Get-OwnedPrimaryMcpProcess([string]$Root,[string]$ConfigPath) {
  try {
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { return $null }
    $cfg=Get-Content -LiteralPath $ConfigPath -Raw|ConvertFrom-Json
    $markerPath=[string]$cfg.runtimeState
    if(-not $markerPath){$markerPath=Join-Path $Root 'var\mcp-runtime.json'}
    $markerPath=[Environment]::ExpandEnvironmentVariables($markerPath)
    if(-not[IO.Path]::IsPathRooted($markerPath)){$markerPath=Join-Path $Root $markerPath}
    if(-not(Test-Path -LiteralPath $markerPath -PathType Leaf)){return $null}
    $m=Get-Content -LiteralPath $markerPath -Raw|ConvertFrom-Json
    if([int]$m.port-ne47831 -or [string]$m.instance.profile-ne'default'){return $null}
    if([IO.Path]::GetFullPath([string]$m.projectDir)-ne[IO.Path]::GetFullPath($Root)){return $null}
    $p=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$m.pid) -ErrorAction SilentlyContinue
    if(-not$p -or [string]$p.Name -ine'node.exe' -or [string]$p.CommandLine -notmatch'server-v0\.3\.mjs'){return $null}
    return $p
  }catch{return $null}
}

function Start-PrimaryMcp {
  if (Test-McpHealth 47831) { $script:PrimaryHealthFailures = 0; return $true }
  $script:PrimaryHealthFailures += 1
  $owned = Get-OwnedPrimaryMcpProcess $Root (Get-ActivePrimaryConfig)
  if ($owned) {
    Write-SupervisorLog "MCP_HEALTH_MISS profile=default pid=$($owned.ProcessId) count=$script:PrimaryHealthFailures"
    if ($script:PrimaryHealthFailures -lt 3) { return $false }
    Stop-Process -Id ([int]$owned.ProcessId) -Force -ErrorAction Stop
    Write-SupervisorLog "MCP_STALLED_OWNED_RESTART profile=default pid=$($owned.ProcessId)"
    Start-Sleep -Milliseconds 750
    $script:PrimaryHealthFailures = 0
  } else {
    $listener = $null
    try { $listener = Get-NetTCPConnection -State Listen -LocalPort 47831 -ErrorAction Stop | Select-Object -First 1 } catch {}
    if ($listener) { throw 'Port 47831 is occupied but primary Remote Commander health is unavailable; refusing unknown process.' }
  }
  $npm = if ($NpmPath) { [IO.Path]::GetFullPath($NpmPath) } else { (Get-Command npm.cmd -ErrorAction Stop).Source }
  if (-not (Test-Path -LiteralPath $npm -PathType Leaf)) { throw 'npm executable missing for supervisor.' }
  $out = Join-Path $VarDir 'mcp-autostart.out.log'
  $err = Join-Path $VarDir 'mcp-autostart.err.log'
  Start-Process -FilePath $npm -ArgumentList @('start','--silent') -WorkingDirectory $Root -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err | Out-Null
  foreach ($i in 1..30) {
    Start-Sleep -Milliseconds 500
    if (Test-McpHealth 47831) { Write-SupervisorLog 'MCP_STARTED port=47831 profile=default'; return $true }
  }
  throw 'MCP_START_TIMEOUT port=47831'
}

# One bounded recovery candidate must be a transport failure, NOT an
# authorization, policy or geographic denial. Missing/inconsistent status is
# unknown and never authorizes an unattended restart.
function Test-RcPrimaryTunnelTransientCondition([string]$Status,[string]$FailureCategory,[int]$HttpStatus) {
  if($Status -cne 'degraded'){return $false}
  if($FailureCategory -cin @('network_error','timeout','transport_error')){
    return ($HttpStatus -eq 0)
  }
  return ($FailureCategory -ceq 'http_error' -and $HttpStatus -in @(502,503,504))
}

# Guard the actual JSON health envelope BEFORE converting its status code.
# PowerShell converts null/missing http_status to integer 0; that must never
# be accepted as evidence authorizing a process restart.
function Test-RcPrimaryTunnelTrustedHealthSample($Response) {
  if($null -eq $Response -or $Response -isnot [pscustomobject] -or $null -eq $Response.PSObject.Properties['status']){return $false}
  $details=$Response.details
  if($null -eq $details -or $details -isnot [pscustomobject]){return $false}
  foreach($field in @('failure_category','http_status')){
    if($null -eq $details.PSObject.Properties[$field]){return $false}
  }
  $http=$details.http_status
  if($http -isnot [int] -and $http -isnot [long]){return $false}
  # Explicit provider denial remains non-transient even if a future Tunnel
  # release misclassifies its category as network_error or reports HTTP 0.
  $errorCode=$details.PSObject.Properties['error_code']
  if($null -ne $errorCode -and $null -ne $errorCode.Value){
    if($errorCode.Value -isnot [string]){return $false}
    if($errorCode.Value -match '(?i)unsupported|region|country|territory|policy|forbidden|unauthori[sz]ed|denied|permission|restricted|blocked|billing|quota|invalid_api_key|auth_error'){return $false}
  }
  return (Test-RcPrimaryTunnelTransientCondition ([string]$Response.status) ([string]$details.failure_category) ([int]$http))
}

# Each observed transient outage belongs to one exact OS process
# generation. Same-PID reuse and missing CMI evidence reset the age.
function Update-RcPrimaryTunnelProcessGeneration([hashtable]$Generation,[hashtable]$Since,[string]$Profile,$Process) {
  if($Profile -cne 'chatgpt-remote-commander'){return}
  $value=''
  try {
    if($Process -and $Process.ProcessId -and $Process.CreationDate){
      $pidValue=[int]$Process.ProcessId
      $born=[datetime]$Process.CreationDate
      if($pidValue -gt 0 -and $born.Year -ge 2000){
        $value=([string]$pidValue)+'|'+([string]$born.ToUniversalTime().Ticks)
      }
    }
  } catch { $value='' }
  if(-not $value){
    [void]$Generation.Remove($Profile)
    [void]$Since.Remove($Profile)
    return
  }
  if([string]$Generation[$Profile] -cne $value){
    [void]$Since.Remove($Profile)
    $Generation[$Profile]=$value
  }
}

# A new transient outage requires consecutive trusted local health samples.
# Every 403 (including unsupported_country_region_territory) resets the age.
function Record-RcPrimaryTunnelTransientObservation([hashtable]$Since,[string]$Profile,$Response,[DateTimeOffset]$Now) {
  if($Profile -ceq 'chatgpt-remote-commander' -and $Response -and
     (Test-RcPrimaryTunnelTrustedHealthSample $Response)){
    if(-not $Since.ContainsKey($Profile)){$Since[$Profile]=$Now}
  }else{[void]$Since.Remove($Profile)}
}

function Test-RcPrimaryTunnelTransientRecovery {
  param(
    [string]$Profile,[string]$Status,[string]$FailureCategory,
    [int]$HttpStatus,[double]$DegradedAgeSeconds,
    [bool]$LocalReady,[bool]$OwnerPinned,
    [bool]$ListenerOwned,[bool]$WrapperOwned,[bool]$CredentialReady,
    [bool]$AlreadyAttempted
  )
  return ($Profile -ceq 'chatgpt-remote-commander' -and
    (Test-RcPrimaryTunnelTransientCondition $Status $FailureCategory $HttpStatus) -and
    $DegradedAgeSeconds -ge 180 -and
    $LocalReady -and $OwnerPinned -and $ListenerOwned -and
    $WrapperOwned -and $CredentialReady -and -not $AlreadyAttempted)
}

# Called only after the supervisor's existing read-only foreign-session guard.
# Retain the single unattended primary attempt and all existing identity gates.
function Invoke-RcPrimaryTunnelTransientRecovery {
  param(
    $Item,$Process,[bool]$LocalReady,[string]$Exe,[string]$Root,
    [string]$NodePath,[string]$CredentialScope,[hashtable]$Since,[hashtable]$Attempted
  )
  if($Item.Profile -cne 'chatgpt-remote-commander' -or
     -not $Process -or -not $LocalReady -or
     -not $Since.ContainsKey($Item.Profile) -or $Attempted.ContainsKey($Item.Profile)){return $false}
  $age=([DateTimeOffset]::UtcNow-[DateTimeOffset]$Since[$Item.Profile]).TotalSeconds
  if($age -lt 180){return $false}
  try {
    $fresh=Invoke-RestMethod ("http://127.0.0.1:{0}/health/control-plane" -f
      $Item.HealthPort) -TimeoutSec 2 -ErrorAction Stop
  } catch {
    [void]$Since.Remove($Item.Profile)
    return $false
  }
  if(-not(Test-RcPrimaryTunnelTrustedHealthSample $fresh)){
    [void]$Since.Remove($Item.Profile)
    return $false
  }
  $still=Get-TunnelProcess $Item.Profile $Exe
  $listeners=@(Get-NetTCPConnection -LocalPort $Item.HealthPort -State Listen -ErrorAction SilentlyContinue)
  $pidBound=$listeners.Count -eq 1 -and
    $listeners[0].OwningProcess -eq $Process.ProcessId -and
    $listeners[0].LocalAddress -eq '127.0.0.1'
  $samePid=$still -and $still.ProcessId -eq $Process.ProcessId -and
    [string]$still.CreationDate -ceq [string]$Process.CreationDate
  $wrapper=if($still){Get-CimInstance Win32_Process -Filter ("ProcessId={0}" -f $still.ParentProcessId) -ErrorAction SilentlyContinue}
  $runner=[IO.Path]::GetFullPath((Join-Path $Root 'tools\tunnel-log-runner.mjs'))
  $nodeExe=if($NodePath){[IO.Path]::GetFullPath($NodePath)}
    else{(Get-Command node.exe -ErrorAction Stop).Source}
  $wrapperOwned=$wrapper -and $wrapper.Name -ceq 'node.exe' -and
    $wrapper.ExecutablePath -and
    [IO.Path]::GetFullPath([string]$wrapper.ExecutablePath) -ieq $nodeExe -and
    [string]$wrapper.CommandLine -match [regex]::Escape($runner) -and
    [string]$wrapper.CommandLine -match
      ('--profile(?:=|\s+)["'']?' + [regex]::Escape($Item.Profile) + '["'']?(?:\s|$)')
  $credentialReady=Test-RcCredential $Item.Credential $CredentialScope
  $gate=@{
    Profile=$Item.Profile
    Status=[string]$fresh.status
    FailureCategory=[string]$fresh.details.failure_category
    HttpStatus=[int]$fresh.details.http_status
    DegradedAgeSeconds=$age
    LocalReady=$LocalReady
    OwnerPinned=[bool]$samePid
    ListenerOwned=[bool]$pidBound
    WrapperOwned=[bool]$wrapperOwned
    CredentialReady=[bool]$credentialReady
    AlreadyAttempted=[bool]$Attempted.ContainsKey($Item.Profile)
  }
  if(-not(Test-RcPrimaryTunnelTransientRecovery @gate)){return $false}
  # Keep a process HANDLE across the identity check and the effect: a reused PID
  # must never terminate a newly created, unrelated Windows process.
  $opened=Get-Process -Id ([int]$Process.ProcessId) -ErrorAction Stop
  try {
    [void]$opened.Handle
    if($opened.Handle -eq [IntPtr]::Zero){return $false}
    $actualBorn=$opened.StartTime.ToUniversalTime()
    $expectedBorn=([datetime]$Process.CreationDate).ToUniversalTime()
    if($opened.Id -ne [int]$Process.ProcessId -or
       [math]::Abs(($actualBorn-$expectedBorn).TotalMilliseconds) -gt 1 -or
       $opened.HasExited){return $false}
    $Attempted[$Item.Profile]=$true
    Write-SupervisorLog ("TUNNEL_PRIMARY_TRANSIENT_RECOVERY_ONCE profile={0} port={1} pid={2}" -f
      $Item.Profile,$Item.HealthPort,$Process.ProcessId)
    Stop-Process -InputObject $opened -Force -ErrorAction Stop
    return $true
  } finally { $opened.Dispose() }
}
