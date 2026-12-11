param(
  [string]$InstallDir = '',
  [string]$SourceRef = '',
  [string]$ExpectedCommit = '',
  [switch]$Force,
  [switch]$PowerMode,
  [switch]$StandardMode,
  [switch]$GuiControl,
  [switch]$DisableGuiControl,
  [string[]]$DisableCapability = @(),
  [string[]]$EnableCapability = @(),
  [string[]]$TargetProfile = @(),
  [switch]$SelfTest,
  [switch]$NoPromote,
  [string]$SourceBundle = '',
  [string]$SourceBundleSha256 = '',
  [string]$SourceSnapshotRepo = '',
  [string]$WindowsJobRunnerPath = '',
  [switch]$PinnedLegacyRunnerOverlay,
  [ValidateRange(5,300)][int]$DrainTimeoutSeconds = 60
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'tools\stale-drain-policy.ps1')
if($PowerMode -and $StandardMode){throw 'PowerMode and StandardMode are mutually exclusive.'}
if($GuiControl -and $DisableGuiControl){throw 'GuiControl and DisableGuiControl are mutually exclusive.'}
if($GuiControl -and $StandardMode){throw 'GuiControl cannot be combined with StandardMode.'}
foreach($requestedProfile in $TargetProfile){
  if($requestedProfile -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or $requestedProfile -match '\.\.' -or $requestedProfile -in @('.','..')){throw "Invalid TargetProfile: $requestedProfile"}
}
$TargetProfile=@($TargetProfile|Select-Object -Unique)

$Repo='https://github.com/GOD13emad/ChatGPTRemoteCommander.git'
if($SourceBundle){
  if($SourceBundleSha256 -notmatch '^[0-9a-fA-F]{64}$'){throw 'Source bundle SHA-256 is required.'}
  if(-not [IO.Path]::IsPathFullyQualified($SourceBundle)){throw 'Source bundle path must be absolute.'}
  $file=Get-Item -LiteralPath $SourceBundle -ErrorAction Stop
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      [IO.Path]::GetExtension($file.FullName) -ne '.bundle'){throw 'SOURCE_BUNDLE_PATH_UNTRUSTED'}
  $digest=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if($digest -ne $SourceBundleSha256.ToLowerInvariant()){throw 'SOURCE_BUNDLE_SHA256_MISMATCH'}
  $Repo=$file.FullName
}elseif($SourceBundleSha256){throw 'SOURCE_BUNDLE_SHA_WITHOUT_FILE'}
if($SourceSnapshotRepo){
  if($SourceBundle){throw 'SHALLOW_SOURCE_AND_BUNDLE_MUTUALLY_EXCLUSIVE'}
  if($ExpectedCommit -notmatch '^[0-9a-fA-F]{40}$'){throw 'SHALLOW_SOURCE_EXPECTED_COMMIT_REQUIRED'}
  $helper=Join-Path $PSScriptRoot 'tools\offline-shallow-source.ps1'
  if(-not(Test-Path -LiteralPath $helper -PathType Leaf)){throw 'SHALLOW_SOURCE_VERIFIER_REQUIRED'}
  $receipt=@(& pwsh.exe -NoLogo -NoProfile -NonInteractive -File $helper -Mode VerifyRepo -SourceRef $SourceRef -ExpectedCommit $ExpectedCommit -RepoRoot $SourceSnapshotRepo)
  if($LASTEXITCODE -ne 0){throw 'SHALLOW_SOURCE_REPOSITORY_VERIFICATION_FAILED'}
  $record=($receipt|Select-Object -Last 1|ConvertFrom-Json)
  if($record.status -ne 'SHALLOW_SOURCE_REPOSITORY_VERIFIED'){throw 'SHALLOW_SOURCE_REPOSITORY_RECEIPT_INVALID'}
  $Repo=[string]$record.repoRoot
}
$StateRoot=Join-Path $env:LOCALAPPDATA 'ChatGPTRemoteCommander'
$PauseFile=Join-Path $StateRoot 'maintenance\auto-update-paused.json'
if(-not $Force -and (Test-Path -LiteralPath $PauseFile -PathType Leaf)){
  Write-Output "AUTO_UPDATE_PAUSED file=$PauseFile"
  exit 0
}
if([string]::IsNullOrWhiteSpace($InstallDir)){ $InstallDir=Join-Path $StateRoot 'app' }
$InstallDir=[IO.Path]::GetFullPath($InstallDir)
$ReleaseRoot=Join-Path $StateRoot 'releases'
$RoutingRoot=Join-Path $StateRoot 'routing'
$RuntimeRoot=Join-Path $StateRoot 'runtimes'
$InstanceRoot=Join-Path $StateRoot 'instances'
$ProfileDir=Join-Path $env:APPDATA 'tunnel-client'
$LogDir=Join-Path $StateRoot 'update-logs'
$ResultFile=Join-Path $StateRoot 'last-update.json'
$RetainedFile=Join-Path $StateRoot 'retained-backends.json'
$QualificationFailureFile=Join-Path $StateRoot 'qualification-failure.json'
New-Item -ItemType Directory -Force -Path $ReleaseRoot,$RoutingRoot,$RuntimeRoot,$LogDir | Out-Null

function Log([string]$Message){
  $line="$(Get-Date -Format o) $Message"
  Add-Content -LiteralPath (Join-Path $LogDir 'auto-update.log') -Value $line -Encoding utf8
  if(-not $SelfTest){ Write-Host $Message }
}
function Atomic-Json([string]$Path,[object]$Value){
  $tmp="$Path.tmp-$PID"
  [IO.File]::WriteAllText($tmp,($Value|ConvertTo-Json -Depth 30)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $tmp -Destination $Path -Force
}function Get-QualificationFailureState {
  if(-not(Test-Path -LiteralPath $QualificationFailureFile -PathType Leaf)){return $null}
  try{return Read-Json $QualificationFailureFile}catch{Log "QUALIFICATION_BACKOFF_READ_WARN $($_.Exception.Message)";return $null}
}
function Get-QualificationBackoffMinutes([int]$Count){
  $steps=@(15,30,60,120,240,360)
  $index=[Math]::Max(0,[Math]::Min($steps.Count-1,$Count-1))
  return [int]$steps[$index]
}
function Get-ActiveQualificationBackoff([string]$Commit){
  if($Force){return $null}
  $state=Get-QualificationFailureState
  if(-not $state -or [string]$state.commit-ne$Commit){return $null}
  try{
    $next=[DateTimeOffset]::Parse([string]$state.nextRetryAt).ToUniversalTime()
    if($next-gt[DateTimeOffset]::UtcNow){return $state}
  }catch{}
  return $null
}
function Record-QualificationFailure([string]$Commit,[string]$Gate,[string]$Code){
  if(-not $Commit){return}
  $old=Get-QualificationFailureState
  $count=1
  if($old -and [string]$old.commit-eq$Commit -and [string]$old.gate-eq$Gate){$count=[int]$old.count+1}
  $minutes=Get-QualificationBackoffMinutes $count
  $now=[DateTimeOffset]::UtcNow
  $state=[ordered]@{
    schema=1;commit=$Commit;gate=$Gate;count=$count;code=$Code;
    failedAt=$now.ToString('o');nextRetryAt=$now.AddMinutes($minutes).ToString('o');backoffMinutes=$minutes
  }
  Atomic-Json $QualificationFailureFile $state
  Log "QUALIFICATION_FAILURE_RECORDED commit=$Commit gate=$Gate count=$count backoffMinutes=$minutes code=$Code"
}
function Clear-QualificationFailure([string]$Commit){
  $state=Get-QualificationFailureState
  if($state -and [string]$state.commit-eq$Commit){
    Remove-Item -LiteralPath $QualificationFailureFile -Force -ErrorAction SilentlyContinue
    Log "QUALIFICATION_FAILURE_CLEARED commit=$Commit"
  }
}
function Get-RetainedBackends {
  if(-not(Test-Path -LiteralPath $RetainedFile -PathType Leaf)){return @()}
  try{
    $doc=Read-Json $RetainedFile
    if($doc -and $doc.PSObject.Properties.Name -contains 'items'){return @($doc.items)}
  }catch{Log "RETAINED_BACKEND_READ_WARN $($_.Exception.Message)"}
  return @()
}
function Save-RetainedBackends([object[]]$Items){
  Atomic-Json $RetainedFile ([ordered]@{schema=1;items=@($Items);updatedAt=(Get-Date).ToUniversalTime().ToString('o')})
}
function Test-BackendReferencedInRoutes([object]$Backend){
  foreach($f in Get-ChildItem -LiteralPath $RoutingRoot -Filter '*.json' -File -ErrorAction SilentlyContinue){
    if($f.Name -like '*.runtime.json'){continue}
    try{
      $r=Read-Json $f.FullName
      foreach($slot in @($r.active,$r.previous)){
        if($slot -and [int]$slot.port-eq[int]$Backend.port -and [string]$slot.commit-eq[string]$Backend.commit){return $true}
      }
    }catch{}
  }
  return $false
}
function Add-RetainedBackend([string]$Profile,[object]$Backend,[object[]]$TerminalChildren){
  $items=@(Get-RetainedBackends)
  $exists=@($items|Where-Object{[string]$_.profile-eq$Profile -and [int]$_.port-eq[int]$Backend.port -and [string]$_.commit-eq[string]$Backend.commit}).Count-gt0
  if(-not $exists){
    $entry=[ordered]@{
      profile=$Profile;port=[int]$Backend.port;version=[string]$Backend.version;commit=[string]$Backend.commit;
      configSha256=[string]$Backend.configSha256;configPath=[string]$Backend.configPath;projectDir=[string]$Backend.projectDir;
      terminalPids=@($TerminalChildren|ForEach-Object{[int]$_.ProcessId});
      retainedAt=(Get-Date).ToUniversalTime().ToString('o')
    }
    $items+= [pscustomobject]$entry
    Save-RetainedBackends $items
  }
}
function Complete-RetainedBackends {
  $items=@(Get-RetainedBackends)
  if($items.Count-eq0){return}
  $keep=@()
  foreach($entry in $items){
    if(Test-BackendReferencedInRoutes $entry){$keep+=$entry;continue}
    if(-not(Test-OwnedOldBackend $entry)){Log "RETAINED_BACKEND_GONE profile=$($entry.profile) port=$($entry.port)";continue}
    $terms=@(Get-PersistentTerminalChildren $entry)
    if($terms.Count-gt0){
      $entry.terminalPids=@($terms|ForEach-Object{[int]$_.ProcessId})
      $keep+=$entry
      continue
    }
    $canonical=Get-CanonicalPortForProfile ([string]$entry.profile)
    $ev=Get-StaleDrainEvidence $entry $canonical
    if($ev.safe -and (Stop-StaleBackendTree $entry $canonical)){
      Log "RETAINED_BACKEND_REAPED profile=$($entry.profile) port=$($entry.port)"
      continue
    }
    Log "RETAINED_BACKEND_REAP_DEFER profile=$($entry.profile) port=$($entry.port) decision=$($ev.decision)"
    $keep+=$entry
  }
  Save-RetainedBackends $keep
}
function Get-ProtectedReleasePaths {
  $protected=@{}
  foreach($f in Get-ChildItem -LiteralPath $RoutingRoot -Filter '*.json' -File -ErrorAction SilentlyContinue){
    if($f.Name -like '*.runtime.json'){continue}
    try{
      $r=Read-Json $f.FullName
      foreach($slot in @($r.active,$r.previous)){
        if($slot -and $slot.projectDir){$protected[[IO.Path]::GetFullPath([string]$slot.projectDir).ToLowerInvariant()]=$true}
      }
    }catch{}
  }
  foreach($entry in @(Get-RetainedBackends)){
    if($entry.projectDir){$protected[[IO.Path]::GetFullPath([string]$entry.projectDir).ToLowerInvariant()]=$true}
  }
  return $protected
}
function Retain-PreviousBackend([string]$RoutePath,[object]$Old,[string]$Profile,[int]$Canonical,[object[]]$RetentionRoots,[string]$Kind='terminal'){
  $st=Get-DrainStatus $Canonical ([int]$Old.port)
  if(-not $st.ok){return $false}
  if($st.count-gt0){
    $first=Get-TerminalRetentionEvidence $Old $Canonical $RetentionRoots
    if(-not $first.safe){if($Kind-eq'command'){Log "DRAIN_COMMAND_RETAIN_DEFER profile=$Profile decision=$($first.decision)"}else{Log "DRAIN_TERMINAL_RETAIN_DEFER profile=$Profile decision=$($first.decision)"};return $false}
    Start-Sleep -Milliseconds 500
    $final=Get-TerminalRetentionEvidence $Old $Canonical $RetentionRoots
    if(-not $final.safe){if($Kind-eq'command'){Log "DRAIN_COMMAND_RETAIN_RECHECK_DEFER profile=$Profile decision=$($final.decision)"}else{Log "DRAIN_TERMINAL_RETAIN_RECHECK_DEFER profile=$Profile decision=$($final.decision)"};return $false}
    if($Kind-eq'command'){Log "DRAIN_COMMAND_ROUTER_ACCOUNTING profile=$Profile inflight=$($st.count)"}else{Log "DRAIN_TERMINAL_STALE_ROUTER_ACCOUNTING profile=$Profile inflight=$($st.count)"}
  }
  Add-RetainedBackend $Profile $Old $RetentionRoots
  Retire-PreviousRoute $RoutePath $Old $Profile
  if($Kind-eq'command'){Log "DRAIN_COMMAND_RETAINED profile=$Profile port=$($Old.port) pids=$(@($RetentionRoots|ForEach-Object{[int]$_.ProcessId}) -join ',')"}else{Log "DRAIN_TERMINAL_RETAINED profile=$Profile port=$($Old.port) pids=$(@($RetentionRoots|ForEach-Object{[int]$_.ProcessId}) -join ',')"}
  return $true
}
function Test-ProfileName([string]$Name){
  return ($Name -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -and $Name -notmatch '\.\.' -and $Name -notin @('.','..'))
}
# An existing app StateRoot need not have an owner-only *read* ACL. It must
# have no foreign write principals before we create its protected child.
# Never edit the existing ACL, and derive the expected parent from the OS.
function Assert-OwnerPolicyParentNoForeignWrite([string]$Root) {
  $expected=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ChatGPTRemoteCommander'
  if([string]::IsNullOrWhiteSpace($expected) -or
    -not [IO.Path]::GetFullPath($Root).Equals([IO.Path]::GetFullPath($expected),
      [StringComparison]::OrdinalIgnoreCase)){throw 'PRIMARY_POLICY_PARENT_UNTRUSTED'}
  $dir=Get-Item -LiteralPath $Root -Force -ErrorAction Stop
  if(-not $dir.PSIsContainer -or
    ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw 'PRIMARY_POLICY_PARENT_UNTRUSTED'
  }
  $acl=Get-Acl -LiteralPath $Root -ErrorAction Stop
  $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user){
    throw 'PRIMARY_POLICY_PARENT_UNTRUSTED'
  }
  $allowed=@($user,'S-1-5-18','S-1-5-32-544')
  $write=[Security.AccessControl.FileSystemRights]::WriteData -bor
    [Security.AccessControl.FileSystemRights]::AppendData -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
  foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($ace.AccessControlType -eq 'Allow' -and
      $allowed -notcontains $ace.IdentityReference.Value -and
      (($ace.FileSystemRights -band $write) -ne 0)){
      throw 'PRIMARY_POLICY_PARENT_UNTRUSTED'
    }
  }
}
# Caller-selected owner-policy JSON must not be modifiable by foreign local
# principals. A foreign READ ACE is permitted; a foreign WRITE ACE is not.
# Use native Windows SID/DACL evidence before the private output stage.
function Assert-OwnerPolicyInputNoForeignWrite([string]$File){
  try{
    if([string]::IsNullOrWhiteSpace($File) -or
      $File -notmatch '^[A-Za-z]:\\' -or
      -not [IO.Path]::GetFullPath($File).Equals($File,
        [StringComparison]::OrdinalIgnoreCase)){
      throw 'INVALID_INPUT_PATH'
    }
    $parent=[IO.Path]::GetDirectoryName($File)
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trusted=@($user,'S-1-5-18','S-1-5-32-544')
    $write=[Security.AccessControl.FileSystemRights]::WriteData -bor
      [Security.AccessControl.FileSystemRights]::AppendData -bor
      [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
      [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
      [Security.AccessControl.FileSystemRights]::Delete -bor
      [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
      [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
      [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach($target in @($parent,$File)){
      $node=Get-Item -LiteralPath $target -Force -ErrorAction Stop
      if(($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($target -eq $File -and $node.PSIsContainer) -or
        ($target -eq $parent -and -not $node.PSIsContainer)){
        throw 'INPUT_NODE_UNTRUSTED'
      }
      # PowerShell 5.1 exposes the native FileInfo/DirectoryInfo instance
      # ACL reader. PowerShell 7 exposes the same native SID/DACL evidence via
      # the static .NET FileSystemAclExtensions API. Avoid module autoload.
      $sections=[Security.AccessControl.AccessControlSections]'Owner,Access'
      if($PSVersionTable.PSVersion.Major -lt 6){
        if($node.PSIsContainer){
          $acl=([IO.DirectoryInfo]::new($target)).GetAccessControl($sections)
        }else{
          $acl=([IO.FileInfo]::new($target)).GetAccessControl($sections)
        }
      }elseif($node.PSIsContainer){
        $acl=[IO.FileSystemAclExtensions]::GetAccessControl(
          [IO.DirectoryInfo]::new($target),$sections)
      }else{
        $acl=[IO.FileSystemAclExtensions]::GetAccessControl(
          [IO.FileInfo]::new($target),$sections)
      }
      if($trusted -notcontains
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value){
        throw 'INPUT_OWNER_UNTRUSTED'
      }
      foreach($ace in $acl.GetAccessRules($true,$true,
        [Security.Principal.SecurityIdentifier])){
        if($ace.AccessControlType -eq 'Allow' -and
          $trusted -notcontains $ace.IdentityReference.Value -and
          (($ace.FileSystemRights -band $write) -ne 0)){
          throw 'INPUT_FOREIGN_WRITE_ACCESS'
        }
      }
    }
  }catch{
    # Never disclose filesystem paths, SIDs or inherited native exception text.
    throw 'PRIMARY_POLICY_INPUT_ACL_UNTRUSTED'
  }
}
function Get-RoutePath([string]$Profile){ Join-Path $RoutingRoot "$Profile.json" }
function Read-Json([string]$Path){ Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
function Merge-OwnerPolicyConfig([string]$Active,[string]$Canonical,[string]$Profile){
  if(-not($Active -and (Test-Path -LiteralPath $Active -PathType Leaf))){
    if($Canonical -and (Test-Path -LiteralPath $Canonical -PathType Leaf)){
      Assert-OwnerPolicyInputNoForeignWrite ([IO.Path]::GetFullPath($Canonical))
    }
    return $Canonical
  }
  $activePath=[IO.Path]::GetFullPath($Active)
  Assert-OwnerPolicyInputNoForeignWrite $activePath
  if(-not($Canonical -and (Test-Path -LiteralPath $Canonical -PathType Leaf))){return $activePath}
  $canonicalPath=[IO.Path]::GetFullPath($Canonical)
  Assert-OwnerPolicyInputNoForeignWrite $canonicalPath
  $mergeTool=Join-Path $PSScriptRoot 'tools\merge-primary-policy.mjs'
  if(-not(Test-Path -LiteralPath $mergeTool -PathType Leaf)){return $activePath}
  $safeProfile=if($Profile){$Profile}else{'default'}
  if(-not (Test-ProfileName $safeProfile)){throw 'PRIMARY_POLICY_PROFILE_UNTRUSTED'}
  Assert-OwnerPolicyParentNoForeignWrite $StateRoot
  $privateTool=Join-Path $PSScriptRoot 'tools\owner-policy-private-root.mjs'
  if(-not (Test-Path -LiteralPath $privateTool -PathType Leaf)){
    throw 'PRIMARY_POLICY_PRIVATE_ROOT_HELPER_MISSING'
  }
  $proof=@(& node.exe $privateTool)
  if($LASTEXITCODE -ne 0 -or
    ([string]($proof|Select-Object -Last 1)) -ne 'PRIMARY_POLICY_PRIVATE_ROOT_READY'){
    throw 'PRIMARY_POLICY_PRIVATE_ROOT_UNTRUSTED'
  }
  $effective=Join-Path (Join-Path $StateRoot 'owner-policy-private') ("owner-policy-effective-{0}.json" -f $safeProfile)
  $raw=@(& node.exe $mergeTool --active $activePath --local ([IO.Path]::GetFullPath($Canonical)) --output $effective)
  if($LASTEXITCODE-ne 0){throw "PRIMARY_POLICY_MERGE_FAIL profile=$safeProfile"}
  try{$summary=([string]($raw|Select-Object -Last 1))|ConvertFrom-Json}catch{throw "PRIMARY_POLICY_MERGE_RESULT_INVALID profile=$safeProfile"}
  if($summary.merged-eq $true){
    Log "PRIMARY_POLICY_OVERLAY profile=$safeProfile status=$($summary.status)"
    return $effective
  }
  return $activePath
}
function Get-PrimaryConfig {
  $route=Get-RoutePath 'default'
  $local=Join-Path $InstallDir 'config.local.json'
  if(Test-Path -LiteralPath $route -PathType Leaf){
    Assert-OwnerPolicyInputNoForeignWrite ([IO.Path]::GetFullPath($route))
    $r=Read-Json $route
    if($r.active.configPath -and (Test-Path -LiteralPath $r.active.configPath -PathType Leaf)){
      return (Merge-OwnerPolicyConfig ([string]$r.active.configPath) $local 'default')
    }
  }
  if(Test-Path -LiteralPath $local -PathType Leaf){
    $localPath=[IO.Path]::GetFullPath($local)
    Assert-OwnerPolicyInputNoForeignWrite $localPath
    return $localPath
  }
  $basePath=[IO.Path]::GetFullPath((Join-Path $InstallDir 'config.json'))
  if(Test-Path -LiteralPath $basePath -PathType Leaf){
    Assert-OwnerPolicyInputNoForeignWrite $basePath
  }
  return $basePath
}
function Invoke-Mcp([int]$Port,[string]$Name,[hashtable]$Arguments=@{}){
  $body=@{jsonrpc='2.0';id=1;method='tools/call';params=@{name=$Name;arguments=$Arguments;_meta=@{'io.modelcontextprotocol/protocolVersion'='2026-07-28';'io.modelcontextprotocol/clientCapabilities'=@{};'io.modelcontextprotocol/clientInfo'=@{name='remote-commander-updater';version='0.9.10'}}}}|ConvertTo-Json -Depth 20 -Compress
  $headers=@{'MCP-Protocol-Version'='2026-07-28';'Mcp-Method'='tools/call';'Mcp-Name'=$Name}
  $r=Invoke-RestMethod -Uri "http://127.0.0.1:$Port/mcp" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 30
  if($r.error){ throw "MCP_RPC_ERROR $($r.error.message)" }
  if($r.result.isError){ throw "MCP_TOOL_ERROR $Name $($r.result.content[0].text)" }
  return $r.result.structuredContent
}
function Wait-Health([int]$Port,[string]$Version,[string]$ConfigSha,[string]$Profile,[int]$Seconds=30,[object]$Process=$null){
  $observed='UNREACHABLE'
  foreach($i in 1..($Seconds*2)){
    try{
      $h=Invoke-RestMethod "http://127.0.0.1:$Port/health" -TimeoutSec 2
      if($h.ok -and [string]$h.version -eq $Version -and [string]$h.configSha256 -eq $ConfigSha -and [string]$h.instance.profile -eq $Profile){ return $h }
      $observed=if(-not $h.ok){'HTTP_NOT_OK'}elseif([string]$h.version -ne $Version){'VERSION_MISMATCH'}elseif([string]$h.configSha256 -ne $ConfigSha){'CONFIG_MISMATCH'}else{'PROFILE_MISMATCH'}
    }catch{}
    Start-Sleep -Milliseconds 500
  }
  # R157: an allowlisted diagnostic only; never log raw health, config, process
  # command line, user path, credentials or unrelated machine processes.
  $processState='UNAVAILABLE'
  try{
    if($Process){
      $Process.Refresh()
      $processState=if($Process.HasExited){'EXITED_'+[int]$Process.ExitCode}else{'RUNNING'}
    }
  }catch{$processState='UNAVAILABLE'}
  $listenerState='UNAVAILABLE'
  try{
    $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    $listenerState=if($listeners.Count -eq 0){'NONE'}elseif($Process -and @($listeners|Where-Object{[int]$_.OwningProcess -eq [int]$Process.Id}).Count -gt 0){'CANDIDATE'}else{'OTHER'}
  }catch{$listenerState='UNAVAILABLE'}
  $stderrClass='NOT_CAPTURED';$stderrBytes=0
  try{
    $diagPath=if($Process){$script:R157BackendDiagFiles[[string]$Process.Id]}else{$null}
    if($diagPath -and (Test-Path -LiteralPath $diagPath -PathType Leaf)){
      $file=Get-Item -LiteralPath $diagPath -Force -ErrorAction Stop
      if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'R157_SERVER_DIAG_REPARSE_REJECTED'}
      $stderrBytes=[Math]::Min(65535,[int64]$file.Length)
      if($file.Length -gt 32768){$stderrClass='OVERSIZE'}else{
        $raw=[IO.File]::ReadAllText($diagPath)
        $classes=@('ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_DLOPEN_FAILED','ERR_INVALID_ARG_TYPE','ERR_REQUIRE_ESM','EACCES','EPERM','ENOENT','EADDRINUSE','SQLITE_CANTOPEN','SyntaxError','TypeError','ReferenceError','RangeError','HOST_CONFIG_PATH_UNTRUSTED','Error')
        $stderrClass='UNCLASSIFIED'
        foreach($kind in $classes){if($raw.Contains($kind)){$stderrClass=$kind;break}}
      }
    }
  }catch{$stderrClass='READ_UNAVAILABLE'}
  # Bounded allowlist only; never echo the raw stderr, file path or user data.
  Log "R157_CANDIDATE_HEALTH_DIAG observed=$observed process=$processState listener=$listenerState stderrClass=$stderrClass stderrBytes=$stderrBytes"
  throw "CANDIDATE_HEALTH_TIMEOUT profile=$Profile port=$Port"
}
function Get-FreePort([System.Collections.Generic.HashSet[int]]$Used){
  foreach($p in 48831..51999){
    if($Used.Contains($p)){ continue }
    if(-not(Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue)){
      [void]$Used.Add($p);return $p
    }
  }
  throw 'NO_PRIVATE_BACKEND_PORT'
}
function Reserve-RoutedBackendPorts([System.Collections.Generic.HashSet[int]]$Used){
  # A live backend is a durable reservation even during a restart when no
  # TCP LISTEN socket exists. Never select an active/previous/retained port.
  foreach($routeFile in Get-ChildItem -LiteralPath $RoutingRoot -Filter '*.json' -File -ErrorAction SilentlyContinue){
    if($routeFile.Name -like '*.runtime.json'){continue}
    $route=Get-Content -LiteralPath $routeFile.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if($route.schema -ne 1){throw "ROUTE_PORT_RESERVATION_SCHEMA_INVALID file=$($routeFile.Name)"}
    foreach($slot in @($route.active,$route.previous)){
      if($null -eq $slot){continue}
      $reservedPort=0
      if(-not [int]::TryParse([string]$slot.port,[ref]$reservedPort) -or $reservedPort -lt 1 -or $reservedPort -gt 65535){
        throw "ROUTE_PORT_RESERVATION_INVALID file=$($routeFile.Name)"
      }
      [void]$Used.Add($reservedPort)
    }
  }
  if(Test-Path -LiteralPath $RetainedFile -PathType Leaf){
    $retained=Get-Content -LiteralPath $RetainedFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if($retained.schema -ne 1){throw 'RETAINED_PORT_RESERVATION_SCHEMA_INVALID'}
    foreach($item in @($retained.items)){
      $reservedPort=0
      if(-not [int]::TryParse([string]$item.port,[ref]$reservedPort) -or $reservedPort -lt 1 -or $reservedPort -gt 65535){
        throw 'RETAINED_PORT_RESERVATION_INVALID'
      }
      [void]$Used.Add($reservedPort)
    }
  }
}
function Test-VersionGreater([string]$Left,[string]$Right){
  $helper=Join-Path $PSScriptRoot 'tools\semver-release.mjs'
  if(-not(Test-Path -LiteralPath $helper -PathType Leaf)){throw 'AUTO_UPDATE_VERSION_COMPARE_HELPER_MISSING'}
  $comparison=(& node.exe $helper compare $Left $Right | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or $comparison -notin @('gt','eq','lt')){throw 'AUTO_UPDATE_VERSION_COMPARE_INVALID'}
  return ($comparison -ceq 'gt')
}
function Get-LatestTag {
  if($SourceRef){ return $SourceRef }
  $tag=''
  try{
    $latest=Invoke-WebRequest -Method Head -Uri 'https://github.com/GOD13emad/ChatGPTRemoteCommander/releases/latest' -MaximumRedirection 5 -TimeoutSec 20 -Headers @{'User-Agent'='ChatGPTRemoteCommander-Updater'}
    $effective=[string]$latest.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    # Require canonical HTTPS GitHub release origin and exact repository path.
    if($effective -cmatch '^https://github[.]com/GOD13emad/ChatGPTRemoteCommander/releases/tag/(v\d+\.\d+\.\d+)$'){ $tag=[string]$Matches[1] }
  }catch{}
  if($tag -match '^v\d+\.\d+\.\d+$'){ return $tag }
  $release=Invoke-RestMethod 'https://api.github.com/repos/GOD13emad/ChatGPTRemoteCommander/releases/latest' -Headers @{'User-Agent'='ChatGPTRemoteCommander-Updater'} -TimeoutSec 20
  if($release.draft -or $release.prerelease){ throw 'LATEST_RELEASE_NOT_STABLE' }
  $tag=[string]$release.tag_name
  if($tag -notmatch '^v\d+\.\d+\.\d+$'){ throw 'LATEST_RELEASE_TAG_INVALID' }
  return $tag
}
function Ensure-ProjectProvider([string]$ConfigPath){
  if($NoPromote){
    Log 'PROJECT_PROVIDER_CLEANUP_SKIPPED reason=no-promote'
    return
  }
  # R230: a disabled, unknown legacy tool projection is not an owner-accepted
  # retired release. Do not inspect or delete its contents during a Core upgrade.
  $legacyRoot=Join-Path $StateRoot 'tools\codex-cli'
  if(Test-Path -LiteralPath $legacyRoot){
    Log 'LEGACY_CODEX_PROVIDER_CLEANUP_PENDING reason=OWNER_ACCEPTANCE_REQUIRED'
  }
  Log 'PROJECT_PROVIDER_DISABLED policy=NO_CODEX_VIA_COMMANDER'
}
function Assert-StageCheckoutComplete([string]$GitRoot){
  # A successful checkout command is not proof that every Windows long path was
  # materialized. Reject partial trees before using or reusing a staged release.
  # Some committed C# fixtures have CRLF bytes while .gitattributes requests LF.
  # Validate required tracked files independently of Git's CRLF-only diff noise.
  $missing=@(& git.exe -c core.longpaths=true -C $GitRoot ls-files --deleted)
  if($LASTEXITCODE-ne 0 -or $missing.Count-gt0){throw 'STAGE_CHECKOUT_INCOMPLETE'}
  $modified=@(& git.exe -c core.longpaths=true -C $GitRoot diff --ignore-space-at-eol --name-only)
  if($LASTEXITCODE-ne 0 -or $modified.Count-gt0){throw 'STAGE_CHECKOUT_INCOMPLETE'}
}
function Stage-Release([string]$Ref){
  $tmp=Join-Path $ReleaseRoot ("stage-{0}-{1}" -f ($Ref -replace '[^A-Za-z0-9._-]','_'),$PID)
  if(Test-Path $tmp){Remove-Item $tmp -Recurse -Force}
  New-Item -ItemType Directory -Path $tmp|Out-Null
  & git.exe -C $tmp init | Out-Null
  if($LASTEXITCODE-ne 0){throw 'STAGE_GIT_INIT'}
  # Windows per-stage Git setting, NEVER global Git or OS security policy.
  & git.exe -C $tmp config --local core.longpaths true
  if($LASTEXITCODE-ne 0){throw 'STAGE_GIT_LONGPATH_CONFIG'}
  & git.exe -C $tmp remote add origin $Repo
  & git.exe -C $tmp fetch --depth 1 --no-tags origin $Ref
  if($LASTEXITCODE-ne 0){throw 'STAGE_GIT_FETCH'}
  $commit=(& git.exe -C $tmp rev-parse 'FETCH_HEAD^{commit}').Trim().ToLowerInvariant()
  if($commit -notmatch '^[0-9a-f]{40}$'){throw 'STAGE_COMMIT_INVALID'}
  if($ExpectedCommit -and $commit-ne $ExpectedCommit.ToLowerInvariant()){throw 'STAGE_EXPECTED_COMMIT_MISMATCH'}
  & git.exe -C $tmp checkout --detach $commit | Out-Null
  if($LASTEXITCODE-ne 0){throw 'STAGE_CHECKOUT'}
  Assert-StageCheckoutComplete $tmp
  $pkg=Read-Json (Join-Path $tmp 'package.json')
  $version=[string]$pkg.version
  if($Ref -match '^v(\d+\.\d+\.\d+)$' -and $Matches[1]-ne $version){throw 'STAGE_TAG_VERSION_MISMATCH'}
  $final=Join-Path $ReleaseRoot ("v{0}-{1}" -f $version,$commit.Substring(0,12))
  if(Test-Path $final){
    $head=(& git.exe -C $final rev-parse HEAD 2>$null).Trim().ToLowerInvariant()
    if($head-ne $commit){throw 'RELEASE_DIRECTORY_COLLISION'}
    Assert-StageCheckoutComplete $final
    Remove-Item $tmp -Recurse -Force
  }else{
    Move-Item $tmp $final
  }
  Assert-StageCheckoutComplete $final
  return [pscustomobject]@{Ref=$Ref;Commit=$commit;Version=$version;Dir=$final}
}
function Copy-WindowsJobRunner([string]$StageDir){
  $runnerRoot=Join-Path $StageDir 'tools\windows-job-runner'
  $manifestPath=Join-Path $runnerRoot 'release-manifest.json'
  if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){
    if(-not $PinnedLegacyRunnerOverlay){throw 'WINDOWS_JOB_RUNNER_MANIFEST_MISSING'}
    # R173: explicitly opted-in, isolated GitHub-hosted rollback only.
    # dev23 predates the SHA-verified native runner; this overlays exact runner
    # support files from the checked out candidate, never changing Git HEAD.
    $legacy='8ccf0fd16355a4ab79844feec6c295366763df0d'
    if(-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or
       $env:CI -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
       $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
       -not $env:RUNNER_TEMP -or -not $env:GITHUB_WORKSPACE -or
       $NoPromote -or $SourceBundle -or $SourceRef -cne $legacy -or
       $ExpectedCommit -cne $legacy -or
       @($TargetProfile).Count -ne 1 -or $TargetProfile[0] -cne 'default'){
      throw 'R173_PINNED_LEGACY_RUNNER_SCOPE_REJECTED'
    }
    $isolatedRoot=[IO.Path]::GetFullPath((Join-Path $env:RUNNER_TEMP 'remote-commander-rollback-r173'))
    $expectedInstall=[IO.Path]::GetFullPath((Join-Path $isolatedRoot 'INSTALL'))
    $expectedState=[IO.Path]::GetFullPath((Join-Path $isolatedRoot 'STATE\ChatGPTRemoteCommander'))
    $candidateSource=[IO.Path]::GetFullPath($PSScriptRoot)
    if(-not $InstallDir.Equals($expectedInstall,[StringComparison]::OrdinalIgnoreCase) -or
       -not $StateRoot.Equals($expectedState,[StringComparison]::OrdinalIgnoreCase) -or
       -not $candidateSource.Equals([IO.Path]::GetFullPath($env:GITHUB_WORKSPACE),[StringComparison]::OrdinalIgnoreCase) -or
       -not $WindowsJobRunnerPath -or
       -not ([IO.Path]::GetFullPath($WindowsJobRunnerPath)).StartsWith($candidateSource+([IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){
      throw 'R173_PINNED_LEGACY_RUNNER_PATH_SCOPE_REJECTED'
    }
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
      throw 'R173_PINNED_LEGACY_RUNNER_ELEVATED_TOKEN_REJECTED'
    }
    $stageFull=[IO.Path]::GetFullPath($StageDir)
    $releases=[IO.Path]::GetFullPath($ReleaseRoot)
    if(-not $stageFull.StartsWith($releases+([IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){
      throw 'R173_PINNED_LEGACY_RUNNER_STAGE_SCOPE_REJECTED'
    }
    $stageHead=(& git.exe -C $StageDir rev-parse HEAD).Trim().ToLowerInvariant()
    $stagePackage=Read-Json (Join-Path $StageDir 'package.json')
    $gitStatus=@(& git.exe -C $StageDir status --porcelain=v1 --untracked-files=normal)
    $gitStatusExit=[int]$LASTEXITCODE
    $sourcePristine=($gitStatus.Count -eq 0 -or
      ($gitStatus.Count -eq 1 -and $gitStatus[0] -ceq ' M desktop/RemoteCommanderDashboard/Program.cs'))
    if($gitStatus.Count -eq 1 -and $sourcePristine){
      $historicBlob=(& git.exe -C $StageDir rev-parse 'HEAD:desktop/RemoteCommanderDashboard/Program.cs').Trim().ToLowerInvariant()
      & git.exe -C $StageDir diff --ignore-space-at-eol --quiet -- desktop/RemoteCommanderDashboard/Program.cs
      if($LASTEXITCODE -ne 0 -or $historicBlob -cne '4e80265f23f523d6c44ec0e415c432c86b166c2e'){
        $sourcePristine=$false
      }
    }
    if($gitStatusExit -ne 0 -or $stageHead -cne $legacy -or
       [string]$stagePackage.version -cne '0.11.0-dev.23' -or
       -not $sourcePristine -or (Test-Path -LiteralPath $runnerRoot)){
      throw 'R173_PINNED_LEGACY_RUNNER_SOURCE_NOT_PRISTINE'
    }
    $trustedRoot=Join-Path $candidateSource 'tools\windows-job-runner'
    $trustedVerifier=Join-Path $trustedRoot 'verify-windows-job-runner.ps1'
    if(-not(Test-Path -LiteralPath $trustedVerifier -PathType Leaf)){
      throw 'R173_PINNED_LEGACY_RUNNER_VERIFIER_MISSING'
    }
    & pwsh.exe -NoLogo -NoProfile -NonInteractive -File $trustedVerifier -VerifyOnly
    if($LASTEXITCODE -ne 0){throw 'R173_PINNED_LEGACY_RUNNER_VERIFIER_FAILED'}
    New-Item -ItemType Directory -Path $runnerRoot -ErrorAction Stop|Out-Null
    foreach($relative in @('release-manifest.json','Program.cs','CommanderWindowsJobRunner.csproj','verify-windows-job-runner.ps1')){
      $src=Join-Path $trustedRoot $relative
      $dest=Join-Path $runnerRoot $relative
      if(-not(Test-Path -LiteralPath $src -PathType Leaf) -or
         ((Get-Item -LiteralPath $src -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
         (Test-Path -LiteralPath $dest)){throw 'R173_PINNED_LEGACY_RUNNER_OVERLAY_SOURCE_UNSAFE'}
      Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop
      if((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash -cne
         (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash){
        throw 'R173_PINNED_LEGACY_RUNNER_OVERLAY_SHA_MISMATCH'
      }
    }
    Log 'R173_PINNED_LEGACY_RUNNER_OVERLAY_VERIFIED exactBaseline=8ccf0fd1'
  }
  $manifest=Read-Json $manifestPath
  if($manifest.schema -ne 1 -or $manifest.platform -ne 'win32' -or
     $manifest.arch -ne 'x64' -or $manifest.runtime -ne 'self-contained' -or
     $manifest.singleFile -ne $true -or
     $manifest.runner -cne 'dist/win-x64/CommanderWindowsJobRunner.exe' -or
     [string]$manifest.runnerSha256 -cnotmatch '^[a-f0-9]{64}$'){
    throw 'WINDOWS_JOB_RUNNER_RELEASE_MANIFEST_INVALID'
  }
  $relative='tools\windows-job-runner\dist\win-x64\CommanderWindowsJobRunner.exe'
  $source=if($WindowsJobRunnerPath){[IO.Path]::GetFullPath($WindowsJobRunnerPath)}else{Join-Path $InstallDir $relative}
  if(-not(Test-Path -LiteralPath $source -PathType Leaf)){throw 'WINDOWS_JOB_RUNNER_NOT_INSTALLED'}
  $sourceFile=Get-Item -LiteralPath $source -Force
  if(($sourceFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'WINDOWS_JOB_RUNNER_SOURCE_REPARSE_REJECTED'}
  $sourceSha=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
  if($sourceSha -cne [string]$manifest.runnerSha256){throw 'WINDOWS_JOB_RUNNER_SOURCE_SHA_MISMATCH'}
  $target=Join-Path $StageDir $relative
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
  Copy-Item -LiteralPath $source -Destination $target -Force
  $targetSha=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
  if($targetSha -cne [string]$manifest.runnerSha256){throw 'WINDOWS_JOB_RUNNER_STAGE_SHA_MISMATCH'}
  $verifier=Join-Path $runnerRoot 'verify-windows-job-runner.ps1'
  & pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $verifier -VerifyOnly
  if($LASTEXITCODE -ne 0){throw 'WINDOWS_JOB_RUNNER_STAGE_VERIFY_FAILED'}
  Log ('WINDOWS_JOB_RUNNER_STAGE_VERIFIED sha256='+$targetSha)
}
function Install-ControlWindowsJobRunner([string]$StageDir){
  $runnerRoot=Join-Path $StageDir 'tools\windows-job-runner'
  $manifest=Read-Json (Join-Path $runnerRoot 'release-manifest.json')
  $relative='tools\windows-job-runner\dist\win-x64\CommanderWindowsJobRunner.exe'
  $source=Join-Path $StageDir $relative
  $target=Join-Path $InstallDir $relative
  $expected=[string]$manifest.runnerSha256
  if($expected -cnotmatch '^[a-f0-9]{64}$'){throw 'WINDOWS_JOB_RUNNER_PROMOTION_MANIFEST_INVALID'}
  $sourceSha=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
  if($sourceSha -cne $expected){throw 'WINDOWS_JOB_RUNNER_PROMOTION_SOURCE_SHA_MISMATCH'}
  $temp=$target+'.stage-'+$PID
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
  try{
    Copy-Item -LiteralPath $source -Destination $temp -Force
    $tempSha=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash.ToLowerInvariant()
    if($tempSha -cne $expected){throw 'WINDOWS_JOB_RUNNER_PROMOTION_TEMP_SHA_MISMATCH'}
    Move-Item -LiteralPath $temp -Destination $target -Force
    $installedSha=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if($installedSha -cne $expected){throw 'WINDOWS_JOB_RUNNER_PROMOTION_SHA_MISMATCH'}
    Log ('WINDOWS_JOB_RUNNER_CONTROL_PROMOTED sha256='+$installedSha)
  }finally{
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue}
  }
}
function Run-Gate([string]$Candidate,[string]$Name,[string[]]$CommandArgs){
  Log "GATE_START $Name"
  if(-not $CommandArgs -or $CommandArgs.Count -lt 1){throw "GATE_ARGUMENTS_MISSING $Name"}
  $commit=[string]$script:QualificationCommit
  if($commit -notmatch '^[0-9a-f]{40}$'){throw "GATE_COMMIT_MISSING $Name"}
  $runner=Join-Path $Candidate 'tools\run-owned-process-tree-windows.ps1'
  if(-not(Test-Path -LiteralPath $runner -PathType Leaf)){throw "GATE_JOB_RUNNER_MISSING $Name"}
  $npm=(Get-Command npm.cmd -ErrorAction Stop).Source
  $runId=("qualification-{0}-{1}-{2}" -f $Name,$commit.Substring(0,12),([guid]::NewGuid().ToString('N')))
  $reportPath=Join-Path $LogDir ("qualification-job-{0}.json" -f $runId)
  $argumentsJson=@($CommandArgs)|ConvertTo-Json -Compress
  $stdoutPath=Join-Path $LogDir ("qualification-output-{0}.stdout.log" -f $runId)
  $stderrPath=Join-Path $LogDir ("qualification-output-{0}.stderr.log" -f $runId)
  Log "GATE_OUTPUT_FILES runId=$runId stdout=$stdoutPath stderr=$stderrPath"
  try{
    & pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $runner -Program $npm -WorkingDirectory $Candidate -ArgumentsJson $argumentsJson -RunId $runId -TimeoutSeconds 1200 -DrainGraceMs 2000 -ReportPath $reportPath 1> $stdoutPath 2> $stderrPath
    $code=$LASTEXITCODE
    $stdoutSha=(Get-FileHash -LiteralPath $stdoutPath -Algorithm SHA256).Hash
    $stderrSha=(Get-FileHash -LiteralPath $stderrPath -Algorithm SHA256).Hash
    Log "GATE_OUTPUT_HASH runId=$runId stdoutSha256=$stdoutSha stderrSha256=$stderrSha"
    if($code-ne 0){throw "GATE_FAIL $Name exit=$code runId=$runId stdout=$stdoutPath stderr=$stderrPath"}
    Log "GATE_PASS $Name runId=$runId"
  }catch{
    Record-QualificationFailure $commit $Name $_.Exception.Message
    throw
  }
}
function Run-GuiNativeSelfTest([string]$Candidate){
  Log "GATE_START gui-native-selftest"
  $helper=Join-Path $Candidate 'tools\gui-control.ps1'
  if(-not(Test-Path -LiteralPath $helper -PathType Leaf)){throw 'GATE_GUI_HELPER_MISSING'}
  & pwsh.exe -NoLogo -NoProfile -NonInteractive -File $helper -SelfTest
  if($LASTEXITCODE-ne 0){throw 'GATE_FAIL gui-native-selftest'}
  Log "GATE_PASS gui-native-selftest"
}
$script:R157BackendDiagFiles=@{}
function Start-Backend([string]$ProjectDir,[string]$ConfigPath,[string]$StateDir){
  New-Item -ItemType Directory -Force -Path $StateDir|Out-Null
  $node=(Get-Command node.exe -ErrorAction Stop).Source
  $hadConfig=Test-Path Env:REMOTE_COMMANDER_CONFIG
  $previousConfig=$env:REMOTE_COMMANDER_CONFIG
  try{
    $env:REMOTE_COMMANDER_CONFIG=$ConfigPath
    # Only the isolated, disposable, GitHub-hosted NoPromote R157 fixture may
    # capture short-lived backend stderr. Never enable this in a live deployment.
    $isR157Hosted=$false
    if($NoPromote -and $env:CI -eq 'true' -and
       $env:GITHUB_ACTIONS -eq 'true' -and
       $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and
       $env:RUNNER_OS -eq 'Windows' -and $env:RUNNER_TEMP){
      $expectedState=[IO.Path]::GetFullPath((Join-Path $env:RUNNER_TEMP 'remote-commander-updater-r157\STATE\ChatGPTRemoteCommander'))
      $isR157Hosted=$StateRoot.Equals($expectedState,[StringComparison]::OrdinalIgnoreCase)
    }
    if($isR157Hosted){
      $name='r157-node-start-'+[Guid]::NewGuid().ToString('N')
      $stderrPath=Join-Path $LogDir ($name+'.stderr.log')
      $stdoutPath=Join-Path $LogDir ($name+'.stdout.log')
      $p=Start-Process -FilePath $node -ArgumentList @((Join-Path $ProjectDir 'src\server-v0.3.mjs')) -WorkingDirectory $ProjectDir -WindowStyle Hidden -PassThru -RedirectStandardError $stderrPath -RedirectStandardOutput $stdoutPath
      $script:R157BackendDiagFiles[[string]$p.Id]=$stderrPath
      return $p
    }
    # Production retains no redirected stdio; descendants cannot hold an
    # MCP parent's pipe open when this updater returns.
    return Start-Process -FilePath $node -ArgumentList @((Join-Path $ProjectDir 'src\server-v0.3.mjs')) -WorkingDirectory $ProjectDir -WindowStyle Hidden -PassThru
  }finally{
    if($hadConfig){$env:REMOTE_COMMANDER_CONFIG=$previousConfig}else{Remove-Item Env:REMOTE_COMMANDER_CONFIG -ErrorAction SilentlyContinue}
  }
}
function Stop-OwnedCandidate([object]$Candidate,[switch]$Strict){
  if(-not $Candidate){return}
  $proc=$Candidate.Process
  if(-not $proc -or $proc.HasExited){return}
  $listener=Get-NetTCPConnection -State Listen -LocalPort ([int]$Candidate.Port) -ErrorAction SilentlyContinue|Select-Object -First 1
  $cfg=Read-Json $Candidate.ConfigPath
  $markerFile=[string]$cfg.runtimeState
  $marker=if($markerFile -and (Test-Path -LiteralPath $markerFile -PathType Leaf)){Read-Json $markerFile}else{$null}
  $owned=$listener -and $marker -and
    [int]$listener.OwningProcess-eq [int]$proc.Id -and
    [int]$marker.pid-eq [int]$proc.Id -and
    [int]$marker.port-eq [int]$Candidate.Port -and
    [string]$marker.instance.profile-eq [string]$Candidate.Profile
  # On some Windows user sessions TCP CIM queries fail despite a healthy owned
  # loopback service. Fallback requires exact native process, runtime marker,
  # source path, configuration checksum, and HTTP identity: never PID alone.
  if(-not $owned -and $marker -and $Candidate.ProjectDir){
    try{
      $native=Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.Id)" -ErrorAction Stop
      $expectedServer=[IO.Path]::GetFullPath((Join-Path ([string]$Candidate.ProjectDir) 'src\server-v0.3.mjs'))
      $actualCmd=[string]$native.CommandLine
      $cfgSha=(Get-FileHash -LiteralPath $Candidate.ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
      $expectedVersion=[string]$Candidate.Version
      if(-not $expectedVersion){throw 'CANDIDATE_EXPECTED_VERSION_MISSING'}
      $h=Invoke-RestMethod -Uri "http://127.0.0.1:$($Candidate.Port)/health" -TimeoutSec 2 -ErrorAction Stop
      $owned=($native -and [int]$native.ProcessId-eq[int]$proc.Id -and
        [string]$native.Name -ieq 'node.exe' -and
        $actualCmd.TrimEnd('"').EndsWith($expectedServer,[StringComparison]::OrdinalIgnoreCase) -and
        [int]$marker.pid-eq[int]$proc.Id -and [int]$marker.port-eq[int]$Candidate.Port -and
        [string]$marker.instance.profile-eq[string]$Candidate.Profile -and
        $h.ok-eq $true -and ([string]$h.version -eq $expectedVersion) -and
        [string]$h.configSha256-eq $cfgSha -and
        [string]$h.instance.profile-eq[string]$Candidate.Profile)
    }catch{
      $owned=$false
      Log "CANDIDATE_NATIVE_OWNER_ATTESTATION_UNAVAILABLE profile=$($Candidate.Profile) port=$($Candidate.Port)"
    }
  }
  if(-not $owned){
    $msg="CANDIDATE_CLEANUP_OWNERSHIP_MISMATCH profile=$($Candidate.Profile) port=$($Candidate.Port) pid=$($proc.Id)"
    if($Strict){throw $msg}
    Log $msg
    return
  }
  Stop-Process -Id $proc.Id -Force -ErrorAction Stop
  foreach($i in 1..40){Start-Sleep -Milliseconds 100;if(-not(Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)){return}}
  $msg="CANDIDATE_CLEANUP_TIMEOUT profile=$($Candidate.Profile) port=$($Candidate.Port) pid=$($proc.Id)"
  if($Strict){throw $msg}
  Log $msg
}
function Get-Targets {
  $items=@()
  $primary=Get-PrimaryConfig
  $items+=[pscustomobject]@{Profile='default';CanonicalPort=47831;ExistingConfig=$primary;RoutePath=(Get-RoutePath 'default');InstanceDir=(Join-Path $InstanceRoot 'default')}
  if(Test-Path $InstanceRoot){
    foreach($profileDir in Get-ChildItem -LiteralPath $InstanceRoot -Directory -ErrorAction SilentlyContinue){
      $recordFile=Join-Path $profileDir.FullName 'instance.json'
      if(-not(Test-Path -LiteralPath $recordFile -PathType Leaf)){continue}
      try{
        $record=Read-Json $recordFile
        $profile=[string]$record.profile
        if(-not(Test-ProfileName $profile) -or $profile-eq 'default' -or $record.enabled-ne $true){continue}
        if($profileDir.Name-ne $profile){throw "PROFILE_DIRECTORY_MISMATCH expected=$profile actual=$($profileDir.Name)"}
        $route=Get-RoutePath $profile
        $canonical=[string]$record.configPath
        $cfg=$canonical
        if(Test-Path $route){
          $rr=Read-Json $route
          if($rr.active.configPath -and (Test-Path -LiteralPath $rr.active.configPath -PathType Leaf)){
            $cfg=Merge-OwnerPolicyConfig ([string]$rr.active.configPath) $canonical $profile
          }
        }
        if(-not($cfg -and (Test-Path -LiteralPath $cfg -PathType Leaf))){throw "PROFILE_CONFIG_MISSING profile=$profile"}
        $items+=[pscustomobject]@{Profile=$profile;CanonicalPort=[int]$record.mcpPort;ExistingConfig=[IO.Path]::GetFullPath($cfg);RoutePath=$route;InstanceDir=$profileDir.FullName}
      }catch{throw "TARGET_DISCOVERY_FAIL $recordFile $($_.Exception.Message)"}
    }
  }
  if($TargetProfile.Count -gt 0){
    $found=@($items|Where-Object { $TargetProfile -contains $_.Profile })
    $missing=@($TargetProfile|Where-Object { $_ -notin @($found.Profile) })
    if($missing.Count -gt 0){throw "TARGET_PROFILE_NOT_FOUND profiles=$($missing -join ',')"}
    $items=$found
  }
  return @($items|Sort-Object CanonicalPort,Profile)
}
function Start-Router([int]$CanonicalPort,[string]$RoutePath,[string]$RouterSource,[string]$Profile){
  try{
    $st=Invoke-RestMethod "http://127.0.0.1:$CanonicalPort/router/status" -TimeoutSec 2
    if($st.ok -and $st.router){return $null}
  }catch{}
  $listener=Get-NetTCPConnection -State Listen -LocalPort $CanonicalPort -ErrorAction SilentlyContinue|Select-Object -First 1
  if($listener){throw "ROUTER_PORT_OCCUPIED profile=$Profile port=$CanonicalPort pid=$($listener.OwningProcess)"}
  $node=(Get-Command node.exe -ErrorAction Stop).Source
  $runtime=Join-Path $RoutingRoot "$Profile.runtime.json"
  $psi=[Diagnostics.ProcessStartInfo]::new()
  $psi.FileName=$node;$psi.WorkingDirectory=$StateRoot;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
  foreach($x in @($RouterSource,'--listen-port',[string]$CanonicalPort,'--state-file',$RoutePath,'--runtime-file',$runtime)){[void]$psi.ArgumentList.Add($x)}
  $p=[Diagnostics.Process]::Start($psi)
  foreach($i in 1..40){
    Start-Sleep -Milliseconds 250
    try{$st=Invoke-RestMethod "http://127.0.0.1:$CanonicalPort/router/status" -TimeoutSec 1;if($st.ok -and $st.router){return $p}}catch{}
    if($p.HasExited){break}
  }
  if(-not $p.HasExited){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue}
  throw "ROUTER_START_FAIL profile=$Profile"
}
function Get-SchemaContinuityProbe([string]$PolicyDir,[int]$OldPort,[int]$CandidatePort,[int]$CanonicalPort){
  $raw=@(& node.exe (Join-Path $PolicyDir 'tools\schema-continuity-gate.mjs') --old-url ("http://127.0.0.1:{0}/mcp" -f $OldPort) --candidate-url ("http://127.0.0.1:{0}/mcp" -f $CandidatePort) --router-url ("http://127.0.0.1:{0}/router/status" -f $CanonicalPort) 2>$null)
  $rc=$LASTEXITCODE
  try{$v=([string]($raw|Select-Object -Last 1))|ConvertFrom-Json}catch{throw "SCHEMA_CONTINUITY_PROBE_INVALID port=$CanonicalPort rc=$rc"}
  if($v.ok -isnot [bool] -or $v.changed -isnot [bool]){throw "SCHEMA_CONTINUITY_PROBE_INVALID port=$CanonicalPort rc=$rc"}
  return [pscustomobject]@{ok=($rc -eq 0 -and $v.ok -eq $true);changed=$v.changed;decision=[string]$v.decision;exitCode=[int]$rc}
}
function Ensure-RouterCandidateSource([object]$Target,[string]$StageDir){
  $runtime=Join-Path $RoutingRoot "$($Target.Profile).runtime.json"
  $raw=@(& node.exe (Join-Path $StageDir 'tools\router-source-bootstrap.mjs') --url ("http://127.0.0.1:{0}/router/status" -f [int]$Target.CanonicalPort) --state $Target.RoutePath --runtime $runtime --candidate-source (Join-Path $StageDir 'src\stable-router.mjs') --log (Join-Path $StateRoot 'router.log'))
  if($LASTEXITCODE-ne 0){throw "ROUTER_SOURCE_BOOTSTRAP_FAIL profile=$($Target.Profile)"}
  try{return ([string]($raw|Select-Object -Last 1))|ConvertFrom-Json}catch{throw "ROUTER_SOURCE_BOOTSTRAP_RESULT_INVALID profile=$($Target.Profile)"}
}

function Stop-OwnedDirect([object]$Target){
  $listener=Get-NetTCPConnection -State Listen -LocalPort $Target.CanonicalPort -ErrorAction SilentlyContinue|Select-Object -First 1
  if(-not $listener){return $null}
  $marker=if($Target.Profile-eq 'default'){Join-Path $InstallDir 'var\mcp-runtime.json'}else{Join-Path $Target.InstanceDir 'mcp-runtime.json'}
  if(-not(Test-Path -LiteralPath $marker)){throw "DIRECT_MARKER_MISSING profile=$($Target.Profile)"}
  $m=Read-Json $marker
  if([int]$m.pid-ne [int]$listener.OwningProcess -or [int]$m.port-ne $Target.CanonicalPort -or [string]$m.instance.profile-ne $Target.Profile){throw "DIRECT_OWNERSHIP_MISMATCH profile=$($Target.Profile)"}
  Stop-Process -Id $listener.OwningProcess -Force
  foreach($i in 1..40){Start-Sleep -Milliseconds 100;if(-not(Get-NetTCPConnection -State Listen -LocalPort $Target.CanonicalPort -ErrorAction SilentlyContinue)){return $m}}
  throw "DIRECT_STOP_TIMEOUT profile=$($Target.Profile)"
}
function Write-InitialRoute([object]$Target,[object]$Candidate){
  $state=[ordered]@{
    schema=1;profile=$Target.Profile;generation=1
    active=[ordered]@{port=$Candidate.Port;version=$Candidate.Version;commit=$Candidate.Commit;configSha256=$Candidate.ConfigSha;configPath=$Candidate.ConfigPath;projectDir=$Candidate.ProjectDir}
    previous=$null;updatedAt=(Get-Date).ToUniversalTime().ToString('o')
  }
  Atomic-Json $Target.RoutePath $state
}
function Switch-Route([object]$Target,[object]$Candidate){
  $state=Read-Json $Target.RoutePath
  & node.exe (Join-Path $Candidate.ProjectDir 'tools\router-switch.mjs') --state $Target.RoutePath --expected-generation ([string]$state.generation) --profile $Target.Profile --port ([string]$Candidate.Port) --version $Candidate.Version --commit $Candidate.Commit --config-sha $Candidate.ConfigSha --config-path $Candidate.ConfigPath --project-dir $Candidate.ProjectDir
  if($LASTEXITCODE-ne 0){throw "ROUTER_SWITCH_FAIL profile=$($Target.Profile)"}
}
function Verify-Canonical([object]$Target,[object]$Candidate){
  $status=Invoke-Mcp $Target.CanonicalPort 'system_status'
  if([string]$status.version-ne $Candidate.Version -or [string]$status.configSha256-ne $Candidate.ConfigSha -or [string]$status.instance.profile-ne $Target.Profile){throw "CANONICAL_VERIFY_FAIL profile=$($Target.Profile)"}
}
function Verify-Tunnels {
  if(-not(Test-Path $ProfileDir)){return}
  foreach($f in Get-ChildItem -LiteralPath $ProfileDir -Filter '*.yaml' -File -ErrorAction SilentlyContinue){
    $raw=Get-Content -LiteralPath $f.FullName -Raw
    $m=[regex]::Match($raw,'listen_addr:\s*["'']?127\.0\.0\.1:(\d+)')
    if(-not $m.Success){continue}
    $port=[int]$m.Groups[1].Value
    $ready=$false
    foreach($i in 1..20){try{$x=Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$port/readyz" -TimeoutSec 1;if($x.StatusCode-eq 200 -and $x.Content.Trim()-eq 'ready'){$ready=$true;break}}catch{};Start-Sleep -Milliseconds 250}
    if(-not $ready){throw "TUNNEL_NOT_READY profile=$([IO.Path]::GetFileNameWithoutExtension($f.Name)) port=$port"}
  }
}
function Stop-OldBackend([object]$Active){
  if(-not $Active -or -not $Active.configPath){return}
  try{
    $cfg=Read-Json ([string]$Active.configPath)
    $marker=[string]$cfg.runtimeState
    if(-not $marker -or -not(Test-Path -LiteralPath $marker)){return}
    $m=Read-Json $marker
    $listener=Get-NetTCPConnection -State Listen -LocalPort ([int]$Active.port) -ErrorAction SilentlyContinue|Select-Object -First 1
    if($listener -and [int]$listener.OwningProcess-eq [int]$m.pid -and [string]$m.projectDir-eq [string]$Active.projectDir){Stop-Process -Id $m.pid -Force -ErrorAction Stop}
  }catch{Log "OLD_BACKEND_STOP_WARN $($_.Exception.Message)"}
}
function Get-CanonicalPortForProfile([string]$Profile){
  if($Profile-eq 'default'){return 47831}
  if(-not(Test-ProfileName $Profile)){throw 'DRAIN_PROFILE_INVALID'}
  $instancePath=Join-Path (Join-Path $InstanceRoot $Profile) 'instance.json'
  if(-not(Test-Path -LiteralPath $instancePath -PathType Leaf)){throw "DRAIN_INSTANCE_MISSING profile=$Profile"}
  $instance=Read-Json $instancePath
  if([string]$instance.profile-ne $Profile -or [int]$instance.mcpPort-lt 1024 -or [int]$instance.mcpPort-gt 65535){throw "DRAIN_INSTANCE_INVALID profile=$Profile"}
  return [int]$instance.mcpPort
}
function Test-OwnedOldBackend([object]$OldActive){
  if(-not $OldActive -or -not $OldActive.configPath){return $false}
  try{
    $cfg=Read-Json ([string]$OldActive.configPath)
    $marker=[string]$cfg.runtimeState
    if(-not $marker -or -not(Test-Path -LiteralPath $marker -PathType Leaf)){return $false}
    $m=Read-Json $marker
    $listener=Get-NetTCPConnection -State Listen -LocalPort ([int]$OldActive.port) -ErrorAction SilentlyContinue|Select-Object -First 1
    return [bool]($listener -and [int]$listener.OwningProcess-eq [int]$m.pid -and [string]$m.projectDir-eq [string]$OldActive.projectDir)
  }catch{return $false}
}
function Get-BackendDescendants([int]$RootPid){
  $all=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
  $set=New-Object 'System.Collections.Generic.HashSet[int]'
  [void]$set.Add($RootPid)
  $changed=$true
  while($changed){
    $changed=$false
    foreach($p in $all){
      if($set.Contains([int]$p.ParentProcessId)-and -not $set.Contains([int]$p.ProcessId)){
        [void]$set.Add([int]$p.ProcessId)
        $changed=$true
      }
    }
  }
  return @($all|Where-Object {$_.ProcessId-ne$RootPid -and $set.Contains([int]$_.ProcessId)})
}
function Get-PersistentTerminalChildren([object]$Active){
  $found=@()
  if(-not(Test-OwnedOldBackend $Active)){return @($found)}
  try{
    $cfg=Read-Json ([string]$Active.configPath)
    $marker=Read-Json ([string]$cfg.runtimeState)
    $backendPid=[int]$marker.pid
    foreach($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|Where-Object {[int]$_.ParentProcessId-eq$backendPid})){
      $cmd=([string]$p.CommandLine).Trim().ToLowerInvariant()
      $interactive=($cmd -eq 'pwsh.exe -nologo -noprofile' -or $cmd.EndsWith('\\pwsh.exe" -nologo -noprofile'))
      if([string]$p.Name -ieq 'pwsh.exe' -and $interactive){$found+=$p}
    }
  }catch{}
  return @($found|Select-Object ProcessId,ParentProcessId,Name,CommandLine)
}
function Get-RetainableLongCommandRoots([object]$Active,[int]$CanonicalPort){
  $found=@()
  if(-not(Test-OwnedOldBackend $Active)){return @($found)}
  try{
    $st=Get-DrainStatus $CanonicalPort ([int]$Active.port)
    if(-not $st.ok -or $st.count-lt1 -or @($st.details).Count-ne$st.count){return @($found)}
    $commandDetails=@($st.details|Where-Object{
      $_.cancellable-ne$true -and [string]$_.rpcMethod-eq'tools/call' -and [string]$_.rpcName-in@('run_shell','run_project_command')
    })
    if($commandDetails.Count-ne$st.count){return @($found)}
    $cfg=Read-Json ([string]$Active.configPath)
    $marker=Read-Json ([string]$cfg.runtimeState)
    $backendPid=[int]$marker.pid
    $now=Get-Date
    foreach($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|Where-Object{[int]$_.ParentProcessId-eq$backendPid})){
      $norm=([string]$p.CommandLine).Trim().ToLowerInvariant()
      if([string]$p.Name -ine 'pwsh.exe' -or -not $norm.Contains('-noninteractive') -or $norm.Contains('tools\gui-control.ps1 -server')){continue}
      try{$age=($now-[datetime]$p.CreationDate).TotalSeconds}catch{continue}
      if($age-lt60){continue}
      $found+=$p
    }
    if($found.Count-ne$st.count){return @()}
  }catch{return @()}
  return @($found|Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate)
}
function Get-StaleDrainEvidence([object]$OldActive,[int]$CanonicalPort){
  $result=[ordered]@{safe=$false;decision='DEFER_UNPROVEN';activeOperations=-1;queued=-1;unexpectedConnections=-1;guiBusy=$true;guiLeased=$true;browserActive=$true;browserBusy=$true;browserLeased=$true;browserUncertain=$true;unsafeDescendants=@();safeDescendants=@()}
  if(-not(Test-OwnedOldBackend $OldActive)){$result.decision='NOT_OWNED';return [pscustomobject]$result}
  try{
    $status=Invoke-Mcp ([int]$OldActive.port) 'system_status'
    if([string]$status.version-ne[string]$OldActive.version){$result.decision='DEFER_IDENTITY';return [pscustomobject]$result}
    $cfg=Read-Json ([string]$OldActive.configPath)
    if([string]$status.instance.profile-ne[string]$cfg.instance.profile){$result.decision='DEFER_IDENTITY';return [pscustomobject]$result}
    $result.activeOperations=[int]$status.concurrency.activeOperations
    $result.queued=[int]$status.concurrency.queued
    $gui=Invoke-Mcp ([int]$OldActive.port) 'gui_status'
    $result.guiBusy=[bool]$gui.busy
    $result.guiLeased=[bool]$gui.leased
    $browser=Invoke-Mcp ([int]$OldActive.port) 'browser_status'
    $result.browserActive=[bool]$browser.active
    $result.browserBusy=[bool]$browser.busy
    $result.browserLeased=[bool]$browser.leased
    $result.browserUncertain=[bool]$browser.uncertain
  }catch{
    $result.decision='DEFER_STATUS';return [pscustomobject]$result
  }
  Start-Sleep -Milliseconds 100
  try{
    $cfg=Read-Json ([string]$OldActive.configPath)
    $marker=Read-Json ([string]$cfg.runtimeState)
    $routerListener=Get-NetTCPConnection -State Listen -LocalPort $CanonicalPort -ErrorAction SilentlyContinue|Select-Object -First 1
    if(-not $routerListener){$result.decision='DEFER_ROUTER';return [pscustomobject]$result}
    $backendPid=[int]$marker.pid
    $routerPid=[int]$routerListener.OwningProcess
    $connections=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue|Where-Object {
      $_.LocalPort-eq[int]$OldActive.port -or $_.RemotePort-eq[int]$OldActive.port
    })
    $unexpected=@($connections|Where-Object {$_.OwningProcess-ne$backendPid -and $_.OwningProcess-ne$routerPid})
    $result.unexpectedConnections=$unexpected.Count
    $desc=@(Get-BackendDescendants $backendPid)
    $unsafe=@();$safe=@()
    foreach($p in $desc){
      $cmd=[string]$p.CommandLine
      $norm=$cmd.Trim().ToLowerInvariant()
      $isConhost=([string]$p.Name -ieq 'conhost.exe')
      $isGuiHelper=([string]$p.Name -ieq 'pwsh.exe' -and $norm.Contains('tools\gui-control.ps1 -server') -and -not$result.guiBusy -and -not$result.guiLeased)
      $isBrowserHelper=([string]$p.Name -ieq 'node.exe' -and $norm.Contains('tools\browser-control.mjs --server') -and -not$result.browserActive -and -not$result.browserBusy -and -not$result.browserLeased -and -not$result.browserUncertain)
      if($isConhost -or $isGuiHelper -or $isBrowserHelper){$safe+=$p}else{$unsafe+=$p}
    }
    $result.unsafeDescendants=@($unsafe|Select-Object ProcessId,ParentProcessId,Name,CommandLine)
    $result.safeDescendants=@($safe|Select-Object ProcessId,ParentProcessId,Name,CommandLine)
  }catch{
    $result.decision='DEFER_PROCESS_TREE';return [pscustomobject]$result
  }
  $result.decision=Get-StaleDrainDecision -ActiveOperations $result.activeOperations -Queued $result.queued -UnexpectedConnections $result.unexpectedConnections -UnsafeDescendants @($result.unsafeDescendants).Count -GuiBusy $result.guiBusy -GuiLeased $result.guiLeased
  $result.safe=($result.decision-eq'ALLOW')
  return [pscustomobject]$result
}
function Get-TerminalRetentionEvidence([object]$OldActive,[int]$CanonicalPort,[object[]]$TerminalChildren){
  $result=[ordered]@{safe=$false;decision='DEFER_UNPROVEN';activeOperations=-1;queued=-1;unexpectedConnections=-1;guiBusy=$true;guiLeased=$true;browserActive=$true;browserBusy=$true;browserLeased=$true;browserUncertain=$true;unsafeDescendants=@()}
  if(-not(Test-OwnedOldBackend $OldActive)){$result.decision='NOT_OWNED';return [pscustomobject]$result}
  if(@($TerminalChildren).Count-eq0){$result.decision='DEFER_NO_TERMINAL';return [pscustomobject]$result}
  try{
    $status=Invoke-Mcp ([int]$OldActive.port) 'system_status'
    if([string]$status.version-ne[string]$OldActive.version){$result.decision='DEFER_IDENTITY';return [pscustomobject]$result}
    $cfg=Read-Json ([string]$OldActive.configPath)
    if([string]$status.instance.profile-ne[string]$cfg.instance.profile){$result.decision='DEFER_IDENTITY';return [pscustomobject]$result}
    $result.activeOperations=[int]$status.concurrency.activeOperations
    $result.queued=[int]$status.concurrency.queued
    $gui=Invoke-Mcp ([int]$OldActive.port) 'gui_status'
    $result.guiBusy=[bool]$gui.busy
    $result.guiLeased=[bool]$gui.leased
    $browser=Invoke-Mcp ([int]$OldActive.port) 'browser_status'
    $result.browserActive=[bool]$browser.active
    $result.browserBusy=[bool]$browser.busy
    $result.browserLeased=[bool]$browser.leased
    $result.browserUncertain=[bool]$browser.uncertain
  }catch{$result.decision='DEFER_STATUS';return [pscustomobject]$result}
  try{
    $cfg=Read-Json ([string]$OldActive.configPath)
    $marker=Read-Json ([string]$cfg.runtimeState)
    $backendPid=[int]$marker.pid
    $routerListener=Get-NetTCPConnection -State Listen -LocalPort $CanonicalPort -ErrorAction SilentlyContinue|Select-Object -First 1
    if(-not $routerListener){$result.decision='DEFER_ROUTER';return [pscustomobject]$result}
    $routerPid=[int]$routerListener.OwningProcess
    $connections=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue|Where-Object{$_.LocalPort-eq[int]$OldActive.port -or $_.RemotePort-eq[int]$OldActive.port})
    $result.unexpectedConnections=@($connections|Where-Object{$_.OwningProcess-ne$backendPid -and $_.OwningProcess-ne$routerPid}).Count
    $desc=@(Get-BackendDescendants $backendPid)
    $byId=@{}; foreach($p in $desc){$byId[[int]$p.ProcessId]=$p}
    $allowedRoots=@{}; foreach($t in @($TerminalChildren)){$allowedRoots[[int]$t.ProcessId]=$true}
    if(-not$result.guiBusy -and -not$result.guiLeased){
      foreach($p in $desc){
        $norm=([string]$p.CommandLine).Trim().ToLowerInvariant()
        if([string]$p.Name -ieq 'pwsh.exe' -and $norm.Contains('tools\gui-control.ps1 -server')){$allowedRoots[[int]$p.ProcessId]=$true}
      }
    }
    if(-not$result.browserActive -and -not$result.browserBusy -and -not$result.browserLeased -and -not$result.browserUncertain){
      foreach($p in $desc){
        $norm=([string]$p.CommandLine).Trim().ToLowerInvariant()
        if([string]$p.Name -ieq 'node.exe' -and $norm.Contains('tools\browser-control.mjs --server')){$allowedRoots[[int]$p.ProcessId]=$true}
      }
    }
    $unsafe=@()
    foreach($p in $desc){
      $processId=[int]$p.ProcessId
      $allowed=$allowedRoots.ContainsKey($processId)
      $cursor=$p;$guard=0
      while(-not $allowed -and $cursor -and $guard-lt64){
        $guard++;$parent=[int]$cursor.ParentProcessId
        if($allowedRoots.ContainsKey($parent)){$allowed=$true;break}
        if($parent-eq$backendPid){break}
        if($byId.ContainsKey($parent)){$cursor=$byId[$parent]}else{break}
      }
      $isDirectConhost=([string]$p.Name -ieq 'conhost.exe' -and [int]$p.ParentProcessId-eq$backendPid)
      if(-not($allowed -or $isDirectConhost)){$unsafe+=$p}
    }
    $result.unsafeDescendants=@($unsafe|Select-Object ProcessId,ParentProcessId,Name,CommandLine)
  }catch{$result.decision='DEFER_PROCESS_TREE';return [pscustomobject]$result}
  $result.decision=Get-StaleDrainDecision -ActiveOperations $result.activeOperations -Queued $result.queued -UnexpectedConnections $result.unexpectedConnections -UnsafeDescendants @($result.unsafeDescendants).Count -GuiBusy $result.guiBusy -GuiLeased $result.guiLeased
  $result.safe=($result.decision-eq'ALLOW')
  return [pscustomobject]$result
}
function Stop-StaleBackendTree([object]$OldActive,[int]$CanonicalPort){
  $first=Get-StaleDrainEvidence $OldActive $CanonicalPort
  if(-not $first.safe){return $false}
  Start-Sleep -Milliseconds 500
  $final=Get-StaleDrainEvidence $OldActive $CanonicalPort
  if(-not $final.safe){Log "DRAIN_STALE_RECHECK_DEFER version=$($OldActive.version) decision=$($final.decision)";return $false}
  foreach($p in @($final.safeDescendants)){Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue}
  Stop-OldBackend $OldActive
  return (-not(Test-OwnedOldBackend $OldActive))
}
function Retire-PreviousRoute([string]$RoutePath,[object]$OldActive,[string]$Profile){
  if(-not(Test-Path -LiteralPath $RoutePath -PathType Leaf)){return}
  $state=Read-Json $RoutePath
  if(-not $state.previous){return}
  if([int]$state.previous.port-ne[int]$OldActive.port -or [string]$state.previous.commit-ne[string]$OldActive.commit){throw "ROUTER_RETIRE_IDENTITY_MISMATCH profile=$Profile"}
  & node.exe (Join-Path $PSScriptRoot 'tools\router-retire.mjs') --state $RoutePath --expected-generation ([string]$state.generation) --profile $Profile --previous-port ([string]$OldActive.port) --previous-commit ([string]$OldActive.commit) | Out-Null
  if($LASTEXITCODE -ne 0){throw "ROUTER_RETIRE_FAIL profile=$Profile"}
  Log "ROUTER_PREVIOUS_RETIRED profile=$Profile port=$($OldActive.port) commit=$($OldActive.commit)"
}
function Get-DrainStatus([int]$CanonicalPort,[int]$OldPort){
  try{
    $st=Invoke-RestMethod "http://127.0.0.1:$CanonicalPort/router/status" -TimeoutSec 2
    $n=0
    if($st.inflightByPort.PSObject.Properties.Name -contains ([string]$OldPort)){$n=[int]$st.inflightByPort.([string]$OldPort)}
    $details=@()
    if($st.PSObject.Properties.Name -contains 'inflightDetailsByPort'){
      $groups=$st.inflightDetailsByPort
      if($groups -and $groups.PSObject.Properties.Name -contains ([string]$OldPort)){$details=@($groups.([string]$OldPort))}
    }
    $cancellableOnly=($n-gt 0 -and $details.Count-eq $n -and @($details|Where-Object{$_.cancellable-ne $true}).Count-eq 0)
    return [pscustomobject]@{ok=$true;count=$n;cancellableOnly=$cancellableOnly;details=$details}
  }catch{
    return [pscustomobject]@{ok=$false;count=-1;cancellableOnly=$false;details=@()}
  }
}
function Drain-Previous([object]$Target,[object]$OldActive){
  if(-not $OldActive){return $true}
  if(-not(Test-OwnedOldBackend $OldActive)){Retire-PreviousRoute $Target.RoutePath $OldActive $Target.Profile;return $true}
  $terminalChildren=@(Get-PersistentTerminalChildren $OldActive)
  if($terminalChildren.Count-gt0){
    Log "DRAIN_PERSISTENT_TERMINAL_DEFER profile=$($Target.Profile) pids=$(@($terminalChildren|ForEach-Object{[int]$_.ProcessId}) -join ',')"
    return $false
  }
  $deadline=(Get-Date).AddSeconds($DrainTimeoutSeconds)
  $last=[pscustomobject]@{ok=$false;count=-1;cancellableOnly=$false;details=@()}
  while((Get-Date)-lt $deadline){
    $last=Get-DrainStatus $Target.CanonicalPort ([int]$OldActive.port)
    if($last.ok -and $last.count-eq 0){
      Stop-OldBackend $OldActive
      if(-not(Test-OwnedOldBackend $OldActive)){Retire-PreviousRoute $Target.RoutePath $OldActive $Target.Profile;return $true}
    }
    Start-Sleep -Milliseconds 250
  }
  $last=Get-DrainStatus $Target.CanonicalPort ([int]$OldActive.port)
  if($last.ok -and $last.count-gt 0 -and $last.cancellableOnly){
    Log "DRAIN_CANCEL_SAFE profile=$($Target.Profile) inflight=$($last.count)"
    Stop-OldBackend $OldActive
    if(-not(Test-OwnedOldBackend $OldActive)){Retire-PreviousRoute $Target.RoutePath $OldActive $Target.Profile;return $true}
  }
  if($last.ok -and $last.count-gt 0){
    $legacy=Get-StaleDrainEvidence $OldActive $Target.CanonicalPort
    if($legacy.safe){
      Log "DRAIN_STALE_CONFIRMED profile=$($Target.Profile) version=$($OldActive.version) inflight=$($last.count)"
      if(Stop-StaleBackendTree $OldActive $Target.CanonicalPort){
        Retire-PreviousRoute $Target.RoutePath $OldActive $Target.Profile
        return $true
      }
    }else{
      Log "DRAIN_STALE_DEFER profile=$($Target.Profile) version=$($OldActive.version) decision=$($legacy.decision)"
    }
  }
  Log "DRAIN_DEFERRED profile=$($Target.Profile) inflight=$($last.count)"
  return $false
}
function Complete-DeferredDrains {
  $pending=@()
  foreach($rf in Get-ChildItem -LiteralPath $RoutingRoot -Filter '*.json' -File -ErrorAction SilentlyContinue){
    if($rf.Name -like '*.runtime.json'){continue}
    try{
      $route=Read-Json $rf.FullName
      $old=$route.previous
      if(-not $old){continue}
      if(-not(Test-OwnedOldBackend $old)){
        Retire-PreviousRoute $rf.FullName $old ([string]$route.profile)
        continue
      }
      $canonical=Get-CanonicalPortForProfile ([string]$route.profile)
      $terminalChildren=@(Get-PersistentTerminalChildren $old)
      if($terminalChildren.Count-gt0){
        if(Retain-PreviousBackend $rf.FullName $old ([string]$route.profile) $canonical $terminalChildren 'terminal'){continue}
        Log "DRAIN_PERSISTENT_TERMINAL_DEFER profile=$($route.profile) pids=$(@($terminalChildren|ForEach-Object{[int]$_.ProcessId}) -join ',')"
        $pending+=[string]$route.profile
        continue
      }
      $commandRoots=@(Get-RetainableLongCommandRoots $old $canonical)
      if($commandRoots.Count-gt0){
        if(Retain-PreviousBackend $rf.FullName $old ([string]$route.profile) $canonical $commandRoots 'command'){continue}
        Log "DRAIN_LONG_COMMAND_DEFER profile=$($route.profile) pids=$(@($commandRoots|ForEach-Object{[int]$_.ProcessId}) -join ',')"
        $pending+=[string]$route.profile
        continue
      }
      $st=Get-DrainStatus $canonical ([int]$old.port)
      if($st.ok -and ($st.count-eq 0 -or $st.cancellableOnly)){
        if($st.count-gt 0){Log "DRAIN_CANCEL_SAFE profile=$($route.profile) inflight=$($st.count)"}
        Stop-OldBackend $old
        if(-not(Test-OwnedOldBackend $old)){
          Retire-PreviousRoute $rf.FullName $old ([string]$route.profile)
          continue
        }
      }
      if($st.ok -and $st.count-gt 0){
        $legacy=Get-StaleDrainEvidence $old $canonical
        if($legacy.safe){
          Log "DRAIN_STALE_CONFIRMED profile=$($route.profile) version=$($old.version) inflight=$($st.count)"
          if(Stop-StaleBackendTree $old $canonical){
            Retire-PreviousRoute $rf.FullName $old ([string]$route.profile)
            continue
          }
        }else{
          Log "DRAIN_STALE_DEFER profile=$($route.profile) version=$($old.version) decision=$($legacy.decision)"
        }
      }
      $pending+=[string]$route.profile
    }catch{
      Log "DRAIN_RECHECK_WARN profile=$($rf.BaseName) $($_.Exception.Message)"
      $pending+=[string]$rf.BaseName
    }
  }
  return @($pending)
}
function Has-SupersededRelease {
  $protected=Get-ProtectedReleasePaths
  foreach($dir in Get-ChildItem -LiteralPath $ReleaseRoot -Directory -ErrorAction SilentlyContinue){
    $key=[IO.Path]::GetFullPath($dir.FullName).ToLowerInvariant()
    if(-not $protected.ContainsKey($key)){return $true}
  }
  return $false
}
function Promote-Control([string]$Commit,[string]$Ref,[string]$StageDir){
  $dirty=& git.exe -C $InstallDir status --porcelain --untracked-files=no
  if($LASTEXITCODE-ne 0){throw 'CONTROL_GIT_STATUS_FAIL'}
  if($dirty){
    & git.exe -C $InstallDir diff --cached --quiet --
    if($LASTEXITCODE-ne 0){throw 'CONTROL_TRACKED_DIRTY'}
    & git.exe -C $InstallDir diff --ignore-space-at-eol --exit-code -- | Out-Null
    if($LASTEXITCODE-ne 0){throw 'CONTROL_TRACKED_DIRTY'}
    Log 'CONTROL_TRACKED_EOL_DRIFT_ACCEPTED'
  }
  & git.exe -C $InstallDir fetch --no-tags origin $Ref
  if($LASTEXITCODE-ne 0){throw 'CONTROL_FETCH_FAIL'}
  $resolved=(& git.exe -C $InstallDir rev-parse 'FETCH_HEAD^{commit}').Trim().ToLowerInvariant()
  if($resolved-ne $Commit){throw 'CONTROL_COMMIT_MISMATCH'}
  & git.exe -C $InstallDir checkout --detach --force $Commit | Out-Null
  if($LASTEXITCODE-ne 0){throw 'CONTROL_CHECKOUT_FAIL'}
  Install-ControlWindowsJobRunner $StageDir
}
function Recycle-ControlSupervisor {
  $runKey='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
  $runValue=(Get-ItemProperty -Path $runKey -Name 'ChatGPTRemoteCommander' -ErrorAction SilentlyContinue).ChatGPTRemoteCommander
  $rootPattern=[regex]::Escape($InstallDir)
  $existing=@(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match 'autostart-windows\.ps1' -and $_.CommandLine -match $rootPattern })
  if(-not $runValue -and $existing.Count -eq 0){return}
  foreach($proc in $existing){
    try{Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop;Log "SUPERVISOR_RECYCLE_STOP pid=$($proc.ProcessId)"}catch{Log "SUPERVISOR_RECYCLE_STOP_WARN pid=$($proc.ProcessId) $($_.Exception.Message)"}
  }
  $script=Join-Path $InstallDir 'autostart-windows.ps1'
  if(-not(Test-Path -LiteralPath $script -PathType Leaf)){throw 'SUPERVISOR_SCRIPT_MISSING_AFTER_PROMOTION'}
  $pwsh=(Get-Command pwsh.exe -ErrorAction Stop).Source
  $proc=Start-Process -FilePath $pwsh -ArgumentList @('-NoLogo','-NoProfile','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',$script) -WindowStyle Hidden -PassThru
  foreach($i in 1..40){
    Start-Sleep -Milliseconds 250
    if(-not $proc.HasExited){
      try{
        $h=Invoke-RestMethod 'http://127.0.0.1:47831/health' -TimeoutSec 1
        if($h.ok){Log "SUPERVISOR_RECYCLE_PASS pid=$($proc.Id)";return}
      }catch{}
    }else{break}
  }
  throw 'SUPERVISOR_RECYCLE_FAIL'
}

function Get-ReleaseCleanupLockEvidence([string]$ReleasePath){
  $full=[IO.Path]::GetFullPath($ReleasePath)
  $rows=@()
  try{
    foreach($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)){
      $exe=[string]$p.ExecutablePath;$cmd=[string]$p.CommandLine
      $match=($exe -and $exe.StartsWith($full,[StringComparison]::OrdinalIgnoreCase)) -or
        ($cmd -and $cmd.IndexOf($full,[StringComparison]::OrdinalIgnoreCase)-ge0)
      if($match){
        $rows += [pscustomobject]@{pid=[int]$p.ProcessId;parentPid=[int]$p.ParentProcessId;name=[string]$p.Name;executable=$exe}
      }
      if($rows.Count-ge20){break}
    }
  }catch{throw 'RELEASE_PROCESS_ENUMERATION_UNVERIFIED'}
  return @($rows)
}
function Cleanup-Releases {
  $protected=Get-ProtectedReleasePaths
  $remaining=@()
  foreach($d in Get-ChildItem -LiteralPath $ReleaseRoot -Directory -ErrorAction SilentlyContinue){
    $key=[IO.Path]::GetFullPath($d.FullName).ToLowerInvariant()
    if($protected.ContainsKey($key)){continue}
    # R205: preserve any directory lacking exact post-acceptance proof.
    $retireGuard=Join-Path $InstallDir 'tools\release-retirement-gate-r205.mjs'
    if(-not(Test-Path -LiteralPath $retireGuard -PathType Leaf)){
      Log "RELEASE_RETIRE_DEFER name=$($d.Name) reason=GUARD_NOT_INSTALLED"
      $remaining+=$d.Name;continue
    }
    try{
      $owners=@(Get-ReleaseCleanupLockEvidence $d.FullName)
      if($owners.Count-gt0){
        Log "RELEASE_RETIRE_DEFER name=$($d.Name) reason=OWNED_PROCESS_RUNNING"
        $remaining+=$d.Name;continue
      }
      $args=@('--state-root',$StateRoot,'--release-root',$ReleaseRoot,'--candidate',$d.FullName,'--install-dir',$InstallDir)
      $lines=@(& node.exe $retireGuard @args 2>&1)
      $exit=[int]$LASTEXITCODE
      $json=if($lines.Count){[string]$lines[-1]}else{''}
      if($exit-ne0){
        Log "RELEASE_RETIRE_DEFER name=$($d.Name) reason=GUARD_REJECTED evidence=$json"
        $remaining+=$d.Name;continue
      }
      $gate=$json|ConvertFrom-Json
      if($gate.status-ne'ALLOW' -or [string]$gate.candidateName-ne[string]$d.Name){
        Log "RELEASE_RETIRE_DEFER name=$($d.Name) reason=INVALID_GUARD_RESULT"
        $remaining+=$d.Name;continue
      }
      Log "RELEASE_RETIRE_AUTHORIZED name=$($d.Name) commit=$($gate.candidateHead)"
    }catch{
      Log "RELEASE_RETIRE_DEFER name=$($d.Name) reason=GUARD_OR_PROCESS_EVIDENCE_UNVERIFIED"
      $remaining+=$d.Name;continue
    }
    $removed=$false;$lastError=''
    foreach($attempt in 1..3){
      try{
        Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop
        Log "RELEASE_CLEANUP_PASS name=$($d.Name) attempt=$attempt"
        $removed=$true;break
      }catch{
        $lastError=$_.Exception.Message
        if($attempt-lt3){Start-Sleep -Milliseconds (250*$attempt)}
      }
    }
    if($removed){continue}
    $remaining+=$d.Name
    $evidence=@(Get-ReleaseCleanupLockEvidence $d.FullName)
    if($evidence.Count){
      $owners=@($evidence|ForEach-Object{"$($_.pid):$($_.name)"}) -join ','
      Log "RELEASE_CLEANUP_LOCK_EVIDENCE name=$($d.Name) owners=$owners"
    }else{
      Log "RELEASE_CLEANUP_LOCK_EVIDENCE name=$($d.Name) owners=UNVERIFIED"
    }
    Log "RELEASE_CLEANUP_DEFER name=$($d.Name) attempts=3 error=$lastError"
  }
  return @($remaining)
}
if($SelfTest){
  [pscustomobject]@{ok=$true;installDir=$InstallDir;stateRoot=$StateRoot;releaseRoot=$ReleaseRoot;routingRoot=$RoutingRoot}|ConvertTo-Json -Compress
  exit 0
}

$created=$false
$mutex=[Threading.Mutex]::new($false,'Local\ChatGPTRemoteCommanderAutoUpdater',[ref]$created)
if(-not $created){Log 'AUTO_UPDATE_ALREADY_RUNNING';exit 0}

$candidates=@();$currentCandidate=$null;$routeBackups=@{};$initialDirect=@{};$cutoverCommitted=$false;$report=[ordered]@{startedAt=(Get-Date).ToUniversalTime().ToString('o');status='RUNNING';gates=@();profiles=@()}
try{
  $primaryConfig=Read-Json (Get-PrimaryConfig)
  if(-not $Force -and $primaryConfig.autoUpdate.enabled-ne $true){Log 'AUTO_UPDATE_DISABLED';$report.status='DISABLED';Atomic-Json $ResultFile $report;exit 0}
  $ref=Get-LatestTag
  # Do not stage old public Stable tags while v0.12.0 remains unapproved.
  # -NoPromote keeps its explicit isolated qualification semantics.
  if(-not $Force -and -not $NoPromote -and $ref -cne 'v0.12.0'){
    $report.ref=$ref
    $report.status='BLOCKED_RELEASE_TRAIN'
    $report.reason='V012_RELEASE_TRAIN_NOT_APPROVED'
    $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    Log "AUTO_UPDATE_RELEASE_TRAIN_REF_BLOCK ref=$ref"
    exit 0
  }
  # Skip staging obsolete Stable checkouts while a newer approved Preview route runs.
  # Explicit -Force and SHA refs keep their existing qualification semantics.
  if(-not $Force -and $ref -match '^v(\d+\.\d+\.\d+)$'){
    $tagVersion=[string]$Matches[1]
    $routeFile=Get-RoutePath 'default'
    if(Test-Path -LiteralPath $routeFile -PathType Leaf){
      $routeDoc=Read-Json $routeFile
      $activeVersion=[string]$routeDoc.active.version
      if($routeDoc.schema -ne 1 -or [string]$routeDoc.profile -ne 'default' -or
         $activeVersion -notmatch '^\d+\.\d+\.\d+(?:-(?:dev|rc)\.[1-9]\d*)?$' -or
         [string]$routeDoc.active.commit -notmatch '^[0-9a-f]{40}$'){
        throw 'AUTO_UPDATE_ACTIVE_ROUTE_UNVERIFIED'
      }
      if(Test-VersionGreater $activeVersion $tagVersion){
        $report.status='NEWER_CURRENT'
        $report.ref=$ref
        $report.version=$tagVersion
        $report.currentVersion=$activeVersion
        $report.authoritySource='PERSISTED_ROUTE_PRESTAGE'
        $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
        Atomic-Json $ResultFile $report
        Log "AUTO_UPDATE_NEWER_PERSISTED_ROUTE_PRESTAGE current=$activeVersion target=$tagVersion"
        exit 0
      }
    }
  }
  $stage=Stage-Release $ref
  if(-not $Force -and -not $NoPromote){
    $approved=$false
    if($ref -ceq 'v0.12.0' -and $stage.Version -ceq '0.12.0'){
      Push-Location $stage.Dir
      try{
        & node.exe '.\tools\verify-v012-publish-readiness.mjs' $stage.Version $ref | Out-Null
        $approved=($LASTEXITCODE -eq 0)
      }finally{Pop-Location}
    }
    if(-not $approved){
      $report.ref=$ref;$report.commit=$stage.Commit;$report.version=$stage.Version
      $report.status='BLOCKED_RELEASE_TRAIN'
      $report.reason='V012_RELEASE_TRAIN_NOT_APPROVED'
      $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
      Atomic-Json $ResultFile $report
      Log "AUTO_UPDATE_RELEASE_TRAIN_BLOCK version=$($stage.Version) ref=$ref"
      exit 0
    }
  }
  Copy-WindowsJobRunner $stage.Dir
  $report.ref=$ref;$report.commit=$stage.Commit;$report.version=$stage.Version
  $script:QualificationCommit=$stage.Commit
  # R-fleet: An accepted newer route is a durable version authority even when
  # the canonical MCP is temporarily unavailable during a restart. An unattended
  # Stable check must not silently replace a newer approved preview with Stable.
  # An explicit -Force remains the deliberate rollback escape hatch.
  if(-not $Force){
    $persistedRoutePath=Get-RoutePath 'default'
    if(Test-Path -LiteralPath $persistedRoutePath -PathType Leaf){
      $persistedRoute=Read-Json $persistedRoutePath
      $persistedVersion=[string]$persistedRoute.active.version
      if(-not $persistedVersion){throw 'AUTO_UPDATE_PERSISTED_ROUTE_VERSION_MISSING'}
      if(Test-VersionGreater $persistedVersion $stage.Version){
        $report.status='NEWER_CURRENT'
        $report.currentVersion=$persistedVersion
        $report.authoritySource='PERSISTED_ROUTE'
        $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
        Atomic-Json $ResultFile $report
        Log "AUTO_UPDATE_NEWER_PERSISTED_ROUTE current=$persistedVersion target=$($stage.Version)"
        exit 0
      }
    }
  }
  $currentStatus=$null
  try{$currentStatus=Invoke-Mcp 47831 'system_status'}catch{}
  # Route authority is durable. A transient MCP status timeout cannot
  # silently authorize a downgrade to an older stable GitHub release.
  if(-not $Force){
    $routePath=Get-RoutePath 'default'
    if(Test-Path -LiteralPath $routePath -PathType Leaf){
      try{
        $routed=Read-Json $routePath
        $routedVersion=[string]$routed.active.version
        if($routed.schema -ne 1 -or $routed.profile -ne 'default' -or
           $routedVersion -notmatch '^\d+\.\d+\.\d+(?:-(?:dev|rc)\.[1-9]\d*)?$' -or
           [string]$routed.active.commit -notmatch '^[0-9a-f]{40}$'){
          throw 'INVALID_ACTIVE_ROUTE'
        }
      }catch{throw 'AUTO_UPDATE_ACTIVE_ROUTE_UNVERIFIED'}
      if(Test-VersionGreater $routedVersion $stage.Version){
        $report.status='NEWER_CURRENT';$report.currentVersion=$routedVersion
        $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
        Atomic-Json $ResultFile $report
        Log "AUTO_UPDATE_NEWER_CURRENT current=$routedVersion latest=$($stage.Version) source=route"
        exit 0
      }
      if(-not $currentStatus){throw 'AUTO_UPDATE_ACTIVE_MCP_STATUS_UNVERIFIED'}
      if([string]$currentStatus.version -ne $routedVersion){throw 'AUTO_UPDATE_ROUTE_MCP_VERSION_CONFLICT'}
    } elseif(-not $currentStatus){
      # A fresh isolated install may contain package.json but have no live server
      # or previous update receipt. Only a known deployed direct runtime is
      # blocked when its MCP status is unavailable.
      $directListeners=@(Get-NetTCPConnection -State Listen -LocalPort 47831 -ErrorAction SilentlyContinue)
      if($directListeners.Count -gt 0 -or (Test-Path -LiteralPath $ResultFile -PathType Leaf)){
        throw 'AUTO_UPDATE_DIRECT_MCP_STATUS_UNVERIFIED'
      }
    }
  }
  if(-not $Force -and $currentStatus -and (Test-VersionGreater ([string]$currentStatus.version) $stage.Version)){
    $report.status='NEWER_CURRENT';$report.currentVersion=[string]$currentStatus.version;$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    Log "AUTO_UPDATE_NEWER_CURRENT current=$($currentStatus.version) latest=$($stage.Version)"
    exit 0
  }
  if(-not $Force -and $currentStatus -and [string]$currentStatus.version-eq $stage.Version){
    $route=Get-RoutePath 'default'
    $controlHead=''
    try{$controlHead=(& git.exe -C $InstallDir rev-parse HEAD).Trim().ToLowerInvariant()}catch{}
    if(-not(Test-Path $route) -and $controlHead-eq $stage.Commit){
      Complete-RetainedBackends
      $report.status='CURRENT';$report.currentVersion=[string]$currentStatus.version;$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
      Atomic-Json $ResultFile $report
      Log "AUTO_UPDATE_CURRENT direct=true commit=$controlHead version=$($currentStatus.version)"
      exit 0
    }
    if(Test-Path $route){
      $rs=Read-Json $route
      if([string]$rs.active.commit-eq $stage.Commit){
        $controlHead=''
        try{$controlHead=(& git.exe -C $InstallDir rev-parse HEAD).Trim().ToLowerInvariant()}catch{}
        Complete-RetainedBackends
        $pendingDrains=@(Complete-DeferredDrains)
        if($pendingDrains.Count-gt 0){
          if($controlHead-ne $stage.Commit){
            Log "AUTO_UPDATE_MAINTENANCE controlHead=$controlHead target=$($stage.Commit)"
            Promote-Control $stage.Commit $ref $stage.Dir
          }
          $report.status='DRAIN_PENDING';$report.pendingDrains=@($pendingDrains);$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
          Atomic-Json $ResultFile $report
          Log "AUTO_UPDATE_DRAIN_PENDING profiles=$($pendingDrains -join ',')"
          exit 0
        }
        $controlMismatch=($controlHead-ne $stage.Commit)
        if($controlMismatch){
          Log "AUTO_UPDATE_MAINTENANCE controlHead=$controlHead target=$($stage.Commit)"
          foreach($rf in Get-ChildItem -LiteralPath $RoutingRoot -Filter '*.json' -File -ErrorAction SilentlyContinue){
            if($rf.Name -like '*.runtime.json'){continue}
            try{
              $rr=Read-Json $rf.FullName
              $cfg=Read-Json ([string]$rr.active.configPath)
              $wfDir=[string]$cfg.durableWorkflows.directory
              if($wfDir){
                & node.exe (Join-Path $stage.Dir 'tools\finalize-workflow-schema.mjs') --directory $wfDir
                if($LASTEXITCODE-ne 0){throw "MAINTENANCE_SCHEMA_FINALIZE_FAIL profile=$($rr.profile)"}
              }
            }catch{throw}
          }
          Promote-Control $stage.Commit $ref $stage.Dir
          Recycle-ControlSupervisor
          $cleanupPending=@(Cleanup-Releases)
          $report.status=if($cleanupPending.Count-gt0){'MAINTENANCE_REPAIRED_CLEANUP_PENDING'}else{'MAINTENANCE_REPAIRED'}
          $report.cleanupPending=@($cleanupPending)
          $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
          Atomic-Json $ResultFile $report
          Log "AUTO_UPDATE_MAINTENANCE_PASS version=$($stage.Version) cleanupPending=$($cleanupPending.Count)"
          exit 0
        }
        $cleanupPending=@(Cleanup-Releases)
        if($cleanupPending.Count-gt0){
          $report.status='CLEANUP_PENDING';$report.cleanupPending=@($cleanupPending);$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
          Atomic-Json $ResultFile $report
          Log "AUTO_UPDATE_CLEANUP_PENDING releases=$($cleanupPending -join ',')"
          exit 0
        }
        Log "AUTO_UPDATE_CURRENT version=$($stage.Version)"
        $report.status='CURRENT';$report.completedAt=(Get-Date).ToUniversalTime().ToString('o');Atomic-Json $ResultFile $report;exit 0
      }
    }
  }

  $backoff=Get-ActiveQualificationBackoff $stage.Commit
  if($backoff){
    $report.status='QUALIFICATION_BACKOFF'
    $report.qualificationBackoff=$backoff
    $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    Log "AUTO_UPDATE_QUALIFICATION_BACKOFF commit=$($stage.Commit) gate=$($backoff.gate) count=$($backoff.count) nextRetryAt=$($backoff.nextRetryAt)"
    exit 0
  }

  Push-Location $stage.Dir
  try{
    Run-Gate $stage.Dir 'check' @('run','check:qualification')
    Run-Gate $stage.Dir 'test' @('run','test:qualification')
    Run-Gate $stage.Dir 'audit' @('run','audit:staged','--',$stage.Commit)
    Ensure-ProjectProvider (Get-PrimaryConfig)
    if($primaryConfig.powerMode.enabled-eq $true -and $primaryConfig.powerMode.guiControl.enabled-eq $true){
      # Unattended updates must not steal desktop focus. Full interactive GUI E2E
      # remains a release gate; candidate hardware validation later requires gui_status.
      Run-GuiNativeSelfTest $stage.Dir
    }
  }finally{Pop-Location}
  Clear-QualificationFailure $stage.Commit

  # R157 hosted NoPromote candidate config must be admitted by the same
  # production Host file guard, not exempted from it. Its state directory
  # is a sibling of the isolated TEMP and USERPROFILE, not under either.
  # Create an owner-native-private fresh child of the exact R157 TEMP only.
  $r157PrivateConfigRoot=$null
  if($NoPromote -and $env:CI -eq 'true' -and
     $env:GITHUB_ACTIONS -eq 'true' -and
     $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and
     $env:RUNNER_OS -eq 'Windows' -and $env:RUNNER_TEMP){
    $expectedState=[IO.Path]::GetFullPath((Join-Path $env:RUNNER_TEMP 'remote-commander-updater-r157\STATE\ChatGPTRemoteCommander'))
    if($StateRoot.Equals($expectedState,[StringComparison]::OrdinalIgnoreCase)){
      $helper=Join-Path $stage.Dir 'tools\r157-private-candidate-config-root.mjs'
      if(-not(Test-Path -LiteralPath $helper -PathType Leaf)){
        throw 'R157_PRIVATE_CONFIG_HELPER_MISSING'
      }
      $candidateConfigRoot=@(& node.exe $helper)
      if($LASTEXITCODE -ne 0 -or $candidateConfigRoot.Count -ne 1){
        throw 'R157_PRIVATE_CONFIG_ROOT_UNVERIFIED'
      }
      $candidateConfigRoot=[string]$candidateConfigRoot[0]
      $expectedTemp=[IO.Path]::GetFullPath((Join-Path $env:RUNNER_TEMP 'remote-commander-updater-r157\TEMP'))
      if(-not [IO.Path]::IsPathFullyQualified($candidateConfigRoot) -or
         -not (Test-Path -LiteralPath $candidateConfigRoot -PathType Container) -or
         -not ([IO.Path]::GetDirectoryName($candidateConfigRoot)).Equals($expectedTemp,[StringComparison]::OrdinalIgnoreCase)){
        throw 'R157_PRIVATE_CONFIG_ROOT_UNVERIFIED'
      }
      $r157PrivateConfigRoot=$candidateConfigRoot
      Log 'R157_PRIVATE_CANDIDATE_ROOT_READY'
    }
  }

  $targets=Get-Targets
  $used=[System.Collections.Generic.HashSet[int]]::new()
  foreach($t in $targets){[void]$used.Add([int]$t.CanonicalPort)}
  Reserve-RoutedBackendPorts $used
  if(Test-Path $ProfileDir){
    foreach($f in Get-ChildItem $ProfileDir -Filter '*.yaml' -File -ErrorAction SilentlyContinue){
      $raw=Get-Content $f.FullName -Raw
      foreach($rx in @('listen_addr:\s*["'']?127\.0\.0\.1:(\d+)','url:\s*["'']?http://127\.0\.0\.1:(\d+)/mcp')){
        $m=[regex]::Match($raw,$rx);if($m.Success){[void]$used.Add([int]$m.Groups[1].Value)}
      }
    }
  }
  # Protected 0.12 NoPromote diagnostics check G1 quarantine only.
  # A 403 is not evidence of current-chat authentication or native J01.
  function Test-ProtectedNoPromoteCandidate([string]$Version,[object]$Config){
    if(-not $NoPromote -or $Version -notmatch '^0\.12\.0-(?:dev|rc)\.[1-9][0-9]*$'){return $false}
    $tier=[string]$Config.capabilityProfile.tier
    return ($tier -in @('FULL_POWER','FULL_ACCESS') -or
      $Config.powerMode.enabled -eq $true -or $Config.requireTrustedIngress -eq $true)
  }
  function Assert-ProtectedNoPromoteNegativeOnly([string]$StageDir,[int]$Port,[string]$Profile){
    & node.exe (Join-Path $StageDir 'tools\qa-v012-no-promote-ingress.mjs') "--port=$Port"
    if($LASTEXITCODE -ne 0){throw "V012_NOPROMOTE_NEGATIVE_GATE_FAILED profile=$Profile"}
    Log "V012_NOPROMOTE_PROTECTED_NEGATIVE_ONLY_PASS profile=$Profile G1_J01_POSITIVE_UNPROVED"
  }
  $device=if($currentStatus){[string]$currentStatus.deviceName}else{$env:COMPUTERNAME}
  $explicitProfileMutation=[bool]($Force -or $PowerMode -or $StandardMode -or $GuiControl -or $DisableGuiControl -or @($DisableCapability).Count-gt0 -or @($EnableCapability).Count-gt0)
  foreach($t in $targets){
    if(-not $explicitProfileMutation -and (Test-Path -LiteralPath $t.RoutePath -PathType Leaf)){
      try{
        $liveRoute=Read-Json $t.RoutePath
        if($liveRoute.active -and [string]$liveRoute.active.commit-eq[string]$stage.Commit -and -not $liveRoute.previous){
          Log "AUTO_UPDATE_PROFILE_CURRENT_SKIP profile=$($t.Profile) commit=$($stage.Commit)"
          continue
        }
      }catch{throw "PROFILE_CURRENT_CHECK_FAIL profile=$($t.Profile) $($_.Exception.Message)"}
    }
    $port=Get-FreePort $used
    $runtimeLeaf="port-$port"
    $stateDir=Join-Path $RuntimeRoot (Join-Path $stage.Commit (Join-Path $t.Profile $runtimeLeaf))
    New-Item -ItemType Directory -Force -Path $stateDir|Out-Null
    $existingPolicy=Read-Json $t.ExistingConfig
    $liveWorkflowDir=[string]$existingPolicy.durableWorkflows.directory
    $backupDir=Join-Path $StateRoot (Join-Path 'update-backups' (Join-Path $stage.Commit (Join-Path $t.Profile $runtimeLeaf)))
    $shadowWorkflowDir=Join-Path $backupDir 'workflow-shadow'
    New-Item -ItemType Directory -Force -Path $backupDir|Out-Null
    Copy-Item -LiteralPath $t.ExistingConfig -Destination (Join-Path $backupDir 'config.before.json') -Force
    if($liveWorkflowDir){
      & node.exe (Join-Path $stage.Dir 'tools\copy-workflow-store.mjs') --source-dir $liveWorkflowDir --dest-dir $shadowWorkflowDir
      if($LASTEXITCODE-ne 0){throw "WORKFLOW_SHADOW_COPY_FAIL profile=$($t.Profile)"}
    }

    $cfg=if($r157PrivateConfigRoot){Join-Path $r157PrivateConfigRoot ('diagnostic-'+$t.Profile+'-'+$port+'.json')}else{Join-Path $stateDir 'diagnostic-config.json'}
    $buildArgs=@((Join-Path $stage.Dir 'tools\build-candidate-config.mjs'),'--default',(Join-Path $stage.Dir 'config.json'),'--existing',$t.ExistingConfig,'--output',$cfg,'--profile-id',$t.Profile,'--port',[string]$port,'--state-dir',$stateDir,'--workflow-dir',$shadowWorkflowDir,'--provider-root',$StateRoot)
    if($PowerMode){$buildArgs+=@('--mode','full')}elseif($StandardMode){$buildArgs+=@('--mode','standard')}else{$buildArgs+=@('--mode','preserve')}
    if($GuiControl){$buildArgs+=@('--gui','on')}elseif($DisableGuiControl){$buildArgs+=@('--gui','off')}
    foreach($cap in $DisableCapability){$buildArgs+=@('--disable-capability',$cap)}
    foreach($cap in $EnableCapability){$buildArgs+=@('--enable-capability',$cap)}
    & node.exe @buildArgs
    if($LASTEXITCODE-ne 0){throw "CANDIDATE_CONFIG_FAIL profile=$($t.Profile)"}
    $sha=(Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash.ToLowerInvariant()
    $p=Start-Backend $stage.Dir $cfg $stateDir
    $currentCandidate=[pscustomobject]@{Profile=$t.Profile;Port=$port;Version=$stage.Version;Process=$p;ConfigPath=$cfg;ProjectDir=$stage.Dir}
    $h=Wait-Health $port $stage.Version $sha $t.Profile 30 $p
    $expected=Read-Json $cfg
    $protectedCandidate=Test-ProtectedNoPromoteCandidate $stage.Version $expected
    if($protectedCandidate){
      Assert-ProtectedNoPromoteNegativeOnly $stage.Dir $port $t.Profile
    }else{
    & node.exe (Join-Path $stage.Dir 'tools\doctor.mjs') --url "http://127.0.0.1:$port/mcp" --expected-device $device --expected-version $stage.Version --config $cfg --timeout-ms 15000 --json
    if($LASTEXITCODE-ne 0){throw "CANDIDATE_DOCTOR_FAIL profile=$($t.Profile)"}
    $status=Invoke-Mcp $port 'system_status'
    $expected=Read-Json $cfg
    if($expected.capabilityProfile.tier-eq 'FULL_POWER'){
      if($status.capabilityProfile.tier-ne 'FULL_POWER' -or $status.capabilityProfile.autoEnableNewCapabilities-ne $true){throw "FULL_POWER_PROFILE_FAIL profile=$($t.Profile)"}
      $disabled=@($expected.capabilityProfile.disabledCapabilities)
      if(-not($disabled -contains 'filesystem.full') -and $status.powerMode.fullFilesystem-ne $true){throw 'FULL_POWER_FILESYSTEM_FAIL'}
      if(-not($disabled -contains 'shell.execute') -and $status.powerMode.allowShell-ne $true){throw 'FULL_POWER_SHELL_FAIL'}
      if(-not($disabled -contains 'process.control') -and $status.powerMode.allowProcessControl-ne $true){throw 'FULL_POWER_PROCESS_FAIL'}
      if(-not($disabled -contains 'filesystem.permanent_delete') -and $status.powerMode.allowPermanentDelete-ne $true){throw 'FULL_POWER_DELETE_FAIL'}
      [void](Invoke-Mcp $port 'file_info' @{path=$env:TEMP})
      [void](Invoke-Mcp $port 'system_info')
      [void](Invoke-Mcp $port 'list_processes')
      if(-not($disabled -contains 'shell.execute')){
        $shell=Invoke-Mcp $port 'run_shell' @{requestId=("autoupdate-shell-{0}-{1}" -f $t.Profile,$port);command='Write-Output RC_AUTOUPDATE_SHELL_PASS';timeoutMs=10000}
        if([string]$shell.stdout -notmatch 'RC_AUTOUPDATE_SHELL_PASS'){throw 'FULL_POWER_SHELL_E2E_FAIL'}
      }
      if($expected.powerMode.guiControl.enabled-eq $true){
        if($status.guiControl.backendSupported-ne $true -or $status.guiControl.enabled-ne $true){throw "GUI_POLICY_STATUS_FAIL profile=$($t.Profile)"}
      }
    }
    if($expected.durableWorkflows.enabled-eq $true){
      $wf=Invoke-Mcp $port 'workflow_health'
      if($wf.ok-ne $true -or [string]$wf.databaseIntegrity-ne 'ok'){throw "WORKFLOW_HEALTH_FAIL profile=$($t.Profile)"}
    }
    }

    # Diagnostic backend passed on a shadow store. Rebuild against the live durable
    # store while its DB is still v1-compatible, then run identity/doctor once more.
    Stop-OwnedCandidate $currentCandidate -Strict
    $currentCandidate=$null
    foreach($i in 1..40){Start-Sleep -Milliseconds 100;if(-not(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue)){break}}
    $finalCfg=if($r157PrivateConfigRoot){Join-Path $r157PrivateConfigRoot ('final-'+$t.Profile+'-'+$port+'.json')}else{Join-Path $stateDir 'config.json'}
    $finalArgs=@((Join-Path $stage.Dir 'tools\build-candidate-config.mjs'),'--default',(Join-Path $stage.Dir 'config.json'),'--existing',$t.ExistingConfig,'--output',$finalCfg,'--profile-id',$t.Profile,'--port',[string]$port,'--state-dir',$stateDir,'--provider-root',$StateRoot)
    if($liveWorkflowDir){$finalArgs+=@('--workflow-dir',$liveWorkflowDir)}
    if($PowerMode){$finalArgs+=@('--mode','full')}elseif($StandardMode){$finalArgs+=@('--mode','standard')}else{$finalArgs+=@('--mode','preserve')}
    if($GuiControl){$finalArgs+=@('--gui','on')}elseif($DisableGuiControl){$finalArgs+=@('--gui','off')}
    foreach($cap in $DisableCapability){$finalArgs+=@('--disable-capability',$cap)}
    foreach($cap in $EnableCapability){$finalArgs+=@('--enable-capability',$cap)}
    & node.exe @finalArgs
    if($LASTEXITCODE-ne 0){throw "FINAL_CONFIG_FAIL profile=$($t.Profile)"}
    $finalSha=(Get-FileHash -LiteralPath $finalCfg -Algorithm SHA256).Hash.ToLowerInvariant()
    $p=Start-Backend $stage.Dir $finalCfg $stateDir
    $currentCandidate=[pscustomobject]@{Profile=$t.Profile;Port=$port;Version=$stage.Version;Process=$p;ConfigPath=$finalCfg;ProjectDir=$stage.Dir}
    [void](Wait-Health $port $stage.Version $finalSha $t.Profile 30 $p)
    if($protectedCandidate){
      Assert-ProtectedNoPromoteNegativeOnly $stage.Dir $port $t.Profile
    }else{
    & node.exe (Join-Path $stage.Dir 'tools\doctor.mjs') --url "http://127.0.0.1:$port/mcp" --expected-device $device --expected-version $stage.Version --config $finalCfg --timeout-ms 15000 --json
    if($LASTEXITCODE-ne 0){throw "FINAL_CANDIDATE_DOCTOR_FAIL profile=$($t.Profile)"}
    if((Read-Json $finalCfg).durableWorkflows.enabled-eq $true){
      $wf=Invoke-Mcp $port 'workflow_health'
      if($wf.ok-ne $true -or [string]$wf.databaseIntegrity-ne 'ok'){throw "FINAL_WORKFLOW_HEALTH_FAIL profile=$($t.Profile)"}
    }
    }
    $c=[pscustomobject]@{Profile=$t.Profile;CanonicalPort=$t.CanonicalPort;Port=$port;Version=$stage.Version;Commit=$stage.Commit;ConfigSha=$finalSha;ConfigPath=$finalCfg;ProjectDir=$stage.Dir;Process=$p;Target=$t;WorkflowDir=$liveWorkflowDir;BackupDir=$backupDir}
    $candidates+=$c
    $currentCandidate=$null
    $validation=if($protectedCandidate){'NEGATIVE_ONLY_G1_J01_UNPROVED'}else{'PASS'}
    $report.profiles+=@{profile=$t.Profile;candidatePort=$port;configSha256=$finalSha;doctor=$validation;hardware=$validation;shadowStore='PASS';liveStoreCompatibility='PASS'}
  }

  if($NoPromote){
    foreach($c in $candidates){Stop-OwnedCandidate $c -Strict}
    $report.status='CANDIDATE_PASS';$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    Log 'AUTO_UPDATE_CANDIDATE_PASS'
    exit 0
  }

  $routerBootstrapDeferred=@()
  # Check every routed profile before the first Router replacement. The
  # executing updater owns the policy, including when a rollback is staged.
  foreach($c in $candidates){
    $t=$c.Target
    if(-not(Test-Path -LiteralPath $t.RoutePath -PathType Leaf)){continue}
    $liveRoute=Read-Json $t.RoutePath
    if(-not($liveRoute.active -and $liveRoute.active.port)){continue}
    $pre=Get-SchemaContinuityProbe $PSScriptRoot ([int]$liveRoute.active.port) ([int]$c.Port) ([int]$t.CanonicalPort)
    if($pre.exitCode -ne 0 -or $pre.ok -ne $true){throw "SCHEMA_CONTINUITY_GATE_FAIL profile=$($t.Profile) decision=$($pre.decision)"}
  }
  foreach($c in $candidates){
    $t=$c.Target
    if(-not(Test-Path -LiteralPath $t.RoutePath -PathType Leaf)){continue}
    $liveRoute=Read-Json $t.RoutePath
    if(-not($liveRoute.active -and $liveRoute.active.port)){continue}
    $pre=Get-SchemaContinuityProbe $PSScriptRoot ([int]$liveRoute.active.port) ([int]$c.Port) ([int]$t.CanonicalPort)
    if($pre.exitCode -ne 0 -or $pre.ok -ne $true){throw "SCHEMA_CONTINUITY_GATE_FAIL profile=$($t.Profile) decision=$($pre.decision)"}
    $bootstrap=Ensure-RouterCandidateSource $t $stage.Dir
    if($bootstrap.changed -eq $true -and $pre.changed -eq $true){
      $routerBootstrapDeferred+=[string]$t.Profile
      continue
    }
    $gate=Get-SchemaContinuityProbe $PSScriptRoot ([int]$liveRoute.active.port) ([int]$c.Port) ([int]$t.CanonicalPort)
    if(-not $gate.ok){throw "SCHEMA_CONTINUITY_GATE_FAIL profile=$($t.Profile) decision=$($gate.decision)"}
    Log "SCHEMA_CONTINUITY_GATE_PASS profile=$($t.Profile) decision=$($gate.decision)"
  }
  if($routerBootstrapDeferred.Count-gt0){
    foreach($c in $candidates){Stop-OwnedCandidate $c -Strict}
    $report.status='ROUTER_BOOTSTRAPPED_RETRY_REQUIRED'
    $report.routerBootstrapProfiles=@($routerBootstrapDeferred)
    $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    Log "AUTO_UPDATE_ROUTER_BOOTSTRAPPED_RETRY_REQUIRED profiles=$($routerBootstrapDeferred -join ',')"
    exit 0
  }
  # Admission is profile-scoped. One account may have a legitimate long-lived
  # previous backend while another account is safe to promote independently.
  $deferredProfiles=@()
  Complete-RetainedBackends
  $existingDrainBlocks=@(Complete-DeferredDrains)
  if($existingDrainBlocks.Count-gt0){
    foreach($profile in $existingDrainBlocks){
      foreach($c in @($candidates|Where-Object{$_.Profile-eq$profile})){Stop-OwnedCandidate $c -Strict}
      if(-not($deferredProfiles -contains [string]$profile)){$deferredProfiles+=[string]$profile}
    }
    $candidates=@($candidates|Where-Object{$deferredProfiles -notcontains [string]$_.Profile})
    $report.pendingDrains=@($existingDrainBlocks)
    Log "AUTO_UPDATE_EXISTING_DRAIN_DEFER profiles=$($existingDrainBlocks -join ',')"
    if($candidates.Count-eq0){
      $report.status='BLOCKED_EXISTING_DRAIN'
      $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
      Atomic-Json $ResultFile $report
      Log "AUTO_UPDATE_EXISTING_DRAIN_BLOCK profiles=$($existingDrainBlocks -join ',')"
      exit 0
    }
  }

  $terminalPreserve=@()
  foreach($c in $candidates){
    $t=$c.Target
    if(-not(Test-Path -LiteralPath $t.RoutePath -PathType Leaf)){continue}
    $liveRoute=Read-Json $t.RoutePath
    if(-not $liveRoute.active){continue}
    $terms=@(Get-PersistentTerminalChildren $liveRoute.active)
    if($terms.Count-gt0){
      $terminalPreserve+=[pscustomobject]@{profile=$t.Profile;pids=@($terms|ForEach-Object{[int]$_.ProcessId})}
      Log "AUTO_UPDATE_ACTIVE_TERMINALS_PRESERVE profile=$($t.Profile) pids=$(@($terms|ForEach-Object{[int]$_.ProcessId}) -join ',')"
    }
  }
  if($terminalPreserve.Count-gt0){$report.terminalPreserve=@($terminalPreserve)}

  foreach($c in $candidates){
    $t=$c.Target
    if(Test-Path $t.RoutePath){
      $routeBackups[$t.Profile]=Get-Content -LiteralPath $t.RoutePath -Raw
      Switch-Route $t $c
    }else{
      $initialDirect[$t.Profile]=Stop-OwnedDirect $t
      Write-InitialRoute $t $c
      [void](Start-Router $t.CanonicalPort $t.RoutePath (Join-Path $stage.Dir 'src\stable-router.mjs') $t.Profile)
    }
  }

  foreach($c in $candidates){Verify-Canonical $c.Target $c}
  Verify-Tunnels
  $cutoverCommitted=$true
  $report.cutoverCommittedAt=(Get-Date).ToUniversalTime().ToString('o')

  $pendingDrains=@()
  foreach($c in $candidates){
    if($routeBackups.ContainsKey($c.Profile)){
      $old=($routeBackups[$c.Profile]|ConvertFrom-Json).active
      if(-not(Drain-Previous $c.Target $old)){$pendingDrains+=[string]$c.Profile}
    }
  }
  if($pendingDrains.Count-gt 0 -or $deferredProfiles.Count-gt 0){
    Promote-Control $stage.Commit $ref $stage.Dir
    $allPending=@($pendingDrains)+@($deferredProfiles)|Select-Object -Unique
    $report.pendingDrains=@($allPending)
    $report.deferredProfiles=@($deferredProfiles)
    $report.status=if($deferredProfiles.Count-gt0){'PROMOTED_PARTIAL'}else{'PROMOTED_DRAIN_PENDING'}
    $report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
    Atomic-Json $ResultFile $report
    if($deferredProfiles.Count-gt0){Log "AUTO_UPDATE_PROFILE_DEFER profiles=$($deferredProfiles -join ',')"}
    if($pendingDrains.Count-gt0){Log "AUTO_UPDATE_DRAIN_PENDING profiles=$($pendingDrains -join ',')"}
    exit 0
  }

  foreach($c in $candidates){
    if($c.WorkflowDir){
      & node.exe (Join-Path $stage.Dir 'tools\finalize-workflow-schema.mjs') --directory $c.WorkflowDir
      if($LASTEXITCODE-ne 0){throw "WORKFLOW_SCHEMA_FINALIZE_FAIL profile=$($c.Profile)"}
      $wf=Invoke-Mcp $c.CanonicalPort 'workflow_health'
      if([int]$wf.databaseSchemaVersion-ne 2){throw "WORKFLOW_SCHEMA_FINALIZE_VERIFY_FAIL profile=$($c.Profile)"}
    }
  }

  Promote-Control $stage.Commit $ref $stage.Dir
  Recycle-ControlSupervisor
  Cleanup-Releases
  $report.status='PROMOTED';$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
  Atomic-Json $ResultFile $report
  Log "AUTO_UPDATE_PASS version=$($stage.Version) commit=$($stage.Commit)"
}catch{
  $report.status='FAILED';$report.error=$_.Exception.Message;$report.completedAt=(Get-Date).ToUniversalTime().ToString('o')
  try{Atomic-Json $ResultFile $report}catch{}
  Log "AUTO_UPDATE_FAIL $($_.Exception.Message)"
  if(-not $cutoverCommitted){
    try{Stop-OwnedCandidate $currentCandidate}catch{}
    foreach($c in $candidates){try{Stop-OwnedCandidate $c}catch{}}
    foreach($profile in @($routeBackups.Keys)){
      try{[IO.File]::WriteAllText((Get-RoutePath $profile),[string]$routeBackups[$profile],[Text.UTF8Encoding]::new($false))}catch{}
    }
  }else{
    $report.status='PROMOTED_MAINTENANCE_REQUIRED'
    try{Atomic-Json $ResultFile $report}catch{}
    Log 'AUTO_UPDATE_POST_COMMIT_MAINTENANCE_REQUIRED'
  }
  throw
}finally{
  try{$mutex.ReleaseMutex()}catch{}
  $mutex.Dispose()
}
