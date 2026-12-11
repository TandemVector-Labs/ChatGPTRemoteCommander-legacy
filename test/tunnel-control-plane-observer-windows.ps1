$ErrorActionPreference='Stop'
$source=Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\autostart-windows.ps1') -Raw
$start=$source.IndexOf('$script:TunnelControlPlaneNextCheck = @{}')
$end=$source.IndexOf('function Get-TunnelProcess',$start)
if($start -lt 0 -or $end -le $start){throw 'OBSERVER_SOURCE_NOT_FOUND'}

$script:MockStatus='degraded'
$script:MockCategory='http_error'
$script:MockHttp=403
$script:MockMissingHttp=$false
$script:MockErrorCode=''
$script:LogLines=[System.Collections.Generic.List[string]]::new()
function Write-SupervisorLog([string]$Message) { $script:LogLines.Add($Message) }
function Invoke-RestMethod {
  [CmdletBinding()]
  param([string]$Uri,[int]$TimeoutSec)
  if($Uri -ne 'http://127.0.0.1:47832/health/control-plane'){throw 'UNEXPECTED_ENDPOINT'}
  if($script:MockStatus -eq 'unsupported'){throw 'HTTP_404'}
  $details=@{failure_category=$script:MockCategory;error_code=if($script:MockErrorCode){$script:MockErrorCode}elseif($script:MockHttp -eq 403){'unsupported_country_region_territory'}else{''}}
  if(-not $script:MockMissingHttp){$details.http_status=$script:MockHttp}
  return [pscustomobject]@{status=$script:MockStatus;details=[pscustomobject]$details}
}
$runtimePath=Join-Path $PSScriptRoot '..\windows-supervisor-runtime.ps1'
$runtimeTokens=$null;$runtimeErrors=$null
$runtimeAst=[System.Management.Automation.Language.Parser]::ParseFile($runtimePath,[ref]$runtimeTokens,[ref]$runtimeErrors)
if(@($runtimeErrors).Count -ne 0){throw 'OBSERVER_RUNTIME_PARSE_INVALID'}
$conditionNodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Test-RcPrimaryTunnelTransientCondition'
},$true))
if($conditionNodes.Count -ne 1){throw 'OBSERVER_CONDITION_NOT_UNIQUE'}
. ([scriptblock]::Create($conditionNodes[0].Extent.Text))
$sampleNodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Test-RcPrimaryTunnelTrustedHealthSample'
},$true))
if($sampleNodes.Count -ne 1){throw 'TRUSTED_HEALTH_VALIDATOR_NOT_UNIQUE'}
. ([scriptblock]::Create($sampleNodes[0].Extent.Text))
$genNodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Update-RcPrimaryTunnelProcessGeneration'
},$true))
if($genNodes.Count -ne 1){throw 'PROCESS_GENERATION_HELPER_NOT_UNIQUE'}
. ([scriptblock]::Create($genNodes[0].Extent.Text))

$recorders=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Record-RcPrimaryTunnelTransientObservation'
},$true))
if($recorders.Count -ne 1){throw 'OBSERVER_RECORDER_NOT_UNIQUE'}
. ([scriptblock]::Create($recorders[0].Extent.Text))
Invoke-Expression $source.Substring($start,$end-$start)
Observe-TunnelControlPlane 'primary' 47832
if($script:LogLines.Count -ne 1 -or $script:LogLines[0] -notmatch 'http=403'){throw 'FIRST_403_NOT_LOGGED'}
$script:TunnelControlPlaneNextCheck['primary']=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane 'primary' 47832
if($script:LogLines.Count -ne 1){throw 'DUPLICATE_403_EVENT'}
$script:MockStatus='ok'
$script:TunnelControlPlaneNextCheck['primary']=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane 'primary' 47832
if($script:LogLines.Count -ne 2 -or $script:LogLines[1] -notmatch 'RECOVERED'){throw 'RECOVERY_NOT_LOGGED'}
$script:MockStatus='unsupported'
$script:TunnelControlPlaneNextCheck['primary']=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane 'primary' 47832
if($script:LogLines.Count -ne 2){throw 'UNSUPPORTED_ENDPOINT_LOGGED_FALSE_OUTAGE'}
$script:MockStatus='degraded'
$script:TunnelControlPlaneNextCheck['primary']=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane 'primary' 47832
if($script:LogLines.Count -ne 3 -or $script:LogLines[2] -notmatch 'DEGRADED'){throw 'RECURRENT_OUTAGE_NOT_LOGGED'}
Write-Output 'TUNNEL_POLL_OBSERVER_PASS'
# Continuous primary outage age is not allowed to bridge an unknown sample.
$primary='chatgpt-remote-commander'
$ownerA=[pscustomobject]@{ProcessId=70101;CreationDate=[datetime]'2026-12-09T01:00:00Z'}
$script:MockStatus='degraded'
$script:MockCategory='http_error';$script:MockHttp=403
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if($script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'REGIONAL_POLICY_403_AGED_FOR_RESTART'}
$script:MockCategory='network_error';$script:MockHttp=0
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if(-not $script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'PRIMARY_403_AGE_NOT_STARTED'}
$script:MockErrorCode='unsupported_country_region_territory'
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if($script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'MISCLASSIFIED_REGION_POLICY_AGED_FOR_RESTART'}
$script:MockErrorCode=''
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if(-not $script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'NEW_TRANSIENT_AFTER_POLICY_NOT_AGED'}
$script:MockMissingHttp=$true
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if($script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'MISSING_HTTP_STATUS_AGED_FOR_RESTART'}
$script:MockMissingHttp=$false
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if(-not $script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'RESTORED_VALID_STATUS_NOT_AGED'}
$script:MockStatus='unsupported'
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if($script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'UNKNOWN_SAMPLE_RETAINED_PRIMARY_403_AGE'}
$script:MockStatus='degraded'
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
if(-not $script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'FRESH_403_AGE_NOT_STARTED'}
Observe-TunnelControlPlane $primary 0
if($script:PrimaryTunnelTransientSince.ContainsKey($primary)){throw 'MISSING_PORT_RETAINED_PRIMARY_403_AGE'}
'PRIMARY_403_CONTINUITY_PASS'

# A previous long outage must NOT be inherited by a new process.
$script:MockStatus='degraded';$script:MockCategory='network_error';$script:MockHttp=0
$script:PrimaryTunnelTransientGeneration[$primary]=([string]$ownerA.ProcessId)+'|'+([string]$ownerA.CreationDate.ToUniversalTime().Ticks)
$script:PrimaryTunnelTransientSince[$primary]=[DateTimeOffset]::UtcNow.AddSeconds(-400)
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerA
$oldAge=([DateTimeOffset]::UtcNow-[DateTimeOffset]$script:PrimaryTunnelTransientSince[$primary]).TotalSeconds
if($oldAge -lt 300){throw 'SAME_GENERATION_AGE_NOT_RETAINED'}
$ownerB=[pscustomobject]@{ProcessId=70201;CreationDate=[datetime]'2026-12-09T01:02:00Z'}
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerB
$age=([DateTimeOffset]::UtcNow-[DateTimeOffset]$script:PrimaryTunnelTransientSince[$primary]).TotalSeconds
if($age -gt 10 -or $age -lt 0){throw 'PID_CHANGED_STALE_AGE'}
$ownerC=[pscustomobject]@{ProcessId=70201;CreationDate=[datetime]'2026-12-09T01:03:00Z'}
$script:PrimaryTunnelTransientSince[$primary]=[DateTimeOffset]::UtcNow.AddSeconds(-400)
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $ownerC
$age=([DateTimeOffset]::UtcNow-[DateTimeOffset]$script:PrimaryTunnelTransientSince[$primary]).TotalSeconds
if($age -gt 10 -or $age -lt 0){throw 'PID_REUSE_CREATION_DATE_STALE_AGE'}
$script:TunnelControlPlaneNextCheck[$primary]=[DateTimeOffset]::MinValue
Observe-TunnelControlPlane $primary 47832 $null
if($script:PrimaryTunnelTransientSince.ContainsKey($primary) -or
   $script:PrimaryTunnelTransientGeneration.ContainsKey($primary)){throw 'MISSING_PROCESS_RETAINED_AGE'}
Write-Output 'PRIMARY_PROCESS_GENERATION_ISOLATION_PASS'
