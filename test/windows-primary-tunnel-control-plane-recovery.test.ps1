[CmdletBinding()]
param([Parameter(Mandatory)][string]$Source)
$ErrorActionPreference='Stop'
$Source=(Resolve-Path -LiteralPath $Source -ErrorAction Stop).ProviderPath
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if(@($errors).Count -ne 0){throw ('SOURCE_PARSE_INVALID_'+@($errors).Count)}
$runtimePath=Join-Path (Split-Path -Parent $Source) 'windows-supervisor-runtime.ps1'
$runtimeTokens=$null; $runtimeErrors=$null
$runtimeAst=[System.Management.Automation.Language.Parser]::ParseFile($runtimePath,[ref]$runtimeTokens,[ref]$runtimeErrors)
if(@($runtimeErrors).Count -ne 0){throw 'RECOVERY_RUNTIME_PARSE_INVALID'}
$conditionNodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Test-RcPrimaryTunnelTransientCondition'
},$true))
if($conditionNodes.Count -ne 1){throw 'TRANSIENT_CONDITION_NOT_UNIQUE'}
. ([scriptblock]::Create($conditionNodes[0].Extent.Text))
$sampleNodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Test-RcPrimaryTunnelTrustedHealthSample'
},$true))
if($sampleNodes.Count -ne 1){throw 'TRUSTED_HEALTH_VALIDATOR_NOT_UNIQUE'}
. ([scriptblock]::Create($sampleNodes[0].Extent.Text))

$nodes=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Test-RcPrimaryTunnelTransientRecovery'
},$true))
if($nodes.Count -ne 1){throw 'TRANSIENT_POLICY_FUNCTION_ABSENT_OR_DUPLICATED'}
. ([scriptblock]::Create($nodes[0].Extent.Text))
$good=@{
 Profile='chatgpt-remote-commander';Status='degraded';
 FailureCategory='network_error';HttpStatus=0;
 DegradedAgeSeconds=181;LocalReady=$true;OwnerPinned=$true;
 ListenerOwned=$true;WrapperOwned=$true;CredentialReady=$true;AlreadyAttempted=$false
}
if((Test-RcPrimaryTunnelTransientRecovery @good) -ne $true){throw 'VALID_PRIMARY_CANDIDATE_REJECTED'}
$validSample=[pscustomobject]@{status='degraded';details=[pscustomobject]@{failure_category='network_error';http_status=0}}
if(-not(Test-RcPrimaryTunnelTrustedHealthSample $validSample)){throw 'VALID_TRANSIENT_HEALTH_REJECTED'}
foreach($valid in @(
 [pscustomobject]@{status='degraded';details=[pscustomobject]@{failure_category='network_error';http_status=0;error_code='ECONNRESET'}},
 [pscustomobject]@{status='degraded';details=[pscustomobject]@{failure_category='http_error';http_status=503;error_code='upstream_unavailable'}}
)){
 if(-not(Test-RcPrimaryTunnelTrustedHealthSample $valid)){throw 'VALID_CODED_TRANSIENT_REJECTED'}
}
foreach($badDetails in @(
 [pscustomobject]@{failure_category='network_error'},
 [pscustomobject]@{failure_category='network_error';http_status=$null},
 [pscustomobject]@{failure_category='network_error';http_status='0'},
 [pscustomobject]@{failure_category='network_error';http_status=0.0},
 [pscustomobject]@{failure_category='network_error';http_status=0;error_code='unsupported_country_region_territory'},
 [pscustomobject]@{failure_category='network_error';http_status=0;error_code='REGION_NOT_SUPPORTED'},
 [pscustomobject]@{failure_category='http_error';http_status=503;error_code='policy_denied'},
 [pscustomobject]@{failure_category='network_error';http_status=0;error_code=@{code='unsupported_country_region_territory'}},
 [pscustomobject]@{failure_category='http_error';http_status=403}
)){
 if(Test-RcPrimaryTunnelTrustedHealthSample ([pscustomobject]@{status='degraded';details=$badDetails})){throw 'UNTRUSTED_HEALTH_SAMPLE_RESTART_ALLOWED'}
}
$transient503=@{};foreach($k in $good.Keys){$transient503[$k]=$good[$k]}
$transient503.FailureCategory='http_error';$transient503.HttpStatus=503
if(-not(Test-RcPrimaryTunnelTransientRecovery @transient503)){throw 'HTTP_503_TRANSIENT_REJECTED'}
foreach($denial in @(401,403,429,500)){
 $blocked403=@{};foreach($k in $good.Keys){$blocked403[$k]=$good[$k]}
 $blocked403.FailureCategory='http_error';$blocked403.HttpStatus=$denial
 if(Test-RcPrimaryTunnelTransientRecovery @blocked403){throw ('HTTP_POLICY_DENIAL_RESTART_ALLOWED_'+$denial)}
}
$cases=@(
 @{Key='DegradedAgeSeconds';Value=179.9;Reason='DELAY_GATE'},
 @{Key='Profile';Value='MMZ';Reason='MMZ_ISOLATION'},
 @{Key='Profile';Value='saeed-emad';Reason='SAEED_ISOLATION'},
 @{Key='Profile';Value='CHATGPT-REMOTE-COMMANDER';Reason='PROFILE_CASE_SENSITIVE'},
 @{Key='Status';Value='ok';Reason='HEALTHY_NOT_RECYCLED'},
 @{Key='Status';Value='unknown';Reason='UNKNOWN_NOT_RECYCLED'},
 @{Key='FailureCategory';Value='auth_error';Reason='AUTH_ERROR_NOT_RECYCLED'},
 @{Key='HttpStatus';Value=403;Reason='POLICY_403_NOT_RECYCLED'},
 @{Key='HttpStatus';Value=401;Reason='DIFFERENT_AUTH_NOT_RECYCLED'},
 @{Key='OwnerPinned';Value=$false;Reason='FOREIGN_PROCESS_PROTECTED'},
 @{Key='ListenerOwned';Value=$false;Reason='FOREIGN_PORT_PROTECTED'},
 @{Key='WrapperOwned';Value=$false;Reason='UNMANAGED_PARENT_PROTECTED'},
 @{Key='CredentialReady';Value=$false;Reason='CREDENTIAL_MISSING'},
 @{Key='LocalReady';Value=$false;Reason='LOCAL_NOT_READY'},
 @{Key='AlreadyAttempted';Value=$true;Reason='NO_RETRY_LOOP'}
)
foreach($case in $cases){
 $params=@{}; foreach($k in $good.Keys){$params[$k]=$good[$k]}
 $params[$case.Key]=$case.Value
 if(Test-RcPrimaryTunnelTransientRecovery @params){
  throw ('UNSAFE_RECOVERY_ALLOWED_'+$case.Reason)
 }
}
$body=Get-Content -LiteralPath $Source -Raw
$runtimeBody=Get-Content -LiteralPath $runtimePath -Raw
$guardEnd=$body.IndexOf('if (-not $process -or -not $ready) { Start-TunnelProfile $item }')
$effectCall=$body.IndexOf('if (Invoke-RcPrimaryTunnelTransientRecovery $item $process $ready $exe $Root $NodePath $CredentialScope $script:PrimaryTunnelTransientSince $script:PrimaryTunnelTransientAttempted) { continue }')
if($guardEnd -lt 0 -or $effectCall -le $guardEnd){throw 'RECOVERY_NOT_AFTER_CROSS_SESSION_GUARD'}
foreach($marker in @(
 '$Attempted[$Item.Profile]=$true',
 'Get-TunnelProcess $Item.Profile $Exe',
 'Get-NetTCPConnection -LocalPort $Item.HealthPort -State Listen',
 'Get-CimInstance Win32_Process -Filter',
 'Test-RcCredential $Item.Credential $CredentialScope',
 'TUNNEL_PRIMARY_TRANSIENT_RECOVERY_ONCE',
 'Stop-Process -InputObject $opened -Force -ErrorAction Stop',
 '[void]$opened.Handle')){
 if(-not $runtimeBody.Contains($marker)){throw ('MISSING_SAFE_RECOVERY_GUARD_'+$marker)}
}
Write-Output ("PASS total="+(1+$cases.Count)+" parse=0 restricted_to_primary=true once_per_supervisor=true")

# Load only the exact recovery function; all process/network operations are mocked.
$effects=@($runtimeAst.FindAll({
 param($n)
 $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
 $n.Name -ceq 'Invoke-RcPrimaryTunnelTransientRecovery'
},$true))
if($effects.Count -ne 1){throw 'EXACT_PRIMARY_RECOVERY_FUNCTION_NOT_FOUND'}
. ([scriptblock]::Create($effects[0].Extent.Text))
function Invoke-MockedRecoveryCase {
 param(
  [string]$Profile='chatgpt-remote-commander',
  [bool]$WrapperGood=$true,[bool]$ListenerGood=$true,
  [bool]$CredentialGood=$true,[bool]$PidGood=$true,
  [bool]$ExtraListener=$false,[bool]$FreshProbeFails=$false,
  [string]$FreshStatus='degraded',[string]$FreshCategory='network_error',[int]$FreshHttp=0,
  [double]$AgeSeconds=181,[bool]$AlreadyAttempted=$false,
  [bool]$MissingHttpStatus=$false,[bool]$StringHttpStatus=$false,
  [bool]$PidReused=$false,[bool]$CreationChanged=$false,
  [bool]$HandleUnavailable=$false,[bool]$AlreadyExited=$false
 )
 $Root='C:\OwnerApp'
 $NodePath='C:\Program Files\nodejs\node.exe'
 $CredentialScope='CurrentUser'
 $exe='C:\OwnerApp\tools\tunnel-client.exe'
 $item=[pscustomobject]@{Profile=$Profile;HealthPort=47832;
  Credential='C:\OwnerApp\private-credential'}
 $process=[pscustomobject]@{ProcessId=70101;ParentProcessId=70202;
  CreationDate=[datetime]'2026-12-08T10:00:00Z';
  ExecutablePath=$exe}
 $ready=$true
 $script:PrimaryTunnelTransientSince=@{
  $Profile=[DateTimeOffset]::UtcNow.AddSeconds(-$AgeSeconds)
 }
 $script:PrimaryTunnelTransientAttempted=@{}
 if($AlreadyAttempted){
  $script:PrimaryTunnelTransientAttempted[$Profile]=$true
 }
 $script:MockStopped=[Collections.Generic.List[int]]::new()
 $script:MockLog=[Collections.Generic.List[string]]::new()
 function Get-TunnelProcess {
  param($Profile,$Exe)
  if($PidGood){return $process}
  return [pscustomobject]@{ProcessId=99999;ParentProcessId=70202;
   CreationDate=$process.CreationDate;ExecutablePath=$exe}
 }
 function Invoke-RestMethod {
  [CmdletBinding()]param([string]$Uri,[int]$TimeoutSec)
  if($FreshProbeFails){throw 'SYNTHETIC_PROBE_UNAVAILABLE'}
  $details=@{failure_category=$FreshCategory;error_code=if($FreshHttp -eq 403){'unsupported_country_region_territory'}else{''}}
  if(-not $MissingHttpStatus){$details.http_status=if($StringHttpStatus){[string]$FreshHttp}else{$FreshHttp}}
  return [pscustomobject]@{status=$FreshStatus;details=[pscustomobject]$details}
 }
 function Get-NetTCPConnection {
  [CmdletBinding()]param([int]$LocalPort,[string]$State)
  $owner=if($ListenerGood){70101}else{99999}
  [pscustomobject]@{LocalAddress='127.0.0.1';OwningProcess=$owner}
  if($ExtraListener){[pscustomobject]@{LocalAddress='::';OwningProcess=99999}}
 }
 function Get-CimInstance {
  [CmdletBinding()]param([string]$ClassName,[string]$Filter)
  $path=if($WrapperGood){'C:\Program Files\nodejs\node.exe'}
    else{'C:\Untrusted\node.exe'}
  return [pscustomobject]@{
   Name='node.exe';ExecutablePath=$path;
   CommandLine='C:\Program Files\nodejs\node.exe "C:\OwnerApp\tools\tunnel-log-runner.mjs" --profile chatgpt-remote-commander'
  }
 }
 function Test-RcCredential {param($Path,$Scope);return $CredentialGood}
 function Write-SupervisorLog {param($Message);$script:MockLog.Add([string]$Message)}
 function Get-Process {
  [CmdletBinding()]param([int]$Id)
  $mock=[pscustomobject]@{
   Id=if($PidReused){99999}else{$Id}
   StartTime=if($CreationChanged){$process.CreationDate.AddMinutes(1)}else{$process.CreationDate}
   Handle=if($HandleUnavailable){[IntPtr]::Zero}else{[IntPtr]::new(1)}
   HasExited=$AlreadyExited
  }
  $mock | Add-Member -MemberType ScriptMethod -Name Dispose -Value { } -Force
  return $mock
 }
 function Stop-Process {
  [CmdletBinding()]param($InputObject,[switch]$Force)
  if(-not $Force -or $null -eq $InputObject -or $InputObject.Handle -eq [IntPtr]::Zero){
   throw 'MOCK_STOP_MUST_TARGET_VALID_HANDLE'
  }
  $script:MockStopped.Add([int]$InputObject.Id)
 }
 $params=@{Item=$item;Process=$process;LocalReady=$ready;Exe=$exe;Root=$Root;NodePath=$NodePath;CredentialScope=$CredentialScope;Since=$script:PrimaryTunnelTransientSince;Attempted=$script:PrimaryTunnelTransientAttempted}
 $firstAllowed=Invoke-RcPrimaryTunnelTransientRecovery @params
 $first=$script:MockStopped.Count
 $secondAllowed=Invoke-RcPrimaryTunnelTransientRecovery @params
 $second=$script:MockStopped.Count
 return [pscustomobject]@{First=$first;Second=$second;FirstAllowed=$firstAllowed;SecondAllowed=$secondAllowed;
  AgeRetained=$script:PrimaryTunnelTransientSince.ContainsKey($Profile);
  LogCount=$script:MockLog.Count;
  StoppedId=if($first){$script:MockStopped[0]}else{$null}}
}
$expected=Invoke-MockedRecoveryCase
if($expected.FirstAllowed -ne $true -or $expected.SecondAllowed -ne $false -or
   $expected.First -ne 1 -or $expected.Second -ne 1 -or
   $expected.StoppedId -ne 70101 -or $expected.LogCount -ne 1){
 throw 'MOCKED_PRIMARY_RECOVERY_NOT_EXACTLY_ONCE'
}
$blocked=@(
 @{WrapperGood=$false},@{ListenerGood=$false},@{ExtraListener=$true},@{FreshProbeFails=$true},
 @{CredentialGood=$false},@{PidGood=$false},
 @{Profile='MMZ'},@{Profile='saeed-emad'},
 @{FreshStatus='ok'},@{FreshCategory='http_error';FreshHttp=403},
 @{FreshCategory='http_error';FreshHttp=401},@{FreshCategory='http_error';FreshHttp=429},
 @{FreshCategory='http_error';FreshHttp=500},@{FreshCategory='auth_error'},
 @{MissingHttpStatus=$true},@{StringHttpStatus=$true},
 @{AgeSeconds=10},@{AlreadyAttempted=$true},
 @{PidReused=$true},@{CreationChanged=$true},
 @{HandleUnavailable=$true},@{AlreadyExited=$true}
)
foreach($case in $blocked){
 $out=Invoke-MockedRecoveryCase @case
 if($out.FirstAllowed -ne $false -or $out.SecondAllowed -ne $false -or $out.First -ne 0 -or $out.Second -ne 0 -or $out.LogCount -ne 0){
  throw ('MOCKED_RECOVERY_WRONG_SCOPE_'+($case|ConvertTo-Json -Compress))
 }
 if(($case.MissingHttpStatus -or $case.StringHttpStatus -or $case.FreshProbeFails -or $case.FreshStatus -eq 'ok' -or $case.FreshCategory -eq 'http_error' -or $case.FreshCategory -eq 'auth_error') -and $out.AgeRetained){throw 'UNKNOWN_OR_NON403_FRESH_SAMPLE_RETAINED_AGE'}
}
$positive503=Invoke-MockedRecoveryCase -FreshCategory 'http_error' -FreshHttp 503
if($positive503.First -ne 1 -or $positive503.Second -ne 1){throw 'HTTP_503_RECOVERY_NOT_BOUNDED'}
Write-Output ("PASS integration="+(2+$blocked.Count)+
 " synthetic-process-only=true foreign-profiles-preserved=true")
