#requires -Version 5.1
# RC/MMZ opt-in MATLAB Native App CLI QA; synthetic data only. No default CI invocation.
[CmdletBinding()]
param([switch]$Execute)
$ErrorActionPreference='Stop'
if(-not $Execute){'RC_MMZ_MATLAB_QA_NOT_RUN';return}
$cmd=Get-Command matlab -CommandType Application -ErrorAction Stop
$exe=$cmd.Source
if(-not [IO.Path]::IsPathRooted($exe) -or -not $exe.EndsWith('\matlab.exe',[StringComparison]::OrdinalIgnoreCase)){throw 'QA_EXECUTABLE_UNTRUSTED'}
$approvedRoot=([IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'MATLAB'))).TrimEnd('\')+'\'
if(-not [IO.Path]::GetFullPath($exe).StartsWith($approvedRoot,[StringComparison]::OrdinalIgnoreCase)){
 throw 'QA_MATLAB_ROOT_UNTRUSTED'
}
$item=Get-Item -LiteralPath $exe -Force -ErrorAction Stop
if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'QA_MATLAB_REPARSE_DENIED'}
$signature=Get-AuthenticodeSignature -LiteralPath $exe
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'The MathWorks, Inc\.'){
 throw 'QA_MATLAB_SIGNATURE_NOT_QUALIFIED'
}
if(@(Get-Process MATLAB -ErrorAction SilentlyContinue).Count){throw 'QA_MATLAB_BUSY'}
if((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory -lt (12*1024*1024)){throw 'QA_MEMORY_GATE'}
$base=Join-Path $env:LOCALAPPDATA 'commander-qa-evidence\mmz-matlab-cli'
if(-not (Test-Path -LiteralPath $base)){New-Item -ItemType Directory -Path $base -Force|Out-Null}
$root=Join-Path $base ('qa-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $root){throw 'QA_RUN_EXISTS'}
New-Item -ItemType Directory -Path $root|Out-Null
$pref=Join-Path $root 'private-preferences'
New-Item -ItemType Directory -Path $pref|Out-Null
$src=Join-Path $root 'rc_mmz_matlab_qa.m'
$mat=@'
assert(batchStartupOptionUsed,'BATCH_OPTION_NOT_USED');
M=[1,2;3,4]; determinant=det(M);
assert(abs(determinant+2)<1e-10,'MATRIX_RESULT_WRONG');
result=struct('schema','rc-mmz-matlab-cli-v1','batch',logical(batchStartupOptionUsed),...
'determinant',determinant,'release',version('-release'),'desktop',logical(usejava('desktop')));
f=fopen(fullfile(pwd,'result.json'),'w'); assert(f>0,'RESULT_OPEN_FAILED');
fprintf(f,'%s\n',jsonencode(result)); fclose(f);
'@
[IO.File]::WriteAllText($src,$mat,[Text.UTF8Encoding]::new($false))
$out=Join-Path $root 'result.json';$log=Join-Path $root 'matlab-console.log'
$old=[Environment]::GetEnvironmentVariable('MATLAB_PREFDIR','Process')
[Environment]::SetEnvironmentVariable('MATLAB_PREFDIR',$pref,'Process')
$sw=[Diagnostics.Stopwatch]::StartNew();$rc=-1;$runError=$null
try{
 & $exe -wait -batch 'rc_mmz_matlab_qa' -sd $root -noFigureWindows -singleCompThread -logfile $log 2>&1|Out-Null
 $rc=$LASTEXITCODE
}catch{$runError=$_.Exception.Message}finally{
 $sw.Stop();[Environment]::SetEnvironmentVariable('MATLAB_PREFDIR',$old,'Process')
}
$obj=$null;$valid=$false
if(Test-Path -LiteralPath $out){try{
 $obj=Get-Content -LiteralPath $out -Raw|ConvertFrom-Json
 $valid=$obj.schema -ceq 'rc-mmz-matlab-cli-v1' -and $obj.batch -eq $true -and [math]::Abs([double]$obj.determinant+2) -lt 1e-10 -and $obj.desktop -eq $false
}catch{}}
$remaining=@(Get-Process MATLAB -ErrorAction SilentlyContinue).Count
$pass=$rc -eq 0 -and $valid -and $remaining -eq 0
$removed=$false
if($pass){Remove-Item -LiteralPath $pref -Recurse -Force;$removed=-not (Test-Path -LiteralPath $pref)}
$report=[ordered]@{
 schema='rc-mmz-matlab-cli-qa-v1';result=$(if($pass -and $removed){'PASS'}else{'FAIL'})
 executable=$exe;exitCode=$rc;runError=$runError;durationSeconds=[math]::Round($sw.Elapsed.TotalSeconds,2)
 resultObject=$obj;outputValidated=$valid;matlabProcessesAfter=$remaining;privatePreferencesRemoved=$removed
 sourceSha256=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
 resultSha256=$(if(Test-Path -LiteralPath $out){(Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()}else{$null})
 logSha256=$(if(Test-Path -LiteralPath $log){(Get-FileHash -LiteralPath $log -Algorithm SHA256).Hash.ToLowerInvariant()}else{$null})
 scope='opt-in single-thread synthetic batch; no GUI; not production provider/release'
}
$receipt=Join-Path $root 'receipt.json'
[IO.File]::WriteAllText($receipt,($report|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
[pscustomobject]@{result=$report.result;receipt=$receipt;scriptSha256=$report.sourceSha256;durationSeconds=$report.durationSeconds;privatePreferencesRemoved=$removed}|ConvertTo-Json -Compress
if(-not $pass -or -not $removed){throw 'RC_MMZ_MATLAB_QA_NOT_PASS'}