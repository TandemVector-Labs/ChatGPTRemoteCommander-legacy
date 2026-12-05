// Windows-native directory ACL creation for read-only Companion observations.
// No existing directory ACL is modified; no elevation or arbitrary shell input.
import path from 'node:path';
import { execFile } from 'node:child_process';
const POWERSHELL=String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
const SCRIPT=String.raw`
$ErrorActionPreference='Stop'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
$allowed=@($user.Value,'S-1-5-18','S-1-5-32-544')
$full=[Security.AccessControl.FileSystemRights]::FullControl
$inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
function Check-Directory($p) {
  $item=Get-Item -LiteralPath $p -Force -ErrorAction Stop
  if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'ROOT_UNSAFE'}
}
function Check-Private($p) {
  Check-Directory $p
  $acl=([IO.DirectoryInfo]::new($p)).GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')
  $directoryOwner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  $systemOwned=$directoryOwner -eq 'S-1-5-18'
  if($directoryOwner -ne $user.Value -and
    (-not $systemOwned -or $env:RC_MONITOR_DIRS_SYSTEM_OWNER -ne '1')){throw 'ROOT_OWNER_MISMATCH'}
  # Existing owner-workspace-v1 is sometimes created by SYSTEM. Admit it
  # only when its DACL is protected and grants no other principal besides
  # the intended user and SYSTEM; this is never the default directory rule.
  if($systemOwned -and $env:RC_MONITOR_DIRS_SYSTEM_OWNER -eq '1' -and
    -not $acl.AreAccessRulesProtected){throw 'ROOT_NOT_PRIVATE'}
  $own=$false
  foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($rule.AccessControlType -ne 'Allow' -or $allowed -notcontains $rule.IdentityReference.Value -or
      ($systemOwned -and $env:RC_MONITOR_DIRS_SYSTEM_OWNER -eq '1' -and
        $rule.IdentityReference.Value -notin @($user.Value,'S-1-5-18'))){throw 'ROOT_NOT_PRIVATE'}
    if($rule.IdentityReference.Value -eq $user.Value -and
      ($rule.FileSystemRights -band $full) -eq $full -and
      ($rule.InheritanceFlags -band $inherit) -eq $inherit -and
      $rule.PropagationFlags -eq 'None'){$own=$true}
  }
  if(-not $own){throw 'ROOT_NOT_PRIVATE'}
}
function Check-Owner-File($p) {
  $item=Get-Item -LiteralPath $p -Force -ErrorAction Stop
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw 'ROOT_UNSAFE'
  }
  $acl=([IO.FileInfo]::new($p)).GetAccessControl(
    [Security.AccessControl.AccessControlSections]'Owner,Access')
  $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($owner -notin @($user.Value,'S-1-5-18')){throw 'ROOT_OWNER_MISMATCH'}
  $read=[Security.AccessControl.FileSystemRights]::ReadData
  $rootOwner=([IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($p))).GetAccessControl(
    [Security.AccessControl.AccessControlSections]::Owner).GetOwner(
      [Security.Principal.SecurityIdentifier]).Value
  $fileAllowed=@($user.Value,'S-1-5-18')
  # The ordinary user-owned private-directory contract also allows local
  # Administrators; the SYSTEM-owned exception explicitly does not.
  if($rootOwner -eq $user.Value){$fileAllowed+= 'S-1-5-32-544'}
  $own=$false
  foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($rule.AccessControlType -ne 'Allow' -or
      $rule.IdentityReference.Value -notin $fileAllowed){
      throw 'ROOT_NOT_PRIVATE'
    }
    if($rule.IdentityReference.Value -eq $user.Value -and
      ($rule.FileSystemRights -band $read) -eq $read){$own=$true}
  }
  if(-not $own){throw 'ROOT_NOT_PRIVATE'}
}
function New-Private($p) {
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetOwner($user)
  $acl.SetAccessRuleProtection($true,$false)
  foreach($sid in $allowed){
    $rule=[Security.AccessControl.FileSystemAccessRule]::new(
      ([Security.Principal.SecurityIdentifier]::new($sid)),$full,$inherit,
      [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
  }
  # .NET Framework creates the directory with the requested security descriptor.
  # If a directory already exists, Create does not replace its descriptor.
  ([IO.DirectoryInfo]::new($p)).Create($acl)
  Check-Private $p
}
$roots=ConvertFrom-Json -InputObject $env:RC_MONITOR_DIRS_JSON
$roots=@($roots)
if($roots.Count -lt 1 -or $roots.Count -gt 3){throw 'ROOT_COUNT_INVALID'}
foreach($raw in $roots){
  if($raw -notmatch '^[A-Za-z]:[\\/]'){throw 'ROOT_INVALID'}
  $p=[IO.Path]::GetFullPath($raw)
  $drive=[IO.Path]::GetPathRoot($p)
  # ReFS also persists and enforces Windows ACLs (Microsoft ReFS overview).
  # The exact owner/private DACL check below stays mandatory on both formats.
  # FAT/exFAT/Unknown and unsupported volumes fail closed.
  if(([IO.DriveInfo]::new($drive)).DriveFormat -notin @('NTFS','ReFS')){throw 'ROOT_NOT_NTFS'}
  $parts=$p.Substring($drive.Length).Split([char]92,[StringSplitOptions]::RemoveEmptyEntries)
  $current=$drive
  foreach($part in $parts){
    $current=Join-Path $current $part
    if(Test-Path -LiteralPath $current){Check-Directory $current}
    else{if($env:RC_MONITOR_DIRS_CREATE -ne '1'){throw 'ROOT_MISSING'};New-Private $current}
  }
  Check-Private $p
}
$files=@()
foreach($entry in (ConvertFrom-Json -InputObject $env:RC_MONITOR_OWNER_FILES_JSON)){
  if($null -eq $entry -or $entry -isnot [string]){throw 'ROOT_INVALID'}
  $files += [string]$entry
}
if($files.Count -gt 3){throw 'ROOT_COUNT_INVALID'}
foreach($raw in $files){
  if($raw -notmatch '^[A-Za-z]:[\\/]'){throw 'ROOT_INVALID'}
  $p=[IO.Path]::GetFullPath($raw)
  if(@($roots|Where-Object {
    [IO.Path]::GetFullPath($_).TrimEnd([char]92) -ieq [IO.Path]::GetDirectoryName($p)
  }).Count -ne 1){throw 'ROOT_INVALID'}
  Check-Owner-File $p
}
[Console]::Out.Write('RC_MONITOR_PRIVATE_DIRECTORIES_OK')
`;
// Expose only fixed categories, never native paths, ACL contents or stderr.
export function classifyWindowsMonitorFailure(error,stderr,stdout) {
  if(error?.killed)return 'NATIVE_TIMEOUT';
  if(error?.code==='ENOENT')return 'NATIVE_EXECUTABLE_MISSING';
  if(error?.code==='EACCES'||error?.code==='EPERM')return 'NATIVE_EXECUTABLE_DENIED';
  const nativeCode=String(stderr??'').match(/(?:^|\r?\n)\s*(ROOT_(?:UNSAFE|OWNER_MISMATCH|NOT_PRIVATE|COUNT_INVALID|INVALID|NOT_NTFS|MISSING))\s*(?:\r?\n|$)/);
  if(nativeCode)return nativeCode[1];
  if(/\bUnauthorizedAccessException\b/.test(String(stderr??'')))return 'NATIVE_ACCESS_DENIED';
  if(/\b(?:DirectoryNotFoundException|ItemNotFoundException)\b/.test(String(stderr??'')))return 'NATIVE_PATH_MISSING';
  if(error||String(stderr??'').trim())return 'NATIVE_ERROR_UNCLASSIFIED';
  if(stdout!=='RC_MONITOR_PRIVATE_DIRECTORIES_OK')return 'NATIVE_RECEIPT_INVALID';
  return 'NONE';
}
export function ensureWindowsMonitorDirectories(roots,{create=true,allowSystemOwnedRoot=false,ownerFiles=[]}={}) {
  if(process.platform!=='win32'||!Array.isArray(roots)||roots.length<1||roots.length>3||
    roots.some(p=>typeof p!=='string'||!path.win32.isAbsolute(p)||! /^[a-z]:[\\/]/i.test(p))||
    !Array.isArray(ownerFiles)||ownerFiles.length>3||ownerFiles.some(p=>
      typeof p!=='string'||!path.win32.isAbsolute(p)||! /^[a-z]:[\\/]/i.test(p)||
      !roots.some(r=>path.win32.normalize(path.win32.dirname(p)).toLowerCase()===
        path.win32.normalize(r).toLowerCase())))
    return Promise.reject(Error('BROWSER_COMPANION_WINDOWS_ROOT_INVALID'));
  return new Promise((resolve,reject)=>{
    execFile(POWERSHELL,['-NoLogo','-NoProfile','-NonInteractive','-Command',SCRIPT],{
      // Hosted Windows may stall native PowerShell initialization under CI
      // load: exact-head CI observed NATIVE_TIMEOUT at 20s while the same
      // security test passed on its predecessor. Keep a finite hard deadline
      // and the identical fail-closed native owner/DACL proof, with enough
      // headroom for the slowest hosted initialization.
      windowsHide:true,timeout:45000,maxBuffer:4096,
      env:{...process.env,RC_MONITOR_DIRS_JSON:JSON.stringify(roots),RC_MONITOR_DIRS_CREATE:create?'1':'0',
        RC_MONITOR_DIRS_SYSTEM_OWNER:allowSystemOwnedRoot?'1':'0',
        RC_MONITOR_OWNER_FILES_JSON:JSON.stringify(ownerFiles)}
    },(error,stdout,stderr)=>{
      if(error||stderr.trim()||stdout!=='RC_MONITOR_PRIVATE_DIRECTORIES_OK'){
        const denied=Error('BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN');
        denied.monitorFailureCode=classifyWindowsMonitorFailure(error,stderr,stdout);
        return reject(denied);
      }
      resolve();
    });
  });
}
