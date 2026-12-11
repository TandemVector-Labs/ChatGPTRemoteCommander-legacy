// Windows owner-policy atomic stage: one native handle with exact user SID.
// Parent-root identity is checked before invoking this helper. No promotion.
import { spawnSync } from 'node:child_process';
const POWERSHELL="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const RECEIPT='RC_OWNER_POLICY_STAGE_CREATED_PRIVATE';
const SCRIPT=String.raw`
$ErrorActionPreference='Stop'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
$allowed=@($user.Value,'S-1-5-18','S-1-5-32-544')
$full=[Security.AccessControl.FileSystemRights]::FullControl
$p=[string]$env:RC_OWNER_POLICY_STAGE_PATH
$size=[Int64]::Parse($env:RC_OWNER_POLICY_STAGE_BYTES,[Globalization.CultureInfo]::InvariantCulture)
if($size -lt 2 -or $size -gt 8388608 -or $p.Length -gt 4096 -or
  $p -notmatch '^[A-Za-z]:[\\/]') {throw 'STAGE_PATH_INVALID'}
$actual=[IO.Path]::GetFullPath($p)
if(-not $actual.Equals($p,[StringComparison]::OrdinalIgnoreCase) -or
  [IO.Path]::GetFileName($p) -notmatch
  '^\.owner-policy-effective-[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.json\.tmp-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'){
  throw 'STAGE_PATH_INVALID'
}
$parent=[IO.Path]::GetDirectoryName($p)
$item=Get-Item -LiteralPath $parent -Force -ErrorAction Stop
if(-not $item.PSIsContainer -or
  ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw 'STAGE_PARENT_UNSAFE'
}
$security=New-Object Security.AccessControl.FileSecurity
$security.SetOwner($user)
$security.SetAccessRuleProtection($true,$false)
foreach($sid in $allowed){
  $ace=[Security.AccessControl.FileSystemAccessRule]::new(
    ([Security.Principal.SecurityIdentifier]::new($sid)),$full,
    [Security.AccessControl.InheritanceFlags]::None,
    [Security.AccessControl.PropagationFlags]::None,
    [Security.AccessControl.AccessControlType]::Allow)
  $security.AddAccessRule($ace)
}
# FileMode.CreateNew is native CREATE_NEW / O_EXCL.
# Never first create with the token's default owner and later fix by path.
$stream=[IO.FileStream]::new($p,[IO.FileMode]::CreateNew,$full,
  [IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,$security)
try{
  $stdin=[Console]::OpenStandardInput()
  $buffer=New-Object byte[] 16384
  $written=[Int64]0
  while($written -lt $size){
    $remaining=[int][Math]::Min($buffer.Length,$size-$written)
    $read=$stdin.Read($buffer,0,$remaining)
    if($read -le 0){throw 'STAGE_INPUT_SHORT'}
    $stream.Write($buffer,0,$read)
    $written+=$read
  }
  if($stdin.ReadByte() -ne -1){throw 'STAGE_INPUT_OVERSIZE'}
  $stream.Flush($true)
}finally{$stream.Dispose()}
$info=[IO.FileInfo]::new($p)
if(-not $info.Exists -or $info.Length -ne $size -or
  ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)){
  throw 'STAGE_OUTPUT_INVALID'
}
$acl=$info.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')
if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $user.Value -or
  -not $acl.AreAccessRulesProtected){throw 'STAGE_OWNER_UNPROVEN'}
$hasOwner=$false
foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($rule.AccessControlType -ne 'Allow' -or
    $allowed -notcontains $rule.IdentityReference.Value){throw 'STAGE_DACL_UNPROVEN'}
  if($rule.IdentityReference.Value -eq $user.Value -and
    ($rule.FileSystemRights -band $full) -eq $full){$hasOwner=$true}
}
if(-not $hasOwner){throw 'STAGE_DACL_UNPROVEN'}
[Console]::Out.Write('RC_OWNER_POLICY_STAGE_CREATED_PRIVATE')
`;
export function writeWindowsOwnerPolicyStage(file,bytes){
  if(process.platform!=='win32'||typeof file!=='string'||!Buffer.isBuffer(bytes)
    ||bytes.length<2||bytes.length>8388608)
    throw Error('PRIMARY_POLICY_OUTPUT_UNTRUSTED');
  try{
    const result=spawnSync(POWERSHELL,['-NoLogo','-NoProfile',
      '-NonInteractive','-Command',SCRIPT],{
      input:bytes,encoding:'utf8',windowsHide:true,timeout:45000,
      // Never echo or embed native stderr, SID or local path on failure.
      stdio:['pipe','pipe','pipe'],maxBuffer:4096,env:{...process.env,
        RC_OWNER_POLICY_STAGE_PATH:file,
        RC_OWNER_POLICY_STAGE_BYTES:String(bytes.length)}
    });
    if(result.error||result.signal||result.status!==0
      ||result.stderr!==''||result.stdout!==RECEIPT)
      throw Error('NATIVE_RECEIPT_INVALID');
  }catch{
    // Do not surface stderr, SIDs, paths or control-plane bytes.
    // Unknown stage outcome is retained for owner-only recovery.
    throw Object.assign(new Error('PRIMARY_POLICY_OUTPUT_UNTRUSTED'),
      {code:'PRIMARY_POLICY_OUTPUT_UNTRUSTED'});
  }
}
