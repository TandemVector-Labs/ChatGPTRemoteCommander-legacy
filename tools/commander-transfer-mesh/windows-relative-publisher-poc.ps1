# EXPERIMENTAL SECURITY POC ONLY. NOT integrated with Commander or approved for production.
# Tests pinned non-reparse Windows directory handle resolution and relative payload/manifest create.
# Implements a scoped native staging-delete/recovery POC; NOT a durable status transaction, atomic manifest commit, ACL audit, or production tool.
param(
 [Parameter(Mandatory=$true)][string]$Root,
 [Parameter(Mandatory=$true)][ValidateSet('PC','Linux','EmadServer','Amirreza')][string]$Peer,
 [Parameter(Mandatory=$true)][string]$Id,
 [Parameter(Mandatory=$true)][string]$ExpectedSha,
 [Parameter(Mandatory=$true)][string]$ManifestBase64,
 [switch]$Recover
)
$ErrorActionPreference='Stop'
if ($Id -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{2,90}$' -or $ExpectedSha -notmatch '^[a-f0-9]{64}$') {
 throw 'WIN_NATIVE_POC_INVALID_INPUT'
}
if ($ManifestBase64.Length -gt 20000) { throw 'WIN_NATIVE_POC_MANIFEST_LIMIT' }
$manifest=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ManifestBase64))
$src=@'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
public static class TvlNativePublisherPoc {
  const uint FILE_READ_ATTRIBUTES=0x0080;
  const uint FILE_WRITE_DATA=0x0002;
  const uint FILE_READ_DATA=0x0001;
  const uint DELETE_ACCESS=0x00010000;
  const uint FILE_TRAVERSE=0x0020;
  const uint SYNCHRONIZE=0x00100000;
  const uint SHARE_READ=0x00000001;
  const uint SHARE_READ_WRITE=0x00000003;
  const uint OPEN_EXISTING=3;
  const uint FILE_OPEN=1;
  const uint FILE_CREATE=2;
  const uint FILE_FLAG_BACKUP_SEMANTICS=0x02000000;
  const uint FILE_FLAG_OPEN_REPARSE_POINT=0x00200000;
  const uint FILE_OPEN_REPARSE_POINT=0x00200000;
  const uint FILE_SYNCHRONOUS_IO_NONALERT=0x00000020;
  const uint FILE_NON_DIRECTORY_FILE=0x00000040;
  const uint ATTR_NORMAL=0x80;
  const uint ATTR_DIRECTORY=0x10;
  const uint ATTR_REPARSE=0x400;

  [StructLayout(LayoutKind.Sequential)]
  public struct OBJECT_ATTRIBUTES {
    public uint Length; public IntPtr RootDirectory; public IntPtr ObjectName;
    public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct UNICODE_STRING {
    public ushort Length; public ushort MaximumLength; public IntPtr Buffer;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }
  [StructLayout(LayoutKind.Sequential)]
  public struct FILE_ATTRIBUTE_TAG_INFO { public uint FileAttributes; public uint ReparseTag; }
  [StructLayout(LayoutKind.Sequential)]
  public struct FILE_DISPOSITION_INFO { [MarshalAs(UnmanagedType.Bool)] public bool DeleteFile; }

  [DllImport("kernel32.dll",CharSet=CharSet.Unicode, SetLastError=true,EntryPoint="CreateFileW")]
  static extern SafeFileHandle CreateFile(string file, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll",SetLastError=true)]
  static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int fileInformationClass, out FILE_ATTRIBUTE_TAG_INFO info,uint size);
  [DllImport("ntdll.dll",ExactSpelling=true)]
  static extern int NtCreateFile(out SafeFileHandle file, uint desiredAccess, ref OBJECT_ATTRIBUTES obj, out IO_STATUS_BLOCK iosb, IntPtr allocationSize, uint fileAttributes, uint shareAccess, uint createDisposition, uint createOptions, IntPtr eaBuffer,uint eaLength);
  [DllImport("kernel32.dll",SetLastError=true)]
  static extern bool SetFileInformationByHandle(SafeFileHandle file,int fileInformationClass,ref FILE_DISPOSITION_INFO info,uint size);

  static void VerifyDirectory(SafeFileHandle file) {
    if (file.IsInvalid) throw new InvalidOperationException("WIN_HANDLE_INVALID");
    FILE_ATTRIBUTE_TAG_INFO info;
    if (!GetFileInformationByHandleEx(file,9,out info,8)) throw new InvalidOperationException("WIN_ATTR_QUERY_FAILED_"+Marshal.GetLastWin32Error());
    if((info.FileAttributes&ATTR_DIRECTORY)==0 || (info.FileAttributes&ATTR_REPARSE)!=0)
       throw new InvalidOperationException("WIN_DIRECTORY_OR_REPARSE_UNSAFE_"+info.FileAttributes.ToString("X8"));
  }

  static void VerifyRegularFile(SafeFileHandle handle) {
    FILE_ATTRIBUTE_TAG_INFO info;
    if(handle.IsInvalid || !GetFileInformationByHandleEx(handle,9,out info,8))
      throw new InvalidOperationException("WIN_FILE_ATTR_QUERY_FAILED_"+Marshal.GetLastWin32Error());
    if((info.FileAttributes&ATTR_REPARSE)!=0 || (info.FileAttributes&ATTR_DIRECTORY)!=0)
      throw new InvalidOperationException("WIN_FILE_REPARSE_OR_DIRECTORY_UNSAFE");
  }

  // Own every verified handle for the lifetime of the operation, not just
  // the leaf. Do not rely on incidental filesystem ancestor-rename behavior.
  sealed class DirectoryChain : IDisposable {
    readonly System.Collections.Generic.List<SafeFileHandle> handles =
      new System.Collections.Generic.List<SafeFileHandle>();
    public SafeFileHandle Leaf { get { return handles[handles.Count-1]; } }
    public void Add(SafeFileHandle h) { handles.Add(h); }
    public int VerifyAll() {
      foreach(var h in handles) {
        if(h.IsClosed)throw new InvalidOperationException("WIN_CHAIN_HANDLE_CLOSED");
        VerifyDirectory(h);
      }
      return handles.Count;
    }
    public void Dispose() {
      for(int i=handles.Count-1;i>=0;i--) handles[i].Dispose();
      handles.Clear();
    }
  }
  static DirectoryChain DirectoryWalk(string destination) {
    string full=Path.GetFullPath(destination).TrimEnd(Path.DirectorySeparatorChar);
    if(!Path.IsPathRooted(full)||full.StartsWith("\\\\")) throw new InvalidOperationException("WIN_UNSUPPORTED_ROOT");
    string volume=Path.GetPathRoot(full);
    if(volume.Length!=3 || volume[1]!=':')throw new InvalidOperationException("WIN_VOLUME_ROOT_INVALID");
    var chain=new DirectoryChain();
    try{
      chain.Add(CreateFile(volume,FILE_READ_ATTRIBUTES|SYNCHRONIZE,SHARE_READ_WRITE,IntPtr.Zero,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,IntPtr.Zero));
      chain.VerifyAll();
      foreach(var part in full.Substring(3).Split(new char[]{'\\'},StringSplitOptions.RemoveEmptyEntries))
        chain.Add(Relative(chain.Leaf,part,true,false));
      chain.VerifyAll();
      return chain;
    }catch {chain.Dispose();throw;}
  }

  public static int Publish(string stageDir,string destination,string transferId,string expectedSha,string manifest,bool recovery) {
    if(!System.Text.RegularExpressions.Regex.IsMatch(transferId,@"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,90}$"))
      throw new InvalidOperationException("WIN_INVALID_TRANSFER_ID");
    if(!System.Text.RegularExpressions.Regex.IsMatch(expectedSha,@"^[a-f0-9]{64}$"))
      throw new InvalidOperationException("WIN_INVALID_EXPECTED_SHA");
    using(var stage=DirectoryWalk(stageDir))
    using(var dest=DirectoryWalk(destination)) {
      // All children are opened relative to verified, pinned, non-reparse handles.
      using(var inputH=Relative(stage.Leaf,transferId+".part",false,false,true,true))
      using(var input=new FileStream(inputH,FileAccess.Read,32768,false)) {
        string sourceHash;
        using(var sha=SHA256.Create())sourceHash=BitConverter.ToString(sha.ComputeHash(input)).Replace("-","").ToLowerInvariant();
        if(sourceHash!=expectedSha)throw new InvalidOperationException("WIN_SOURCE_HASH_MISMATCH");
        input.Position=0;
        // Hold the verified payload handle through manifest creation. Deny
        // ordinary competing write/delete opens for staged and published data.
        using(var payloadH=Relative(dest.Leaf,"payload.bin",false,!recovery,recovery))
        using(var payload=new FileStream(payloadH,recovery?FileAccess.Read:FileAccess.ReadWrite,32768,false)) {
          if(!recovery) {
            input.CopyTo(payload,65536);
            payload.Flush(true);
            payload.Position=0;
          }
          string actual;
          using(var sha=SHA256.Create())actual=BitConverter.ToString(sha.ComputeHash(payload)).Replace("-","").ToLowerInvariant();
          if(actual!=expectedSha)throw new InvalidOperationException(recovery?"WIN_RECOVERY_PAYLOAD_HASH_MISMATCH":"WIN_OUTPUT_PAYLOAD_HASH_MISMATCH");
          stage.VerifyAll(); dest.VerifyAll();
          using(var manifestH=Relative(dest.Leaf,"manifest.json",false,true))
          using(var output=new FileStream(manifestH,FileAccess.Write,4096,false)) {
            byte[] bytes=Encoding.UTF8.GetBytes(manifest);
            output.Write(bytes,0,bytes.Length);
            output.Flush(true);
          }
        }
        // Delete exact opened staging file by HANDLE, never by a potentially
        // substituted pathname. Failure after manifest stays an explicit error.
        int retainedCount=stage.VerifyAll()+dest.VerifyAll();
        FILE_DISPOSITION_INFO disposal=new FILE_DISPOSITION_INFO { DeleteFile=true };
        if(!SetFileInformationByHandle(inputH,4,ref disposal,(uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
          throw new InvalidOperationException("WIN_STAGING_HANDLE_DELETE_FAILED_"+Marshal.GetLastWin32Error());
        return retainedCount;
      }
    }
  }

  static SafeFileHandle Relative(SafeFileHandle parent,string component,bool directory,bool create,bool read=false,bool forDelete=false) {
    if(string.IsNullOrEmpty(component) || component=="." || component==".." || component.IndexOfAny(new char[]{'\\','/',':'})>=0)
       throw new InvalidOperationException("WIN_BAD_COMPONENT");
    IntPtr unicodeBuffer=IntPtr.Zero, unicodeStruct=IntPtr.Zero;
    try {
      unicodeBuffer=Marshal.StringToHGlobalUni(component);
      var us=new UNICODE_STRING {Length=checked((ushort)(component.Length*2)),MaximumLength=checked((ushort)((component.Length+1)*2)),Buffer=unicodeBuffer};
      unicodeStruct=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
      Marshal.StructureToPtr(us,unicodeStruct,false);
      var oa=new OBJECT_ATTRIBUTES {Length=(uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)),RootDirectory=parent.DangerousGetHandle(),ObjectName=unicodeStruct,Attributes=0x40};
      IO_STATUS_BLOCK iosb;
      var access=(directory ? FILE_READ_ATTRIBUTES|FILE_TRAVERSE|SYNCHRONIZE : (read?FILE_READ_DATA:(FILE_READ_DATA|FILE_WRITE_DATA))|FILE_READ_ATTRIBUTES|SYNCHRONIZE) | (forDelete?DELETE_ACCESS:0u);
      var flags=FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|(directory?0:FILE_NON_DIRECTORY_FILE);
      SafeFileHandle child;
      var status=NtCreateFile(out child,access,ref oa,out iosb,IntPtr.Zero,ATTR_NORMAL,directory?SHARE_READ_WRITE:SHARE_READ,create?FILE_CREATE:FILE_OPEN,flags,IntPtr.Zero,0);
      if(status<0) {if(child!=null)child.Dispose();throw new InvalidOperationException("WIN_NT_OPEN_FAILED_"+((uint)status).ToString("X8")+"_"+component);}
      try {
        if(directory) VerifyDirectory(child);
        else VerifyRegularFile(child);
        return child;
      }catch {child.Dispose();throw;}
    }finally{
      if(unicodeStruct!=IntPtr.Zero) Marshal.FreeHGlobal(unicodeStruct);
      if(unicodeBuffer!=IntPtr.Zero) Marshal.FreeHGlobal(unicodeBuffer);
    }
  }
  public static int PublishFromRoot(string root,string peer,string id,string expectedSha,string manifest,bool recovery) {
    if(!System.Text.RegularExpressions.Regex.IsMatch(id,@"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,90}$"))
      throw new InvalidOperationException("WIN_INVALID_TRANSFER_ID");
    if(peer!="PC"&&peer!="Linux"&&peer!="EmadServer"&&peer!="Amirreza")
      throw new InvalidOperationException("WIN_INVALID_TRANSFER_PEER");
    if(!Path.IsPathRooted(root) || root.StartsWith("\\"))
      throw new InvalidOperationException("WIN_ROOT_NOT_SUPPORTED");
    string canonicalRoot=Path.GetFullPath(root);
    string stage=Path.Combine(canonicalRoot,"staging",peer);
    string destination=Path.Combine(canonicalRoot,"pairs",peer,"transfers",id);
    return Publish(stage,destination,id,expectedSha,manifest,recovery);
  }
}
'@
Add-Type -TypeDefinition $src -ErrorAction Stop
$pinnedCount=[TvlNativePublisherPoc]::PublishFromRoot($Root,$Peer,$Id,$ExpectedSha,$manifest,[bool]$Recover)
Write-Output (ConvertTo-Json -Compress -InputObject @{
 schema='win-native-relative-poc-v1'; status=$(if($Recover){'QA_RECOVERED_NOT_PRODUCTION'}else{'QA_PUBLISHED_NOT_PRODUCTION'}); sha256=$ExpectedSha; transferId=$Id; pinnedDirectoryHandles=$pinnedCount
})
