// Actual Windows DPAPI CurrentUser and ACL integration on an isolated
// disposable synthetic owner fixture. NEVER touches live account/Tunnel roots.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync,execFile} from 'node:child_process';
import {
  createHash,createPrivateKey,createPublicKey,randomBytes,sign,verify
} from 'node:crypto';
import {createWindowsDpapiWorkerKeyProvider}
  from '../src/native-worker-key-provider-windows.mjs';
import {WINDOWS_SYSTEM_ROOT,WINDOWS_SYSTEM_POWERSHELL_EXE} from '../src/platform.mjs';

const ps=path.join(path.dirname(fileURLToPath(import.meta.url)),
  '../tools/owner-dpapi-worker-key-windows.ps1');
const PROFILE='chatgpt-remote-commander',HOST='qa-nonproduction';
const PREFIX=Buffer.from('302e020100300506032b657004220420','hex');
const sha=x=>createHash('sha256').update(x).digest('hex');
// Windows DPAPI E2E invokes the pinned trusted system-volume location,
// never a test runner's mutable ProgramFiles environment variable.
const POWERSHELL=path.win32.join(path.win32.parse(WINDOWS_SYSTEM_ROOT).root,
  'Program Files','PowerShell','7','pwsh.exe');
function runPs(args,env,input){
  return spawnSync(POWERSHELL,args,{
    env:env??process.env,input:input??Buffer.alloc(0),
    encoding:'utf8',timeout:22000,maxBuffer:8192,windowsHide:true
  });
}
// Hosted Windows CI has no guaranteed interactive WTS/J01 seat or Windows
// PowerShell 5.1 helper. This QA proves *actual* DPAPI CurrentUser custody,
// using the independently sampled current OS SID through the available pwsh.
// Production J01 acceptance is a separate native-owner test, never inferred
// from this synthetic fixture or its injectable owner-SID callback.
function currentUserJ01DomainHash(){
  const script=[
    "$ErrorActionPreference='Stop'",
    "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    "$bytes=[Text.Encoding]::UTF8.GetBytes("+
      "'commander.os-owner.sid.v1'+[char]0+'win32'+[char]0+'sid='+$sid)",
    "$hash=[Security.Cryptography.SHA256]::HashData($bytes)",
    "[Console]::Out.Write([Convert]::ToHexString($hash).ToLowerInvariant())"
  ].join('\n');
  const r=runPs(['-NoLogo','-NoProfile','-NonInteractive',
    '-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')]);
  assert.equal(r.status,0,'actual current-user SID proof failed');
  assert.match(r.stdout.trim(),/^[a-f0-9]{64}$/);
  assert.equal(r.stderr.trim(),'');
  return r.stdout.trim();
}
function scope(file,mode,owner,key,cert,host=HOST){
  return ['-NoLogo','-NoProfile','-NonInteractive','-File',file,
    '-Mode',mode,'-ProfileName',PROFILE,'-OwnerSidHash',owner,
    '-KeyId',key,'-ClientLeafSha256',cert,'-HostId',host];
}
test('isolated DPAPI Windows seed enroll/readback/revocation-like mismatch and no cross-scope grant',{
  skip:process.platform!=='win32',timeout:90000
},async()=>{
  // The native DPAPI reader deliberately rejects junction/alias ancestors.
  // Hosted runners often put RUNNER_TEMP on a redirected D: working volume.
  // Scope this synthetic credential to the actual OS user home instead.
  const fixture=fs.mkdtempSync(path.join(os.homedir(),'rc012-owner-dpapi-e2e-'));
  const fakeAppData=path.join(fixture,'fake-appdata');
  const pair=path.join(fakeAppData,'ChatGPTRemoteCommander',
    'private-pair','default');
  const capsule=path.join(pair,'worker-identity');
  const digestFile=path.join(capsule,'worker-ed25519-seed.dpapi');
  let seed,der,privateKey;
  try{
    fs.mkdirSync(pair,{recursive:true});
    // Restrict ONLY the synthetic fixture; live profile ACLs are not changed.
    const privateAclScript=[
      "$ErrorActionPreference='Stop'",
      "$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+
        Buffer.from(pair).toString('base64')+"'))",
      "$a=Get-Acl -LiteralPath $p",
      "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User",
      "$a.SetOwner($sid)",
      "$a.SetAccessRuleProtection($true,$false)",
      "foreach($rule in @($a.Access)){[void]$a.RemoveAccessRuleSpecific($rule)}",
      "$flags=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor "+
        "[Security.AccessControl.InheritanceFlags]::ObjectInherit",
      "$r=[Security.AccessControl.FileSystemAccessRule]::new($sid,"+
        "[Security.AccessControl.FileSystemRights]::FullControl,$flags,"+
        "[Security.AccessControl.PropagationFlags]::None,"+
        "[Security.AccessControl.AccessControlType]::Allow)",
      "$a.AddAccessRule($r)",
      "Set-Acl -LiteralPath $p -AclObject $a"
    ].join('\n');
    const acl=runPs(['-NoProfile','-NonInteractive','-EncodedCommand',
      Buffer.from(privateAclScript,'utf16le').toString('base64')]);
    assert.equal(acl.status,0,'synthetic owner ACL must be created before QA');
    const owner=currentUserJ01DomainHash();
    seed=randomBytes(32);
    der=Buffer.concat([PREFIX,seed]);
    privateKey=createPrivateKey({key:der,format:'der',type:'pkcs8'});
    const keyId=sha(createPublicKey(privateKey).export({
      type:'spki',format:'der'
    }));
    const cert=sha(randomBytes(48)),env={
      ...process.env,APPDATA:fakeAppData
    };
    const args=scope(ps,'Enroll',owner,keyId,cert);
    const enrolled=runPs(args,env,seed);
    assert.equal(enrolled.status,0,'synthetic owner DPAPI enrollment failed');
    assert.equal(enrolled.stdout.trim(),
      'RC012_WINDOWS_OWNER_DPAPI_WORKER_ENROLL_PASS');
    assert.equal(enrolled.stderr.trim(),'');
    assert.ok(fs.existsSync(digestFile));
    let readerFailureKind='NOT_OBSERVED';
    const provider=createWindowsDpapiWorkerKeyProvider({
      profileId:PROFILE,expectedKeyId:keyId,credentialPath:digestFile,
      ownerHashMode:'native-j01-v2',
      // Production always selects the fixed Windows system PowerShell.
      // This disposable synthetic DPAPI E2E redirects its test executor to
      // an independently pinned PowerShell 7 fixture, without changing the
      // production executable identity or privileged owner admission.
      powershellPath:WINDOWS_SYSTEM_POWERSHELL_EXE,
      // Preserve a bounded code-only diagnostic if hosted CI denies the
      // synthetic credential: no user SID, file path or ciphertext is printed.
      // Hosted CI can cold-start PowerShell more slowly under parallel QA.
      // Only this disposable test fixture gets an extended bounded reader
      // budget; production loader's 8s default is not changed.
      execFileImpl:(file,args,options,cb)=>{
        assert.equal(file,WINDOWS_SYSTEM_POWERSHELL_EXE,
          'native worker may request only pinned system PowerShell');
        execFile(POWERSHELL,args,
        {...options,timeout:20000},(error,stdout,stderr)=>{
          if(error){
            const detail=Buffer.isBuffer(stderr)
              ?stderr.toString('utf8'):String(stderr??'');
            readerFailureKind=([
              'ANCESTOR_REPARSE','INHERITED_ACL','OWNER_ACL',
              'BROAD_ACL','OWNER_MISMATCH','REPARSE_POINT',
              'MODULE_IMPORT','BLOB_SIZE','SEED_SIZE'
            ].find(k=>detail.includes(k))
              ??(detail.includes('Failed to generate proxies')
                ?'POWERSHELL_PROXY_SHADOW'
                :error.killed?'CHILD_TIMEOUT':'CHILD_EXEC_FAILURE'));
          }
          cb(error,stdout,stderr);
        });
      },
      // QA-only callback, fed by independently sampled current Windows SID.
      // Never reclassify it as production native WTS/J01 owner consent.
      resolveOwnerSidHash:async()=>owner
    });
    let loaded;
    try{loaded=await provider.loadPrivateKey();}
    catch(error){
      assert.fail('RC012_SYNTHETIC_DPAPI_READBACK_'+readerFailureKind+
        '_'+String(error?.code??'UNKNOWN').replace(/[^A-Z0-9_]/g,''));
    }
    const challenge=randomBytes(32);
    const signature=sign(null,challenge,loaded);
    assert.equal(verify(null,challenge,createPublicKey(privateKey),signature),true);
    signature.fill(0);challenge.fill(0);
    const checked=runPs(scope(ps,'Verify',owner,keyId,cert),env);
    assert.equal(checked.status,0);
    assert.equal(checked.stdout.trim(),
      'RC012_WINDOWS_OWNER_DPAPI_WORKER_VERIFY_PASS');
    assert.equal(checked.stderr.trim(),'');
    // Existing capsules MUST NOT be silently regenerated or overwritten.
    const replay=runPs(args,env,seed);
    assert.equal(replay.status,2);
    const wrongOwner=runPs(scope(ps,'Verify','f'.repeat(64),keyId,cert),env);
    assert.equal(wrongOwner.status,2);
    const wrongCert=runPs(scope(ps,'Verify',owner,keyId,'e'.repeat(64)),env);
    assert.equal(wrongCert.status,2);
    // Read-only identity receipt changes cannot be laundered into a valid key.
    const receiptFile=path.join(capsule,'worker-key-id.json');
    const oldReceipt=fs.readFileSync(receiptFile);
    try{
      const r=JSON.parse(oldReceipt.toString('utf8'));
      r.cipherSha256='0'.repeat(64);
      fs.writeFileSync(receiptFile,JSON.stringify(r));
      const tampered=runPs(scope(ps,'Verify',owner,keyId,cert),env);
      assert.equal(tampered.status,2);
    }finally{fs.writeFileSync(receiptFile,oldReceipt);oldReceipt.fill(0);}
    assert.equal(fs.existsSync(path.join(pair,'.worker-identity-provision.lock')),false);
    assert.equal(fs.readdirSync(pair).some(x=>x.startsWith('.worker-identity-stage-')),false);
  }finally{
    seed?.fill(0);der?.fill(0);
    // Only this exact randomly created synthetic temp root is in-scope.
    assert.ok(path.basename(fixture).startsWith('rc012-owner-dpapi-e2e-'));
    fs.rmSync(fixture,{recursive:true,force:true});
  }
});
