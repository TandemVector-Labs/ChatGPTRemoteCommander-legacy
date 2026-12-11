import fsForSourceOnly from 'node:fs';
import path from 'node:path';
import os from 'node:os';
// Windows NO_GRANT owner-pair bootstrap source QA: pure boundary tests.
// No GUI, native owner approval, secrets, Tunnel or installed Core is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  resolveWindowsEnrolledPairPaths,
  assertWindowsNoGrantOwnerPairScope,
  createWindowsNoGrantSecurity,
  createOwnerPrivatePairBootstrap
} from '../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs';

const H='a'.repeat(64),T='b'.repeat(64),C='c'.repeat(64);
const pin=Object.freeze({
  enrolledAtMs:1800000000000,
  expectedClientLeafDerSha256:C,
  expectedExecutablePath:'C:\\Program Files\\OpenAI\\tunnel-client.exe',
  expectedExecutableSha256:T,
  healthPort:47832,
  hostId:'Emad-Long-Desktop',
  kind:'windows-owner-private-one-tunnel',
  ownerSidHash:H,
  profileId:'chatgpt-remote-commander',
  schema:1
});
const sample=(overrides={})=>({
  coreProfileId:'default',
  tunnelProfileId:'chatgpt-remote-commander',
  configuredHostId:'Emad-Long-Desktop',
  observedHostId:'Emad-Long-Desktop',
  pin,ownerSidHash:H,clientLeafSha256:C,httpsPort:52933,...overrides
});
const failure=(input,code)=>assert.throws(
  ()=>assertWindowsNoGrantOwnerPairScope(input),{code}
);
test('explicit default alias matches full pinned hostname and owner/mTLS certificate',()=>{
  const result=assertWindowsNoGrantOwnerPairScope(sample());
  assert.equal(result.coreProfileId,'default');
  assert.equal(result.tunnelProfileId,'chatgpt-remote-commander');
  assert.equal(result.expectedOwnerSidHash,H);
  assert.equal(result.httpsPort,52933);
  assert.equal(Object.isFrozen(result),true);
  assert.equal(Object.hasOwn(result,'grantIssued'),false);
});
test('named MMZ account profile is scoped independently and host case is normalized',()=>{
  const record={...pin,profileId:'MMZ',healthPort:47835};
  const r=assertWindowsNoGrantOwnerPairScope(sample({
    coreProfileId:'MMZ',tunnelProfileId:'MMZ',
    pin:record,configuredHostId:'emad-long-desktop'
  }));
  assert.equal(r.tunnelProfileId,'MMZ');
});
test('cross-profile, short COMPUTERNAME and renamed tunnel profile are denied',()=>{
  failure(sample({coreProfileId:'MMZ'}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({observedHostId:'EMAD-LONG-DESK'}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({tunnelProfileId:'saeed-emad'}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
});
test('stale owner SID, changed client certificate and pin host fail closed',()=>{
  failure(sample({ownerSidHash:'d'.repeat(64)}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({clientLeafSha256:'d'.repeat(64)}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({pin:{...pin,hostId:'another-host'}}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({configuredHostId:'another-host'}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
});
test('malformed pin fields, extra/omitted metadata and poisoned input fail closed',()=>{
  failure(sample({pin:{...pin,shadowGrant:'approved'}}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  const {kind:ignored,...missing}=pin;
  failure(sample({pin:missing}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  failure(sample({pin:[]}), 'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  failure(sample({pin:{...pin,expectedExecutableSha256:'INVALID'}}),
    'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({coreProfileId:'../another'}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  let invoked=false;
  const getter={...pin};
  Object.defineProperty(getter,'hostId',{enumerable:true,get(){invoked=true;throw Error('POISONED_GETTER')}});
  failure(sample({pin:getter}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  assert.equal(invoked,false);
  const proxy=new Proxy(pin,{get(){invoked=true;throw Error('POISONED_PROXY')}});
  failure(sample({pin:proxy}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  assert.equal(invoked,false);
});
test('same port as tunnel health and invalid HTTPS ports denied',()=>{
  failure(sample({httpsPort:47832}),'RC012_WINDOWS_NO_GRANT_ENROLLMENT_MISMATCH');
  failure(sample({httpsPort:0}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
  failure(sample({httpsPort:65536}),'RC012_WINDOWS_NO_GRANT_SCOPE_INVALID');
});
test('native no-grant security rejects all worker and operation authority',async()=>{
  const route=Object.freeze({
    hostId:'Emad-Long-Desktop',profileId:'chatgpt-remote-commander',
    principalId:'owner-not-enrolled',conversationId:'pair-'+'e'.repeat(32),
    operationId:'owner-bind',target:Object.freeze({kind:'desktop-seat',id:'current-owner'})
  });
  const security=createWindowsNoGrantSecurity({
    directory:'C:\\Users\\Owner\\AppData\\Roaming\\Commander\\no-grant',
    sessionHandle:route.conversationId,
    ownerRoute:route
  });
  assert.equal((await security.resolveOwnerRoute(route.conversationId)).operationId,'owner-bind');
  await assert.rejects(security.resolveOwnerRoute('pair-'+'f'.repeat(32)),
    {code:'RC012_WINDOWS_NO_GRANT_SESSION_ROUTE_MISMATCH'});
  for(const name of [
    'resolveTrustedToolRoute','resolveCurrentOwnerRoute',
    'resolveCurrentWorkerId','withLease'
  ]) await assert.rejects(security[name](),{
    code:'RC012_WINDOWS_NO_GRANT_OPERATION_DENIED'
  });
  for(const fn of [
    security.workerAuthority.authorizeWorker,
    security.workerRegistry.get,security.workerRegistry.isRevoked
  ]) await assert.rejects(fn(),{code:'RC012_WINDOWS_NO_GRANT_OPERATION_DENIED'});
  assert.equal(typeof security.bindWorkerToNativeOwner,'undefined');
  assert.equal(typeof security.createOwnerGrantAdministration,'undefined');
});
test('no-grant security rejects forged session handles and invalid authority requests',()=>{
  const route={hostId:'h',profileId:'p',principalId:'owner-not-enrolled',
    conversationId:'pair-'+'e'.repeat(32),operationId:'owner-bind',
    target:{kind:'desktop-seat',id:'current-owner'}};
  assert.throws(()=>createWindowsNoGrantSecurity({
    directory:'C:\\Owner\\private',sessionHandle:'attacker',ownerRoute:route
  }),{code:'RC012_WINDOWS_NO_GRANT_SECURITY_SCOPE_INVALID'});
  assert.throws(()=>createWindowsNoGrantSecurity({
    directory:'relative',sessionHandle:route.conversationId,ownerRoute:route
  }),{code:'RC012_WINDOWS_NO_GRANT_SECURITY_SCOPE_INVALID'});
});
test('non-Windows bootstrap cannot enroll, start listener or create credentials',async()=>{
  if(process.platform==='win32')return;
  await assert.rejects(createOwnerPrivatePairBootstrap({
    profileId:'default',configSha256:H
  }),{code:'RC012_WINDOWS_NO_GRANT_BOOTSTRAP_REQUIRED'});
});

test('no-grant staging requires native Windows private-DACL attestation',async()=>{
 const fs=await import('node:fs');
 const source=fs.readFileSync(new URL('../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs',import.meta.url),'utf8');
 assert.match(source,/await ensureWindowsMonitorDirectories\(\[stateDir\],\{create:true\}\)/);
 assert.match(source,/ensureWindowsMonitorDirectories\(\[ownerRoot,pairRoot,pairDir\],\{/);
 assert.match(source,/ownerFiles:\[pinPath,serverKeyPath,clientCertPath\]/);
 assert.match(source,/ownerFiles:\[serverCertPath,clientCaPath\]/);
 assert.ok(source.indexOf('await ensureWindowsMonitorDirectories([ownerRoot,pairRoot,pairDir]')
   <source.indexOf('parsePinnedJson(pinnedFile(pinPath'));
 assert.doesNotMatch(source,/Set-Acl|icacls\.exe|RC012_OWNER_GRANT_AUTO_ALLOW/);
});

test('bootstrap reads core-attested host identity rather than untrusted config path',()=>{
 const fs=requireFsForSourceOnly();
 const moduleSource=fs.readFileSync(new URL('../src/rc012-owner-enrolled-no-grant-bootstrap-windows.mjs',import.meta.url),'utf8');
 const coreSource=fs.readFileSync(new URL('../src/server-v0.3.mjs',import.meta.url),'utf8');
 assert.doesNotMatch(moduleSource,/process\.env\.REMOTE_COMMANDER_CONFIG/);
 assert.match(moduleSource,/trustedCoreHostId/);
 assert.match(coreSource,/trustedCoreHostId:config\.deviceName/);
 assert.match(coreSource,/trustedCoreBindAddress:config\.host/);
 assert.match(moduleSource,/const leaf=profile==='chatgpt-remote-commander'/);
 assert.match(moduleSource,/PROFILE_NOT_ENROLLED/);
 assert.doesNotMatch(moduleSource,/case 'MMZ'|case 'saeed-emad'/);
});
function requireFsForSourceOnly(){return fsForSourceOnly;}

// Regression for an independently mutable trust pin. No real owner keys,
// credential store or installed Tunnel is touched; all files are disposable.
test('native Windows rejects foreign trust-pin ACL even when private pair directory and server key pass',{
  skip:process.platform!=='win32',timeout:120000
},async(t)=>{
  const [{writeFile,readFile,rm},path,child,helper,crypto,ownerProvider]=await Promise.all([
    import('node:fs/promises'),import('node:path'),
    import('node:child_process'),import('../src/browser-companion-windows-private.mjs'),
    import('node:crypto'),import('../src/native-owner-session-provider-windows.mjs')
  ]);
  // Resolve ApplicationData through the current Windows token, never through
  // APPDATA, USERPROFILE or TEMP. This Known Folder is only the parent path,
  // not a product-private root: Windows may assign its owner to SYSTEM or
  // Administrators. The helper validates path components and creates new
  // disposable child roots with an explicit user-owned, protected DACL; never
  // repair or widen the existing parent ACL.
  const ownerTempRoot=await ownerProvider.resolveWindowsNativeOwnerRoamingDirectory();
  assert.equal(fsForSourceOnly.existsSync(ownerTempRoot),true);
  const temp=path.join(ownerTempRoot,'rc012-owner-pin-dacl-'+crypto.randomUUID());
  const pair=path.join(temp,'private-pair');
  const pinPath=path.join(pair,'owner-tunnel-trust.json');
  const serverKeyPath=path.join(pair,'server.key');
  const clientCertPath=path.join(pair,'client.crt');
  const serverCertPath=path.join(pair,'server.crt');
  const clientCaPath=path.join(pair,'ca.crt');
  function extraAce(p){
    const result=child.spawnSync('icacls.exe',[
      p,'/grant','*S-1-1-0:R'
    ],{encoding:'utf8',windowsHide:true,timeout:10000,maxBuffer:2048});
    assert.equal(result.status,0,result.stderr?.slice(-500));
  }
  const checked=async(phase,roots,options)=>{
    try{return await helper.ensureWindowsMonitorDirectories(roots,options);}
    catch(e){
      // Fixed taxonomy only, no SIDs, ACL contents, secrets or native paths.
      const code=typeof e?.monitorFailureCode==='string'
        && /^[A-Z0-9_]{3,48}$/.test(e.monitorFailureCode)
        ?e.monitorFailureCode:'UNCLASSIFIED';
      t.diagnostic(`RC012_DISPOSABLE_ACL_FIXTURE_${phase}_${code}`);
      t.diagnostic(`RC012_DISPOSABLE_ACL_EXISTS_ROOT=${fsForSourceOnly.existsSync(temp)?1:0}_PAIR=${fsForSourceOnly.existsSync(pair)?1:0}`);
      throw e;
    }
  };
  try{
    // Do not demand that the standard Known Folder itself be owner-private;
    // prove the newly created child roots, which are the actual trust boundary.
    await checked('CREATE_PRIVATE_ROOT',[temp,pair],{create:true});
    for(const f of [pinPath,serverKeyPath,clientCertPath,serverCertPath,clientCaPath])
      await writeFile(f,'INERT-NO-CREDENTIALS',{flag:'wx'});
    // An elevated hosted token can default new file ownership to its
    // Administrators group even inside an explicitly user-owned directory.
    // Normalize ownership of these five newly created inert fixture files
    // only; never relax the production check or alter a pre-existing file.
    const normalizeOwner=child.spawnSync(
      String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
      ['-NoLogo','-NoProfile','-NonInteractive','-Command',String.raw`
$ErrorActionPreference='Stop'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
foreach($name in @('owner-tunnel-trust.json','server.key','client.crt','server.crt','ca.crt')){
  $file=[IO.FileInfo]::new([IO.Path]::Combine((Get-Location).Path,$name))
  if(-not $file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){
    throw 'FIXTURE_FILE_UNSAFE'
  }
  $acl=$file.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner)
  $acl.SetOwner($user)
  $file.SetAccessControl($acl)
  if($file.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner).GetOwner(
    [Security.Principal.SecurityIdentifier]).Value -ne $user.Value){
    throw 'FIXTURE_OWNER_UNPROVEN'
  }
}
[Console]::Out.Write('FIXTURE_FILE_OWNERS_OK')
`],{cwd:pair,encoding:'utf8',windowsHide:true,timeout:15000,maxBuffer:2048});
    assert.equal(normalizeOwner.status,0,'FIXTURE_OWNER_NORMALIZATION_FAILED');
    assert.equal(normalizeOwner.stdout,'FIXTURE_FILE_OWNERS_OK');
    // Positive: the same native verifier accepts all owner-private files.
    await checked('VERIFY_PRIVATE_TRUST_FILES',[pair],{
      create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
    });
    await checked('VERIFY_PRIVATE_CA_FILES',[pair],{
      create:false,ownerFiles:[serverCertPath,clientCaPath]
    });
    // A private child is not sufficient when its parent is foreign-readable.
    extraAce(temp);
    await assert.rejects(helper.ensureWindowsMonitorDirectories([temp,pair],{
      create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
    }),/BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN/);
    // The pair is still privately secured, unlike its ancestor.
    await checked('RECHECK_AFTER_FOREIGN_PARENT',[pair],{
      create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
    });
    // Now make only the trust pin accessible to an unapproved SID.
    extraAce(pinPath);
    await assert.rejects(helper.ensureWindowsMonitorDirectories([pair],{
      create:false,ownerFiles:[pinPath,serverKeyPath,clientCertPath]
    }),/BROWSER_COMPANION_WINDOWS_PRIVATE_ROOT_UNPROVEN/);
    assert.equal(await readFile(serverKeyPath,'utf8'),'INERT-NO-CREDENTIALS');
    assert.equal(await readFile(pinPath,'utf8'),'INERT-NO-CREDENTIALS');
  }finally{
    await rm(temp,{recursive:true,force:true});
  }
});

test('existing primary alias and arbitrary independently enrolled profiles resolve without account hardcoding',{skip:process.platform!=='win32'},()=>{
 // GitHub-hosted Windows TEMP can point to an alias/junction. Exercise only
 // the canonical fixture root: the production resolver must still reject an
 // untrusted alias rather than weakening the native owner's directory proof.
 const tempDir=fsForSourceOnly.mkdtempSync(path.join(os.tmpdir(),'rc-native-profile-'));
 const dir=fsForSourceOnly.realpathSync.native(tempDir);
 const ownerRoot=path.join(dir,'ChatGPTRemoteCommander');
 const pairRoot=path.join(ownerRoot,'private-pair');
 try{
   fsForSourceOnly.mkdirSync(path.join(pairRoot,'default'),{recursive:true});
   fsForSourceOnly.mkdirSync(path.join(pairRoot,'owner-research-host'),{recursive:true});
   fsForSourceOnly.mkdirSync(path.join(pairRoot,'another-authorized-account'),{recursive:true});
    fsForSourceOnly.writeFileSync(path.join(pairRoot,'file-not-a-profile'),'INERT');
   const primary=resolveWindowsEnrolledPairPaths({roaming:dir,profile:'chatgpt-remote-commander'});
   assert.equal(primary.pairDir,path.join(pairRoot,'default'));
   const research=resolveWindowsEnrolledPairPaths({roaming:dir,profile:'owner-research-host'});
   assert.equal(research.pairDir,path.join(pairRoot,'owner-research-host'));
   const second=resolveWindowsEnrolledPairPaths({roaming:dir,profile:'another-authorized-account'});
   assert.equal(second.pairDir,path.join(pairRoot,'another-authorized-account'));
   for(const name of ['default','missing-owner','file-not-a-profile','OWNER-RESEARCH-HOST','../other','.','..','invalid/owner','test..hidden'])
     assert.throws(()=>resolveWindowsEnrolledPairPaths({roaming:dir,profile:name}),
       {code:'RC012_WINDOWS_NO_GRANT_PROFILE_NOT_ENROLLED'},name);
   // Directory discovery returns NO proof of credential, grant, or chat identity.
   assert.deepEqual(Object.keys(research).sort(),['ownerRoot','pairDir','pairRoot']);
 }finally{fsForSourceOnly.rmSync(tempDir,{recursive:true,force:true});}
});
