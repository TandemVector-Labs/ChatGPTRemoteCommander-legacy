#!/usr/bin/env node
// Identical entrypoint and declarative manifest on Linux and Windows.
// --plan does not require elevation. --apply/--rollback require a real owner
// TTY challenge, then the native installer/OS approval. No J01 key/grant/cutover.
import fs from 'node:fs';
import path from 'node:path';
import {createInterface} from 'node:readline/promises';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {verifyPublicSignedNativeRelease,windowsNativePowerShell} from './signed-native-provenance.mjs';
import {executeNativeTransaction}
  from './native-transaction.mjs';
import {createNativeOsAdapter}
  from './native-os-adapters.mjs';
import {createNativeFileJournal}
  from './native-journal.mjs';

import {createDependencyPlan,discoverProviderTargets,verifyStagedProviderArtifacts,resolveNativeOsPrerequisites,verifyNodeVendorProvenance,readBoundedNativeEvidence} from './dependency-plan.mjs';

import {publicGitHubBackoffStore} from './managed-updates.mjs';
import {observeNativeGitHubPublication} from './native-github-publication.mjs';

const fail=s=>{throw Object.assign(new Error(s),{code:s});};
// Never propagate caller CLI tokens into native effect/verification decisions.
// Select executable actions and read-only queries from immutable code-owned
// values; malformed, inherited-object and ambiguous spellings fail closed.
const NATIVE_ACTIONS=Object.freeze({
  '--plan':'plan','--apply':'apply','--rollback':'rollback'
});
const NATIVE_APPROVALS=Object.freeze({
  '--gui-approval':'gui','--attested-gui-approval':'attested'
});
const READ_ONLY_QUERIES=Object.freeze({
  '--activation-witness-status':'activationWitness',
  '--activation-service-status':'activationService',
  '--activation-readiness':'activationReadiness',
  '--connection-preflight':'connectionPreflight',
  '--connection-ingress':'connectionIngress',
  '--connection-status':'connectionStatus',
  // Compatibility with pre-unification native diagnostics; no separate implementation.
  '--tier-a-preflight':'connectionPreflight',
  '--tier-a-ingress-check':'connectionIngress',
  '--tier-a-qualification':'connectionStatus',
  '--publication-status':'publicationStatus',
  '--dependency-verify-node-vendor':'dependencyVendor',
  '--dependency-verify-staged':'dependencyStaged',
  '--dependency-targets':'dependencyTargets',
  '--dependency-plan':'dependencyPlan'
});
function approvedChoice(table,raw){
  return Object.hasOwn(table,raw)?table[raw]:null;
}
function options(args){
  const mode=approvedChoice(NATIVE_ACTIONS,args[0]);
  const approval=approvedChoice(NATIVE_APPROVALS,args[3]);
  if(![3,4].includes(args.length)||mode===null
    ||(args.length===4&&(approval===null||mode==='plan'))
    ||args[1]!=='--manifest')
    fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
  if(typeof args[2]!=='string'||!path.isAbsolute(args[2]))
    fail('UNIVERSAL_NATIVE_CLI_MANIFEST_ABSOLUTE_REQUIRED');
  return {mode,file:path.resolve(args[2]),
    guiApproval:approval!==null,signedApproval:approval==='attested'};
}
function readManifest(file){
  let bytes;
  try{bytes=readBoundedNativeEvidence(file,4096,{minimum:70});}
  catch{fail('UNIVERSAL_NATIVE_CLI_MANIFEST_UNTRUSTED');}
  const data=JSON.parse(bytes.toString('utf8'));
  if(!data||data.schema!=='rc-universal-native-install-manifest-v1')
    fail('UNIVERSAL_NATIVE_CLI_MANIFEST_SCHEMA_INVALID');
  const {schema,provenanceManifestPath=null,...input}=data;
  if(provenanceManifestPath!==null
    &&(typeof provenanceManifestPath!=='string'
      ||!path.isAbsolute(provenanceManifestPath)))
    fail('UNIVERSAL_NATIVE_PROVENANCE_PATH_INVALID');
  return {input,provenanceManifestPath};
}
export function nativeApprovalDescription(plan,{action='apply'}={}){
  if(!['apply','rollback'].includes(action))
    fail('UNIVERSAL_NATIVE_ACTION_INVALID');
  // Approval must describe the effect, not merely the candidate in the manifest.
  const destination=action==='rollback'
    ?plan.rollbackTarget==='NATIVE_ABSENCE'
      ?'NATIVE_ABSENCE (uninstall)':plan.rollbackTarget
    :plan.candidate.version;
  if(typeof destination!=='string'||!destination)
    fail('UNIVERSAL_NATIVE_APPROVAL_TARGET_INVALID');
  const withRoute=plan.connectionMigrationRequested===true;
  const scope=withRoute
    ?'PACKAGE + OWNER-PINNED CLIENT CONNECTION CHAT ROUTE (NO J01)'
    :'NATIVE PACKAGE ONLY (NO CHAT ROUTE)';
  let pinnedRoute='';
  if(withRoute){
    const from=plan.originalChatBindingSha256,to=plan.targetChatBindingSha256;
    if(typeof from!=='string'||typeof to!=='string'
      ||!(/^[a-f0-9]{64}$/).test(from)||!(/^[a-f0-9]{64}$/).test(to)
      ||from===to)
      fail('NATIVE_CONNECTION_APPROVAL_BINDING_UNQUALIFIED');
    // Full 256-bit digests are part of the approval transaction identity;
    // short display fingerprints keep the native one-click UI readable.
    pinnedRoute='\nPinned main ChatGPT binding: '+
      from.slice(0,16)+' -> '+to.slice(0,16);
  }
  return scope+'\n'+(action==='rollback'?'ROLLBACK':'APPLY')+'\n'+
    (plan.installedVersion??'NATIVE_ABSENCE')+' -> '+destination+pinnedRoute;
}
export function windowsGuiApprovalScript(plan,action='apply'){
  // Do not interpolate untrusted manifest values into PowerShell instructions.
  const withRoute=plan.connectionMigrationRequested===true;
  const message=(withRoute?'ChatGPT Commander - package + client connection main route\n'
    :'ChatGPT Commander - package only\n')+
    nativeApprovalDescription(plan,{action})+'\nTransaction: '+plan.transactionId+
    (withRoute
      ?'\nRoute switching requires authenticated current-chat witness.\n'+
        'Old healthy route stays available for verified rollback.\n'+
        'No J01/Worker grant or changes to other accounts.\n'
      :'\nActive 0.11 Core and Tunnel stay untouched.\n'+
        'No account enrollment, Worker grant or chat binding.\n')+
    'Approve '+action+'?';
  const b64=Buffer.from(message,'utf8').toString('base64');
  return [
    "$ErrorActionPreference='Stop'",
    "if (-not [Environment]::UserInteractive -or "+
      "[Diagnostics.Process]::GetCurrentProcess().SessionId -le 0) {exit 19}",
    "$owner=[Security.Principal.WindowsIdentity]::GetCurrent()",
    "if ($owner.IsSystem -or $owner.IsAnonymous) {exit 19}",
    "Add-Type -AssemblyName System.Windows.Forms",
    "$message=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+b64+"'))",
    // Use a real visible topmost owner form; an opacity-zero MessageBox
    // host is not a reliable visible consent surface on active desktops.
    // Explicit Yes/No buttons, Cancel default and bounded expiry; never
    // infer approval from session existence or inherited capabilities.
    "$dialog=New-Object System.Windows.Forms.Form",
    "$dialog.Text='ChatGPT Commander - Native owner approval'",
    "$dialog.StartPosition='CenterScreen'",
    "$dialog.TopMost=$true",
    "$dialog.ShowInTaskbar=$true",
    "$dialog.FormBorderStyle='FixedDialog'",
    "$dialog.Width=650",
    "$dialog.Height=320",
    "$dialog.MaximizeBox=$false",
    "$dialog.MinimizeBox=$false",
    "$label=New-Object System.Windows.Forms.Label",
    "$label.SetBounds(20,15,605,188)",
    "$label.Text=$message",
    "$approve=New-Object System.Windows.Forms.Button",
    "$approve.Text='"+(withRoute?'Approve package + client connection route':'Approve package only')+"'",
    "$approve.SetBounds(240,215,220,36)",
    "$approve.DialogResult=[System.Windows.Forms.DialogResult]::Yes",
    "$decline=New-Object System.Windows.Forms.Button",
    "$decline.Text='Decline'",
    "$decline.SetBounds(475,215,125,36)",
    "$decline.DialogResult=[System.Windows.Forms.DialogResult]::No",
    "$dialog.Controls.Add($label)",
    "$dialog.Controls.Add($approve)",
    "$dialog.Controls.Add($decline)",
    "$dialog.AcceptButton=$decline",
    "$dialog.CancelButton=$decline",
    "$timer=New-Object System.Windows.Forms.Timer",
    "$timer.Interval=85000",
    "$timer.Add_Tick({$timer.Stop();$dialog.DialogResult=[System.Windows.Forms.DialogResult]::Cancel;$dialog.Close()})",
    "$timer.Start()",
    "try {$answer=$dialog.ShowDialog()} finally {$timer.Stop();$timer.Dispose();$dialog.Dispose()}",
    "if($answer -eq [System.Windows.Forms.DialogResult]::Yes){exit 0}else{exit 10}"
  ].join('\n');
}
export function resolveLinuxOwnerGuiSession({
  env=process.env,run=spawnSync,
  ownerUid=typeof process.getuid==='function'?process.getuid():null
}={}){
  if(process.platform!=='linux'||!Number.isInteger(ownerUid)||ownerUid===0)
    fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
  // Read the *current user's* systemd session environment; do not borrow
  // another account's Xauthority, remote display, or GUI input permission.
  let vars={...env};
  if(!vars.DISPLAY&&!vars.WAYLAND_DISPLAY){
    const r=run('/usr/bin/systemctl',['--user','show-environment'],{
      encoding:'utf8',timeout:5000,maxBuffer:65536,windowsHide:true});
    if(r.error||r.status!==0||typeof r.stdout!=='string')
      fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
    const found=new Map();
    for(const line of r.stdout.split(/\r?\n/)){
      const i=line.indexOf('=');
      if(i<1)continue;
      const key=line.slice(0,i),value=line.slice(i+1);
      if(['DISPLAY','XAUTHORITY','WAYLAND_DISPLAY','XDG_RUNTIME_DIR'].includes(key)){
        if(found.has(key))fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
        found.set(key,value);
      }
    }
    for(const [k,v] of found)if(!vars[k])vars[k]=v;
  }
  const runtime='/run/user/'+ownerUid;
  if(vars.XDG_RUNTIME_DIR&&vars.XDG_RUNTIME_DIR!==runtime)
    fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
  const rt=fs.lstatSync(runtime,{throwIfNoEntry:false});
  if(!rt?.isDirectory()||rt.isSymbolicLink()
    ||rt.uid!==ownerUid||(rt.mode&0o077)!==0)
    fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
  vars.XDG_RUNTIME_DIR=runtime;
  if(typeof vars.DISPLAY==='string'&&/^:[0-9]+(?:\.[0-9]+)?$/.test(vars.DISPLAY)){
    const authority=vars.XAUTHORITY;
    if(typeof authority!=='string'||!path.isAbsolute(authority))
      fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
    const st=fs.lstatSync(authority,{throwIfNoEntry:false});
    if(!st?.isFile()||st.isSymbolicLink()||st.nlink!==1
      ||st.uid!==ownerUid||(st.mode&0o077)!==0)
      fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
    return {DISPLAY:vars.DISPLAY,XAUTHORITY:authority,
      XDG_RUNTIME_DIR:runtime};
  }
  if(typeof vars.WAYLAND_DISPLAY==='string'
    &&/^wayland-[0-9]+$/.test(vars.WAYLAND_DISPLAY)){
    const socket=fs.lstatSync(path.join(runtime,vars.WAYLAND_DISPLAY),
      {throwIfNoEntry:false});
    if(socket?.isSocket()&&socket.uid===ownerUid)
      return {WAYLAND_DISPLAY:vars.WAYLAND_DISPLAY,
        XDG_RUNTIME_DIR:runtime};
  }
  fail('UNIVERSAL_NATIVE_GUI_OWNER_SESSION_REQUIRED');
}
export async function nativeApproval(plan,{
  guiApproval=false,action='apply',ownerSeatResolver=resolveLinuxOwnerGuiSession
}={}){
  if(guiApproval&&process.platform==='win32'){
    const source=windowsGuiApprovalScript(plan,action);
    const encoded=Buffer.from(source,'utf16le').toString('base64');
    const shell=windowsNativePowerShell();
    const result=spawnSync(shell,['-NoLogo','-NoProfile','-NonInteractive',
      '-Sta','-EncodedCommand',encoded],{
      stdio:'ignore',timeout:120000,windowsHide:false});
    if(result.error||result.status!==0)
      fail('UNIVERSAL_NATIVE_OWNER_DECLINED');
    return {kind:'native-owner-install-approval',
      transactionId:plan.transactionId,approved:true};
  }
  if(guiApproval){
    const seat=ownerSeatResolver();
    // Show the exact package scope. Never obtain consent from a redirected
    // stdin, an environment boolean, a fake pin, or an external IPC message.
    const withRoute=plan.connectionMigrationRequested===true;
    const prompt=(withRoute?'Commander native package + client connection main chat route\n'
      :'Commander native package only\n')+
      nativeApprovalDescription(plan,{action})+'\nTransaction: '+plan.transactionId+
      (withRoute
        ?'\nAuthenticated ChatGPT ingress and route readback required; old route retained.\n'
        :'\nActive 0.11 Tunnel remains untouched.\n')+
      'Approve this owner operation?';
    const result=spawnSync('/usr/bin/zenity',[
      '--question','--title=ChatGPT Commander - Owner approval',
      '--text='+prompt,'--ok-label='+(withRoute?'Approve package + route':'Approve package'),
      '--cancel-label=Cancel','--width=430'],{
      stdio:'ignore',timeout:120000,windowsHide:true,
      env:{...process.env,...seat}});
    if(result.error||result.status!==0)
      fail('UNIVERSAL_NATIVE_OWNER_DECLINED');
    return {kind:'native-owner-install-approval',
      transactionId:plan.transactionId,approved:true};
  }
  if(!process.stdin.isTTY||!process.stdout.isTTY)
    fail('UNIVERSAL_NATIVE_OWNER_TTY_REQUIRED');
  const rl=createInterface({input:process.stdin,output:process.stdout});
  try{
    // Read-only display contains no credentials and cannot be used for Worker.
    console.error((plan.connectionMigrationRequested===true
      ?'Package + client connection native ':'Package-only native ')+plan.platform+' '+
      nativeApprovalDescription(plan,{action})+
      (plan.connectionMigrationRequested===true
        ?' (AUTHENTICATED CHAT WITNESS REQUIRED; NO J01).'
        :' (NO TUNNEL CUTOVER).'));
    console.error('Type EXACT transaction ID to approve the displayed scope:');
    const got=await rl.question('ID> ');
    if(got.trim()!==plan.transactionId)
      fail('UNIVERSAL_NATIVE_OWNER_DECLINED');
    return {kind:'native-owner-install-approval',
      transactionId:plan.transactionId,approved:true};
  }finally{rl.close();}
}
export async function nativeCli(argv=process.argv.slice(2)){
  const readOnly=approvedChoice(READ_ONLY_QUERIES,argv[0]);
  // Only read current native service status. Never write owner systemd or
  // override Windows Task Scheduler until that installed OS adapter is proven.
  if(readOnly==='activationWitness'){
    if(argv.length!==2)fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    if(process.platform==='linux'){
      const {observeLinuxActivationWitness}=await import('./native-activation-witness.mjs');
      return observeLinuxActivationWitness({profile:argv[1]});
    }
    if(process.platform==='win32'){
      const {observeWindowsActivationWitness}=await import('./native-activation-witness-windows.mjs');
      return observeWindowsActivationWitness({profile:argv[1]});
    }
    fail('RC012_ACTIVATION_WITNESS_PLATFORM_UNSUPPORTED');
  }
  if(readOnly==='activationService'){
    if(argv.length!==1)fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    if(process.platform==='linux'){
      const {createNativeLinuxProductionService}=await import('./native-production-systemd.mjs');
      const s=createNativeLinuxProductionService().read();
      return {schema:'rc012-native-production-service-status-v1',
        platform:'linux',scope:s.scope,installedModule:s.installedModule,
        nativeCandidateServiceObserved:true,legacyServiceObserved:true,
        productionServiceEffectAuthorized:false,workerGrantIssued:false,
        mainMcpCutover:false,changesApplied:false};
    }
    if(process.platform==='win32'){
      const {createNativeWindowsOwnerService}=await import('./native-production-windows.mjs');
      const s=createNativeWindowsOwnerService().read();
      return {schema:'rc012-native-production-service-status-v1',
        platform:'windows',scope:s.scope,taskRegistered:s.taskRegistered,
        ownerBound:s.ownerBound,nativeCandidateServiceObserved:false,
        legacyServiceObserved:false,legacyObservationQualified:false,
        productionServiceEffectAuthorized:false,workerGrantIssued:false,
        mainMcpCutover:false,changesApplied:false};
    }
    fail('RC012_ACTIVATION_SERVICE_PLATFORM_UNSUPPORTED');
  }
  if(readOnly==='activationReadiness'){
    if(argv.length!==1)fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    const {inspectNativeActivationReadiness}=await import('./native-activation-readiness.mjs');
    return inspectNativeActivationReadiness();
  }
  if(['connectionPreflight','connectionIngress','connectionStatus'].includes(readOnly)){
    // One profile/port contract for all read-only connection observations.
    if(argv.length!==3||typeof argv[1]!=='string'
      ||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(argv[1])
      ||['.','..'].includes(argv[1])
      ||typeof argv[2]!=='string'||!/^[1-9][0-9]{3,4}$/.test(argv[2])
      ||Number(argv[2])<1024||Number(argv[2])>65535)
      fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    const args={profile:argv[1],protectedPort:Number(argv[2])};
    const {inspectConnectionPreflight,inspectConnectionStatus}=
      await import('./native-connection-preflight.mjs');
    const {inspectConnectionIngress}=await import('./native-connection-ingress.mjs');
    const observe={connectionPreflight:inspectConnectionPreflight,
      connectionIngress:inspectConnectionIngress,connectionStatus:inspectConnectionStatus};
    const result=await observe[readOnly](args);
    return result;
  }
  // Trusted owner GH CLI, explicit immutable repository ID and tag; read-only.
  // A publication observation is NOT a grant, install, approval or cutover.
  if(readOnly==='publicationStatus'){
    if(argv.length!==3)fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    return {...await observeNativeGitHubPublication({tag:argv[1],sourceCommit:argv[2]}),
      nativeEffect:false,ownerGrantIssued:false,stablePromotionApproved:false};
  }
  if(readOnly==='dependencyVendor'){
    if(argv.length!==5||Buffer.byteLength(argv[1])>16384)fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    let target;
    try{target=JSON.parse(argv[1]);}catch{fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');}
    return verifyNodeVendorProvenance({target,stagingDirectory:argv[2],signaturePath:argv[3],keyringPath:argv[4]});
  }
  if(readOnly==='dependencyStaged'){
    if(argv.length!==3||typeof argv[1]!=='string'||Buffer.byteLength(argv[1])>16384)
      fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');
    let target;
    try{target=JSON.parse(argv[1]);}catch{fail('UNIVERSAL_NATIVE_CLI_ARGUMENTS_INVALID');}
    return verifyStagedProviderArtifacts({target,stagingDirectory:argv[2],
      platform:process.platform==='win32'?'windows':process.platform,architecture:process.arch});
  }
  if(argv.length===1&&readOnly==='dependencyTargets')
    return discoverProviderTargets({platform:process.platform==='win32'?'windows':process.platform,architecture:process.arch,githubQuota:publicGitHubBackoffStore()});
  if(argv.length===1&&readOnly==='dependencyPlan'){
    const target={platform:process.platform==='win32'?'windows':process.platform,architecture:process.arch};
    return {...createDependencyPlan(target),nativeOsResolution:resolveNativeOsPrerequisites(target)};
  }
  const {mode,file,guiApproval,signedApproval}=options(argv);
  const {input,provenanceManifestPath}=readManifest(file);
  const os=process.platform==='win32'?'windows':process.platform;
  if(input.platform!==os)
    fail('UNIVERSAL_NATIVE_CLI_PLATFORM_MISMATCH');
  const adapter=createNativeOsAdapter({
    platform:os,architecture:process.arch
  });
  // No native effect is permitted from a self-asserted source SHA.
  // Require the EXISTING owner-pinned verifier (one shared source of truth),
  // independent full manifest hash and exact HEAD before owner TTY consent.
  if(mode!=='plan'){
    if(signedApproval&&mode!=='apply')
      fail('UNIVERSAL_NATIVE_SIGNED_ROLLBACK_OWNER_BASELINE_REQUIRED');
    const fresh=input.installationKind==='fresh'&&input.previous===null;
    // An attestation covers the candidate only. An upgrade may execute the
    // previous package after a failed verification, so its manifest needs an
    // independent pin even when the candidate is attested.
    const needsOwnerPin=!signedApproval||!fresh;
    const ownerDigest=process.env.RC012_OWNER_PINNED_NATIVE_MANIFEST_SHA256;
    const ownerHead=process.env.RC012_OWNER_PINNED_SOURCE_HEAD;
    if(!provenanceManifestPath||needsOwnerPin&&(
      ownerHead!==input.expectedCommit||typeof ownerDigest!=='string'
      ||!/^[a-f0-9]{64}$/.test(ownerDigest)))
      fail('UNIVERSAL_NATIVE_INDEPENDENT_PROVENANCE_REQUIRED');
    const signed=signedApproval?await verifyPublicSignedNativeRelease({
      manifestPath:provenanceManifestPath,candidatePath:input.candidate.path,
      expectedCommit:input.expectedCommit,platform:os}):null;
    const pinned=needsOwnerPin?ownerDigest:signed.manifestSha256;
    const head=signed?.sourceHead??ownerHead;
    if(signed&&(signed.manifestSha256!==pinned||head!==input.expectedCommit))
      fail('UNIVERSAL_NATIVE_PROVENANCE_MISMATCH');
    const provenance=await import(
      '../../packaging/unified/owner-pinned-provenance.mjs');
    const proof=fresh
      ?await provenance.verifyOwnerPinnedFreshNativeRelease({
        manifestPath:provenanceManifestPath,
        ownerPinnedManifestSha256:pinned,ownerPinnedHead:head,
        candidatePath:input.candidate.path,
        platform:os==='windows'?'win32':os
      })
      :await provenance.verifyOwnerPinnedNativeRelease({
        manifestPath:provenanceManifestPath,
        ownerPinnedManifestSha256:pinned,ownerPinnedHead:head,
        candidatePath:input.candidate.path,rollbackPath:input.previous.path,
        platform:os==='windows'?'win32':os
      });
    if(proof.ownerPinnedNativeReleaseVerified!==true
      ||proof.candidateSha256!==input.candidate.sha256
      ||!fresh&&(proof.ownerPinnedRollbackVerified!==true
        ||proof.rollbackSha256!==input.previous.sha256)
      ||fresh&&proof.rollbackTarget!=='NATIVE_ABSENCE')
      fail('UNIVERSAL_NATIVE_PROVENANCE_MISMATCH');
    // Only AFTER independent source/provenance validation can an upgrade
    // reach Canary admission. Never mask a missing signed rollback pin.
    // A read-only --plan is not owner approval or permission for an effect.
    // Load the OS Canary probe only after verified publisher/rollback
    // provenance. A malformed CLI request must produce exactly one bounded
    // JSON denial, even on Node 22 where loading the native SQLite transitive
    // module emits an ExperimentalWarning on stderr.
    const {assertWindowsCanaryUpgradeSafe}=await import(
      './native-canary-upgrade-gate-windows.mjs');
    await assertWindowsCanaryUpgradeSafe({
      platform:os,installationKind:input.installationKind
    });
  }
  const journal=mode==='plan'?undefined:createNativeFileJournal();
  const result=await executeNativeTransaction({
    action:mode,input,adapter,journal,
    approve:plan=>nativeApproval(plan,{guiApproval,action:mode})
  });
  return result;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  nativeCli().then(x=>console.log(JSON.stringify(x)))
    .catch(e=>{
      console.error(JSON.stringify({status:'UNIVERSAL_NATIVE_DENIED',
        code:e?.code??'UNIVERSAL_NATIVE_UNEXPECTED_ERROR',
        packageOnly:true,liveCoreChanged:false}));
      process.exitCode=2;
    });
