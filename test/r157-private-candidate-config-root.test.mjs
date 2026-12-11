import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {r157ConfigRootAdmission} from '../tools/r157-private-candidate-config-root.mjs';

const temp=String.raw`D:\a\_temp`;
const root=path.win32.join(temp,'remote-commander-updater-r157');
const env=Object.freeze({
  CI:'true',GITHUB_ACTIONS:'true',RUNNER_OS:'Windows',
  RUNNER_ENVIRONMENT:'github-hosted',RUNNER_TEMP:temp,
  TEMP:path.win32.join(root,'TEMP'),TMP:path.win32.join(root,'TEMP'),
  USERPROFILE:path.win32.join(root,'USERPROFILE'),
  LOCALAPPDATA:path.win32.join(root,'STATE')
});
const admit = (overrides={},platform='win32')=>r157ConfigRootAdmission({
  platform,env:{...env,...overrides},tempRoot:env.TEMP
});

test('R157 config fixture admission is scoped to exact hosted root and owner temp',()=>{
  const result=admit();
  assert.equal(result.expectedTemp,env.TEMP);
  assert.ok(Object.isFrozen(result));
});
test('R157 config fixture denies non-Windows, non-hosted and missing gates',()=>{
  for(const [key,value] of [
    ['CI','false'],['GITHUB_ACTIONS','false'],['RUNNER_OS','Linux'],
    ['RUNNER_ENVIRONMENT','self-hosted'],['RUNNER_TEMP','relative']
  ])assert.throws(()=>admit({[key]:value}),/R157_PRIVATE_CONFIG_ROOT_DENIED/);
  assert.throws(()=>admit({},'linux'),/R157_PRIVATE_CONFIG_ROOT_DENIED/);
});
test('R157 config fixture refuses incompatible home/state/temp and path aliases',()=>{
  for(const [key,value] of [
    ['TEMP',path.win32.join(root,'STATE')],
    ['TMP',path.win32.join(root,'STATE')],
    ['LOCALAPPDATA',path.win32.join(root,'INSTALL')],
    ['USERPROFILE',path.win32.join(root,'INSTALL')],
    ['RUNNER_TEMP',String.raw`D:\somewhere-else`]
  ]) assert.throws(()=>admit({[key]:value}),/R157_PRIVATE_CONFIG_ROOT_DENIED/);
  assert.throws(()=>r157ConfigRootAdmission({
    platform:'win32',env,tempRoot:String.raw`D:\a\_temp\TEMP~1`
  }),/R157_PRIVATE_CONFIG_ROOT_DENIED/);
});
test('R157 updater pins hosted-only config root and preserves production paths',async()=>{
  // The actual source is checked as an artifact contract; no native user is created.
  const source=await import('node:fs/promises').then(fs=>fs.readFile(
    new URL('../auto-update-windows.ps1',import.meta.url),'utf8'));
  assert.match(source,/R157_PRIVATE_CANDIDATE_ROOT_READY/);
  assert.match(source,/if\(\$r157PrivateConfigRoot\)\{Join-Path \$r157PrivateConfigRoot/);
  assert.match(source,/\}\s*else\s*\{Join-Path \$stateDir 'diagnostic-config\.json'\}/);
  assert.match(source,/\}\s*else\s*\{Join-Path \$stateDir 'config\.json'\}/);
  assert.match(source,/\$env:RUNNER_ENVIRONMENT -eq 'github-hosted'/);
});


test('Windows native R157 scratch is admitted by unchanged Host config guard and still rejects other roots',
  {skip:process.platform!=='win32',timeout:60000},async()=>{
    const fs=await import('node:fs');
    const os=await import('node:os');
    const {spawnSync}=await import('node:child_process');
    const home=fs.realpathSync.native(os.tmpdir());
    const scratch=fs.mkdtempSync(path.join(home,'rc-r157-native-'));
    const root=path.win32.join(scratch,'remote-commander-updater-r157');
    const tempDir=path.win32.join(root,'TEMP');
    const state=path.win32.join(root,'STATE');
    const userHome=path.win32.join(root,'USERPROFILE');
    fs.mkdirSync(tempDir,{recursive:true});
    fs.mkdirSync(state);
    fs.mkdirSync(userHome);
    const childEnv={
      PATH:process.env.PATH??'',SystemRoot:process.env.SystemRoot??'C:\\Windows',
      WINDIR:process.env.WINDIR??'C:\\Windows',
      COMSPEC:process.env.COMSPEC??'C:\\Windows\\System32\\cmd.exe',
      PATHEXT:process.env.PATHEXT??'.COM;.EXE;.BAT;.CMD',
      CI:'true',GITHUB_ACTIONS:'true',RUNNER_OS:'Windows',
      RUNNER_ENVIRONMENT:'github-hosted',RUNNER_TEMP:scratch,
      TEMP:tempDir,TMP:tempDir,USERPROFILE:userHome,LOCALAPPDATA:state
    };
    try{
      const helper=new URL('../tools/r157-private-candidate-config-root.mjs',import.meta.url);
      const made=spawnSync(process.execPath,[helper.pathname.replace(/^\//,'')],{
        cwd:root,env:childEnv,timeout:30000,encoding:'utf8',windowsHide:true
      });
      assert.equal(made.status,0,made.stderr);
      const fresh=made.stdout.trim();
      assert.equal(path.win32.dirname(fresh).toLowerCase(),tempDir.toLowerCase());
      const accepted=path.win32.join(fresh,'config.json');
      fs.writeFileSync(accepted,'{"isolated":true}\n',{flag:'wx'});
      const denied=path.win32.join(tempDir,'not-private.json');
      fs.writeFileSync(denied,'{"isolated":false}\n',{flag:'wx'});
      const moduleUrl=new URL('../src/file-write-guard.mjs',import.meta.url).href;
      const probe=`import {readBoundHostConfiguration} from ${JSON.stringify(moduleUrl)};
try{
 const r=await readBoundHostConfiguration({
  explicitConfigPath:process.argv[1],defaultConfigPath:process.argv[2]
 });
 process.stdout.write(r.configRaw);
}catch(e){process.stderr.write(String(e?.code??'UNKNOWN'));process.exitCode=2;}`;
      const execute=file=>spawnSync(process.execPath,
        ['--input-type=module','-e',probe,file,path.win32.join(root,'missing-default.json')],{
          cwd:root,env:childEnv,timeout:30000,encoding:'utf8',windowsHide:true
        });
      const positive=execute(accepted);
      assert.equal(positive.status,0,positive.stderr);
      assert.equal(JSON.parse(positive.stdout).isolated,true);
      const negative=execute(denied);
      assert.equal(negative.status,2,negative.stderr);
      assert.match(negative.stderr,/HOST_CONFIG_PATH_UNTRUSTED/);
    }finally{
      fs.rmSync(scratch,{recursive:true,force:true});
      assert.equal(fs.existsSync(scratch),false);
    }
});
