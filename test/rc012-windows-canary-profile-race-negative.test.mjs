import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import {readFileSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {
  planWindowsNativeCanaryProfile,stageWindowsNativeCanaryProfile
} from '../tools/universal-install/native-owner-canary-profile-windows.mjs';

// The injected IO never touches a real owner profile or Worker grant.
// The canary stage must not delete an independently created same-byte file
// after an asynchronous post-write verification failure.
test('Windows native profile staging never unlinks a replaced same-byte pathname', async t=>{
  if(process.platform!=='win32'){t.skip('Windows native race fixture');return;}
  const repo=path.resolve(fileURLToPath(new URL('../',import.meta.url)));
  const sourceHead=execFileSync('git',['rev-parse','HEAD'],{
    cwd:repo,encoding:'utf8',timeout:10000
  }).trim();
  const sourceConfig=JSON.parse(readFileSync(path.join(repo,'config.json'),'utf8'));
  const roaming=await fs.mkdtemp(path.join(os.tmpdir(),'rc012-win-canary-race-'));
  const params={platform:'win32',roaming,sourceConfig,sourceHead,
    hostId:os.hostname(),corePort:60011,httpsPort:60012};
  const plan=planWindowsNativeCanaryProfile(params);
  const displaced=plan.configPath+'.original';
  let witnessReads=0,driftInjected=0;
  try{
    await fs.mkdir(plan.profilesRoot,{recursive:true});
    const options={
      ...params,
      verifyWitness:async()=>{
        witnessReads++;
        return {authenticated:true,controlPlanePollOk:true,
          healthzStatus:200,readyzStatus:200};
      },
      readRoaming:async()=>roaming,
      ensurePrivate:async(dirs,{create}={})=>{
        for(const dir of dirs){
          if(create){await fs.mkdir(dir,{recursive:true});}
          assert.equal((await fs.stat(dir)).isDirectory(),true);
        }
      },
      checkPort:async()=>{},
      readBound:async()=>{
        driftInjected++;
        // Independent same-owner writer substitutes a DIFFERENT inode
        // containing IDENTICAL bytes while verification is in progress.
        // Old lstat->readFile->unlink code would delete that foreign file.
        await fs.rename(plan.configPath,displaced);
        await fs.writeFile(plan.configPath,plan.bytes,'utf8');
        throw Object.assign(Error('RC012_TEST_POSTWRITE_FAILURE'),
          {code:'RC012_TEST_POSTWRITE_FAILURE'});
      }
    };
    await assert.rejects(stageWindowsNativeCanaryProfile(options),
      {code:'RC012_TEST_POSTWRITE_FAILURE'});
    assert.equal(driftInjected,1);
    assert.equal(witnessReads,1);
    assert.equal(await fs.readFile(displaced,'utf8'),plan.bytes);
    assert.equal(await fs.readFile(plan.configPath,'utf8'),plan.bytes);
    // A surviving, unverified candidate must block a blind second attempt.
    await assert.rejects(stageWindowsNativeCanaryProfile(options),
      {code:'RC012_WIN_CANARY_PROFILE_ALREADY_EXISTS'});
    assert.equal(driftInjected,1);
    assert.equal(witnessReads,1);
  }finally{
    await fs.rm(roaming,{recursive:true,force:true});
  }
});
