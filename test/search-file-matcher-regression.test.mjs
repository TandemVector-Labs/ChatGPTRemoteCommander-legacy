import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { searchFiles as searchV03 } from '../src/power-tools-v0.3.mjs';
import { searchFiles as searchLegacy } from '../src/power-tools.mjs';
import { assessAccessStatus } from '../src/full-access-status.mjs';

function make(t) {
  const root=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'rc-regex-test-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const bucket=path.join(root,'bucket');
  fs.mkdirSync(bucket);
  fs.writeFileSync(path.join(bucket,'alpha'),'content');
  fs.writeFileSync(path.join(bucket,'apple'),'content');
  const config={capabilityProfile:{tier:'FULL_POWER',explicitlyAuthorized:true,disabledCapabilities:[]},
    powerMode:{enabled:true,fullFilesystem:true,allowShell:true,allowProcessControl:true,
      maxFileBytes:1024,blockedShellPatterns:[],backupRoot:path.join(root,'.backup')}};
  const ctx={config,roots:[root],accessStatus:assessAccessStatus(config,null,{platform:'linux',effectiveUid:1000})};
  return {root,ctx};
}
for(const [name,search] of [['v0.3',searchV03],['legacy',searchLegacy]]) {
  test(name+' anchored file name regex finds both identical-prefix filenames',async t=>{
    const {root,ctx}=make(t);
    const found=await search(ctx,{path:root,regex:true,pattern:'^a',depth:2,maxResults:10,searchContent:false});
    const names=found.results.filter(x=>x.type==='file').map(x=>x.relativePath.replaceAll('\\','/')).sort();
    assert.deepEqual(names,['bucket/alpha','bucket/apple']);
  });
}
