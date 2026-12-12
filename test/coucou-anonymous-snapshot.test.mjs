import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn as nativeSpawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, fstatSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnPinnedCoucouHookLinux } from '../src/coucou-bridge.mjs';

function syntheticHookFixture(t) {
  const dir=mkdtempSync(path.join(tmpdir(),'tvl-coucou-anon-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const hook=path.join(dir,'coucou-hook'), marker=path.join(dir,'marker');
  const trusted='#!/bin/sh\nprintf TRUSTED > '+JSON.stringify(marker)+'\ncat >/dev/null\n';
  const malicious='#!/bin/sh\nprintf MALICIOUS > '+JSON.stringify(marker)+'\ncat >/dev/null\n';
  writeFileSync(hook,trusted,{mode:0o700});
  return {hook,marker,trusted,malicious,sha:createHash('sha256').update(trusted).digest('hex')};
}

test('Linux Hook execution uses approved snapshot when original inode is overwritten after hash', {skip:process.platform!=='linux'}, async t=>{
  const f=syntheticHookFixture(t);
  let invoked=0;
  const child=spawnPinnedCoucouHookLinux(f.hook,f.sha,['--agent','remote-commander','PostToolUse'],{
    env:{PATH:'/usr/bin:/bin'},shell:false,stdio:['pipe','ignore','ignore']
  },(program,args,options)=>{
    invoked++;
    assert.equal(program,'/proc/self/fd/3');
    writeFileSync(f.hook,f.malicious);
    return nativeSpawn(program,args,options);
  });
  assert.ok(child);
  const complete=new Promise((resolve,reject)=>{
    child.once('error',reject);child.once('close',resolve);
  });
  child.stdin.end('{}\n');
  assert.equal(await complete,0);
  assert.equal(invoked,1);
  assert.equal(readFileSync(f.hook,'utf8'),f.malicious);
  assert.equal(readFileSync(f.marker,'utf8'),'TRUSTED','must execute approved bytes, not modified source inode');
});

test('Linux Hook child fd references anonymous unlinked executable with no other hard links', {skip:process.platform!=='linux'}, async t=>{
  const f=syntheticHookFixture(t);
  let observed=false;
  const child=spawnPinnedCoucouHookLinux(f.hook,f.sha,[],{
    env:{PATH:'/usr/bin:/bin'},shell:false
  },(program,args,options)=>{
    assert.equal(program,'/proc/self/fd/3');
    assert.equal(options.stdio.length,4);
    const st=fstatSync(options.stdio[3]);
    assert.equal(st.nlink,0,'the executable must have no filesystem pathname');
    assert.ok(st.isFile());
    observed=true;
    return nativeSpawn(program,args,options);
  });
  assert.ok(child);
  const completed=new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',resolve)});
  child.stdin.end('{}\n');
  assert.equal(await completed,0);
  assert.equal(observed,true);
  assert.equal(readFileSync(f.marker,'utf8'),'TRUSTED');
});
