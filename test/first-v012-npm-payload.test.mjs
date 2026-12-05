import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';

const root=fileURLToPath(new URL('../',import.meta.url));
test('first 0.12 npm archive is one unified installable runtime without legacy and internal QA files',()=>{
  const source=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
  assert.match(source.version,/^0\.12\.0(?:-(?:dev|rc)\.[1-9]\d*)?$/);
  assert.equal(source.scripts.start,'node src/server-v0.3.mjs');
  assert.equal(Object.hasOwn(source.scripts,'start:legacy'),false);
  assert.equal(Object.hasOwn(source.scripts,'start:v0.2'),false);
  assert.ok(Array.isArray(source.files)&&source.files.length>25,'positive package allowlist required');
  for(const entry of ['!**/__pycache__/**','!**/*.pyc']) assert.ok(source.files.includes(entry),'first-v0.12 pack denylist missing: '+entry);
  assert.equal(fs.readFileSync(path.join(root,'docs/.npmignore'),'utf8').trim(),'README.md');
  // Use the installed Node/npm pair directly; no shell or caller-supplied script.
  const npmCli=path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');
  const npmArgs=['pack','--dry-run','--ignore-scripts','--json'];
  const windows=process.platform==='win32';
  if(windows) assert.ok(fs.existsSync(npmCli),'official npm CLI missing next to Node executable');
  const result=spawnSync(windows?process.execPath:'npm',
    windows?[npmCli,...npmArgs]:npmArgs,
    {cwd:root,encoding:'utf8',shell:false,
      timeout:60000,maxBuffer:4*1024*1024,windowsHide:true});
  assert.equal(result.status,0,result.error?.message||result.stderr);
  const raw=JSON.parse(result.stdout);
  const pkg=Array.isArray(raw)?raw[0]:raw?.['chatgpt-remote-commander'];
  assert.equal(pkg?.version,source.version,'npm payload version must match source');
  assert.ok(Array.isArray(pkg.files)&&pkg.files.length>100,'npm packaging inventory missing');
  const files=new Set(pkg.files.map(file=>file.path));
  assert.equal(files.size,pkg.files.length,'duplicate payload paths');
  const required=JSON.parse(fs.readFileSync(path.join(root,'installer/universal-install-contract.json'),'utf8'))
    .requiredEmbeddedCoreFiles;
  for(const file of required) assert.ok(files.has(file),'missing 0.12 install authority: '+file);
  for(const file of [
    'src/v012-private-core-runtime.mjs','src/v101-v2-protected-dispatcher.mjs',
    'src/v2-mcp-http-ingress.mjs','src/server-v0.3.mjs',
    'tools/universal-install/native-cli.mjs','docs/release-train-0.12.json'
  ]) assert.ok(files.has(file),'missing integrated Core: '+file);
  for(const name of files) {
    assert.doesNotMatch(name,/^(?:\.github|\.agents|\.codex|test|examples)(?:\/|$)/i);
    assert.doesNotMatch(name,/^docs\/(?!(?:release-train-0\.12\.json)$)/i);
    assert.doesNotMatch(name,/(?:^|\/)(?:CHANGELOG|WORK_SETUP|SECURITY_AUDIT|PROJECT_BRAIN)\.md$/i);
    assert.doesNotMatch(name,/(?:^|\/)(?:tests|__tests__)(?:\/|$)|(?:^|\/)test_[^/]+/i);
    assert.doesNotMatch(name,/\.test\.(?:mjs|cjs|js|py)$/i);
    const parts=name.toLowerCase().split('/');
    assert.ok(!parts.slice(0,-1).includes('__pycache__')&&!parts.at(-1).endsWith('.pyc'),name);
    assert.doesNotMatch(name,/(?:v010|v011|0\.10|0\.11)/i);
    assert.doesNotMatch(name,/^desktop\/.+\/(?:bin|obj)\//i);
    assert.notEqual(name,'src/server.mjs');
    assert.notEqual(name,'src/server-v0.2.mjs');
    assert.notEqual(name,'src/server-v0.2.1.mjs');
  }
});

test('first 0.12 packlist excludes generated Python caches and nested historical README across npm versions',()=>{
  const source=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
  const fixture=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-packlist-bytecode-'));
  try{
    fs.mkdirSync(path.join(fixture,'tools','__pycache__'),{recursive:true});
    fs.mkdirSync(path.join(fixture,'docs'),{recursive:true});
    fs.writeFileSync(path.join(fixture,'tools','owner-helper.py'),'print("ok")\n');
    fs.writeFileSync(path.join(fixture,'tools','generated.pyc'),'synthetic bytecode');
    fs.writeFileSync(path.join(fixture,'tools','__pycache__','owner-helper.cpython-314.pyc'),'synthetic cache');
    fs.writeFileSync(path.join(fixture,'docs','README.md'),'Historical development notes not published');
    fs.writeFileSync(path.join(fixture,'docs','release-train-0.12.json'),'{}');
    fs.writeFileSync(path.join(fixture,'docs','.npmignore'),'README.md\n');
    fs.writeFileSync(path.join(fixture,'package.json'),JSON.stringify({
      name:'rc012-packlist-fixture',version:'0.0.1',files:source.files
    }));
    const windows=process.platform==='win32';
    const npmCli=path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');
    const args=['pack','--dry-run','--json','--ignore-scripts'];
    const result=spawnSync(windows?process.execPath:'npm',windows?[npmCli,...args]:args,{
      cwd:fixture,encoding:'utf8',shell:false,windowsHide:true,timeout:30000,maxBuffer:2*1024*1024
    });
    assert.equal(result.status,0,result.stderr||result.error?.message);
    const raw=JSON.parse(result.stdout);
    const manifest=Array.isArray(raw)?raw[0]:(raw?.['rc012-packlist-fixture']??raw);
    assert.ok(Array.isArray(manifest?.files),'npm pack file inventory missing');
    const names=manifest.files.map(file=>file.path);
    for(const included of ['tools/owner-helper.py','docs/release-train-0.12.json'])
      assert.ok(names.includes(included),'missing required file: '+included);
    assert.ok(!names.some(name=>name.endsWith('.pyc')||name.includes('/__pycache__/')
      ||name==='docs/README.md'),'generated Python data or old docs entered npm payload');
  }finally{fs.rmSync(fixture,{recursive:true,force:true});}
});

test('Git source export pins Linux CI YAML to LF on Windows and Linux',()=>{
  const attrs=fs.readFileSync(path.join(root,'.gitattributes'),'utf8');
  assert.match(attrs,/^\*\.yml text eol=lf$/m);
  assert.match(attrs,/^\*\.yaml text eol=lf$/m);
  const git=spawnSync('git',['check-attr','eol','--','.github/workflows/server-install-canary.yml'],
    {cwd:root,encoding:'utf8',shell:false,timeout:4000,windowsHide:true});
  assert.equal(git.status,0,git.stderr||git.error?.message);
  assert.match(git.stdout,/server-install-canary\.yml: eol: lf/);
});