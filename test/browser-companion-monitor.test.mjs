import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, mkdir, readFile, stat, rm, symlink, rename, chmod } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { defaultBrowserCompanionRoot, sanitizeMonitorSnapshot,
  writeBrowserCompanionMonitor as productionWriteBrowserCompanionMonitor
} from '../src/browser-companion-monitor.mjs';
// Existing fixtures exercise the real writer with a narrowly confined temp
// root; application callers cannot opt into arbitrary filesystem locations.
const writeBrowserCompanionMonitor = (root, snapshot, options = {}) =>
  productionWriteBrowserCompanionMonitor(root, snapshot, {
    ...options, allowTemporaryFixture: true
  });

test('default roots are platform-separated from Chromium profile data',()=>{
  assert.equal(defaultBrowserCompanionRoot({platform:'win32',env:{LOCALAPPDATA:'C:\\Users\\u\\AppData\\Local'},home:'C:\\Users\\u'}),'C:\\Users\\u\\AppData\\Local\\ChatGPTRemoteCommander\\browser-companion');
  assert.equal(defaultBrowserCompanionRoot({platform:'linux',env:{XDG_STATE_HOME:'/tmp/state'},home:'/home/u'}),'/tmp/state/chatgpt-remote-commander/browser-companion');
});

test('untrusted arbitrary root is refused before touching filesystem', async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-refuse-root-'));
  try{
    await assert.rejects(
      productionWriteBrowserCompanionMonitor(base,{identity:{deviceName:'x'}}),
      /BROWSER_COMPANION_ROOT_UNSAFE/
    );
    await assert.rejects(
      productionWriteBrowserCompanionMonitor(path.join(base,'outside'),
        {identity:{deviceName:'x'}}),
      /BROWSER_COMPANION_ROOT_UNSAFE/
    );
    await assert.rejects(
      productionWriteBrowserCompanionMonitor(
        base + path.sep + '..' + path.sep + 'attacker', {identity:{deviceName:'x'}},
        {allowTemporaryFixture:true}
      ), /BROWSER_COMPANION_ROOT_UNSAFE/
    );
    assert.equal(existsSync(path.join(base,'commander-monitor.json')),false);
  } finally { await rm(base,{recursive:true,force:true}); }
});

test('owner-scoped production default root succeeds without fixture authorization', async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-default-root-'));
  const key=process.platform==='win32' ? 'LOCALAPPDATA' : 'XDG_STATE_HOME';
  const previous=process.env[key];
  try {
    process.env[key]=base;
    const expected=path.join(base,
      process.platform==='win32' ? 'ChatGPTRemoteCommander' : 'chatgpt-remote-commander',
      'browser-companion');
    if(process.platform==='win32') await mkdir(expected,{recursive:true});
    const root=defaultBrowserCompanionRoot();
    assert.equal(root,expected);
    const receipt=await productionWriteBrowserCompanionMonitor(root,{
      identity:{deviceName:'fixture',profile:'default'}
    },{now:()=>7100});
    const parsed=JSON.parse(await readFile(receipt.target,'utf8'));
    assert.equal(parsed.observedAtEpochMs,7100);
    assert.equal(parsed.kind,'COMMANDER_LIVE_MONITOR');
  } finally {
    if(previous===undefined) delete process.env[key];
    else process.env[key]=previous;
    await rm(base,{recursive:true,force:true});
  }
});

test('monitor snapshot is bounded and strips untrusted extra fields',()=>{
  const s=sanitizeMonitorSnapshot({
    identity:{deviceName:'host',profile:'default',version:'0.10.19',configSha256:'a'.repeat(64),port:48832,platform:'linux',secret:'no'},
    gui:{enabled:true,available:true,uncertain:true,backend:'gnome-mutter-remote-desktop',sessionType:'wayland',capabilities:{screenshot:true,mouse:true,keyboard:true,focus:true,other:true}},
    browser:{enabled:true,available:true,uncertain:true,backend:'chromium-cdp'},
    workflows:{enabled:true,engineEnabled:true,runCount:3},
    extensions:{items:[{id:'project-execution-brain',version:'1.3.1',path:'/secret'}]},
    operations:{active:1,lockedKeys:2}
  },1000);
  assert.equal(s.kind,'COMMANDER_LIVE_MONITOR');
  assert.equal(s.expiresAtEpochMs,11000);
  assert.deepEqual(s.extensions.items,[{id:'project-execution-brain',version:'1.3.1'}]);
  assert.equal('secret' in s.identity,false);
  assert.equal('other' in s.gui.capabilities,false);
  assert.equal(s.gui.uncertain,true);
  assert.equal(s.browser.uncertain,true);
  const unavailable=sanitizeMonitorSnapshot({
    identity:{deviceName:'host',profile:'default',version:'0.10.19',configSha256:'c'.repeat(64),port:48831,platform:'win32'},
    gui:{enabled:true,available:false,backend:'',sessionType:'',reason:''},
    browser:{enabled:true,available:false,backend:'',reason:''},
    workflows:{enabled:true,engineEnabled:true,runCount:0},
    extensions:{items:[]},
    operations:{active:0,lockedKeys:0}
  },1500);
  assert.equal(unavailable.gui.backend,null);
  assert.equal(unavailable.gui.sessionType,null);
  assert.equal(unavailable.gui.reason,null);
  assert.equal(unavailable.browser.backend,null);
  assert.equal(unavailable.browser.reason,null);
});

test('Windows-style GUI status falls back to policy capabilities without overriding explicit capability fields',()=>{
  const base={
    identity:{deviceName:'win-host',profile:'default',version:'0.10.20',configSha256:'e'.repeat(64),port:48831,platform:'win32'},
    gui:{enabled:true,available:true,uncertain:false,backend:'windows-user32-gdi',sessionType:null,reason:null,
      policy:{allowScreenshot:true,allowMouse:true,allowKeyboard:true,allowWindowFocus:true}},
    browser:{enabled:true,available:true,uncertain:false,backend:'chromium-cdp',reason:null},
    workflows:{enabled:true,engineEnabled:true,runCount:0},
    extensions:{items:[]},
    operations:{active:0,lockedKeys:0}
  };
  const fallback=sanitizeMonitorSnapshot(base,4000);
  assert.deepEqual(fallback.gui.capabilities,{screenshot:true,mouse:true,keyboard:true,focus:true});
  const explicit=sanitizeMonitorSnapshot({...base,gui:{...base.gui,capabilities:{screenshot:false,mouse:false,keyboard:false,focus:false}}},4000);
  assert.deepEqual(explicit.gui.capabilities,{screenshot:false,mouse:false,keyboard:false,focus:false});
});

test('linux monitor writer creates owner-private bounded snapshot',{skip:process.platform!=='linux'},async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-'));
  const root=path.join(base,'state','browser-companion');
  try{
    const receipt=await writeBrowserCompanionMonitor(root,{
      identity:{deviceName:'host',profile:'default',version:'0.10.19',configSha256:'b'.repeat(64),port:48832,platform:'linux'},
      gui:{enabled:true,available:false,reason:'TEST'},
      browser:{enabled:true,available:false,reason:'TEST'},
      workflows:{enabled:false,engineEnabled:false,runCount:0},
      extensions:{items:[]},
      operations:{active:0,lockedKeys:0}
    },{platform:'linux',now:()=>2000});
    const raw=await readFile(receipt.target,'utf8');
    const parsed=JSON.parse(raw);
    assert.equal(parsed.observedAtEpochMs,2000);
    assert.equal((await stat(root)).mode & 0o777,0o700);
    assert.equal((await stat(receipt.target)).mode & 0o777,0o600);
  }finally{await rm(base,{recursive:true,force:true});}
});

test('windows monitor writer uses a pre-created local root without POSIX mode assumptions',{skip:process.platform!=='win32'},async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-win-'));
  const root=path.join(base,'browser-companion');
  try{
    await mkdir(root);
    const receipt=await writeBrowserCompanionMonitor(root,{
      identity:{deviceName:'host',profile:'default',version:'0.10.19',configSha256:'d'.repeat(64),port:48831,platform:'win32'},
      gui:{enabled:true,available:false,uncertain:false,reason:'TEST'},
      browser:{enabled:true,available:false,uncertain:false,reason:'TEST'},
      workflows:{enabled:false,engineEnabled:false,runCount:0},
      extensions:{items:[]},
      operations:{active:0,lockedKeys:0}
    },{platform:'win32',now:()=>3000});
    const parsed=JSON.parse(await readFile(receipt.target,'utf8'));
    assert.equal(parsed.identity.platform,'win32');
    assert.equal(parsed.observedAtEpochMs,3000);
  }finally{await rm(base,{recursive:true,force:true});}
});

test('monitor writer refuses a redirected ancestor before any private snapshot is written',async t=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-ancestor-'));
  const foreign=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-foreign-'));
  const link=path.join(base,'state-link');
  const leaf=path.join(foreign,'leaf');
  const root=path.join(link,'leaf');
  const target=path.join(leaf,'commander-monitor.json');
  try{
    await mkdir(leaf);
    try { await symlink(foreign,link,process.platform==='win32'?'junction':'dir'); }
    catch(e){
      if(process.platform==='win32'&&['EPERM','EACCES','ENOTSUP'].includes(e?.code)){
        t.skip('Windows junction creation not available');return;
      }
      throw e;
    }
    await assert.rejects(
      writeBrowserCompanionMonitor(root,{identity:{deviceName:'synthetic'}},{now:()=>4000}),
      /BROWSER_COMPANION_ROOT_UNSAFE/
    );
    assert.equal(existsSync(target),false,'the redirected external fixture must remain untouched');
  }finally{
    await rm(base,{recursive:true,force:true});
    await rm(foreign,{recursive:true,force:true});
  }
});

test('monitor rejects ambiguous link/.. raw paths instead of writing to a different inode',async t=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-parent-segment-'));
  const foreign=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-parent-foreign-'));
  const link=path.join(base,'link');
  const raw=base+path.sep+'link'+path.sep+'..'+path.sep+'leaf';
  const externalLeaf=path.join(foreign,'leaf');
  const externalSnapshot=path.join(externalLeaf,'commander-monitor.json');
  try{
    await mkdir(path.join(base,'leaf'));
    await mkdir(path.join(foreign,'site'));
    await mkdir(externalLeaf);
    try{await symlink(path.join(foreign,'site'),link,process.platform==='win32'?'junction':'dir');}
    catch(e){
      if(process.platform==='win32'&&['EPERM','EACCES','ENOTSUP'].includes(e?.code)){
        t.skip('Windows junction creation not available');return;
      }
      throw e;
    }
    await assert.rejects(writeBrowserCompanionMonitor(raw,{identity:{deviceName:'qa'}},{now:()=>5000}),
      /BROWSER_COMPANION_ROOT_UNSAFE/);
    assert.equal(existsSync(externalSnapshot),false,'no redirected external monitor file');
  }finally{
    await rm(base,{recursive:true,force:true});
    await rm(foreign,{recursive:true,force:true});
  }
});

test('linux monitor root-swap cannot redirect a snapshot into an unrelated directory',
  {skip:process.platform!=='linux'}, async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-pinned-swap-'));
  const root=path.join(base,'owner'), moved=path.join(base,'moved'), outsider=path.join(base,'outsider');
  try{
    await mkdir(root,{mode:0o700});
    await mkdir(outsider,{mode:0o700});
    await assert.rejects(writeBrowserCompanionMonitor(root,{identity:{deviceName:'qa'}},{
      now:()=>5000, afterRootValidated:async()=>{
        await rename(root,moved);
        await symlink(outsider,root,'dir');
      }
    }),/BROWSER_COMPANION_ROOT_CHANGED/);
    await assert.rejects(readFile(path.join(outsider,'commander-monitor.json'),'utf8'),{code:'ENOENT'});
    const safe=JSON.parse(await readFile(path.join(moved,'commander-monitor.json'),'utf8'));
    assert.equal(safe.observedAtEpochMs,5000);
  }finally{await rm(base,{recursive:true,force:true});}
});

test('linux monitor does not chmod a symlink target before rejecting that root',
  {skip:process.platform!=='linux'}, async()=>{
  const base=await mkdtemp(path.join(os.tmpdir(),'rc-monitor-chmod-symlink-'));
  const victim=path.join(base,'victim'), link=path.join(base,'link');
  try{
    await mkdir(victim,{mode:0o755});
    await chmod(victim,0o755);
    await symlink(victim,link,'dir');
    await assert.rejects(writeBrowserCompanionMonitor(link,{identity:{deviceName:'qa'}}),
      /BROWSER_COMPANION_ROOT_UNSAFE/);
    assert.equal((await stat(victim)).mode & 0o777,0o755);
    await assert.rejects(readFile(path.join(victim,'commander-monitor.json'),'utf8'),{code:'ENOENT'});
  }finally{await rm(base,{recursive:true,force:true});}
});

test('monitor writer refuses a filesystem volume root without modifying it',async()=>{
  // Use the actual Node executable volume root; do not derive a writable fixture from os.tmpdir().
  const volume=path.parse(process.execPath).root;
  const before=await stat(volume);
  await assert.rejects(writeBrowserCompanionMonitor(volume,{identity:{deviceName:'qa'}},{now:()=>6000}),
    /BROWSER_COMPANION_ROOT_UNSAFE/);
  const after=await stat(volume);
  assert.equal(after.dev,before.dev);
  assert.equal(after.ino,before.ino);
  if (process.platform!=='win32') assert.equal(after.mode & 0o777,before.mode & 0o777);
});
