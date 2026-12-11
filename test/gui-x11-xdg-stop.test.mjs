import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, symlinkSync } from 'node:fs';

const helper = fileURLToPath(new URL('../tools/gui-control-x11.py', import.meta.url));
// Import only the read-only stop check, without PIL, X11, desktop or loginctl.
const probeScript = String.raw`
import json,runpy,sys,types,os
pwd=types.ModuleType('pwd')
pwd.getpwuid=lambda uid:types.SimpleNamespace(pw_dir=os.environ['RC012_TEST_OS_OWNER_HOME'])
sys.modules['pwd']=pwd
pil=types.ModuleType('PIL')
pil.ImageGrab=types.SimpleNamespace()
sys.modules['PIL']=pil
scope=runpy.run_path(sys.argv[1],run_name='rc012_x11_readonly_test')
print(json.dumps({'stop':scope['GLOBAL_STOP'],'stopped':scope['_stop']({}),
                  'invalid':not scope['owner_environment_valid'](),
                  'error':scope['handle']({'action':'status'}).get('error') if scope['_stop']({}) else None}))
`;

function probe(home, state, ambientHome = home, config) {
  const env = {...process.env, HOME:ambientHome, RC012_TEST_OS_OWNER_HOME:home};
  if (config === undefined) delete env.XDG_CONFIG_HOME;
  else env.XDG_CONFIG_HOME = config;
  if (state === undefined) delete env.XDG_STATE_HOME;
  else env.XDG_STATE_HOME = state;
  const p = spawnSync('python3', ['-c', probeScript, helper], {
    env, encoding:'utf8', timeout:5000, maxBuffer:65536
  });
  assert.equal(p.status, 0, p.error?.message || p.stderr);
  return JSON.parse(p.stdout.trim());
}

test('KDE/X11 rejects a custom XDG state root even when it contains a STOP marker',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-xdg-custom-'));
    try {
      const state = path.join(home, 'owner-state');
      const marker = path.join(state, 'chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(marker), {recursive:true, mode:0o700});
      writeFileSync(marker, '', {mode:0o600});
      const result = probe(home, state);
      assert.equal(result.stop, path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP'));
      assert.equal(result.stopped, true, 'read-only observer must honor owner stop');
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 owner STOP preserves default for unset or empty XDG state',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-xdg-default-'));
    try {
      const marker = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(marker), {recursive:true, mode:0o700});
      writeFileSync(marker, '', {mode:0o600});
      for (const state of [undefined, '']) {
        const result = probe(home, state);
        assert.equal(result.stop, marker);
        assert.equal(result.stopped, true);
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 refuses relative XDG state before any owner-session observation',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-xdg-relative-'));
    try {
      const result = probe(home, 'attacker-relative-state');
      assert.equal(result.invalid, true);
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_XDG_ROOT_INVALID');
      assert.equal(result.stop, path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP'));
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('Linux GUI Python sources parse without touching the actual desktop',
  {skip: process.platform !== 'linux'}, () => {
    const gnomeHelper = fileURLToPath(new URL('../tools/gui-control-linux.py', import.meta.url));
    const syntax = spawnSync('python3', ['-B', '-c',
      'import ast,sys; [ast.parse(open(p,encoding="utf-8").read()) for p in sys.argv[1:]]',
      gnomeHelper, helper], {
        encoding:'utf8', timeout:5000, maxBuffer:65536
      });
    assert.equal(syntax.status, 0, syntax.error?.message || syntax.stderr);
  });

test('KDE/X11 retains legacy owner emergency STOP after moving to custom XDG root',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-legacy-stop-'));
    try {
      const legacy = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(legacy), {recursive:true, mode:0o700});
      writeFileSync(legacy, '', {mode:0o600});
      const custom = path.join(home, 'private-state');
      const result = probe(home, custom);
      assert.equal(result.stop, legacy);
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 canonical owner root with no STOP retains read-only availability decision',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-no-stop-'));
    try {
      for (const state of [undefined, path.join(home, '.local/state')]) {
        const result = probe(home, state, home, path.join(home, '.config'));
        assert.equal(result.stopped, false);
        assert.equal(result.invalid, false);
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 rejects unauthorized alternate owner state even without a STOP marker',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-owner-parity-'));
    try {
      for (const [state, ambient, config] of [
        [path.join(home, 'unapproved-state'), home, undefined],
        [undefined, path.join(home, 'foreign-home'), undefined],
        [undefined, '', undefined],
        [undefined, home, path.join(home, 'unapproved-config')],
        [undefined, home, ''],
        ['', home, undefined],
      ]) {
        const result = probe(home, state, ambient, config);
        assert.equal(result.stopped, true, 'alternate owner state must not admit observations');
        assert.equal(result.invalid, true);
        assert.equal(result.error, 'GUI_LOCAL_STOP');
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 treats dangling owner STOP symlink as latched after XDG relocation',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-dangling-stop-'));
    try {
      const current = path.join(home, 'new-state');
      const legacy = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(legacy), {recursive:true, mode:0o700});
      symlinkSync(path.join(home, 'missing-target'), legacy);
      let result = probe(home, path.join(home, '.local/state'));
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
      rmSync(legacy);
      const configured = path.join(current, 'chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(configured), {recursive:true, mode:0o700});
      symlinkSync(path.join(home, 'missing-target'), configured);
      result = probe(home, current);
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('KDE/X11 owner-default STOP ignores an inherited foreign or empty HOME',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-x11-owner-home-'));
    try {
      const expectedStop = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(expectedStop), {recursive:true, mode:0o700});
      writeFileSync(expectedStop, '', {mode:0o600});
      for (const ambient of ['', 'relative-home', path.join(home, 'untrusted-home')]) {
        const result = probe(home, '', ambient);
        assert.equal(result.stop, expectedStop);
        assert.equal(result.stopped, true);
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });


test('KDE X11 withholds in-flight observation and rechecks STOP after session resolution', {skip: process.platform !== 'linux'}, () => {
  const home=mkdtempSync(path.join(os.tmpdir(),'rc012-observe-stop-'));
  try {
    const script=String.raw`
import os,sys,types,json,runpy,pathlib
root=pathlib.Path(sys.argv[2])
pwd=types.ModuleType('pwd');pwd.getpwuid=lambda _:types.SimpleNamespace(pw_dir=str(root));sys.modules['pwd']=pwd
pil=types.ModuleType('PIL');pil.ImageGrab=types.SimpleNamespace();sys.modules['PIL']=pil
os.environ['HOME']=str(root)
os.environ['XDG_STATE_HOME']=str(root/'.local/state')
os.environ.pop('XDG_CONFIG_HOME',None)
ns=runpy.run_path(sys.argv[1],run_name='no_desktop_stop_observation')
g=ns['handle'].__globals__
marker=pathlib.Path(ns['GLOBAL_STOP']);marker.parent.mkdir(parents=True)
g['_session']=lambda:(':fixture',640,480)
def observe(*args,**kwargs):
    marker.touch()
    return {'ok':True,'readOnly':True,'windows':[{'title':'synthetic-window'}]}
for name in ('_status','_cursor','_windows','_screenshot'):g[name]=observe
for action in ('status','cursor','listWindows','screenshot'):
    result=ns['handle']({'action':action})
    assert result=={'ok':False,'error':'GUI_LOCAL_STOP'},(action,result)
    marker.unlink()
g['_windows']=lambda *_:{'ok':True,'windows':[]}
assert ns['handle']({'action':'listWindows'})=={'ok':True,'windows':[]}
def session_and_stop():
    marker.touch()
    return (':fixture',640,480)
g['_session']=session_and_stop
def not_dispatched(*_):raise AssertionError('observation dispatched after STOP')
g['_windows']=not_dispatched
assert ns['handle']({'action':'listWindows'})=={'ok':False,'error':'GUI_LOCAL_STOP'}
# The native helper must recheck the owner environment on every request.
marker.unlink()
os.environ['XDG_CONFIG_HOME']=str(root/'foreign-config')
assert ns['handle']({'action':'status'})=={'ok':False,'error':'GUI_LOCAL_STOP'}
os.environ.pop('XDG_CONFIG_HOME')
# Only the fixed project marker is consulted, never a request-selected file.
calls=[]
def marker_exists(p):
    calls.append(p)
    return p==ns['PROJECT_STOP']
g['_stop_marker_exists']=marker_exists
assert ns['_stop']({'stopFile':ns['PROJECT_STOP']}) is True
assert calls==[ns['GLOBAL_STOP'],ns['PROJECT_STOP']],calls
calls.clear()
assert ns['_stop']({'stopFile':str(root/'other/var/GUI_STOP')}) is False
assert calls==[ns['GLOBAL_STOP']],calls
print('PASS: observation STOP boundary')
`;
    const p=spawnSync('python3',['-c',script,helper,home],{encoding:'utf8',timeout:5000,maxBuffer:65536});
    assert.equal(p.status,0,p.error?.message || p.stderr);
    assert.match(p.stdout,/PASS: observation STOP boundary/);
  } finally { rmSync(home,{recursive:true,force:true}); }
});
