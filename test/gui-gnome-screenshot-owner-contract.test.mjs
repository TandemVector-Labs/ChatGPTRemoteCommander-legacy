import test from 'node:test';
import { lstatSync } from 'node:fs';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, symlinkSync, existsSync, readFileSync } from 'node:fs';
const helper = fileURLToPath(new URL('../tools/gui-control-linux.py', import.meta.url));
const probeScript = String.raw`
import json,runpy,sys,types,os
pwd=types.ModuleType('pwd')
pwd.getpwuid=lambda uid:types.SimpleNamespace(pw_dir=os.environ['RC012_TEST_OS_OWNER_HOME'])
sys.modules['pwd']=pwd
gi=types.ModuleType('gi')
gi.require_version=lambda *_:None
repository=types.ModuleType('gi.repository')
for name in ('Gio','GLib','GdkPixbuf'):
    setattr(repository,name,types.SimpleNamespace())
gi.repository=repository
sys.modules['gi']=gi
sys.modules['gi.repository']=repository
scope=runpy.run_path(sys.argv[1],run_name='rc012_gnome_readonly_test')
print(json.dumps({'stop':scope['GLOBAL_STOP'],
                  'token':scope['TOKEN_PATH'],
                  'stopped':scope['stopped'](),
                  'invalid':not scope['owner_environment_valid'](),
                  'error':scope['handle']({'action':'status'}).get('error') if scope['stopped']() else None}))
`;

function probe(home, vars = {}) {
  const env = {...process.env, HOME:home, RC012_TEST_OS_OWNER_HOME:home};
  delete env.XDG_STATE_HOME;
  delete env.XDG_CONFIG_HOME;
  Object.assign(env, vars);
  const p = spawnSync('python3', ['-c', probeScript, helper], {
    env, encoding:'utf8', timeout:5000, maxBuffer:65536
  });
  assert.equal(p.status, 0, p.error?.message || p.stderr);
  return JSON.parse(p.stdout.trim());
}

test('GNOME GUI stop and extension token paths agree when XDG variables are unset or empty',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-xdg-empty-'));
    try {
      const expectedStop = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      const expectedToken = path.join(home, '.config/chatgpt-remote-commander/gui-extension-token');
      mkdirSync(path.dirname(expectedStop), {recursive:true, mode:0o700});
      writeFileSync(expectedStop, '', {mode:0o600});
      for (const vars of [{}, {XDG_STATE_HOME:'', XDG_CONFIG_HOME:''}]) {
        const result = probe(home, vars);
        assert.equal(result.stop, expectedStop);
        assert.equal(result.token, expectedToken);
        assert.equal(result.stopped, true, 'the owner emergency stop marker must be recognized');
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME rejects alternate absolute XDG roots',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-xdg-custom-'));
    try {
      const state = path.join(home, 'owner-state');
      const config = path.join(home, 'owner-config');
      const expectedStop = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(expectedStop), {recursive:true, mode:0o700});
      writeFileSync(expectedStop, '', {mode:0o600});
      const result = probe(home, {XDG_STATE_HOME:state, XDG_CONFIG_HOME:config});
      assert.equal(result.stop, expectedStop);
      assert.equal(result.token, path.join(home, '.config/chatgpt-remote-commander/gui-extension-token'));
      assert.equal(result.invalid, true);
      assert.equal(result.stopped, true);
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME rejects relative XDG state or config roots before GUI/DBus dispatch',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-xdg-relative-'));
    try {
      for (const vars of [{XDG_STATE_HOME:'relative-state'},
                          {XDG_CONFIG_HOME:'relative-config'},
                          {XDG_STATE_HOME:'relative-state', XDG_CONFIG_HOME:'relative-config'}]) {
        const result = probe(home, vars);
        assert.equal(result.invalid, true);
        assert.equal(result.stopped, true);
        assert.equal(result.error, 'GUI_LOCAL_STOP');
        assert.equal(result.stop, path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP'));
        assert.equal(result.token, path.join(home, '.config/chatgpt-remote-commander/gui-extension-token'));
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME retains legacy owner emergency STOP across custom XDG state relocation',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-legacy-stop-'));
    try {
      const legacy = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(legacy), {recursive:true, mode:0o700});
      writeFileSync(legacy, '', {mode:0o600});
      const custom = path.join(home, 'new-owner-state');
      const result = probe(home, {XDG_STATE_HOME:custom});
      assert.equal(result.stop, legacy);
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME rejects unapproved XDG relocation even without STOP',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-no-stop-'));
    try {
      const result = probe(home, {XDG_STATE_HOME:path.join(home, 'private-state')});
      assert.equal(result.stopped, true);
      assert.equal(result.invalid, true);
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME treats dangling owner STOP symlink as latched after XDG relocation',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-dangling-stop-'));
    try {
      const current = path.join(home, 'new-state');
      const legacy = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(legacy), {recursive:true, mode:0o700});
      symlinkSync(path.join(home, 'missing-target'), legacy);
      let result = probe(home, {XDG_STATE_HOME:current});
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
      rmSync(legacy);
      const configured = path.join(current, 'chatgpt-remote-commander/GUI_STOP');
      mkdirSync(path.dirname(configured), {recursive:true, mode:0o700});
      symlinkSync(path.join(home, 'missing-target'), configured);
      result = probe(home, {XDG_STATE_HOME:current});
      assert.equal(result.stopped, true);
      assert.equal(result.error, 'GUI_LOCAL_STOP');
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

test('GNOME owner-default STOP and token ignore an inherited foreign or empty HOME',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-owner-home-'));
    try {
      const expectedStop = path.join(home, '.local/state/chatgpt-remote-commander/GUI_STOP');
      const expectedToken = path.join(home, '.config/chatgpt-remote-commander/gui-extension-token');
      mkdirSync(path.dirname(expectedStop), {recursive:true, mode:0o700});
      writeFileSync(expectedStop, '', {mode:0o600});
      for (const ambient of ['', 'relative-home', path.join(home, 'untrusted-home')]) {
        const result = probe(home, {HOME:ambient, XDG_STATE_HOME:'', XDG_CONFIG_HOME:''});
        assert.equal(result.stop, expectedStop);
        assert.equal(result.token, expectedToken);
        assert.equal(result.stopped, true);
        assert.equal(result.error, 'GUI_LOCAL_STOP');
      }
    } finally { rmSync(home, {recursive:true, force:true}); }
  });

const screenshotProbeScript = String.raw`
import os,sys,types,json,runpy
gi=types.ModuleType('gi')
gi.require_version=lambda *a:None
repo=types.ModuleType('gi.repository')
for name in ('Gio','GLib','GdkPixbuf'):
    setattr(repo,name,types.SimpleNamespace())
repo.GLib.get_user_runtime_dir=lambda:os.environ['RC012_TEST_RUNTIME']
gi.repository=repo
sys.modules['gi']=gi
sys.modules['gi.repository']=repo
scope=runpy.run_path(sys.argv[1],run_name='no_gui_screenshot_probe')
print(json.dumps(scope['convert_screenshot']({}, {'path':sys.argv[2]})))
`;

function photoProbe(runtime, filename) {
  const p = spawnSync('python3', ['-c', screenshotProbeScript, helper, filename], {
    env:{...process.env, RC012_TEST_RUNTIME:runtime},
    encoding:'utf8', timeout:5000, maxBuffer:65536
  });
  assert.equal(p.status, 0, p.error?.message || p.stderr);
  return JSON.parse(p.stdout.trim());
}

test('GNOME rejects extension screenshot path outside the private runtime directory without unlinking',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-image-path-'));
    try {
      const runtime = path.join(home, 'runtime');
      mkdirSync(runtime, {mode:0o700});
      const unrelated = path.join(home, 'unrelated.txt');
      writeFileSync(unrelated, 'keep');
      assert.equal(photoProbe(runtime, unrelated).error, 'GUI_CAPTURE_FILE_UNTRUSTED');
      assert.equal(readFileSync(unrelated,'utf8'), 'keep');
    } finally { rmSync(home,{recursive:true,force:true}); }
  });

test('GNOME cleans the exact private generated screenshot after an encoding error',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-image-owned-'));
    try {
      const runtime=path.join(home,'runtime');
      const dir=path.join(runtime,'chatgpt-remote-commander','gui');
      mkdirSync(dir,{recursive:true,mode:0o700});
      const generated=path.join(dir,'shot-12345678-1234-1234-1234-123456789abc.png');
      writeFileSync(generated,'not-an-image',{mode:0o600});
      assert.equal(photoProbe(runtime, generated).error, 'GUI_IMAGE_ENCODE_FAILED');
      assert.equal(existsSync(generated),false);
    } finally { rmSync(home,{recursive:true,force:true}); }
  });

test('GNOME refuses screenshot symlink without deleting symlink or target',
  {skip: process.platform !== 'linux'}, () => {
    const home = mkdtempSync(path.join(os.tmpdir(), 'rc012-gnome-image-symlink-'));
    try {
      const runtime=path.join(home,'runtime');
      const dir=path.join(runtime,'chatgpt-remote-commander','gui');
      mkdirSync(dir,{recursive:true,mode:0o700});
      const unrelated=path.join(home,'unrelated.txt');
      writeFileSync(unrelated,'preserve');
      const link=path.join(dir,'shot-12345678-1234-1234-1234-123456789abc.png');
      symlinkSync(unrelated,link);
      assert.equal(photoProbe(runtime,link).error,'GUI_CAPTURE_FILE_UNTRUSTED');
      assert.equal(readFileSync(unrelated,'utf8'),'preserve');
      assert.equal(existsSync(link),true);
    } finally { rmSync(home,{recursive:true,force:true}); }
  });



test('GNOME withholds in-flight observation after STOP but retains mutation receipts and capture cleanup', {skip: process.platform !== 'linux'}, () => {
  const home=mkdtempSync(path.join(os.tmpdir(),'rc012-observe-stop-'));
  try {
    const script=String.raw`
import os,sys,types,json,runpy,pathlib
root=pathlib.Path(sys.argv[2])
pwd=types.ModuleType('pwd');pwd.getpwuid=lambda _:types.SimpleNamespace(pw_dir=str(root));sys.modules['pwd']=pwd
gi=types.ModuleType('gi');gi.require_version=lambda *_:None;rep=types.ModuleType('gi.repository')
for k in ('Gio','GLib','GdkPixbuf'):setattr(rep,k,types.SimpleNamespace())
rep.GLib.get_user_runtime_dir=lambda:str(root/'runtime')
gi.repository=rep;sys.modules['gi']=gi;sys.modules['gi.repository']=rep
os.environ['HOME']=str(root)
os.environ['XDG_STATE_HOME']=str(root/'.local/state')
os.environ.pop('XDG_CONFIG_HOME',None)
ns=runpy.run_path(sys.argv[1],run_name='no_desktop_stop_observation')
g=ns['handle'].__globals__
marker=pathlib.Path(ns['GLOBAL_STOP']);marker.parent.mkdir(parents=True)
marker.symlink_to(root/'missing-target')
assert ns['stopped']() is True
assert ns['handle']({'action':'status'})=={'ok':False,'error':'GUI_LOCAL_STOP'}
marker.unlink()
def observe(*args,**kwargs):
    marker.touch()
    return {'ok':True,'windows':[{'title':'synthetic-window'}]}
g['invoke_extension']=observe
g['mutter_capabilities']=lambda:{'available':True}
for action in ('status','cursor','listWindows','guard'):
    result=ns['handle']({'action':action})
    assert result=={'ok':False,'error':'GUI_LOCAL_STOP'},(action,result)
    marker.unlink()
# Keep observation success when STOP is absent.
g['invoke_extension']=lambda *args,**kwargs:{'ok':True,'windows':[]}
assert ns['handle']({'action':'listWindows'})=={'ok':True,'windows':[]}
# STOP must not relabel an already-dispatched focus mutation.
g['invoke_extension']=observe
assert ns['handle']({'action':'focusWindow'}).get('ok') is True
marker.unlink()
# A capture received after STOP must still clean the verified temporary file.
directory=root/'runtime/chatgpt-remote-commander/gui'
for folder in (root/'runtime',root/'runtime/chatgpt-remote-commander',directory):folder.mkdir(mode=0o700)
capture=directory/'shot-12345678-1234-1234-1234-123456789abc.png';capture.write_text('fixture')
def capture_and_stop(*args,**kwargs):
    marker.touch()
    return {'ok':True,'path':str(capture)}
g['invoke_extension']=capture_and_stop
assert ns['handle']({'action':'screenshot'})=={'ok':False,'error':'GUI_LOCAL_STOP'}
assert not capture.exists()
marker.unlink()
# If STOP is asserted during encoding, withhold the image and clean the file.
capture.write_text('fixture')
class Pix:
    def get_width(self):return 10
    def get_height(self):return 10
rep.GdkPixbuf.Pixbuf=types.SimpleNamespace(new_from_file=lambda _:Pix())
def encode(*args):
    marker.touch()
    return True,b'fixture','image/png',Pix()
g['encode_pixbuf']=encode
g['invoke_extension']=lambda *args,**kwargs:{'ok':True,'path':str(capture)}
assert ns['handle']({'action':'screenshot'})=={'ok':False,'error':'GUI_LOCAL_STOP'}
assert not capture.exists()
print('PASS: observation STOP boundary')
`;
    const p=spawnSync('python3',['-c',script,helper,home],{encoding:'utf8',timeout:5000,maxBuffer:65536});
    assert.equal(p.status,0,p.error?.message || p.stderr);
    assert.match(p.stdout,/PASS: observation STOP boundary/);
  } finally { rmSync(home,{recursive:true,force:true}); }
});


test('GNOME extension distinguishes absent STOP from unsafe path or filesystem errors', {skip: process.platform !== 'linux'}, () => {
  // Execute the actual Service implementation in a synthetic context only:
  // no Shell/DBus/desktop operation is possible.
  const source=readFileSync(new URL('../gnome-extension/chatgpt-remote-commander-linux-safe-v2@god13emad/extension.js',import.meta.url),'utf8');
  // Exercise fixed test code only after checking equality with production's
  // actual method bodies. Never evaluate text read from the filesystem.
  function stopMarkerExists(path) {
    try {
      Gio.File.new_for_path(path).query_info('standard::type', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
      return true;
    } catch (error) {
      return !(error?.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.NOT_FOUND) === true);
    }
  }
  class Service {
    _stopped(req=null){if(this._destroyed)return true;if(stopMarkerExists(STOP_PATH))return true;const requested=req?.stopFile;return typeof requested==='string'&&requested.endsWith('/var/GUI_STOP')&&stopMarkerExists(requested);}
  }
  const normalized=value=>value.split('\n').map(line=>line.trim()).join('\n');
  const exactSource=normalized(source);
  assert.ok(exactSource.includes(normalized(stopMarkerExists.toString())),'production STOP check must match executed test function');
  assert.ok(exactSource.includes(normalized(Service.prototype._stopped.toString())),'production Service._stopped must match executed test method');
  const root=mkdtempSync(path.join(os.tmpdir(),'rc012-ext-stop-'));
  const stop=path.join(root,'chatgpt-remote-commander','GUI_STOP');
  const STOP_PATH=stop;
  const ownerDir=path.dirname(stop);
  const domain={NOT_FOUND:'ENOENT'};
  let failure=null;
  const Gio={IOErrorEnum:domain,FileQueryInfoFlags:{NOFOLLOW_SYMLINKS:1},File:{
    new_for_path(p){return {
      query_exists(){try {if(failure)throw Error(failure); lstatSync(p);return true;}catch{return false;}},
      query_info(attrs,flags,cancellable){
        assert.equal(attrs,'standard::type');assert.equal(flags,1);assert.equal(cancellable,null);
        try {if(failure)throw Object.assign(Error(failure),{code:failure});return lstatSync(p);}
        catch(e){e.matches=(d,c)=>d===domain&&e.code===c;throw e;}
      }
    };}
  }};
  try {
    const service=new Service();
    service._destroyed=false;
    assert.equal(service._stopped({}),false,'missing STOP is not a stop');
    writeFileSync(ownerDir,'synthetic non-directory parent');
    assert.equal(service._stopped({}),true,'ENOTDIR must fail closed');
    rmSync(ownerDir);mkdirSync(ownerDir);
    symlinkSync(path.join(root,'missing-target'),stop);
    assert.equal(service._stopped({}),true,'dangling symlink remains STOP');
    rmSync(stop);writeFileSync(stop,'');
    assert.equal(service._stopped({}),true,'regular marker remains STOP');
    rmSync(stop);
    failure='EACCES';assert.equal(service._stopped({}),true,'permission errors must fail closed');
    failure='EIO';assert.equal(service._stopped({}),true,'I/O errors must fail closed');
    failure=null;assert.equal(service._stopped({}),false);
    service._destroyed=true;assert.equal(service._stopped({}),true);
  } finally {rmSync(root,{recursive:true,force:true});}
});
