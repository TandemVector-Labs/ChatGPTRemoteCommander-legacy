import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { registerHooks } from 'node:module';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, symlinkSync, existsSync, readFileSync, lstatSync } from 'node:fs';

const helper = fileURLToPath(new URL('../tools/gui-control-linux.py', import.meta.url));
// Test only import-time path selection. Stub PyGObject so no DBus, GUI,
// clipboard, keyboard or physical desktop operation can be dispatched.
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
pwd=types.ModuleType('pwd')
pwd.getpwuid=lambda uid:types.SimpleNamespace(pw_dir=os.environ['RC012_TEST_OS_OWNER_HOME'])
sys.modules['pwd']=pwd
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
  // Synthetic owner identity and HOME must agree, independent of Docker or
  // a live desktop's inherited XDG environment/STOP marker.
  const home=path.dirname(runtime);
  const env={...process.env,HOME:home,RC012_TEST_OS_OWNER_HOME:home,RC012_TEST_RUNTIME:runtime};
  delete env.XDG_STATE_HOME;
  delete env.XDG_CONFIG_HOME;
  const p = spawnSync('python3', ['-c', screenshotProbeScript, helper, filename], {
    env,encoding:'utf8', timeout:5000, maxBuffer:65536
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


test('GNOME extension distinguishes absent STOP from unsafe path or filesystem errors', {skip: process.platform !== 'linux'}, async () => {
  // Load the real module via normal ESM resolution. Only its six GNOME
  // dependencies are replaced with fixed synthetic modules, so there is no
  // source-text evaluation and no real Shell/DBus/desktop operation.
  const root=mkdtempSync(path.join(os.tmpdir(),'rc012-ext-stop-'));
  const stop=path.join(root,'chatgpt-remote-commander','GUI_STOP');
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
  Gio.DBusExportedObject={wrapJSObject:()=>({export(){},unexport(){}})};
  Gio.DBus={session:{}};
  const GLib={build_filenamev:parts=>path.join(...parts),get_user_state_dir:()=>root,
    get_user_config_dir:()=>root,file_get_contents:()=>[false,new Uint8Array()]};
  const key=Symbol.for('rc012.gnome-stop-fixture');
  assert.equal(globalThis[key],undefined);
  globalThis[key]={Gio,GLib};
  let hooks,instance;
  try {
    const mappings=new Map([
      ['gi://Gio','rc012-gnome-fixture:gio'],
      ['gi://GLib','rc012-gnome-fixture:glib'],
      ['gi://Meta','rc012-gnome-fixture:empty'],
      ['gi://Shell','rc012-gnome-fixture:empty'],
      ['resource:///org/gnome/shell/ui/main.js','rc012-gnome-fixture:main'],
      ['resource:///org/gnome/shell/extensions/extension.js','rc012-gnome-fixture:extension']
    ]);
    hooks=registerHooks({
      resolve(specifier,context,nextResolve){
        const url=mappings.get(specifier);
        return url?{url,shortCircuit:true}:nextResolve(specifier,context);
      },
      load(url,context,nextLoad){
        switch(url){
          case 'rc012-gnome-fixture:gio':return {format:'module',source:'export default globalThis[Symbol.for("rc012.gnome-stop-fixture")].Gio;',shortCircuit:true};
          case 'rc012-gnome-fixture:glib':return {format:'module',source:'export default globalThis[Symbol.for("rc012.gnome-stop-fixture")].GLib;',shortCircuit:true};
          case 'rc012-gnome-fixture:empty':return {format:'module',source:'export default {};',shortCircuit:true};
          case 'rc012-gnome-fixture:main':return {format:'module',source:'export {};',shortCircuit:true};
          case 'rc012-gnome-fixture:extension':return {format:'module',source:'export class Extension {}',shortCircuit:true};
          default:return nextLoad(url,context);
        }
      }
    });
    const {default:Extension}=await import('../gnome-extension/chatgpt-remote-commander-linux-safe-v2@god13emad/extension.js');
    instance=new Extension();
    instance.enable();
    const service=instance._service;
    assert.equal(service._destroyed,false);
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
    instance.disable();assert.equal(service._stopped({}),true);
    instance=undefined;
  } finally {
    try {instance?.disable();} finally {
      hooks?.deregister();
      delete globalThis[key];
      rmSync(root,{recursive:true,force:true});
    }
  }
});
