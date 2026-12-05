import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const source=fileURLToPath(new URL('../tools/kde_portal_runtime.py',import.meta.url));
test('XAUTHORITY paths originate from kernel-enumerated names under pinned dirfds',()=>{
 const code=fs.readFileSync(source,'utf8');
 assert.ok(code.includes('with os.scandir(directory_fd) as entries:'));
 assert.ok(code.includes('entry.name == requested'));
 assert.ok(code.includes('os.open(_existing_owner_entry_name(root_fd, part),'));
 assert.ok(code.includes('os.open(_existing_owner_entry_name(root_fd, components[-1]),'));
 assert.equal(code.includes('os.open(part, directory_flags'),false);
 assert.equal(code.includes('os.open(components[-1], os.O_RDONLY'),false);
});
test('native KDE X11 owner list observes exact window safely and excludes cross-user PID', {
 skip:process.platform!=='linux'
},()=>{
 // The source is from this checkout, never from a developer's HOME.
 const py=[
   "import importlib.util,os,stat,sys,types,tempfile",
   "from pathlib import Path",
   "p=Path(sys.argv[1]).resolve(strict=True)",
   "sys.path.insert(0,str(p.parent))",
   "sp=importlib.util.spec_from_file_location(\"rc_kde_portal\",p)",
   "m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)",
   "assert Path(m.__file__).resolve()==p",
   "uid=os.getuid()",
   "calls=[]",
   "tmp=tempfile.TemporaryDirectory(prefix='rc012-kde-owner-auth-')",
   "auth=os.path.join(tmp.name,'owner-auth')",
   "fd=os.open(auth,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)",
   "os.write(fd,b'owner-auth-fixture')",
   "os.close(fd)",
   "def statter(p):",
   "    return types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=uid if not p.endswith(\"/99\") else uid+1)",
   "def run(args,**kw):",
   "    calls.append(tuple(args))",
   "    if args==[\"/usr/bin/systemctl\",\"--user\",\"show-environment\"]:",
   "        assert kw['env']=={'XDG_RUNTIME_DIR':'/run/user/'+str(uid),'LC_ALL':'C.UTF-8'}",
   "        return types.SimpleNamespace(returncode=0,stdout='DISPLAY=:0\\nXAUTHORITY='+auth+'\\n')",
   "    assert kw['env']['XAUTHORITY']=='/proc/self/fd/'+str(kw['pass_fds'][0])",
   "    assert kw['env']['DISPLAY']==':0' and kw['env']['LC_ALL']=='C.UTF-8'",
   "    assert set(kw['env'])=={'DISPLAY','XAUTHORITY','LC_ALL'}",
   "    os.fstat(kw['pass_fds'][0])",
   "    if args==[\"/usr/bin/xprop\",\"-root\",\"_NET_CLIENT_LIST\",\"_NET_ACTIVE_WINDOW\"]:",
   "        return types.SimpleNamespace(returncode=0,stdout=\"_NET_CLIENT_LIST(WINDOW): window id # 0x4e00017, 0x4e00018\\n_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\\n\")",
   "    assert args[:2]==[\"/usr/bin/xprop\",\"-id\"] and args[3:]==[\"_NET_WM_PID\",\"WM_CLASS\",\"_NET_WM_NAME\"]",
   "    pid=\"6061\" if args[2]==\"0x4e00017\" else \"99\"",
   "    val='_NET_WM_PID(CARDINAL) = '+pid+'\\nWM_CLASS(STRING) = \"Navigator\", \"firefox_firefox\"\\n_NET_WM_NAME(UTF8_STRING) = \"A test tab - Mozilla Firefox\"\\n'",
   "    return types.SimpleNamespace(returncode=0,stdout=val)",
   "rows=m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','LD_PRELOAD':'/tmp/forged-owner-hook.so'},run,statter)",
   "assert len(rows)==1 and rows[0][\"processId\"]==6061 and rows[0][\"handle\"]==str(int(\"0x4e00017\",16))",
   "assert rows[0][\"focused\"] is False and rows[0][\"wmClass\"]==\"firefox_firefox\"",
   "assert len(calls)==4",
   "before=list(calls)",
   "assert m.x11_owner_windows({\"XDG_SESSION_TYPE\":\"wayland\"},run,statter)==[]",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':'invalid','XAUTHORITY':auth},run,statter)==[]",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':':0','XAUTHORITY':'relative'},run,statter)==[]",
   "alias=os.path.join(tmp.name,'alias')",
   "os.symlink(auth,alias)",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':':0','XAUTHORITY':alias},run,statter)==[]",
   "parent_alias=os.path.join(tmp.name,'parent-alias')",
   "os.symlink(tmp.name,parent_alias)",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':':0','XAUTHORITY':parent_alias+'/owner-auth'},run,statter)==[]",
   "os.chmod(auth,0o644)",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':':0','XAUTHORITY':auth},run,statter)==[]",
   "os.chmod(auth,0o600)",
   "assert m.x11_owner_windows({'XDG_SESSION_TYPE':'x11','DISPLAY':':0','XAUTHORITY':tmp.name+'/./owner-auth'},run,statter)==[]",
   "assert calls==before",
   "tmp.cleanup()",
   "print(\"KDE_X11_OWNER_SCOPED_NO_FOCUS_OR_INPUT_PASS\")"
 ].join('\n');
 const r=spawnSync('/usr/bin/python3',['-I','-B','-c',py,source],{
   encoding:'utf8',timeout:5000
 });
 assert.equal(r.status,0,r.error?.message||r.stderr||r.stdout);
 assert.match(r.stdout,/SCOPED_NO_FOCUS_OR_INPUT_PASS/);
});

test('KDE native stop and receipt paths use OS owner, not forged HOME or XDG_STATE_HOME', {
 skip:process.platform!=='linux'
},()=>{
 const py=[
  "import importlib.util,os,pwd,sys",
  "from pathlib import Path",
  "p=Path(sys.argv[1]).resolve(strict=True)",
  "sys.path.insert(0,str(p.parent))",
  "os.environ['HOME']='/tmp/forged-gui-home'",
  "os.environ['XDG_STATE_HOME']='/tmp/untrusted-gui-state'",
  "spec=importlib.util.spec_from_file_location('rc_kde_native_state',p)",
  "mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)",
  "expected=Path(pwd.getpwuid(os.getuid()).pw_dir)/'.local/state/chatgpt-remote-commander'",
  "assert mod.native_owner_state_directory()==expected",
  "runtime=mod.Runtime(None,Exception,lambda:False)",
  "assert runtime.state==expected",
  "print('KDE_NATIVE_OWNER_STATE_PINNED_PASS')"
 ].join('\n');
 const result=spawnSync('/usr/bin/python3',['-I','-B','-c',py,source],{
  encoding:'utf8',timeout:5000
 });
 assert.equal(result.status,0,result.stderr||result.error?.message);
 assert.match(result.stdout,/KDE_NATIVE_OWNER_STATE_PINNED_PASS/);
});
