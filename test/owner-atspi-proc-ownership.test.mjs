import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';

const source=fileURLToPath(new URL('../tools/owner-atspi-semantic.py',import.meta.url));

test('AT-SPI proc PID path comes only from kernel-enumerated directory names',()=>{
 const code=fs.readFileSync(source,'utf8');
 assert.match(code,/with os\.scandir\(root_fd\) as entries:/);
 assert.match(code,/process_name = name/);
 assert.match(code,/os\.open\(process_name, directory_flags \| os\.O_NONBLOCK,/);
 assert.doesNotMatch(code,/os\.open\(str\(pid\)/);
 assert.match(code,/entry\.name/);
 assert.match(code,/int\(name\) == pid/);
});
test('AT-SPI owner PID is admitted only via pinned no-follow procfs directory',{
  skip:process.platform!=='linux'
},()=>{
  const py=[
    'import importlib.util,os,sys,types',
    'from unittest.mock import patch',
    'gi=types.ModuleType("gi")',
    'gi.require_version=lambda *args:None',
    'repo=types.ModuleType("gi.repository")',
    'repo.Atspi=object()',
    'gi.repository=repo',
    'sys.modules["gi"]=gi',
    'sys.modules["gi.repository"]=repo',
    'p=sys.argv[1]',
    'spec=importlib.util.spec_from_file_location("rc_owner_atspi_pid",p)',
    'mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)',
    'original_open=os.open',
    'with patch.object(mod.os,"open",wraps=original_open) as opened:',
    '    for bad in ("../self", "1", True, False, None, -1, 0, 2147483648):',
    '        try:mod.assert_owner_pid(bad)',
    '        except ValueError as exc:assert str(exc)=="ATSPI_PID_INVALID"',
    '        else:raise AssertionError("unsafe PID admitted")',
    '    assert opened.call_count==0, "invalid PIDs must not access filesystem"',
    '    mod.assert_owner_pid(os.getpid())',
    '    assert opened.call_count==2',
    '    root=opened.call_args_list[0]',
    '    child=opened.call_args_list[1]',
    '    assert root.args[0]=="/proc"',
    '    flags=os.O_DIRECTORY|os.O_NOFOLLOW',
    '    assert (root.args[1] & flags)==flags',
    '    assert child.args[0]==str(os.getpid())',
    '    assert child.kwargs["dir_fd"]==root.return_value or isinstance(child.kwargs["dir_fd"],int)',
    '    assert (child.args[1] & flags)==flags',
    'with patch.object(mod.os,"fstat",return_value=types.SimpleNamespace(st_uid=os.geteuid()+1)):',
    '    try:mod.assert_owner_pid(os.getpid())',
    '    except ValueError as exc:assert str(exc)=="ATSPI_OWNER_UID_MISMATCH"',
    '    else:raise AssertionError("different UID was admitted")',
    'try:mod.assert_owner_pid(2147483647)',
    'except ValueError as exc:assert str(exc)=="ATSPI_OWNER_PID_UNAVAILABLE"',
    'else:raise AssertionError("nonexistent PID admitted")',
    'print("ATSPI_PINNED_PROC_OWNER_UID_PASS")'
  ].join('\n');
  const r=spawnSync('/usr/bin/python3',['-I','-B','-c',py,source],{encoding:'utf8',timeout:5000});
  assert.equal(r.status,0,r.error?.message||r.stderr||r.stdout);
  assert.match(r.stdout,/ATSPI_PINNED_PROC_OWNER_UID_PASS/);
});
