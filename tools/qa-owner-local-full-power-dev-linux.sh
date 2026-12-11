#!/usr/bin/env bash
# Disposable Core 0.12 local developer acceptance. No production Tunnel touched.
set -euo pipefail
test "$(uname -s)" = Linux && test "$(id -u)" -gt 0
root="$(cd "$(dirname "$0")/.." && pwd)"
nodebin=/usr/lib/chatgpt-remote-commander/runtime/node
source_config="$HOME/.local/state/chatgpt-remote-commander/profiles/default-v012/config.json"
q="$(mktemp -d /tmp/rc012-ownerlocal-e2e.XXXXXX)"
chmod 700 "$q"
pid=''
profile="dev54qa$$"
sock="/run/user/$(id -u)/rc012-owner-dev-$profile.sock"
cleanup(){
 if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null;then kill -TERM "$pid";wait "$pid" 2>/dev/null || true;fi
 test ! -e "$sock" || echo LOCAL_DEV_SOCKET_NOT_CLEAN >&2
 rm -rf -- "$q"
}
trap cleanup EXIT
test ! -e "$sock" && test -f "$source_config"
mkdir -p "$q/app"
tar -C "$root" --exclude=.git --exclude=var --exclude=node_modules -cf - . | tar -C "$q/app" -xf -
port="$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")"
python3 - "$source_config" "$q/app/config.json" "$q" "$port" "$profile" <<'PY'
import json,sys
src,dest,root,port,profile=sys.argv[1:]
d=json.load(open(src))
d.update({'host':'127.0.0.1','port':int(port),
 'instance':{'profile':profile,'isolated':True},
 'allowedRoots':[root],'runtimeState':root+'/runtime.json',
 'auditLog':root+'/audit.jsonl',
 'durableWorkflows':{'enabled':False},
 'browserCompanionMonitor':{'enabled':False},
 'autoUpdate':{'enabled':False,'zeroDowntime':False},
  'ownerLocalDevelopmentIpc':{'enabled':True}})
with open(dest,'w') as out:json.dump(d,out,indent=2)
PY
chmod 600 "$q/app/config.json"
(
 cd "$q/app"
 exec env -u REMOTE_COMMANDER_PRIVATE_BOOTSTRAP_MODULE \
 REMOTE_COMMANDER_CONFIG="$q/app/config.json" \
 COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS=1 \
 "$nodebin" src/server-v0.3.mjs > "$q/server.log" 2>&1
) &
pid=$!
for i in $(seq 1 65);do
 if [ -S "$sock" ];then break;fi
 if ! kill -0 "$pid" 2>/dev/null;then echo LOCAL_DEV_CORE_EXITED;tail -22 "$q/server.log";exit 13;fi
 sleep 0.2
done
test -S "$sock"
call(){
 curl -fsS --max-time 12 --unix-socket "$sock" -H 'Content-Type: application/json' \
 -d "$1" http://localhost/mcp
}
call '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' > "$q/catalog.json"
python3 - "$q/catalog.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
names=[t['name'] for t in d['result']['tools']]
assert {'system_status','run_shell','gui_status','read_text'}<=set(names)
print('REAL_CORE_LOCAL_DEV_CATALOG_COUNT',len(names))
PY
call '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"system_status","arguments":{}}}' > "$q/status.json"
python3 - "$q/status.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert 'result' in d and 'error' not in d,d
print('REAL_CORE_LOCAL_DEV_SYSTEM_STATUS_PASS')
PY
call '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_shell","arguments":{"command":"printf RC012_DEV_OWNER_EXECUTION_OK","timeoutMs":5000,"requestId":"rc012-owner-dev-smoke-001"}}}' > "$q/shell.json"
python3 - "$q/shell.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));r=d.get('result')
assert isinstance(r,dict),str(d)[:900]
print('RUN_SHELL_RESPONSE_KEYS',sorted(r.keys()))
texts=[x.get('text','') for x in r.get('content',[]) if isinstance(x,dict)]
texts.append(str(r.get('structuredContent',{})))
body='\n'.join(texts)
assert 'RC012_DEV_OWNER_EXECUTION_OK' in body and not r.get('isError'),str(r)[:1200]
print('REAL_CORE_LOCAL_DEV_RUN_SHELL_PASS')
PY
code="$(curl -sS --max-time 5 -o "$q/tcp.json" -w '%{http_code}' -H 'Content-Type: application/json' \
 -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "http://127.0.0.1:$port/mcp")"
test "$code" = 403
echo REAL_CORE_UNAUTHENTICATED_TCP_QUARANTINED_403
echo RC012_LOCAL_DEV_FULL_POWER_REAL_CORE_PASS
