#!/usr/bin/env bash
# Build one native dpkg-managed Commander installation shared by Linux profiles.
# This is a source QA artifact, NOT a signed Stable release or permission grant.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
OUT="$ROOT/dist/installer/Remote-Commander-Linux-amd64.deb"
NODE_VERSION=26.14.0
NODE_ASSET="node-v$NODE_VERSION-linux-x64.tar.xz"
NODE_SHA256=9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1
PACKAGE_DIR=/usr/lib/chatgpt-remote-commander
for executable in git node curl tar unzip sha256sum dpkg-deb python3; do
  command -v "$executable" >/dev/null || { echo "Missing native package build prerequisite $executable" >&2; exit 2; }
done
OUT="$(node "$ROOT/tools/native-package-output-guard.mjs" "$ROOT" "$OUT")"
test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64 || {
  echo 'NATIVE_LINUX_PACKAGE_REQUIRES_LINUX_AMD64' >&2; exit 2;
}
# Git can report a dirty worktree when an older CRLF blob is checked out
# under a newer eol=lf attribute despite exact on-disk blob parity.
# Accept ONLY byte-for-byte identity with HEAD; never permit staged changes,
# added/untracked files, renames, symlinks or actual dirty source.
python3 - "$ROOT" <<'SOURCE_GUARD'
import os, pathlib, subprocess, sys
root=pathlib.Path(sys.argv[1]).resolve()
def deny():
    print('NATIVE_LINUX_PACKAGE_REQUIRES_CLEAN_SOURCE',file=sys.stderr)
    sys.exit(3)
try:
    state=subprocess.check_output(
        ['git','-C',str(root),'status','--porcelain=v1','-z','--untracked-files=all'],
        timeout=12
    )
    records=[r for r in state.split(b'\0') if r]
    if len(records)>16: deny()
    for item in records:
        if len(item)<4 or item[:2]!=b' M' or item[2:3]!=b' ': deny()
        rel=os.fsdecode(item[3:])
        target=root/rel
        if not target.is_file() or target.is_symlink() or target.stat().st_size>1048576: deny()
        if not target.resolve().is_relative_to(root): deny()
        raw=subprocess.check_output(['git','-C',str(root),'show','HEAD:'+rel],timeout=12)
        if raw!=target.read_bytes(): deny()
    if records:
        print('NATIVE_GIT_ATTRIBUTES_EXACT_BLOB_PASS files='+str(len(records)))
except (OSError,ValueError,subprocess.CalledProcessError,subprocess.TimeoutExpired):
    deny()
SOURCE_GUARD
HEAD="$(git -C "$ROOT" rev-parse HEAD^{commit})"
EPOCH="$(git -C "$ROOT" show -s --format=%ct HEAD)"
VERSION="$(node -p 'require(process.argv[1]).version' "$ROOT/package.json")"
DEB_VERSION="${VERSION/-dev./~dev.}"
node - "$ROOT" "$VERSION" <<'NODE'
const [root,version]=process.argv.slice(2);
const {inspectNativeBuildIdentity}=require(require('node:path').join(root,'packaging/unified/native-build-identity.cjs'));
if(inspectNativeBuildIdentity(root).version!==version)process.exit(1);
NODE
[[ ! -e "$OUT" && ! -L "$OUT" ]] || {
  echo 'NATIVE_LINUX_PACKAGE_OUTPUT_ALREADY_EXISTS' >&2; exit 5;
}
# Honor the standard owner-selected scratch filesystem. /tmp may be a
# per-user quota-limited tmpfs even when the source/data volume has capacity.
# mktemp still creates a private unpredictable directory; never reuse a path.
STAGE="$(mktemp -d -- "${TMPDIR:-/tmp}/commander-v012-dpkg-build-XXXXXX")"
cleanup(){ rm -rf -- "$STAGE"; }
trap cleanup EXIT INT TERM
DEB="$STAGE/pkg"
APP="$DEB$PACKAGE_DIR/app"
RUNTIME="$DEB$PACKAGE_DIR/runtime"
mkdir -p "$APP" "$RUNTIME" "$DEB/DEBIAN" \
  "$DEB/usr/lib/systemd/user" \
  "$DEB/usr/share/doc/chatgpt-remote-commander" \
  "$DEB$PACKAGE_DIR/tunnel"
# Reuse the ONE reviewed public-Core allowlist, not a second whole-repository
# git archive that could restore optional extensions under /usr/lib/.../app.
# Prepare is source-pinned and rebuilds the derived stage from the exact HEAD.
node "$ROOT/packaging/unified/prepare.mjs"
PUBLIC_CORE="$ROOT/packaging/unified/.stage/core"
cp -a -- "$PUBLIC_CORE/." "$APP/"
node - "$ROOT" "$PUBLIC_CORE" "$APP" "$HEAD" <<'PUBLIC_CORE_VERIFY'
const fs=require('node:fs'),path=require('node:path');
const [repo,stage,installed,head]=process.argv.slice(2);
const {validateCore}=require(path.join(repo,'packaging/unified/pilot-runtime.cjs'));
const staged=validateCore(stage,{buildOnly:true}),native=validateCore(installed,{buildOnly:true});
const expectedTree=require('node:child_process').execFileSync('git',
 ['-C',repo,'rev-parse','HEAD^{tree}'],{encoding:'utf8'}).trim();
const files=Object.keys(staged.files);
if(staged.head!==head||native.head!==head||staged.tree!==expectedTree
 ||native.tree!==expectedTree||staged.count!==native.count
 ||files.some(p=>p==='extensions'||p.startsWith('extensions/'))
 ||JSON.stringify(staged.files)!==JSON.stringify(native.files)
 ||fs.existsSync(path.join(installed,'extensions')))
 throw Error('RC012_NATIVE_PUBLIC_CORE_SOURCE_MISMATCH');
console.log('RC012_NATIVE_PUBLIC_CORE_ALLOWLIST_PASS files='+files.length+
 ' optionalExtensions=0');
PUBLIC_CORE_VERIFY
test "$(node -p 'require(process.argv[1]).version' "$APP/package.json")" = "$VERSION"
# Every build of the single v0.12 Linux product MUST contain the real protected
# Core + J01 + signed Worker implementation. Version strings alone are not proof.
for rel in \
 src/server-v0.3.mjs src/v012-private-core-runtime.mjs \
 src/v012-owner-native-host-lease-bootstrap.mjs \
 src/v012-host-global-operation-lease.mjs \
 src/v012-windows-host-global-lease-acl.mjs \
 src/v2-private-pair-mcp-http-ingress.mjs \
 src/v2-private-tunnel-https-gateway.mjs \
 src/v2-private-pair-operation-gate.mjs \
 src/v2-private-signed-worker-grant-adapter.mjs \
 src/v101-private-pair-native-owner-stack.mjs \
 src/native-owner-session-provider-linux.mjs \
 src/native-tunnel-attestor.mjs; do
  [[ -f "$APP/$rel" && ! -L "$APP/$rel" && -s "$APP/$rel" ]] || {
    echo "RC012_PROTECTED_NATIVE_CORE_REQUIRED_FILE_MISSING $rel" >&2; exit 4;
  }
done
BASE="https://nodejs.org/dist/v$NODE_VERSION"
# Refresh an expired signed CDN redirect only for HTTP 618. The origin,
# immutable Node version and SHA256 manifest/archive pins remain unchanged.
download_pinned_node() {
  local url="$1" dest="$2" seconds="$3" attempt status
  case "$url" in
    "$BASE/SHASUMS256.txt"|"$BASE/$NODE_ASSET") ;;
    *) echo 'NODE_PINNED_DOWNLOAD_URL_DENIED' >&2; return 8 ;;
  esac
  for attempt in 1 2 3; do
    if status="$(curl --fail --silent --show-error --location --retry 2 \
      --connect-timeout 6 --max-time "$seconds" --write-out '%{http_code}' \
      --output "$dest" "$url")"; then
      [[ "$status" == 200 ]] || { echo NODE_DOWNLOAD_STATUS_UNEXPECTED >&2; return 8; }
      return 0
    fi
    if [[ "$status" != 618 || "$attempt" -eq 3 ]]; then
      echo 'NODE_PINNED_DOWNLOAD_FAILED' >&2; return 8
    fi
    rm -f -- "$dest"
  done
}
download_pinned_node "$BASE/SHASUMS256.txt" "$STAGE/SHASUMS256.txt" 75
actual_manifest_line="$(grep -E "^[a-f0-9]{64}  $NODE_ASSET$" "$STAGE/SHASUMS256.txt")"
test "$actual_manifest_line" = "$NODE_SHA256  $NODE_ASSET" || {
  echo 'NODE_OFFICIAL_MANIFEST_PIN_MISMATCH' >&2; exit 6;
}
download_pinned_node "$BASE/$NODE_ASSET" "$STAGE/$NODE_ASSET" 180
printf '%s  %s\n' "$NODE_SHA256" "$STAGE/$NODE_ASSET" | sha256sum -c --status || {
  echo 'NODE_RUNTIME_SHA_MISMATCH' >&2; exit 7;
}
tar -xJf "$STAGE/$NODE_ASSET" --strip-components=2 -C "$RUNTIME" \
  "node-v$NODE_VERSION-linux-x64/bin/node"
tar -xJf "$STAGE/$NODE_ASSET" --strip-components=1 -C "$RUNTIME" \
  "node-v$NODE_VERSION-linux-x64/LICENSE"
chmod 755 "$RUNTIME/node"
test "$("$RUNTIME/node" --version)" = "v$NODE_VERSION"
# Reuse the one official SHA-pinned installer rather than maintaining a second downloader.
# This bundles the already accepted tunnel client with license/SBOM, but never enrolls
# a credential, opens a public listener, or starts a service as part of dpkg installation.
TUNNEL_VERSION="$(node "$APP/tools/json-field.mjs" --file "$APP/tools/tunnel-client-pin.json" --field version)"
TUNNEL_UPSTREAM="$(node "$APP/tools/json-field.mjs" --file "$APP/tools/tunnel-client-pin.json" --field upstreamCommit)"
[[ "$TUNNEL_VERSION" == 0.0.21 && "$TUNNEL_UPSTREAM" == 714f2d67844b660af25754f1d19b0360b346b13b ]] || {
  echo 'NATIVE_TUNNEL_UNAPPROVED_PIN' >&2; exit 8;
}
/bin/bash "$APP/tools/install-tunnel-client-linux.sh" --install-dir "$STAGE/tunnel-download"
TUNNEL_SRC="$STAGE/tunnel-download/tools/tunnel-client-v${TUNNEL_VERSION}-linux-amd64"
TUNNEL="$DEB$PACKAGE_DIR/tunnel"
for name in tunnel-client cloudflared LICENSE NOTICE; do
  [[ -f "$TUNNEL_SRC/$name" && ! -L "$TUNNEL_SRC/$name" ]] || {
    echo "NATIVE_TUNNEL_MISSING_ASSET $name" >&2; exit 8;
  }
done
cp -a -- "$TUNNEL_SRC/." "$TUNNEL/"
[[ "$("$TUNNEL/tunnel-client" --version)" == "$TUNNEL_VERSION+$TUNNEL_UPSTREAM"* ]] || {
  echo 'NATIVE_TUNNEL_BINARY_PROVENANCE_MISMATCH' >&2; exit 8;
}
install -m 0644 "$STAGE/tunnel-download/var/tunnel-client-installed.json" \
  "$DEB/usr/share/doc/chatgpt-remote-commander/tunnel-client-provenance.json"
cat > "$DEB/DEBIAN/control" <<EOF
Package: chatgpt-remote-commander
Version: $DEB_VERSION
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Remote Commander maintainers
Depends: libc6 (>= 2.31), ca-certificates, curl (>= 7.68)
Recommends: python3, python3-pil, python3-gi, gir1.2-gdkpixbuf-2.0, xdotool, x11-utils
Description: Single native Remote Commander application core (V0.12 QA)
 One dpkg-owned immutable code and Node runtime for all local profiles.
 Native owner admission, authenticated G1/J01 and fleet approval are
 required before any privileged profile is activated.
EOF
cat > "$DEB/usr/lib/systemd/user/chatgpt-remote-commander@.service" <<'USERUNIT'
[Unit]
Description=Remote Commander shared native core for owner profile %i
After=network-online.target
ConditionPathExists=%h/.local/state/chatgpt-remote-commander/profiles/%i/config.json
[Service]
Type=simple
Environment=HOME=%h
Environment=PATH=/usr/bin:/bin:/usr/sbin:/sbin
Environment=REMOTE_COMMANDER_CONFIG=%h/.local/state/chatgpt-remote-commander/profiles/%i/config.json
Environment=COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS=1
UnsetEnvironment=NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS NODE_V8_COVERAGE LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_LIBRARY_PATH BASH_ENV ENV PYTHONPATH PYTHONHOME PERL5OPT RUBYOPT
WorkingDirectory=%h
ExecStartPre=/usr/lib/chatgpt-remote-commander/runtime/node /usr/lib/chatgpt-remote-commander/native-config-preflight.mjs
ExecStart=/usr/lib/chatgpt-remote-commander/runtime/node /usr/lib/chatgpt-remote-commander/app/src/server-v0.3.mjs
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
UMask=0077
Restart=on-failure
RestartSec=5
[Install]
WantedBy=default.target
USERUNIT
# An opt-in, per-owner tunnel service reuses the same native installation.
# No tunnel is activated during package installation; the owner must first enroll
# a valid same-owner profile and credential and explicitly enable its user unit.
cat > "$DEB/usr/lib/systemd/user/chatgpt-remote-commander-tunnel@.service" <<'TUNNELUNIT'
[Unit]
Description=Remote Commander private tunnel for owner profile %i
After=network-online.target chatgpt-remote-commander@%i.service
Wants=network-online.target
ConditionPathExists=%h/.config/tunnel-client/%i.yaml
ConditionPathExists=%h/.config/chatgpt-remote-commander/credentials/%i.key

[Service]
Type=simple
Environment=HOME=%h
Environment=PATH=/usr/bin:/bin:/usr/sbin:/sbin
UnsetEnvironment=NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS NODE_V8_COVERAGE LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH DYLD_FALLBACK_LIBRARY_PATH BASH_ENV ENV PYTHONPATH PYTHONHOME PERL5OPT RUBYOPT
LoadCredential=api-key:%h/.config/chatgpt-remote-commander/credentials/%i.key
ExecStart=/usr/lib/chatgpt-remote-commander/tunnel/native-tunnel-launch.sh %i
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
UMask=0077
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
TUNNELUNIT
cat > "$DEB$PACKAGE_DIR/tunnel/native-tunnel-launch.sh" <<'TUNNELLAUNCH'
#!/bin/sh
# systemd LoadCredential scopes the pre-existing owner key to this user service.
set -eu
umask 077
profile="${1:-}"
case "$profile" in
  ''|*[!A-Za-z0-9._-]*) echo 'NATIVE_TUNNEL_INVALID_PROFILE' >&2; exit 2;;
esac
[ "${#profile}" -le 64 ] || { echo 'NATIVE_TUNNEL_INVALID_PROFILE' >&2; exit 2; }
config_dir="${HOME:?}/.config/tunnel-client"
[ -f "$config_dir/$profile.yaml" ] || { echo 'NATIVE_TUNNEL_PROFILE_MISSING' >&2; exit 2; }
credential="${CREDENTIALS_DIRECTORY:-}/api-key"
[ -n "${CREDENTIALS_DIRECTORY:-}" ] && [ -r "$credential" ] || {
  echo 'NATIVE_TUNNEL_CREDENTIAL_MISSING' >&2; exit 2;
}
# Keep the key in systemd LoadCredential. The supervised child alone reads
# the credential; the parent does not export it into a shell environment.
exec /usr/lib/chatgpt-remote-commander/runtime/node \
  /usr/lib/chatgpt-remote-commander/tunnel/native-tunnel-supervisor-linux.mjs \
  "$profile"
TUNNELLAUNCH
chmod 755 "$DEB$PACKAGE_DIR/tunnel/native-tunnel-launch.sh"
install -m 0644 "$APP/src/native-tunnel-supervisor-linux.mjs" \
  "$DEB$PACKAGE_DIR/tunnel/native-tunnel-supervisor-linux.mjs"
install -m 0644 "$APP/src/tunnel-child-environment.mjs" \
  "$DEB$PACKAGE_DIR/tunnel/tunnel-child-environment.mjs"
install -m 0644 "$APP/src/platform.mjs" \
  "$DEB$PACKAGE_DIR/tunnel/platform.mjs"
install -m 0644 "$APP/src/pinned-file-read-sync.mjs" \
  "$DEB$PACKAGE_DIR/tunnel/pinned-file-read-sync.mjs"
cat > "$DEB$PACKAGE_DIR/native-config-preflight.mjs" <<'PREFLIGHT'
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const fail=code=>{throw Error(code)};
const file=process.env.REMOTE_COMMANDER_CONFIG;
if(process.env.COMMANDER_ONE_REQUIRE_TRUSTED_INGRESS!=='1')fail('NATIVE_G1_TRUSTED_INGRESS_REQUIRED');
if(typeof file!=='string'||!path.isAbsolute(file)||path.resolve(file)!==file)
  fail('NATIVE_PROFILE_CONFIG_REQUIRED');
const home=fs.realpathSync(os.homedir());
const profiles=path.join(home,'.local','state','chatgpt-remote-commander','profiles');
const relative=path.relative(profiles,file);
if(!relative||relative.startsWith('..')||path.isAbsolute(relative)
  ||path.basename(file)!=='config.json')
  fail('NATIVE_PROFILE_CONFIG_LOCATION_INVALID');
const profile=path.basename(path.dirname(file));
if(!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(profile))
  fail('NATIVE_PROFILE_ID_INVALID');
const uid=process.getuid?.();
const parent=path.dirname(file);
const parentStat=fs.lstatSync(parent);
const configStat=fs.lstatSync(file);
if(parentStat.isSymbolicLink()||!parentStat.isDirectory()||parentStat.uid!==uid
  ||(parentStat.mode&0o077)!==0)
  fail('NATIVE_PROFILE_DIRECTORY_NOT_PRIVATE');
if(configStat.isSymbolicLink()||!configStat.isFile()||configStat.uid!==uid
  ||(configStat.mode&0o077)!==0||fs.realpathSync(file)!==file)
  fail('NATIVE_PROFILE_CONFIG_NOT_PRIVATE');
const c=JSON.parse(fs.readFileSync(file,'utf8'));
if(c.instance?.profile!==profile)fail('NATIVE_PROFILE_ID_MISMATCH');
if(!Number.isSafeInteger(c.port)||c.port<1024||c.port>65535)
  fail('NATIVE_PROFILE_PORT_INVALID');
if(!['127.0.0.1','::1'].includes(c.host))
  fail('NATIVE_LOOPBACK_REQUIRED');
const managed='/usr/lib/chatgpt-remote-commander';
function outsideManaged(p,key){
  if(typeof p!=='string'||!path.isAbsolute(p)||path.resolve(p)!==p)
    fail('NATIVE_MUTABLE_STATE_PATH_REQUIRED_'+key);
  const rel=path.relative(managed,p);
  if(rel===''||(!rel.startsWith('..')&&!path.isAbsolute(rel)))
    fail('NATIVE_MUTABLE_STATE_INSIDE_MANAGED_CODE_'+key);
}
for(const key of ['runtimeState','auditLog'])outsideManaged(c[key],key);
for(const [section,key] of [['durableDelivery','directory'],['asyncOperations','stateDir']]){
  const value=c[section]?.[key];
  if(value!==undefined)outsideManaged(value,section+'_'+key);
}
console.log('NATIVE_PROFILE_CONFIG_PREFLIGHT_PASS');
PREFLIGHT
cat > "$DEB/usr/share/doc/chatgpt-remote-commander/README.txt" <<'DOC'
One shared, dpkg-managed Remote Commander Core for all owner profiles.

Profile config: ~/.local/state/chatgpt-remote-commander/profiles/PROFILE/config.json
The included systemd USER template starts the same immutable Core for a profile:
  systemctl --user daemon-reload
  systemctl --user enable --now chatgpt-remote-commander@PROFILE.service

The package also includes the SHA-pinned tunnel-client and its license, NOTICE
and SBOM. It does not create tunnel credentials or enable the tunnel user service.
After separate same-owner profile enrollment and native G1/J01 acceptance:
  systemctl --user enable --now chatgpt-remote-commander-tunnel@PROFILE.service
Both user units stay disabled until the owner explicitly enables them.

The package does not migrate credentials/configuration, stop old services, enable
any service, grant FULL_POWER, or approve G1/J01. Keep existing profile services
running until each replacement has an authenticated canary and rollback proof.
DOC
cat > "$DEB/usr/share/doc/chatgpt-remote-commander/release-identity.txt" <<EOF
version=$VERSION
sourceCommit=$HEAD
sourceTree=$(git -C "$ROOT" rev-parse HEAD^{tree})
nativePackage=amd64
tunnelClientVersion=$TUNNEL_VERSION
tunnelClientSha256=$(sha256sum "$TUNNEL/tunnel-client" | cut -d' ' -f1)
tunnelAutoStart=false
installation=dpkg-managed-single-codebase
serviceAutoStart=false
publisherProvenance=not-accepted
releasePromotion=NoPromote
profileIsolation=systemd-user-instance-per-owner
autoStart=false
EOF
# One deterministic code installation. All user profiles reuse the same source.
find "$DEB" -type d -exec chmod 755 {} +
find "$DEB" -type f ! -path '*/DEBIAN/*' -exec chmod a+r {} +
find "$DEB" -type f ! -path '*/DEBIAN/*' -perm /111 -exec chmod a+x {} +
# dpkg root:root must NEVER install group/world writable Core or resources.
find "$DEB" -type f -exec chmod go-w {} +
SOURCE_DATE_EPOCH="$EPOCH" dpkg-deb --root-owner-group --build "$DEB" "$STAGE/Remote-Commander-Linux-amd64.deb" >/dev/null
python3 "$ROOT/tools/verify-native-package-permissions.py" "$STAGE/Remote-Commander-Linux-amd64.deb"
dpkg-deb --field "$STAGE/Remote-Commander-Linux-amd64.deb" Package Version Architecture
dpkg-deb --contents "$STAGE/Remote-Commander-Linux-amd64.deb" |
  grep -E 'native-config-preflight.mjs|systemd/(system|user)/chatgpt-remote-commander.*service|app/src/server-v0.3.mjs|runtime/node$|tunnel/tunnel-client$|tunnel/LICENSE$'
mkdir -p "$(dirname "$OUT")"
# Recheck parent components after creation and before the no-clobber move.
OUT="$(node "$ROOT/tools/native-package-output-guard.mjs" "$ROOT" "$OUT")"
EXPECTED_PACKAGE_SHA256="$(sha256sum "$STAGE/Remote-Commander-Linux-amd64.deb" | cut -d' ' -f1)"
mv -n -- "$STAGE/Remote-Commander-Linux-amd64.deb" "$OUT"
FINAL_PACKAGE_SHA256="$(node "$ROOT/tools/native-package-output-verify.mjs" "$ROOT" "$OUT" "$EXPECTED_PACKAGE_SHA256")"
echo "NATIVE_LINUX_QA_PACKAGE_PASS commit=$HEAD version=$VERSION package=$OUT sha256=$FINAL_PACKAGE_SHA256 installed=false nativeServiceStarted=false"
