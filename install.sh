#!/usr/bin/env bash
set -euo pipefail
# A root-only bootstrap must keep its *public* Core and Node executable
# traversable by the dedicated unprivileged qualification account.
# User-local installs and all private state retain owner-only defaults.
if (( EUID == 0 )); then umask 022; else umask 077; fi

REPO_URL="${REMOTE_COMMANDER_REPO_URL:-https://github.com/GOD13emad/ChatGPTRemoteCommander.git}"
INSTALL_DIR="${HOME}/.local/share/ChatGPTRemoteCommander"
POWER_MODE=0
STANDARD_MODE=0
DISABLE_CAPS=()
ENABLE_CAPS=()
BROWSER_EXECUTABLE=""
BROWSER_PROFILE_ROOT=""
START_SERVER=0
INSTALL_PREREQS=0
SKIP_TUNNEL_CLIENT=0
SKIP_CUA_DRIVER=0
SOURCE_REF="${REMOTE_COMMANDER_SOURCE_REF:-v0.12.0}"
EXPECTED_COMMIT="${REMOTE_COMMANDER_EXPECTED_COMMIT:-}"
CURL_CONNECT_TIMEOUT="${REMOTE_COMMANDER_CURL_CONNECT_TIMEOUT:-15}"
CURL_MAX_TIME="${REMOTE_COMMANDER_CURL_MAX_TIME:-180}"

usage() {
  cat <<'USAGE'
Usage: install.sh [options]
  --install-dir PATH        Install/update directory
  --install-prerequisites   Refresh OS packages and signed latest compatible Node LTS (native sudo consent)
  --power-mode              Enable Full Power: all current/future capabilities unless explicitly disabled
  --standard-mode           Explicitly select Standard mode
  --disable-capability CAP  Explicit capability opt-out (repeatable)
  --enable-capability CAP   Explicit capability opt-in (repeatable)
  --start-server            Start MCP server with nohup after validation
  --skip-tunnel-client      Skip tunnel-client download; verify the existing pinned binary
  --skip-cua-driver         Skip CUA Driver download; verify the existing pinned binary
  --source-ref REF          Git ref to install (default: v0.12.0)
  --expected-commit SHA     Require the fetched ref to peel to this exact 40-hex commit
  -h, --help                Show help
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --install-prerequisites) INSTALL_PREREQS=1; shift ;;
    --power-mode) POWER_MODE=1; shift ;;
    --standard-mode) STANDARD_MODE=1; shift ;;
    --disable-capability) DISABLE_CAPS+=("$2"); shift 2 ;;
    --enable-capability) ENABLE_CAPS+=("$2"); shift 2 ;;
    --start-server) START_SERVER=1; shift ;;
    --skip-tunnel-client) SKIP_TUNNEL_CLIENT=1; shift ;;
    --skip-cua-driver) SKIP_CUA_DRIVER=1; shift ;;
    --source-ref) SOURCE_REF="$2"; shift 2 ;;
    --expected-commit) EXPECTED_COMMIT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done
[[ "$POWER_MODE" == 0 || "$STANDARD_MODE" == 0 ]] || { echo "Use only one of --power-mode or --standard-mode" >&2; exit 2; }
[[ "$SOURCE_REF" =~ ^[A-Za-z0-9._/-]{1,128}$ ]] || { echo "Invalid --source-ref" >&2; exit 2; }
[[ -z "$EXPECTED_COMMIT" || "$EXPECTED_COMMIT" =~ ^[0-9a-fA-F]{40}$ ]] || { echo "Invalid --expected-commit SHA" >&2; exit 2; }
[[ "$CURL_CONNECT_TIMEOUT" =~ ^[1-9][0-9]{0,3}$ ]] || { echo "REMOTE_COMMANDER_CURL_CONNECT_TIMEOUT must be a positive integer" >&2; exit 2; }
[[ "$CURL_MAX_TIME" =~ ^[1-9][0-9]{0,4}$ ]] || { echo "REMOTE_COMMANDER_CURL_MAX_TIME must be a positive integer" >&2; exit 2; }
need() { command -v "$1" >/dev/null 2>&1; }
curl_fetch() {
  curl --fail --silent --show-error --location \
    --connect-timeout "$CURL_CONNECT_TIMEOUT" \
    --max-time "$CURL_MAX_TIME" "$@"
}

install_os_packages() {
  [[ "$INSTALL_PREREQS" == "1" ]] || return 0
  local sudo_cmd=""
  if [[ "$(id -u)" != "0" ]]; then
    need sudo || { echo "sudo is required to install OS packages" >&2; exit 1; }
    sudo_cmd="sudo"
  fi
  if need apt-get; then
    # APT owns dependency resolution and effects. Retry only catalog refresh,
    # never a possibly partial package transaction. Native sudo is retained.
    local native_arch
    native_arch="$(dpkg --print-architecture)" || return 1
    [[ "$native_arch" =~ ^[a-z0-9][a-z0-9-]{0,31}$ && "$native_arch" != all ]] || return 1
    local attempt=1
    local -a packages=(git curl unzip tar xz-utils ca-certificates python3 gpgv libx11-6 libxi6 libxkbcommon0 libatomic1)
    while ! $sudo_cmd apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update; do
      if (( attempt == 3 )); then
        echo 'APT_BOOTSTRAP_CATALOG_REFRESH_FAILED' >&2
        return 1
      fi
      sleep "$((attempt * 4))" || return 1
      attempt=$((attempt + 1))
    done
    local plan
    plan="$($sudo_cmd env LC_ALL=C apt-get --simulate --no-remove --no-install-recommends install -- "${packages[@]}")" || return 1
    if grep -Eq '^(Remv|Purg)[[:space:]]' <<< "$plan"; then
      echo 'APT_BOOTSTRAP_REMOVAL_REJECTED' >&2
      return 1
    fi
    if ! $sudo_cmd apt-get -o Acquire::Retries=3 --no-remove --no-install-recommends install -y -- "${packages[@]}"; then
      echo 'APT_BOOTSTRAP_EFFECT_RECONCILIATION_REQUIRED' >&2
      return 1
    fi
    local pkg rows
    for pkg in "${packages[@]}"; do
      rows="$(dpkg-query -W -f='${Package}|${Architecture}|${Status}|${Version}\n' -- "$pkg")" || return 1
      # Select exactly one native or architecture-independent record; foreign
      # instances cannot satisfy readiness. Reject malformed or ambiguous rows.
      if ! awk -F '|' -v name="$pkg" -v native="$native_arch" '
        NF != 4 || $1 != name || $2 !~ /^[a-z0-9][a-z0-9-]*$/ || length($2) > 32 || seen[$2]++ || $3 == "" { bad=1; next }
        $2 == native || $2 == "all" { count++; if ($3 != "install ok installed" || $4 !~ /^[A-Za-z0-9.+:~_-]+$/ || length($4) > 128) bad=1 }
        END { exit (bad || count != 1) }
      ' <<< "$rows"; then
        echo "APT_BOOTSTRAP_POSTCONDITION_FAILED: $pkg" >&2
        return 1
      fi
    done
    return 0
  elif need dnf; then
    $sudo_cmd dnf install -y git curl unzip tar xz ca-certificates python3
  elif need yum; then
    $sudo_cmd yum install -y git curl unzip tar xz ca-certificates python3
  elif need zypper; then
    $sudo_cmd zypper --non-interactive refresh
    $sudo_cmd zypper --non-interactive install git curl unzip tar xz ca-certificates python3
  elif need pacman; then
    $sudo_cmd pacman -Sy --needed --noconfirm git curl unzip tar xz ca-certificates python
  else
    echo "Unsupported package manager. Install git curl unzip tar xz python3 manually." >&2
    exit 1
  fi
}

invoke_existing_safe_update() {
  local temp resolved updater
  temp="$(mktemp -d)"
  git -C "$temp" init >/dev/null
  git -C "$temp" remote add origin "$REPO_URL"
  git -C "$temp" fetch --depth 1 --no-tags origin "$SOURCE_REF"
  resolved="$(git -C "$temp" rev-parse 'FETCH_HEAD^{commit}')"
  [[ "$resolved" =~ ^[0-9a-f]{40}$ ]] || { rm -rf "$temp"; echo 'Updater fetched commit is invalid.' >&2; return 1; }
  if [[ -n "$EXPECTED_COMMIT" && "${resolved,,}" != "${EXPECTED_COMMIT,,}" ]]; then
    rm -rf "$temp"
    echo "Updater commit $resolved does not match expected commit $EXPECTED_COMMIT." >&2
    return 1
  fi
  git -C "$temp" checkout --detach "$resolved" >/dev/null
  candidate_version="$(node -e 'process.stdout.write(require(process.argv[1]).version || "")' "$temp/package.json")"
  if [[ "$candidate_version" == 0.12.* ]] &&
     ! (cd "$temp" && node tools/verify-v012-publish-readiness.mjs "$candidate_version" "$SOURCE_REF" >/dev/null 2>&1); then
    rm -rf "$temp"
    echo 'V012_INSTALL_RELEASE_TRAIN_NOT_APPROVED' >&2
    return 1
  fi
  updater="$temp/auto-update-linux.sh"
  [[ -f "$updater" ]] || { rm -rf "$temp"; echo 'Candidate auto-update-linux.sh is missing.' >&2; return 1; }
  chmod +x "$updater"
  local args=(--install-dir "$INSTALL_DIR" --source-ref "$SOURCE_REF" --expected-commit "$resolved" --force)
  [[ "$POWER_MODE" == 1 ]] && args+=(--power-mode)
  [[ "$STANDARD_MODE" == 1 ]] && args+=(--standard-mode)
  local cap
  for cap in "${DISABLE_CAPS[@]}"; do args+=(--disable-capability "$cap"); done
  for cap in "${ENABLE_CAPS[@]}"; do args+=(--enable-capability "$cap"); done
  /bin/bash "$updater" "${args[@]}"
  rm -rf "$temp"
  echo "SAFE_UPDATE_PASS commit=$resolved"
}

install_source() {
  mkdir -p "$(dirname "$INSTALL_DIR")"
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    local dirty resolved current
    dirty="$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=no)"
    [[ -z "$dirty" ]] || { echo "Tracked local changes exist in InstallDir; refusing update." >&2; exit 1; }
    git -C "$INSTALL_DIR" fetch --no-tags origin "$SOURCE_REF"
    resolved="$(git -C "$INSTALL_DIR" rev-parse 'FETCH_HEAD^{commit}')"
    [[ "$resolved" =~ ^[0-9a-f]{40}$ ]] || { echo "Could not peel fetched source ref to a commit." >&2; exit 1; }
    if [[ -n "$EXPECTED_COMMIT" && "${resolved,,}" != "${EXPECTED_COMMIT,,}" ]]; then
      echo "Fetched commit $resolved does not match expected commit $EXPECTED_COMMIT." >&2
      exit 1
    fi
    current="$(git -C "$INSTALL_DIR" rev-parse HEAD 2>/dev/null || true)"
    [[ "$current" =~ ^[0-9a-f]{40}$ ]] || {
      echo "InstallDir contains an incomplete Git checkout with no HEAD. Move/remove that failed installation and retry." >&2
      exit 1
    }
    if [[ "$current" != "$resolved" ]]; then
      git -C "$INSTALL_DIR" merge-base --is-ancestor "$current" "$resolved" || {
        echo "Refusing non-fast-forward update or downgrade." >&2; exit 1;
      }
      git -C "$INSTALL_DIR" checkout --detach "$resolved"
    fi
  elif [[ -e "$INSTALL_DIR" ]]; then
    echo "Install directory exists but is not a Git repository: $INSTALL_DIR" >&2
    exit 1
  else
    local stage resolved
    stage="${INSTALL_DIR}.install.$$"
    rm -rf "$stage"
    mkdir -p "$stage"
    if ! git -C "$stage" init ||
       ! git -C "$stage" remote add origin "$REPO_URL" ||
       ! git -C "$stage" fetch --depth 1 --no-tags origin "$SOURCE_REF"; then
      rm -rf "$stage"
      echo "Failed to initialize/fetch source; incomplete staging checkout removed." >&2
      exit 1
    fi
    resolved="$(git -C "$stage" rev-parse 'FETCH_HEAD^{commit}' 2>/dev/null || true)"
    if [[ ! "$resolved" =~ ^[0-9a-f]{40}$ ]]; then
      rm -rf "$stage"
      echo "Could not peel fetched source ref to a commit; incomplete staging checkout removed." >&2
      exit 1
    fi
    if [[ -n "$EXPECTED_COMMIT" && "${resolved,,}" != "${EXPECTED_COMMIT,,}" ]]; then
      rm -rf "$stage"
      echo "Fetched commit $resolved does not match expected commit $EXPECTED_COMMIT; incomplete staging checkout removed." >&2
      exit 1
    fi
    if ! git -C "$stage" checkout --detach "$resolved"; then
      rm -rf "$stage"
      echo "git checkout failed; incomplete staging checkout removed." >&2
      exit 1
    fi
    mv "$stage" "$INSTALL_DIR"
  fi

  local head
  head="$(git -C "$INSTALL_DIR" rev-parse HEAD)"
  if [[ -n "$EXPECTED_COMMIT" && "${head,,}" != "${EXPECTED_COMMIT,,}" ]]; then
    echo "Installed HEAD $head does not match expected commit $EXPECTED_COMMIT." >&2
    exit 1
  fi
  echo "Source ref: $SOURCE_REF"
  echo "Source commit: $head"
}
node_version_patched() {
  local version="${1:-}"
  if [[ -z "$version" ]]; then version="$(node --version 2>/dev/null)" || return 1; fi
  [[ "$version" =~ ^v(22|24|26)\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  local major="${BASH_REMATCH[1]}"
  local minor=$((10#${BASH_REMATCH[2]}))
  local patch=$((10#${BASH_REMATCH[3]}))
  case "$major" in
    22) (( minor > 23 || (minor == 23 && patch >= 4) )) ;;
    24) (( minor > 22 || (minor == 22 && patch >= 1) )) ;;
    26) (( minor > 12 || (minor == 12 && patch >= 1) )) ;;
    *) return 1 ;;
  esac
}

node_lts_latest_compatible() {
  python3 -c 'import json,re,sys
rows=json.load(sys.stdin); arch=sys.argv[1]; candidates=[]
for row in rows:
 m=re.fullmatch(r"v(22|24|26)\.([0-9]{1,3})\.([0-9]{1,3})",row.get("version",""))
 if m and isinstance(row.get("lts"),str) and arch in row.get("files",[]):
  candidates.append((tuple(map(int,m.groups())),row["version"]))
if not candidates: raise SystemExit("NODE_BOOTSTRAP_NO_QUALIFIED_LTS")
print(max(candidates)[1])' "$1"
}

install_portable_node() {
  # The previous owner-local portable release must be checked BEFORE inherited
  # PATH. An incomplete, replaced or cross-arch node-current is never reused.
  local local_runtime="$INSTALL_DIR/.runtime" current="$INSTALL_DIR/.runtime/node-current"
  local force_upgrade=0
  local prior_local_version=''
  if [[ -e "$current" || -L "$current" ]]; then
    local local_stem local_version local_arch current_arch actual_version
    [[ -d "$local_runtime" && ! -L "$local_runtime" && -L "$current" ]] || {
      echo 'NODE_BOOTSTRAP_CURRENT_CONFLICT' >&2; return 1;
    }
    local_stem="$(readlink -- "$current")" || return 1
    if [[ ! "$local_stem" =~ ^node-(v(22|24|26)\.[0-9]{1,3}\.[0-9]{1,3})-linux-(x64|arm64)$ ]]; then
      echo 'NODE_BOOTSTRAP_CURRENT_CONFLICT' >&2; return 1;
    fi
    local_version="${BASH_REMATCH[1]}"
    local_arch="${BASH_REMATCH[3]}"
    case "$(uname -m)" in
      x86_64|amd64) current_arch=x64 ;;
      aarch64|arm64) current_arch=arm64 ;;
      *) echo 'NODE_BOOTSTRAP_PLATFORM_INVALID' >&2; return 1 ;;
    esac
    if [[ "$local_arch" != "$current_arch" || ! -d "$local_runtime/$local_stem" \
      || -L "$local_runtime/$local_stem" || ! -f "$local_runtime/$local_stem/bin/node" \
      || ! -x "$local_runtime/$local_stem/bin/node" \
      || -L "$local_runtime/$local_stem/bin/node" \
      || ! -x "$local_runtime/$local_stem/bin/npm" \
      || ! -x "$local_runtime/$local_stem/bin/npx" ]]; then
      echo 'NODE_BOOTSTRAP_CURRENT_CONFLICT' >&2; return 1;
    fi
    actual_version="$("$local_runtime/$local_stem/bin/node" --version)" || return 1
    [[ "$actual_version" == "$local_version" ]] || {
      echo 'NODE_BOOTSTRAP_CURRENT_VERSION_MISMATCH' >&2; return 1;
    }
    if node_version_patched "$actual_version"; then
      prior_local_version="$actual_version"
      if [[ "$INSTALL_PREREQS" != 1 ]]; then
        export PATH="$local_runtime/node-current/bin:$PATH"
        echo "Reused owner-local portable Node: $actual_version"
        return 0
      fi
    else
      force_upgrade=1
    fi
    # An old, healthy layout is preserved for an independently verified
    # candidate replacement below; never delete or overwrite the old release.
  fi
  # An explicitly requested prerequisite refresh must consult the upstream
  # current supported LTS catalog even if an old Node is still patched.
  # Without that flag the existing offline / no-upgrade behavior is preserved.
  local latest_version='' node_arch='' index=''
  if [[ "$INSTALL_PREREQS" == 1 ]]; then
    case "$(uname -m)" in
      x86_64|amd64) node_arch=x64 ;;
      aarch64|arm64) node_arch=arm64 ;;
      *) echo 'NODE_BOOTSTRAP_PLATFORM_INVALID' >&2; return 1 ;;
    esac
    index="$(curl_fetch https://nodejs.org/dist/index.json)" || return 1
    latest_version="$(printf '%s' "$index" | node_lts_latest_compatible "linux-$node_arch")" || return 1
    node_version_patched "$latest_version" || {
      echo 'NODE_BOOTSTRAP_UPSTREAM_BELOW_SECURITY_MINIMUM' >&2; return 1;
    }
  fi
  if [[ -n "$prior_local_version" ]]; then
    if [[ "$prior_local_version" == "$latest_version" ]]; then
      export PATH="$local_runtime/node-current/bin:$PATH"
      echo "Reused latest qualified owner-local Node: $prior_local_version"
      return 0
    fi
    if [[ "$(printf '%s\n' "$latest_version" "$prior_local_version" | sort -V | tail -1)" == "$prior_local_version" ]]; then
      echo 'NODE_BOOTSTRAP_UPSTREAM_CATALOG_STALE' >&2; return 1
    fi
    force_upgrade=1
  fi
  # ensure_node_path prefers node-current over inherited PATH; the candidate
  # is accepted only when the installed version is at least the fresh catalog.
  if [[ "$force_upgrade" == 0 ]] && need node && node_version_patched; then
    if [[ "$INSTALL_PREREQS" != 1 || "$(node --version)" == "$latest_version" ]]; then return 0; fi
    if [[ "$(printf '%s\n' "$latest_version" "$(node --version)" | sort -V | tail -1)" == "$(node --version)" ]]; then
      echo 'NODE_BOOTSTRAP_UPSTREAM_CATALOG_STALE' >&2; return 1
    fi
  fi
  [[ "$INSTALL_PREREQS" == "1" ]] || {
    echo "Patched supported Node.js LTS is required (22.23.4+, 24.22.1+, 26.12.1+). Re-run with --install-prerequisites or update Node." >&2
    exit 1
  }
  local machine node_arch
  machine="$(uname -m)"
  case "$machine" in
    x86_64|amd64) node_arch="x64" ;;
    aarch64|arm64) node_arch="arm64" ;;
    *) echo "Unsupported Linux architecture for portable Node: $machine" >&2; exit 1 ;;
  esac
  local version="$latest_version"
  [[ -n "$version" ]] || { echo 'NODE_BOOTSTRAP_LATEST_MISSING' >&2; return 1; }
  node_version_patched "$version" || { echo 'NODE_BOOTSTRAP_UNSAFE_UPSTREAM_VERSION' >&2; return 1; }
  # Reuse the same official Node keyring pin as the post-bootstrap CLI.
  # A private stage plus a same-filesystem atomic link switch preserves the
  # prior runtime if download, signature verification or smoke checks fail.
  (
    set -euo pipefail
    local asset stem base tmp expected pin_commit pin_hash gpgv_bin runtime
    gpgv_bin=/usr/bin/gpgv
    [[ -x "$gpgv_bin" ]] || gpgv_bin=/usr/bin/gpgv2
    [[ -x "$gpgv_bin" ]] || { echo 'NODE_BOOTSTRAP_GPGV_REQUIRED' >&2; exit 1; }
    read -r pin_commit pin_hash < <(python3 -c 'import json,re,sys; p=json.load(open(sys.argv[1])); assert set(p)=={"commit","sha256"} and re.fullmatch("[a-f0-9]{40}",p["commit"]) and re.fullmatch("[a-f0-9]{64}",p["sha256"]); print(p["commit"],p["sha256"])' "$INSTALL_DIR/tools/node-release-keyring.json") || exit 1
    [[ "$pin_commit" =~ ^[a-f0-9]{40}$ && "$pin_hash" =~ ^[a-f0-9]{64}$ ]] || exit 1
    stem="node-$version-linux-$node_arch"
    asset="$stem.tar.xz"
    base="https://nodejs.org/dist/$version"
    runtime="$INSTALL_DIR/.runtime"
    mkdir -p -- "$runtime" || exit 1
    [[ -d "$runtime" && ! -L "$runtime" ]] || exit 1
    [[ ! -e "$runtime/node-current" || -L "$runtime/node-current" ]] || { echo 'NODE_BOOTSTRAP_CURRENT_CONFLICT' >&2; exit 1; }
    [[ ! -e "$runtime/$stem" && ! -L "$runtime/$stem" ]] || { echo 'NODE_BOOTSTRAP_VERSION_CONFLICT' >&2; exit 1; }
    tmp="$(mktemp -d "$runtime/.node-stage.XXXXXX")" || exit 1
    trap 'rm -rf -- "$tmp"' EXIT
    mkdir -m 700 "$tmp/gnupg" || exit 1
    curl_fetch "https://raw.githubusercontent.com/nodejs/release-keys/$pin_commit/gpg-only-active-keys/pubring.kbx" -o "$tmp/pubring.kbx" || exit 1
    printf '%s  %s\n' "$pin_hash" "$tmp/pubring.kbx" | sha256sum -c --status || exit 1
    curl_fetch "$base/SHASUMS256.txt.asc" -o "$tmp/SHASUMS256.txt.asc" || exit 1
    "$gpgv_bin" --homedir "$tmp/gnupg" --keyring "$tmp/pubring.kbx" --output "$tmp/SHASUMS256.txt" < "$tmp/SHASUMS256.txt.asc" || exit 1
    expected="$(awk -v f="$asset" '$2==f {if ($1 !~ /^[a-f0-9]+$/ || length($1)!=64) exit 1; count++; h=$1} END {if(count!=1) exit 1; print h}' "$tmp/SHASUMS256.txt")" || exit 1
    curl_fetch "$base/$asset" -o "$tmp/$asset" || exit 1
    printf '%s  %s\n' "$expected" "$tmp/$asset" | sha256sum -c --status || exit 1
    tar --no-same-owner --no-same-permissions -xJf "$tmp/$asset" -C "$tmp" || exit 1
    local actual_node
    actual_node="$("$tmp/$stem/bin/node" --version)" || exit 1
    test "$actual_node" = "$version" || exit 1
    local npm_version npx_version
    npm_version="$(PATH="$tmp/$stem/bin:$PATH" "$tmp/$stem/bin/npm" --version)" || exit 1
    npx_version="$(PATH="$tmp/$stem/bin:$PATH" "$tmp/$stem/bin/npx" --version)" || exit 1
    [[ "$npm_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$npm_version" == "$npx_version" ]] || exit 1
    mv -T --no-clobber -- "$tmp/$stem" "$runtime/$stem" || exit 1
    [[ ! -e "$tmp/$stem" && -d "$runtime/$stem" ]] || exit 1
    ln -s "$stem" "$tmp/node-current" || exit 1
    mv -Tf -- "$tmp/node-current" "$runtime/node-current" || exit 1
  ) || return 1
  export PATH="$INSTALL_DIR/.runtime/node-current/bin:$PATH"
  echo "Portable Node installed: $(node --version)"
}

ensure_node_path() {
  if [[ -x "$INSTALL_DIR/.runtime/node-current/bin/node" ]]; then
    export PATH="$INSTALL_DIR/.runtime/node-current/bin:$PATH"
  fi
  node_version_patched || { echo "Patched supported Node.js LTS is not available" >&2; exit 1; }
  need npm || { echo "npm is required" >&2; exit 1; }
}
ensure_project_provider() {
  echo 'PROJECT_PROVIDER_DISABLED policy=NO_CODEX_VIA_COMMANDER'
}

# Root bootstrap keeps public Core/Node traversable, but browser profiles
# are owner-private even when the caller's global umask is 022. Do not repair
# an existing permissive or aliased state root silently: fail closed.
ensure_private_browser_profile_root() {
  local private_parent="$1" profile_root="$2" entry metadata owner mode
  [[ "$profile_root" == "$private_parent/browser-profiles" ]] || {
    echo 'BROWSER_PROFILE_PRIVATE_ROOT_UNTRUSTED' >&2; return 1;
  }
  for entry in "$private_parent" "$profile_root"; do
    if [[ -L "$entry" || ( -e "$entry" && ! -d "$entry" ) ]]; then
      echo 'BROWSER_PROFILE_PRIVATE_ROOT_UNTRUSTED' >&2; return 1
    fi
    if [[ ! -d "$entry" ]]; then
      ( umask 077; mkdir -p -m 700 -- "$entry" ) || {
        echo 'BROWSER_PROFILE_PRIVATE_ROOT_CREATE_FAILED' >&2; return 1;
      }
    fi
    [[ -d "$entry" && ! -L "$entry" ]] || {
      echo 'BROWSER_PROFILE_PRIVATE_ROOT_UNTRUSTED' >&2; return 1;
    }
    metadata="$(stat -c '%u %a' -- "$entry")" || return 1
    [[ "$metadata" =~ ^[0-9]+[[:space:]]+[0-7]{3,4}$ ]] || {
      echo 'BROWSER_PROFILE_PRIVATE_ROOT_UNTRUSTED' >&2; return 1;
    }
    read -r owner mode <<< "$metadata"
    if [[ "$owner" != "$EUID" ]] || (( (8#$mode & 077) != 0 )); then
      echo 'BROWSER_PROFILE_PRIVATE_ROOT_UNTRUSTED' >&2; return 1
    fi
  done
}

ensure_browser_backend() {
  if [[ "$CUSTOM_NO_START" == 1 ]]; then
    echo 'Browser backend bootstrap deferred for custom/no-start installation.'
    return 0
  fi
  local requested=0 exe driver state_root
  if [[ "$POWER_MODE" == 1 ]]; then requested=1
  elif [[ "$STANDARD_MODE" == 0 && -f "$INSTALL_DIR/config.local.json" ]]; then
    local tier
    tier="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$INSTALL_DIR/config.local.json" --field capabilityProfile.tier 2>/dev/null || true)"
    [[ "$tier" == "FULL_POWER" ]] && requested=1
  fi
  [[ "$requested" == 1 ]] || return 0
  state_root="${XDG_STATE_HOME:-$HOME/.local/state}/chatgpt-remote-commander"
  for exe in "$(command -v google-chrome 2>/dev/null || true)" "$(command -v google-chrome-stable 2>/dev/null || true)" "$(command -v chromium 2>/dev/null || true)" "$(command -v chromium-browser 2>/dev/null || true)" "$(command -v microsoft-edge 2>/dev/null || true)"; do
    if [[ -n "$exe" && -x "$exe" ]]; then
      BROWSER_EXECUTABLE="$exe"
      BROWSER_PROFILE_ROOT="$state_root/browser-profiles"
      echo "BROWSER_BACKEND_PASS backend=chromium executable=$exe"
      return 0
    fi
  done
  exe="$(command -v firefox 2>/dev/null || true)"
  driver="$(command -v geckodriver 2>/dev/null || true)"
  if [[ -n "$exe" && -x "$exe" && -n "$driver" && -x "$driver" ]]; then
    BROWSER_EXECUTABLE="$exe"
    local private_browser_parent
    if command -v snap >/dev/null 2>&1 && snap list firefox >/dev/null 2>&1; then
      private_browser_parent="$HOME/snap/firefox/common/chatgpt-remote-commander"
    else
      private_browser_parent="$state_root"
    fi
    BROWSER_PROFILE_ROOT="$private_browser_parent/browser-profiles"
    ensure_private_browser_profile_root "$private_browser_parent" "$BROWSER_PROFILE_ROOT" || return 1
    echo "BROWSER_BACKEND_PASS backend=firefox-webdriver executable=$exe driver=$driver profileRoot=$BROWSER_PROFILE_ROOT"
    return 0
  fi
  echo 'BROWSER_BACKEND_UNAVAILABLE authorized=true reason=no-safe-local-browser-backend'
  return 0
}
install_tunnel_client() {
  local helper="$INSTALL_DIR/tools/install-tunnel-client-linux.sh"
  local pin="$INSTALL_DIR/tools/tunnel-client-pin.json"
  [[ -f "$pin" && -f "$helper" ]] || { echo 'TUNNEL_CLIENT_PINNED_INSTALLER_MISSING' >&2; return 1; }
  if [[ "$SKIP_TUNNEL_CLIENT" == 1 ]]; then
    /bin/bash "$helper" --install-dir "$INSTALL_DIR" --verify-only
  else
    /bin/bash "$helper" --install-dir "$INSTALL_DIR"
  fi
}

install_cua_driver() {
  local helper="$INSTALL_DIR/tools/install-cua-driver-linux.sh"
  local pin="$INSTALL_DIR/tools/cua-driver-pin.json"
  local cfg="$INSTALL_DIR/config.local.json"
  local tier data_home
  [[ -f "$cfg" ]] || { echo 'CUA_DRIVER_CONFIG_MISSING' >&2; return 1; }
  tier="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$cfg" --field capabilityProfile.tier 2>/dev/null || true)"
  [[ "$tier" == "FULL_POWER" ]] || { echo 'CUA_DRIVER_NOT_REQUIRED tier=STANDARD'; return 0; }
  [[ -f "$pin" && -f "$helper" ]] || { echo 'CUA_DRIVER_PINNED_INSTALLER_MISSING' >&2; return 1; }
  data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
  if [[ "$CUSTOM_NO_START" == 1 ]]; then
    data_home="$INSTALL_DIR/var/isolated/data"
  fi
  if [[ "$SKIP_CUA_DRIVER" == 1 ]]; then
    /bin/bash "$helper" --pin-file "$pin" --data-home "$data_home" --verify-only
  else
    /bin/bash "$helper" --pin-file "$pin" --data-home "$data_home"
  fi
}

write_local_config() {
  local saved_umask
  saved_umask="$(umask)"
  umask 077
  local workspace="$HOME/source/repos"
  local state_root="${XDG_STATE_HOME:-$HOME/.local/state}/chatgpt-remote-commander"
  local backup_root="$HOME/.chatgpt-remote-commander/backups"
  if [[ "$CUSTOM_NO_START" == 1 ]]; then
    workspace="$INSTALL_DIR/workspace"
    state_root="$INSTALL_DIR/var/isolated"
    backup_root="$state_root/backups"
  fi
  local state_dir="$state_root/instances/default"
  local workflow_dir="$state_dir/workflows"
  local cfg="$INSTALL_DIR/config.local.json"
  local mode="standard"
  local preserve_custom=0
  if [[ "$CUSTOM_NO_START" == 1 && -f "$cfg" ]]; then
    preserve_custom=1
    mode=preserve
  else
    mkdir -p "$workspace"
    mkdir -p "$state_dir"
  fi
  [[ "$POWER_MODE" == 1 ]] && mode="full"
  [[ "$STANDARD_MODE" == 1 ]] && mode="standard"

  local args=()
  if [[ "$preserve_custom" == 1 ]]; then
    # No backup-root argument: config migration preserves explicit state paths
    # without opening the referenced workflow database or activating a service.
    local profile_id existing_workflow
    profile_id="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$cfg" --field capabilityProfile.id 2>/dev/null || true)"
    [[ -n "$profile_id" ]] || profile_id=default
    existing_workflow="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$cfg" --field durableWorkflows.directory 2>/dev/null || true)"
    [[ -z "$existing_workflow" ]] || workflow_dir="$existing_workflow"
    args=("$INSTALL_DIR/tools/capability-migrate.mjs" --default "$INSTALL_DIR/config.json"
      --existing "$cfg" --output "$cfg" --profile-id "$profile_id" --workflow-dir "$workflow_dir")
    [[ "$POWER_MODE" == 1 ]] && args+=(--request-power)
    [[ "$STANDARD_MODE" == 1 ]] && args+=(--request-standard)
  else
    args=("$INSTALL_DIR/tools/build-candidate-config.mjs" --default "$INSTALL_DIR/config.json"
      --output "$cfg" --profile-id default --port 47831 --state-dir "$state_dir"
      --workflow-dir "$workflow_dir" --mode "$mode" --backup-root "$backup_root"
      --device-name "$(hostname)" --allowed-root "$workspace"
      --allowed-program git --allowed-program node --allowed-program npm
      --allowed-program npx --allowed-program python3 --allowed-program python
      --allowed-program dotnet --allowed-program cmake --allowed-program ninja)
    [[ "$CUSTOM_NO_START" == 1 ]] && args+=(--delivery-root "$state_root/delivery")
  fi
  local cap
  [[ "$CUSTOM_NO_START" == 1 ]] || args+=(--provider-root "$state_root")
  [[ -z "$BROWSER_EXECUTABLE" ]] || args+=(--browser-executable "$BROWSER_EXECUTABLE")
  [[ -z "$BROWSER_PROFILE_ROOT" ]] || args+=(--browser-profile-root "$BROWSER_PROFILE_ROOT")
  for cap in "${DISABLE_CAPS[@]}"; do args+=(--disable-capability "$cap"); done
  for cap in "${ENABLE_CAPS[@]}"; do args+=(--enable-capability "$cap"); done
  node "${args[@]}" >/dev/null

  local tier
  tier="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$cfg" --field capabilityProfile.tier)"
  echo "Local capability profile: $tier"
  if [[ "$tier" == "FULL_POWER" ]]; then
    echo "Full Power active: all known capabilities enabled except explicit disabledCapabilities."
  else
    echo "Standard local policy active."
  fi
  umask "$saved_umask"
}

install_linux_gui_backend() {
  local project="$1" cfg="$2" enabled
  enabled="$(node "$project/tools/json-field.mjs" --file "$cfg" --field powerMode.guiControl.enabled 2>/dev/null || true)"
  [[ "$enabled" == true ]] || return 0
  if [[ "$CUSTOM_NO_START" == 1 ]]; then
    echo 'Linux GUI registration deferred for custom/no-start installation; registration occurs during explicit activation.'
    return 0
  fi
  [[ -x "$project/tools/install-gnome-gui-extension.sh" ]] || { echo 'Linux GUI backend installer missing or not executable.' >&2; return 1; }
  "$project/tools/install-gnome-gui-extension.sh"
}

validate_installation() {
  cd "$INSTALL_DIR"
  # The test suites start synthetic unauthenticated MCP servers. When the
  # bootstrapper runs as root, those suites must run under a non-root OS token.
  # Never loosen the authenticated-ingress quarantine to make root tests pass.
  if [[ "$(id -u)" == 0 ]]; then
    command -v runuser >/dev/null 2>&1 || { echo 'QUALIFICATION_UNPRIVILEGED_RUNNER_REQUIRED' >&2; return 1; }
    id -u nobody >/dev/null 2>&1 || { echo 'QUALIFICATION_UNPRIVILEGED_USER_REQUIRED' >&2; return 1; }
    local qa_home qa_user_uid qa_user_gid qa_rc=0 qa_script
    qa_user_uid="$(id -u nobody)"
    qa_user_gid="$(id -g nobody)"
    qa_home="$(mktemp -d -t rc-install-qa-XXXXXXXX)" || return 1
    chmod 0700 "$qa_home"
    chown "$qa_user_uid:$qa_user_gid" "$qa_home"
    local audit_head
    audit_head="$(git -C "$INSTALL_DIR" rev-parse HEAD)" || return 1
    [[ "$audit_head" =~ ^[0-9a-f]{40}$ ]] || return 1
    for qa_script in check:qualification test:qualification audit:staged; do
      local qa_args=()
      if [[ "$qa_script" == audit:staged ]]; then qa_args=(-- "$audit_head"); fi
      if ! runuser -u nobody -- env HOME="$qa_home" XDG_CACHE_HOME="$qa_home/.cache" PATH="$PATH" npm run "$qa_script" "${qa_args[@]}"; then
        echo "QUALIFICATION_UNPRIVILEGED_FAILED $qa_script" >&2
        qa_rc=1
        break
      fi
    done
    # This per-run temporary home contains only synthetic QA artifacts.
    rm -rf -- "$qa_home"
    return "$qa_rc"
  fi
  npm run check:qualification
  npm run test:qualification
  local audit_head
  audit_head="$(git -C "$INSTALL_DIR" rev-parse HEAD)" || return 1
  npm run audit:staged -- "$audit_head"
}

start_server() {
  [[ "$START_SERVER" == "1" ]] || return 0
  cd "$INSTALL_DIR"
  mkdir -p var
  local expected current health pid cwd
  expected="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' package.json | head -n1)"
  health="$(curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:47831/health 2>/dev/null || true)"
  current="$(printf '%s' "$health" | sed -nE 's/.*"version":"([^"]+)".*/\1/p')"
  if [[ -n "$current" && "$current" == "$expected" ]]; then
    echo "MCP server is already healthy at version $expected."
    return 0
  fi
  if [[ -n "$current" && "$current" != "$expected" ]]; then
    echo "Updating running MCP from version $current to $expected..."
    for pid in $(pgrep -f 'node .*src/server-v0\.3\.mjs' 2>/dev/null || true); do
      cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
      if [[ "$cwd" == "$(readlink -f "$INSTALL_DIR")" ]]; then
        kill "$pid" 2>/dev/null || true
      fi
    done
    for _ in $(seq 1 40); do
      sleep 0.25
      health="$(curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:47831/health 2>/dev/null || true)"
      current="$(printf '%s' "$health" | sed -nE 's/.*"version":"([^"]+)".*/\1/p')"
      if [[ "$current" == "$expected" ]]; then
        echo "Supervisor restarted MCP at version $expected."
        return 0
      fi
    done
  fi
  nohup ./run-server.sh > var/server.log 2>&1 &
  echo $! > var/server.pid
  for _ in $(seq 1 40); do
    sleep 0.25
    health="$(curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:47831/health 2>/dev/null || true)"
    current="$(printf '%s' "$health" | sed -nE 's/.*"version":"([^"]+)".*/\1/p')"
    if [[ "$current" == "$expected" ]]; then
      echo "MCP server started at version $expected: http://127.0.0.1:47831/mcp"
      return 0
    fi
  done
  echo "Server failed to reach expected version $expected; see $INSTALL_DIR/var/server.log" >&2
  exit 1
}
[[ "$(uname -s)" == "Linux" ]] || { echo "This installer supports Linux only. Use install.ps1 on Windows." >&2; exit 1; }
install_os_packages
for cmd in git curl unzip tar sha256sum readlink python3; do
  need "$cmd" || { echo "$cmd is required; re-run with --install-prerequisites." >&2; exit 1; }
done

INSTALL_DIR="$(readlink -m -- "$INSTALL_DIR")"
CANONICAL_INSTALL_DIR="$(readlink -m -- "$HOME/.local/share/ChatGPTRemoteCommander")"
CUSTOM_NO_START=0
[[ "$INSTALL_DIR" == "$CANONICAL_INSTALL_DIR" || "$START_SERVER" == 1 ]] || CUSTOM_NO_START=1

# Track only a brand-new install committed by this invocation. Existing
# installations, unknown data and running instances are never quarantined.
FRESH_INSTALL_CANDIDATE=0
[[ -e "$INSTALL_DIR" || -L "$INSTALL_DIR" ]] || FRESH_INSTALL_CANDIDATE=1
FRESH_INSTALL_PREACTIVATION=0
FRESH_INSTALL_INODE=""
FRESH_INSTALL_COMMIT=""
rollback_fresh_preactivation() {
  local rc=$?
  trap - EXIT
  if [[ "$rc" -ne 0 && "$FRESH_INSTALL_PREACTIVATION" == 1 ]]; then
    local current_inode current_commit failed_dir
    current_inode="$(stat -c '%d:%i' -- "$INSTALL_DIR" 2>/dev/null || true)"
    current_commit="$(git -C "$INSTALL_DIR" rev-parse HEAD 2>/dev/null || true)"
    if [[ -n "$FRESH_INSTALL_INODE" && "$current_inode" == "$FRESH_INSTALL_INODE" &&
          "$current_commit" == "$FRESH_INSTALL_COMMIT" && -d "$INSTALL_DIR/.git" &&
          ! -L "$INSTALL_DIR" ]]; then
      failed_dir="${INSTALL_DIR}.failed-install-$(date -u +%Y%m%dT%H%M%SZ)-$"
      if [[ ! -e "$failed_dir" && ! -L "$failed_dir" ]] && mv -- "$INSTALL_DIR" "$failed_dir"; then
        echo "FRESH_INSTALL_QUARANTINED path=$failed_dir: source remains available for recovery" >&2
      else
        echo "FRESH_INSTALL_QUARANTINE_REVIEW_REQUIRED: preserving unknown installation state" >&2
      fi
    else
      echo "FRESH_INSTALL_ROLLBACK_REVIEW_REQUIRED: target identity changed; preserving it" >&2
    fi
  fi
  exit "$rc"
}

if [[ -d "$INSTALL_DIR/.git" && "$CUSTOM_NO_START" != 1 ]]; then
  ensure_node_path
  invoke_existing_safe_update
else
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    echo "Updating isolated/custom checkout in place without global routing mutation: $INSTALL_DIR"
  fi
  install_source
  if [[ "$FRESH_INSTALL_CANDIDATE" == 1 ]]; then
    FRESH_INSTALL_INODE="$(stat -c '%d:%i' -- "$INSTALL_DIR")"
    FRESH_INSTALL_COMMIT="$(git -C "$INSTALL_DIR" rev-parse HEAD)"
    FRESH_INSTALL_PREACTIVATION=1
    trap rollback_fresh_preactivation EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
  fi
  install_portable_node
  ensure_node_path
  if [[ "$START_SERVER" == 1 ]]; then
    candidate_version="$(node -e 'process.stdout.write(require(process.argv[1]).version || "")' "$INSTALL_DIR/package.json")"
    if [[ "$candidate_version" == 0.12.* ]] &&
       ! (cd "$INSTALL_DIR" && node tools/verify-v012-publish-readiness.mjs "$candidate_version" "$SOURCE_REF" >/dev/null 2>&1); then
      echo 'V012_INSTALL_RELEASE_TRAIN_NOT_APPROVED' >&2
      exit 1
    fi
  fi
  install_tunnel_client
  ensure_project_provider
  ensure_browser_backend
  write_local_config
  install_cua_driver
  chmod +x "$INSTALL_DIR/install.sh" "$INSTALL_DIR/connect-chatgpt-account.sh" "$INSTALL_DIR/run-server.sh" \
    "$INSTALL_DIR/autostart-linux.sh" "$INSTALL_DIR/supervisor-routing-linux.sh" "$INSTALL_DIR/auto-update-linux.sh" \
    "$INSTALL_DIR/tools/install-tunnel-client-linux.sh" "$INSTALL_DIR/tools/install-cua-driver-linux.sh" \
    "$INSTALL_DIR/enable-autostart-linux.sh" "$INSTALL_DIR/disable-autostart-linux.sh" \
    "$INSTALL_DIR/tools/gui-control-linux.py" "$INSTALL_DIR/tools/install-gnome-gui-extension.sh"
  install_linux_gui_backend "$INSTALL_DIR" "$INSTALL_DIR/config.local.json"
  validate_installation
  # Beyond this point a new runtime may be activated. Never relocate an
  # installation that could have a running server or enrolled owner state.
  FRESH_INSTALL_PREACTIVATION=0
  trap - EXIT INT TERM
  start_server
  if [[ "$START_SERVER" == "1" ]]; then
    head="$(git -C "$INSTALL_DIR" rev-parse HEAD)"
    args=(--install-dir "$INSTALL_DIR" --source-ref "$SOURCE_REF" --expected-commit "$head" --force)
    [[ "$POWER_MODE" == 1 ]] && args+=(--power-mode)
    [[ "$STANDARD_MODE" == 1 ]] && args+=(--standard-mode)
    for cap in "${DISABLE_CAPS[@]}"; do args+=(--disable-capability "$cap"); done
    for cap in "${ENABLE_CAPS[@]}"; do args+=(--enable-capability "$cap"); done
    /bin/bash "$INSTALL_DIR/auto-update-linux.sh" "${args[@]}"
  fi
fi

effective_cfg="$INSTALL_DIR/config.local.json"
route="${XDG_STATE_HOME:-$HOME/.local/state}/chatgpt-remote-commander/routing/default.json"
if [[ "$CUSTOM_NO_START" != 1 && -f "$route" ]]; then
  routed_cfg="$(node "$INSTALL_DIR/tools/router-state.mjs" --state "$route" --tsv 2>/dev/null | awk -F '\t' '{print $7}')"
  [[ -n "$routed_cfg" && -f "$routed_cfg" ]] && effective_cfg="$routed_cfg"
fi
mode="$(node "$INSTALL_DIR/tools/json-field.mjs" --file "$effective_cfg" --field capabilityProfile.tier 2>/dev/null || echo STANDARD)"

echo
echo "INSTALL_PASS"
echo "Installed at: $INSTALL_DIR"
echo "Source ref: $SOURCE_REF"
echo "Source commit: $(git -C "$INSTALL_DIR" rev-parse HEAD)"
echo "Mode: $mode"
echo "Device: $(hostname)"
echo
echo "Next: create a distinct OpenAI Secure MCP Tunnel for this computer, then run once:"
echo "  $INSTALL_DIR/enable-autostart-linux.sh"
echo "For additional ChatGPT accounts on this same computer, run it again with a different --profile."
echo "The script auto-selects a free health port and stores the Runtime API key in a user-only local credential file outside the repository."
