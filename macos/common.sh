#!/bin/bash
# Shared install paths and dependency checks.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset NODE_OPTIONS NODE_PATH DEVELOPER_DIR TOOLCHAINS
runtime_dir="/Library/Application Support/Hoppi VPN/runtime"

helper_dir=/usr/local/lib/hoppii-vpn-helper
label=local.hoppiidesk.vpn-helper
plist="/Library/LaunchDaemons/$label.plist"
socket=/var/run/hoppii-vpn-helper.sock
log=/var/log/hoppii-vpn-helper.log

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

# Validate the protected installation tree before executing any dependency as root.
check_trusted_path() {
  local target="$1" type="$2" mode acl
  while :; do
    [[ ! -L "$target" && "$(stat -f %u "$target" 2>/dev/null)" == 0 ]] || return 1
    mode="$(stat -f %Lp "$target")" || return 1
    [[ "$mode" =~ ^[0-7]+$ ]] && (( (8#$mode & 022) == 0 )) || return 1
    acl="$(/bin/ls -lde "$target")" || return 1
    [[ "${acl%% *}" != *+ && "$acl" != *$'\n'* ]] || return 1
    if [[ "$type" == file ]]; then [[ -f "$target" ]] || return 1
    else [[ -d "$target" ]] || return 1
    fi
    [[ "$target" != / ]] || return 0
    target="$(dirname "$target")"
    type=directory
  done
}

check_dependencies() {
  local file="$1" visited="$2" libraries line dependency
  [[ "$visited" != *"|$file|"* ]] || return 0
  check_trusted_path "$file" file || return 1
  libraries="$(/usr/bin/otool -L "$file")" || return 1
  while IFS= read -r line; do
    [[ "$line" == *' (compatibility version '* ]] || continue
    dependency="${line%% (compatibility version *}"
    dependency="${dependency#"${dependency%%[![:space:]]*}"}"
    [[ "$dependency" != *"/../"* && "$dependency" != *"/./"* ]] || return 1
    case "$dependency" in
      /usr/lib/*|/System/Library/*) ;;
      "$runtime_dir"/*) check_dependencies "$dependency" "$visited|$file|" || return 1 ;;
      *) return 1 ;;
    esac
  done <<< "$libraries"
}

find_node() {
  local node="$runtime_dir/node"
  [[ -x "$node" ]] && check_dependencies "$node" '' ||
    fail '管理者が導入した Node.js の所有者・権限・依存ライブラリを確認してください。'
  printf '%s\n' "$node"
}

check_runtime() {
  local node="$runtime_dir/node" openfortivpn="$runtime_dir/openfortivpn"
  [[ -x "$node" && -x "$openfortivpn" ]] &&
    check_dependencies "$node" '' &&
    check_dependencies "$openfortivpn" '' ||
    fail '管理者が導入したVPNランタイムの所有者・権限・依存ライブラリを確認してください。'
  "$node" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 20 ? 0 : 1)' ||
    fail '管理者が導入したVPNランタイムに Node.js 20 以上が必要です。'
}

require_target_mac() {
  [[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || fail 'Apple Silicon Mac が必要です。'
  local major
  major="$(sw_vers -productVersion)"
  [[ "${major%%.*}" -ge 13 ]] || fail 'macOS 13 以上が必要です。'
}

unload_helper() {
  local attempt
  launchctl bootout "system/$label" || return 1
  for (( attempt=0; attempt<50; attempt++ )); do
    sleep 0.1
    if ! launchctl print "system/$label" >/dev/null 2>&1; then return 0; fi
  done
  printf '%s\n' 'launchd がヘルパーの登録解除を完了できませんでした。' >&2
  return 1
}
