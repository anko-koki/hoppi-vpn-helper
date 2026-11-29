#!/bin/bash
# Shared install paths and dependency checks.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset NODE_OPTIONS NODE_PATH

helper_dir=/usr/local/lib/hoppii-vpn-helper
label=local.hoppiidesk.vpn-helper
plist="/Library/LaunchDaemons/$label.plist"
socket=/var/run/hoppii-vpn-helper.sock
log=/var/log/hoppii-vpn-helper.log

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

find_node() {
  local candidate
  for candidate in /opt/homebrew/bin/node /usr/local/bin/node /usr/bin/node; do
    if [[ -x "$candidate" ]] && "$candidate" -e 'process.exit(process.versions.node.split(".")[0] >= 20 ? 0 : 1)'; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  fail 'Node.js 20 以上が必要です。管理者権限なしで brew install node を実行してください。'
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
