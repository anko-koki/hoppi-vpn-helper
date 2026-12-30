#!/bin/bash
set -euo pipefail
package_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
source "$package_dir/common.sh"

[[ $# -eq 0 || ( $# -eq 1 && "$1" == --update ) ]] || fail '使い方: /bin/bash install.sh [--update]'
require_target_mac
[[ "$EUID" -eq 0 && "${SUDO_UID:-0}" =~ ^[1-9][0-9]*$ && "${SUDO_GID:-}" =~ ^[0-9]+$ ]] ||
  fail '登録するMacユーザーで sudo /bin/bash install.sh を実行してください。'
check_runtime
node="$runtime_dir/node"
check_trusted_path "$(dirname "$helper_dir")" directory || fail 'VPNヘルパーの親ディレクトリの権限が不正です。'
if [[ -e "$helper_dir" ]]; then
  check_trusted_path "$helper_dir" directory || fail '既存のVPNヘルパーのディレクトリの権限が不正です。'
fi

if [[ -e "$helper_dir" || -e "$plist" ]] && [[ "${1:-}" != --update ]]; then
  fail '既存のVPNヘルパーがあります。切断後に install.sh --update を実行してください。'
fi
[[ ! -L "$helper_dir" && ! -L "$plist" && ! -L "$log" ]] || fail '既定の配置先がシンボリックリンクです。'
[[ ! -e "$log" || ( -f "$log" && "$(stat -f %u "$log")" == 0 ) ]] ||
  fail '既存のヘルパーログがroot所有の通常ファイルではありません。'

was_running=false
if launchctl print "system/$label" >/dev/null 2>&1; then
  was_running=true
  [[ -f "$plist" ]] || fail '稼働中のヘルパーのplistが見つかりません。'
fi

mkdir -p "$(dirname "$helper_dir")"
work="$(mktemp -d "$(dirname "$helper_dir")/.hoppi-vpn-install.XXXXXXXX")"
job_stopped=false
old_dir_moved=false
new_dir_installed=false
new_plist_installed=false
new_job_loaded=false
rollback() {
  local code=$?
  trap - EXIT
  if (( code != 0 )); then
    set +e
    local restored=true
    if $new_job_loaded; then unload_helper || restored=false; fi
    if $new_dir_installed; then mv "$helper_dir" "$work/failed-helper" || restored=false; fi
    if $old_dir_moved; then mv "$work/old-helper" "$helper_dir" || restored=false; fi
    if $new_plist_installed; then
      if [[ -f "$work/old.plist" ]]; then
        install -o root -g wheel -m 0644 "$work/old.plist" "$plist" || restored=false
      else
        rm -f "$plist" || restored=false
      fi
    fi
    if $job_stopped; then launchctl bootstrap system "$plist" || restored=false; fi
    if ! $restored; then
      printf '復元に失敗しました。退避先: %s\n' "$work" >&2
      exit "$code"
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$work/new-helper"
if [[ -d "$helper_dir" ]]; then cp -Rp "$helper_dir/." "$work/new-helper/"; fi
chown root:wheel "$work/new-helper"
chmod 0755 "$work/new-helper"
for file in helper.cjs vpn-helper-daemon.cjs vpn-helper-client.cjs vpn-keychain.cjs vpn-credentials.cjs vpn-control.cjs trusted-cert.txt version.txt; do
  rm -f "$work/new-helper/$file"
  case "$file" in
    helper.cjs)
      install -o root -g wheel -m 0644 "$package_dir/payload/vpn-helper-daemon.cjs" "$work/new-helper/$file" ;;
    vpn-helper-daemon.cjs)
      ln -s helper.cjs "$work/new-helper/$file" ;;
    *)
      install -o root -g wheel -m 0644 "$package_dir/payload/$file" "$work/new-helper/$file" ;;
  esac
done
cp "$package_dir/payload/$label.plist" "$work/new.plist"
/usr/libexec/PlistBuddy \
  -c "Set :ProgramArguments:0 $node" \
  -c "Set :EnvironmentVariables:HOPPI_VPN_SOCKET_UID $SUDO_UID" \
  -c "Set :EnvironmentVariables:HOPPI_VPN_SOCKET_GID $SUDO_GID" \
  "$work/new.plist"
plutil -lint "$work/new.plist"
if [[ -f "$plist" ]]; then cp -p "$plist" "$work/old.plist"; fi

if $was_running; then
  status="$("$node" "$work/new-helper/vpn-control.cjs" status)" ||
    fail '既存ヘルパーの接続状態を確認できません。'
  printf '%s' "$status" | "$node" -e '
    const s = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    process.exit(s.type === "status" && s.running === false ? 0 : 1);
  ' || fail '既存のVPNセッションを切断してから更新してください。'
  job_stopped=true
  unload_helper
fi
if [[ -d "$helper_dir" ]]; then
  mv "$helper_dir" "$work/old-helper"
  old_dir_moved=true
fi
mv "$work/new-helper" "$helper_dir"
new_dir_installed=true
new_plist_installed=true
install -o root -g wheel -m 0644 "$work/new.plist" "$plist"
if [[ ! -e "$log" ]]; then install -o root -g wheel -m 0600 /dev/null "$log"; fi
launchctl bootstrap system "$plist"
new_job_loaded=true

for (( attempt=0; attempt<25; attempt++ )); do
  if [[ -S "$socket" ]] && [[ "$(stat -f '%u:%g:%Lp' "$socket")" == "$SUDO_UID:$SUDO_GID:600" ]] &&
    "$node" "$helper_dir/vpn-control.cjs" status >/dev/null 2>&1; then
    printf '導入完了。%s\n' "$(cat "$helper_dir/version.txt")"
    printf '資格情報の登録: "%s" %s/vpn-credentials.cjs set\n' "$node" "$helper_dir"
    exit 0
  fi
  sleep 0.2
done
fail '導入後のソケット確認に失敗しました。'
