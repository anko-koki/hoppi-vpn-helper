#!/bin/bash
set -euo pipefail
package_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
source "$package_dir/common.sh"

[[ $# -eq 0 || ( $# -eq 1 && "$1" == --delete-credentials ) ]] ||
  fail '使い方: /bin/bash uninstall.sh [--delete-credentials]'
require_target_mac
if [[ "$EUID" -ne 0 ]]; then
  sudo -- /bin/bash "$package_dir/uninstall.sh"
  if [[ "${1:-}" == --delete-credentials ]]; then
    "$(find_node)" "$package_dir/payload/vpn-credentials.cjs" delete
  fi
  exit 0
fi
[[ $# -eq 0 ]] || fail '資格情報も削除する場合は、sudoを付けずに uninstall.sh --delete-credentials を実行してください。'
[[ ! -L "$helper_dir" && ! -L "$plist" ]] || fail '既定の配置先がシンボリックリンクです。'

if launchctl print "system/$label" >/dev/null 2>&1; then
  node="$(find_node)"
  "$node" "$package_dir/payload/vpn-control.cjs" stop >/dev/null ||
    fail 'VPNの停止・後処理を確認できません。statusとヘルパーログを確認して再実行してください。'
  unload_helper
fi
rm -f "$plist" "$socket"
if [[ -d "$helper_dir" ]]; then
  for file in helper.cjs vpn-helper-daemon.cjs vpn-helper-client.cjs vpn-keychain.cjs vpn-credentials.cjs vpn-control.cjs trusted-cert.txt version.txt; do
    rm -f "$helper_dir/$file"
  done
  rmdir "$helper_dir" || fail "$helper_dir に別のファイルが残っています。内容を確認してください。"
fi

gateway_ip="$(/sbin/route -n get -inet sslvpn.hosei.ac.jp 2>/dev/null | awk '/route to:/ { print $3 }')" || gateway_ip=''
routes="$(/usr/sbin/netstat -rn -f inet | awk -v gateway="$gateway_ip" '
  $1 ~ /^133[.]25([.]0[.]0)?(\/16)?$/ || $4 ~ /^ppp[0-9]+$/ ||
    (gateway != "" && $1 == gateway && $3 ~ /S/ && $3 !~ /W/)
')"
if [[ -e /etc/resolver/hosei.ac.jp || -L /etc/resolver/hosei.ac.jp || -n "$routes" ]]; then
  [[ ! -e /etc/resolver/hosei.ac.jp && ! -L /etc/resolver/hosei.ac.jp ]] ||
    printf '残存: /etc/resolver/hosei.ac.jp\n' >&2
  [[ -z "$routes" ]] || printf '確認が必要な経路:\n%s\n' "$routes" >&2
  fail 'ヘルパーは削除しました。残存するネットワーク設定の所有元を確認してください。'
fi
if [[ -z "$gateway_ip" ]]; then
  fail 'ヘルパーは削除しました。ゲートウェイを名前解決できず、ホスト経路を確認できませんでした。'
fi
printf 'アンインストール完了。VPN用のresolverと経路の残存は検出されませんでした。\n'
