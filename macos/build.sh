#!/bin/bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
repo="$(cd -- "$script_dir/.." && pwd -P)"
out_dir="$repo/build"

if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
  echo 'Build on an Apple Silicon Mac.' >&2
  exit 1
fi
if ! command -v node >/dev/null || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 20 ? 1 : 0)'; then
  echo 'Node.js 20 or later is required to build the DMG.' >&2
  exit 1
fi

helper_version="$(node -p 'require(process.argv[1]).HELPER_VERSION' "$script_dir/src/vpn-helper-daemon.cjs")"
package_version="$helper_version-1"
pin="$(cat "$script_dir/trusted-cert.txt")"
[[ "$pin" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid gateway certificate pin' >&2; exit 1; }

mkdir -p "$out_dir"
work="$(mktemp -d "$out_dir/.build.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
stage="$work/stage"
mkdir -p "$stage/payload"
sed 's|](\.\./LICENSE)|](LICENSE)|g' "$script_dir/README.md" > "$stage/README.md"
cp "$script_dir/"{common.sh,install.sh,uninstall.sh} "$stage/"
cp "$repo/LICENSE" "$stage/"
cp "$script_dir/src/"{vpn-helper-daemon,vpn-helper-client,vpn-keychain,vpn-credentials,vpn-control}.cjs "$stage/payload/"
cp "$script_dir/trusted-cert.txt" "$stage/payload/"
node -e '
  const { NODE_PATH } = require(process.argv[2]);
  const { buildHelperPlist } = require(process.argv[1]);
  process.stdout.write(buildHelperPlist({ nodePath: NODE_PATH, uid: 0, gid: 0 }));
' "$script_dir/src/vpn-helper-client.cjs" "$script_dir/src/vpn-helper-daemon.cjs" > "$stage/payload/local.hoppiidesk.vpn-helper.plist"
printf 'Hoppi VPN Helper %s (helper %s)\n' "$package_version" "$helper_version" > "$stage/payload/version.txt"

filename="Hoppi-VPN-Helper-$package_version-arm64.dmg"
image="$work/$filename"
/usr/bin/hdiutil create -quiet -fs HFS+ -format UDZO -volname 'Hoppi VPN Helper' -srcfolder "$stage" "$image"

identity="${HOPPI_VPN_SIGN_IDENTITY:--}"
if [[ "$identity" == - ]]; then
  [[ -z "${HOPPI_VPN_NOTARY_PROFILE:-}" ]] || { echo 'Notarization requires a Developer ID Application identity' >&2; exit 1; }
  /usr/bin/codesign --sign - "$image"
else
  /usr/bin/codesign --timestamp --sign "$identity" "$image"
  if [[ -n "${HOPPI_VPN_NOTARY_PROFILE:-}" ]]; then
    xcrun notarytool submit "$image" --keychain-profile "$HOPPI_VPN_NOTARY_PROFILE" --wait
    xcrun stapler staple "$image"
    xcrun stapler validate "$image"
  fi
fi
/usr/bin/codesign --verify --strict "$image"
mv -f "$image" "$out_dir/$filename"
printf 'Built: %s (%s bytes)\n' "$out_dir/$filename" "$(stat -f %z "$out_dir/$filename")"
