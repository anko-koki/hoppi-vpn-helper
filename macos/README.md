# Hoppi VPN Helper 単体版（macOS）

法政大学のVPN（`sslvpn.hosei.ac.jp`）に接続する Apple Silicon Mac 用の常駐ヘルパーです。macOS 13 以降、管理者権限、管理者が事前に配置した Node.js 20 以上と openfortivpn が必要です。GUI アプリの導入は不要です。

パッケージ `1.2.4-1` のヘルパーは `1.2.4` です。バージョン末尾の `-1` は配布リビジョンです。

## 1.2.4-1 の主な変更点

- 実行ランタイムを root 所有の保護ディレクトリ `/Library/Application Support/Hoppi VPN/runtime` に固定しました。ヘルパーはこのディレクトリ内の `node` と `openfortivpn`（および必要な依存ライブラリ）だけを root 権限で実行します。
- ランタイムと依存ライブラリは、所有者が root で、グループ・その他に書き込み権限がなく、ACL が付いていないことをインストーラーと実行時に検証します。
- `openfortivpn` の環境を最小化し、`OPENSSL_CONF=/dev/null`、`OPENSSL_MODULES=/Library/Application Support/Hoppi VPN/runtime` で起動します。
- 1.2.2-1 からは `install.sh --update` で更新できます（既存の Keychain 資格情報はそのまま利用できます）。
- スプリットトンネル（`133.25.0.0/16` と `/etc/resolver/hosei.ac.jp`）、管理対象 resolver の保護、セッション後始末、起動予約スロット、`starting` 状態などの 1.2.x の保護を維持しています。

## 導入

1. 管理者が、配布元とチェックサムを確認した Apple Silicon 用の `node` と `openfortivpn` を `/Library/Application Support/Hoppi VPN/runtime` に配置します。Node.js は公式 macOS arm64 アーカイブの実行ファイルを使用できます。openfortivpn が OpenSSL に動的リンクしている場合は、そのライブラリも同じディレクトリに配置し、`install_name_tool` で依存先を同ディレクトリの絶対パスに変更して再署名してください。インストーラーはシステムライブラリとこのディレクトリ内の依存先を許可します。

   ランタイムとディレクトリは root 所有とし、実行ファイルとディレクトリを `0755`、ライブラリを `0644` に設定します。管理者による配置前に `otool -L` で依存先、`codesign --verify --strict` で各実行ファイル・ライブラリの署名を確認してください。

   ~~~sh
   sudo mkdir -p "/Library/Application Support/Hoppi VPN/runtime"
   sudo chown root:wheel "/Library/Application Support/Hoppi VPN" "/Library/Application Support/Hoppi VPN/runtime"
   sudo chmod 0755 "/Library/Application Support/Hoppi VPN" "/Library/Application Support/Hoppi VPN/runtime"
   # 例: node と openfortivpn（および必要な dylib）を配置して root:wheel / 0755 (dylib は 0644) にする
   ~~~

2. 配布元から取得した DMG をマウントし、VPN を利用するユーザーで以下を実行します。sudo の管理者認証が必要です。Unix ソケットへのアクセスは、このユーザーに付与されます。

   ~~~sh
   hdiutil attach ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
   sudo /bin/bash "/Volumes/Hoppi VPN Helper/install.sh"
   ~~~

3. 通常ユーザーのまま資格情報を登録します。パスワード入力は非表示です。Keychain のサービス名は `local.hoppiidesk.app.vpn` です。

   ~~~sh
   node /usr/local/lib/hoppii-vpn-helper/vpn-credentials.cjs set
   node /usr/local/lib/hoppii-vpn-helper/vpn-credentials.cjs status
   ~~~

## 接続と切断

~~~sh
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs status
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs start
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs status
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs stop
~~~

`start` の `started` 応答は起動受付を示します。`status` の `state` が `connected` になったことを確認してください。起動したトンネルはターミナルを閉じても維持されます。制御CLIは大学のネットワークを対象とするスプリットトンネルを使います。`stop` はヘルパーが管理しているセッションを切断します。コマンドは JSON を標準出力に書き、ソケット接続や起動要求が失敗した場合は非ゼロで終了します。macOS が Keychain へのアクセスを尋ねた場合は、接続を実行した端末で許可してください。

## 更新と証明書ピン

### 1.2.2-1 からの更新

1.2.2-1（または GUI 版で導入済みの 1.2.2 以前のヘルパー）から 1.2.4-1 へ更新する場合は、先に上記の保護ランタイム `/Library/Application Support/Hoppi VPN/runtime` を配置してください。VPN を切断してから新しい DMG をマウントし、次を実行します。既存の Keychain 資格情報はそのまま利用できます。

~~~sh
hdiutil attach ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
sudo /bin/bash "/Volumes/Hoppi VPN Helper/install.sh" --update
~~~

`--update` を付けずに既存のヘルパーへ上書きしようとすると、インストーラーは既存の VPN セッションを切断してから `--update` を実行するよう案内して終了します。

### 証明書ピン

同梱ピン（`trusted-cert.txt`）は `sslvpn.hosei.ac.jp` が提示するリーフ証明書の SHA-256 フィンガープリントです。この版の証明書の有効期限は 2027-01-18 23:59:59 UTC です。期限前に更新されることもあります。制御CLIは接続前にホスト名とTLSの信頼チェーン、配布ピンとの一致を確認します。ピンが変わったら、信頼できる配布元から新しい DMG を取得し、接続を切断してから新しいイメージで `install.sh --update` を実行します。GUI版で導入済みのヘルパーを単体版に更新するときも同じ手順です。

## アンインストール

配布 DMG を開いて、通常ユーザーで以下を実行します。スクリプトが管理者認証を求めます。

~~~sh
/bin/bash "/Volumes/Hoppi VPN Helper/uninstall.sh"
~~~

ヘルパーを停止し、LaunchDaemon、ソケット、両CLIと本体を除去します。法政大学用の resolver、PPP 経路、大学ネットワーク向け経路、ゲートウェイへの静的ホスト経路を確認します。残存設定が表示された場合は、その設定を作った VPN クライアントを確認してください。ヘルパーログは `/var/log/hoppii-vpn-helper.log` で確認できます。

Keychain からも削除する場合は通常ユーザーで `uninstall.sh --delete-credentials` を実行し、確認に `y` と回答します。ヘルパーを先に削除済みの場合も、配布 DMG から同じコマンドを実行できます。

## アプリからの利用

- ソケットは `/var/run/hoppii-vpn-helper.sock` です。権限は `0600` で、導入ユーザーが所有します。
- UTF-8 の NDJSON を送受信します。`{"type":"status"}` が現在の `state`、`running`、`version` 等を返します。`probe: true` を付けると Moodle の到達性も確認します。
- `start` は `type`、`host`（`sslvpn.hosei.ac.jp`）、`port`（`443`）、`username`、`password`、`trustedCert`（16進数64桁）、任意の `mode`（`split` / `full`）と `owner` を取ります。クライアント側で Keychain から読み出し、パスワードを引数やログに出さずにソケットへ送信してください。応答は `log`、`started`、`error`、`exit` のいずれかです。クライアントが切断してもセッションは継続します。同時セッションは1件で、既定の上限は30分です。
- `{"type":"stop"}` は停止と後処理を行い、別のソケット接続からも呼び出せます。`stopped` または `error` が返ります。`stopped` の `lastError` に後処理のエラーが含まれる場合があります。
- 起動予約中は `status.state` が `connecting` になり、`start` の同時実行は `SESSION_ACTIVE` で拒否されます。起動予約中に `stop` を送ると起動をキャンセルし、`START_CANCELLED` を返します。
- LaunchDaemon のラベルは `local.hoppiidesk.vpn-helper`、定義は `/Library/LaunchDaemons/local.hoppiidesk.vpn-helper.plist` です。単体版とGUI版でサービスとソケットを共有します。
- 資格情報は Keychain のサービス `local.hoppiidesk.app.vpn` に保存します。

## 配布イメージの署名とビルド

GitHub Releases の DMG は ad-hoc 署名で、公証（notarization）はありません。Finder が開くのを制限した場合は、信頼できる配布元であることと、配布元が示した SHA-256 が `shasum -a 256 <DMG>` の結果に一致することを確認し、上記の `hdiutil attach` でマウントします。インストーラはターミナルの `/bin/bash` から実行します。

~~~sh
shasum -a 256 ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
codesign --verify --strict ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
codesign -dvv ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
~~~

Apple Silicon Mac に Node.js 20 以上を用意し、リポジトリのルートで以下を実行します。追加の npm パッケージは不要です。

~~~sh
git clone https://github.com/anko-koki/hoppi-vpn-helper.git
cd hoppi-vpn-helper
git checkout <リリースタグ>
./build.sh
# または
./macos/build.sh
~~~

生成先は `build/Hoppi-VPN-Helper-1.2.4-1-arm64.dmg` です。DMG の内部構成は `README.md`、`LICENSE`、`common.sh`、`install.sh`、`uninstall.sh`、`payload/`（各 `.cjs`、`trusted-cert.txt`、`local.hoppiidesk.vpn-helper.plist`、`version.txt`）です。ビルドスクリプトは macOS の `hdiutil` と `codesign` を使い、既定で ad-hoc 署名を付けます。

ピンの更新時は、信頼できる TLS 接続で証明書を確認して `macos/trusted-cert.txt` を差し替え、`macos/build.sh` の配布リビジョン（`package_version`）を上げてから再ビルドします。Developer ID Application で署名するには `HOPPI_VPN_SIGN_IDENTITY` を指定します。公証する場合はさらに、事前に登録した notarytool プロファイル名を `HOPPI_VPN_NOTARY_PROFILE` に指定します。

## テスト

~~~sh
node --test macos/tests/*.cjs
~~~

## ライセンス

[MIT License](../LICENSE)
