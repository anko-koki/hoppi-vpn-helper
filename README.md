# Hoppi VPN Helper 単体版

法政大学のVPNに接続する Apple Silicon Mac 用の常駐ヘルパーです。macOS 13 以降、管理者権限、Node.js 20 以上、openfortivpn が必要です。GUI アプリの導入は不要です。

## 導入

1. [Homebrew](https://brew.sh/ja/) を導入し、通常ユーザーのターミナルで依存関係を入れます。

   ~~~sh
   brew install node openfortivpn
   ~~~

2. [GitHub Releases](https://github.com/anko-koki/hoppi-vpn-helper/releases) から取得した DMG をマウントし、VPN を利用するユーザーで以下を実行します。sudo の管理者認証が必要です。Unix ソケットへのアクセスは、このユーザーに付与されます。

   ~~~sh
   hdiutil attach ./Hoppi-VPN-Helper-1.2.2-1-arm64.dmg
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

パッケージ `1.2.2-1` のヘルパーは `1.2.2` です。バージョン末尾の `-1` は配布リビジョンです。

同梱ピンは `sslvpn.hosei.ac.jp` が提示するリーフ証明書の SHA-256 フィンガープリントです。この版の証明書の有効期限は 2027-01-18 23:59:59 UTC です。期限前に更新されることもあります。制御CLIは接続前にホスト名とTLSの信頼チェーン、配布ピンとの一致を確認します。ピンが変わったら、信頼できる配布元から新しい DMG を取得し、接続を切断してから新しいイメージで以下を実行します。既存の資格情報はそのまま利用できます。GUI版で導入済みのヘルパーを単体版に更新するときも同じ手順です。

~~~sh
sudo /bin/bash "/Volumes/Hoppi VPN Helper/install.sh" --update
~~~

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
- LaunchDaemon のラベルは `local.hoppiidesk.vpn-helper`、定義は `/Library/LaunchDaemons/local.hoppiidesk.vpn-helper.plist` です。単体版とGUI版でサービスとソケットを共有します。

## 配布イメージの署名とビルド

GitHub Releases の DMG は ad-hoc 署名で、公証はありません。Finder が開くのを制限した場合は、信頼できる配布元であることと、配布元が示した SHA-256 が `shasum -a 256 <DMG>` の結果に一致することを確認し、上記の `hdiutil attach` でマウントします。インストーラはターミナルの `/bin/bash` から実行します。

Apple Silicon Mac に Node.js 20 以上を用意し、リポジトリのルートで以下を実行します。追加の npm パッケージは不要です。

~~~sh
git clone https://github.com/anko-koki/hoppi-vpn-helper.git
cd hoppi-vpn-helper
git checkout v1.2.2-1
./build.sh
~~~

生成先は `build/Hoppi-VPN-Helper-1.2.2-1-arm64.dmg` です。ビルドスクリプトは macOS の `hdiutil` と `codesign` を使い、既定で ad-hoc 署名を付けます。

ピンの更新時は、信頼できる TLS 接続で証明書を確認して `trusted-cert.txt` を差し替え、`build.sh` の配布リビジョンを上げてから再ビルドします。Developer ID Application で署名するには `HOPPI_VPN_SIGN_IDENTITY` を指定します。公証する場合はさらに、事前に登録した notarytool プロファイル名を `HOPPI_VPN_NOTARY_PROFILE` に指定します。

## ライセンス

[MIT License](LICENSE)
