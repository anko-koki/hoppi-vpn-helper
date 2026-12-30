# Hoppi VPN Helper

法政大学の VPN（`sslvpn.hosei.ac.jp`）へ接続するための常駐ヘルパーを、macOS 単体版と Linux サーバー版の2つに分けて管理する公開リポジトリです。

- **macOS（単体版）**: [`macos/README.md`](macos/README.md) — パッケージ `1.2.4-1`（ヘルパー `1.2.4`）
- **Linux（OCI Instance Principal サーバー向け）**: [`linux/README.md`](linux/README.md) — `1.1.0-linux`
- **配布物**: [GitHub Releases](https://github.com/anko-koki/hoppi-vpn-helper/releases)
- **クライアント統合**: [anko-koki/hosei-university-fetch](https://github.com/anko-koki/hosei-university-fetch)

## プラットフォーム比較

| 項目 | macOS（`macos/`, v1.2.4-1） | Linux（`linux/`, v1.1.0-linux） |
| --- | --- | --- |
| 対象 OS / アーキテクチャ | Apple Silicon Mac（arm64）、macOS 13 以上 | OCI Instance Principal サーバー（Ubuntu 24.04 想定） |
| ランタイム / 前提 | 管理者権限。root 所有の保護ランタイム `/Library/Application Support/Hoppi VPN/runtime` に Node.js 20 以上（`node`）と `openfortivpn`、必要な OpenSSL 等の dylib を事前配置 | Python 3.11 以上、systemd、`openfortivpn` / `pppd` / `iproute2`、OCI Instance Principal（`read secret-bundles` 権限）、OCI Python SDK（`oci`） |
| ソケットパス | `/var/run/hoppii-vpn-helper.sock`（`0600`、導入ユーザー所有） | `/run/hoppii-vpn-helper.sock`（既定 `root:root` の `0660`、`/var/run` 経由でもアクセス可） |
| サービス管理 | launchd（ラベル `local.hoppiidesk.vpn-helper`、`/Library/LaunchDaemons/local.hoppiidesk.vpn-helper.plist`） | systemd（`hoppii-vpn-helper.service`、`/etc/systemd/system/hoppii-vpn-helper.service`） |
| 資格情報 | macOS Keychain（サービス `local.hoppiidesk.app.vpn`） | OCI Vault（Instance Principal + OCI Python SDK で取得） |
| プロトコル / 機能 | NDJSON: `status`、`start`、`stop` | NDJSON: `status`、`start`、`stop`、`stop_owned`、`attach`、`release_token`、`circuit_breaker`、`vault_credentials` |
| 経路 | スプリットトンネル（`133.25.0.0/16` を新規 PPP インターフェースへ、`/etc/resolver/hosei.ac.jp` を管理） | 専用 PPP インターフェースへ CIS Moodle 宛て IPv4 `/32` を追加（デフォルトルート・DNS は変更しない） |
| 通常のローカル PC | 対象 | **対象外**（OCI Instance Principal サーバー専用。ローカル PC は OS 標準 VPN / `university-fetch` の `vpn.mode: external`） |

> **重要（Linux ヘルパーの対象範囲）**
> `linux/` のヘルパーは **OCI Instance Principal サーバー専用**です。OCI Instance Principal、OCI Python SDK、systemd、root 権限での `openfortivpn` / `pppd` / `ip route` 操作を前提とします。
> 通常のローカル Linux PC や WSL2 で大学 VPN に接続する場合は、このヘルパーを使用せず、OS 標準の VPN クライアントまたは [`hosei-university-fetch`](https://github.com/anko-koki/hosei-university-fetch)（`university-fetch`）の `vpn.mode: external` を使用してください。

## macOS（単体版ヘルパー）の概要

Apple Silicon Mac 用の常駐ヘルパーです。GUI アプリは不要で、`launchd` の LaunchDaemon として動作し、`/var/run/hoppii-vpn-helper.sock` 経由で NDJSON の `status` / `start` / `stop` を提供します。資格情報は Keychain（`local.hoppiidesk.app.vpn`）に保存します。

1.2.4-1 では、root 所有の保護ランタイム `/Library/Application Support/Hoppi VPN/runtime` に配置した `node`（Node.js 20 以上）と `openfortivpn`（および必要な OpenSSL dylib）だけを root 権限で実行します。DMG は ad-hoc 署名で、公証（notarization）はありません。

### インストール / 1.2.2-1 からの更新

管理者がランタイムを `/Library/Application Support/Hoppi VPN/runtime` に配置したうえで、VPN を利用するユーザーで実行します。

```sh
hdiutil attach ./Hoppi-VPN-Helper-1.2.4-1-arm64.dmg
sudo /bin/bash "/Volumes/Hoppi VPN Helper/install.sh"
```

既存の 1.2.2-1（または GUI 版で導入済みのヘルパー）から更新する場合は、VPN を切断してから次を実行します。既存の Keychain 資格情報はそのまま利用できます。

```sh
sudo /bin/bash "/Volumes/Hoppi VPN Helper/install.sh" --update
```

### 資格情報の登録・接続・アンインストール

```sh
node /usr/local/lib/hoppii-vpn-helper/vpn-credentials.cjs set
node /usr/local/lib/hoppii-vpn-helper/vpn-credentials.cjs status
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs status
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs start
node /usr/local/lib/hoppii-vpn-helper/vpn-control.cjs stop
/bin/bash "/Volumes/Hoppi VPN Helper/uninstall.sh"
```

詳細（保護ランタイムの配置、証明書ピン、プロトコル、署名・ビルド）は [`macos/README.md`](macos/README.md) を参照してください。

## Linux（OCI Instance Principal サーバー向け）の概要

`linux/` は、OCI Instance Principal サーバー上で systemd 常駐ヘルパーとして動作し、OCI Vault から大学 VPN の資格情報を取得して、CIS Moodle 宛ての IPv4 `/32` を専用 PPP インターフェースへ追加します。`status` / `start` / `stop` に加え、`stop_owned`、`attach`、`release_token`、`circuit_breaker`、`vault_credentials` を備えます。

```sh
cd linux
sudo bash install.sh
sudo hoppii-vpn-helper status
sudo hoppii-vpn-helper stop
```

設定ファイルは `/etc/hoppii-vpn-helper/env`、既定ソケットは `/run/hoppii-vpn-helper.sock` です。詳細（必要パッケージ、設定、ソケットの契約、テスト）は [`linux/README.md`](linux/README.md) を参照してください。

**通常のローカル Linux PC / WSL2 では使用しないでください。** その場合は OS 標準の VPN クライアント、または [`hosei-university-fetch`](https://github.com/anko-koki/hosei-university-fetch)（`university-fetch`）の `vpn.mode: external` を使用します。

## ビルドとテスト

macOS ヘルパーの DMG は Apple Silicon Mac と Node.js 20 以上でビルドします。追加の npm パッケージは不要です。

```sh
# シェル構文チェック
bash -n build.sh macos/build.sh macos/common.sh macos/install.sh macos/uninstall.sh linux/install.sh

# macOS ヘルパーのテスト
node --test macos/tests/*.cjs

# Linux ヘルパーのテスト（Python 3.11 以上）
python3 -m unittest discover -s linux/tests -v

# DMG ビルド（リポジトリルートまたは macos/）
./build.sh
# または
./macos/build.sh
```

生成先は `build/Hoppi-VPN-Helper-1.2.4-1-arm64.dmg` です（`build/` は git の管理外）。DMG は既定で ad-hoc 署名され、`codesign --verify --strict` で検証できます。SHA-256 は `shasum -a 256 build/Hoppi-VPN-Helper-1.2.4-1-arm64.dmg` で確認できます。

## 正本と同期方針（Source of Truth & Sync Policy）

このリポジトリは、単体版 macOS ヘルパーおよび Linux ヘルパーの**公開正本（canonical public source）**です。

- **macOS コア**: `macos/src/vpn-helper-daemon.cjs`、`macos/src/vpn-helper-client.cjs`、`macos/src/vpn-credentials.cjs`、`macos/src/vpn-keychain.cjs` の4ファイル（daemon / client / credentials / keychain）と `macos/common.sh` を正本として管理します。
- **下流の GUI / メニューバーアプリ**: 上記の `.cjs` ファイル（`vpn-control.cjs` を含む）と `macos/common.sh` は、このリポジトリのリリースタグに追従して同期します。下流アプリ側で独自のフォークや私有パスへの依存を持ち込まず、`macos/` 配置で自己完結する構成（`vpn-helper-client.cjs` の `runtimeCheckPath` は `../common.sh`）を維持します。
- **同期時の検証**: 同期後は `node --test macos/tests/*.cjs` と `./build.sh` を実行し、NDJSON プロトコル互換性、`macos/trusted-cert.txt` の証明書ピン、DMG の内容を確認します。ヘルパーバージョンやプロトコルを変更する場合は、先にこのリポジトリへ変更を反映してテストを追加してから下流へ同期します。
- **Linux**: `linux/` は OCI Instance Principal サーバー向けの独立コンポーネントとして、このリポジトリで直接管理します。macOS ヘルパーとはソケットパス・認証方式・プロトコル拡張が異なるため、変更時は `python3 -m unittest discover -s linux/tests -v` を実行します。

## ライセンス

[MIT License](LICENSE)
