# Docker イメージのセキュリティ修正を通知する（IMAGEWATCH・設計）

## 目的
全リポジトリの compose ファイルが使う Docker イメージについて、セキュリティ修正を含む新しい版が
出たら、公開の翌日までに管理者へ知らせる。イメージの脆弱性は GitHub のアラートに出ず、Dependabot の
更新 PR も遅れるため（Grafana 13.4.1〈CVE-2026-142621 ほか〉に、手作業で調べるまで気づけなかった）。

- **しないこと**: 自動での更新・マージ・デプロイ。イメージの中身（OS の部品など）の検査
- **失敗とみなすこと**: 調べられなかったものを「問題なし」と見せること。同じ通知を毎日送ること

## 案の比較
| 案 | 内容 | 判断 |
|---|---|---|
| A | 本番 API の毎日のジョブで、各製品のリリースノートを調べる | **採用**。全リポジトリを 1 か所で扱え、通知・起票の仕組みを再利用できる |
| A' | 同じ処理を GitHub Actions で動かす | 他リポジトリを読む鍵を Secrets に足す必要がある。起票先も分けにくい |
| B | Trivy などで、イメージの中身を検査する | 対処できない指摘が多く出やすい。脆弱性データベースへの登録が遅いと、検知も遅れる |
| C | Dependabot を毎日にし、cooldown をなくす | 急ぐ更新か区別できず、差し替えられた版を避ける待機もなくなる |

## 検出する対象
- `docker-compose*.yml`・`compose*.yml`（`.yaml` も）の `image:`。全リポジトリ（`INACTIVE_REPOS` は一覧に出すだけで、知らせない。2026-12-24 に変更）
- 同じサービスに `build:` があるもの（自作のイメージ）は除く
- `Dockerfile` の Python・Node.js は対象外（系列の期限は RUNTIME、版の更新は Dependabot が見る）
- YAML は `yaml.safe_load` で読む（PyYAML は、すでに直接の依存にある）

## 製品と、リリースの取得元
| イメージ | 取得元 |
|---|---|
| `grafana/grafana` | GitHub Releases `grafana/grafana` |
| `prom/prometheus` | GitHub Releases `prometheus/prometheus` |
| `prom/node-exporter` | GitHub Releases `prometheus/node_exporter` |
| `caddy` | GitHub Releases `caddyserver/caddy` |
| `ghcr.io/zaproxy/zaproxy` | GitHub Releases `zaproxy/zaproxy` |
| `postgres` | endoflife.date（GitHub Releases が無い） |

製品の追加は、対応表に 1 行足すだけにする（取得元は Strategy）。

## 判定（純粋な関数。HTTP・DB に触れない）
**GitHub Releases の製品**は、次をすべて満たすリリースがあれば「要更新」とする。
1. 安定版（`prerelease`・`draft` を除く）で、使用中より版が新しい
2. 使用中の版より**後の日**に公開された。同じ日に複数の系列へ同じ修正が出るため（例: Grafana 13.3.4 と
   13.4.1）、これが無いと、修正済みの 13.3.4 を「要更新」と誤る
3. 説明に `CVE-数字` か `security`（大文字・小文字を問わない）がある

勧める版は、使用中と同じ系列（メジャー.マイナー）に該当があれば、その最新。無ければ全体の最新の安定版。

**PostgreSQL** は、同じメジャーの最新のマイナー版より古ければ「要更新」。セキュリティ修正の有無は取得元から
分からないため、通知には「修正版あり（内容は要確認）」と書く。

版が読み取れないもの（`latest`・`15-alpine` など）と、対応表に無いイメージは「監視できないイメージ」とする。

## 保存（テーブル 1 つを追加）
`repo_images`: リポジトリ・イメージ・使用中のタグ・ファイルのパス・状態・勧める版・リリースの URL・CVE の一覧・
知らせた内容のキー（`notified_key`・`issue_key`）・確認日時。（リポジトリ・ファイルのパス・イメージ・タグ）で一意。
画面で「確認して問題なし」と「確認できていない」を区別するため、問題のないイメージも保存する。

| 状態 | 意味 |
|---|---|
| `outdated` | セキュリティ修正のある新しい版がある（要更新） |
| `ok` | 確認した範囲で、要更新の版は無い |
| `unmonitored` | 監視できない（対応表に無い・版が固定されていない） |
| `unknown` | リリース情報を取得できず、まだ一度も判定できていない |

- リポジトリごとに今回の検出結果へ置き換える。設定から消えたイメージの行は消す
- **取得に失敗した製品は、前回の判定を残す**。ファイルを読めなかったリポジトリは、行を変えない
- 削除済みリポジトリの行は、`jobs/repo_cleanup` が消す（対象に足す）

## 通知
- **Issue**: 該当するリポジトリに 1 件（`IssueReporter` を継承）。要更新が 0 件になったら自動で閉じる。
  本アプリの Issue には、ほかのリポジトリの名前を書かない
- **Slack**: 新しい検知と、勧める版が変わったときだけ、管理者に 1 通にまとめて送る。送信に失敗したら
  `notified_key` を入れず、翌日に再送する（Issue は `issue_key` で別に管理し、二重にコメントしない）
- 「監視できないイメージ」は、Slack に最初の 1 回だけ。Issue は作らない
- 初回も通知する（件数が少なく、すでに古いものを知る価値があるため）
- リリースノートの文章は外部のデータなので、転載しない。使うのは CVE 番号・版・リリースの URL だけ

## 実行と失敗の扱い
- 種別 `IMAGEWATCH`。毎日、RUNTIME の直後に動かす（ほかのジョブと同じ時間帯に置き、DB を起こす回数を
  増やさない。Issue #741）。時刻は `IMAGEWATCH_CRON_HOUR_UTC`・`_MINUTE_UTC`
- 一部の取得に失敗したら、取れた分を保存・通知したうえで、クロールを **error** として記録する
- 手動の実行は `POST /admin/image-watch-crawl?force=true`（管理者用キー）

## ダッシュボード
- 「依存ライブラリ」タブに小タブ「Docker イメージ」を足す（「言語・実行環境」の隣）。アプリ・イメージ・使用中の版・
  状態・勧める版（リリースへのリンク）・CVE の件数・設定ファイルを、要更新を先頭に並べる
- 左のアプリ一覧と「更新が必要なものだけ」で絞り込む。件数が少ないため、1 回で全件を取得して画面側で絞る
- `unmonitored`・`unknown` は「問題なし」と見分けられる色と文言にする
- 概要タブに「更新が必要な Docker イメージ」の件数を足す。押すと小タブへ移る
- 閲覧 API は `GET /api/images`。認証と本人所有の絞り込みは `/api/runtimes` と同じ

## 構成（`app/posture/image_watch/`。オブジェクト指向で、値と振る舞いを同じクラスに置く）
| ファイル | クラスと役割 |
|---|---|
| `version.py` | `ImageVersion`（版の読み取り・比較・系列） |
| `compose.py` | `ImageReference`（名前とタグ）・`ComposeFile`（イメージの一覧） |
| `releases.py` | `Release`・`ReleaseHistory`（判定。`SecurityNotesHistory`・`LatestPatchHistory` が差し替える） |
| `sources.py` | `ReleaseSource`（取得元。`GitHubReleaseSource`・`EndOfLifeSource`） |
| `catalog.py` | `ImageProduct`・`ImageCatalog`（製品の対応表はここだけ） |
| `models.py`・`repository.py` | `RepoImage`・`RepoImageRepository` |
| `scanner.py`・`crawler.py` | `RepoImageScanner`（1 リポジトリの読み取り）・`ImageWatchJob`（`CrawlJob`） |
| `issue_management.py`・`notifier.py`・`router.py`・`schemas.py` | 起票・通知・API |

## テスト
- 判定: Grafana 13.4.0（要更新）・13.3.4（同じ日の修正。要更新にしない）、Prometheus 3.16.0（要更新）、
  Caddy 2.11.9（問題なし）、プレリリース、版の桁（2.9 と 2.10）
- 画面: 状態ごとの表示・絞り込み・取得の失敗と 0 件の区別・概要の件数（Vitest と E2E）
- 検出: `build:` つき・ダイジェストつき・`latest`・壊れた YAML・大きすぎるファイル
- 取得の失敗で、解決済みにしない・error になる／同じ検知を二度通知しない／送信失敗の翌日に再送する

## 最初の版に含めないもの
- 画面からの再スキャンのボタンと、MCP のツール
- 稼働中の版の確認（マージ済みで未デプロイの検知）。リポジトリごとに稼働先の登録が必要になるため。
  当面は、デプロイ後の確認の手順（deployment-ops スキル）で補う

## 限界
- リリースノートに書かれない修正は検知できない。本番に影響しない修正でも通知は出る
- 判断の元は設定ファイルの版で、稼働中の版ではない
