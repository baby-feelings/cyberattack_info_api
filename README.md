# Cyberattack Info API

[![CI](https://github.com/baby-feelings/cyberattack_info_api/actions/workflows/ci.yml/badge.svg)](https://github.com/baby-feelings/cyberattack_info_api/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/baby-feelings/cyberattack_info_api/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13-blue)](https://www.python.org/)

米 CISA の [Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)・[OSV (Open Source Vulnerabilities)](https://osv.dev/)を定期収集し、REST API として配信するプラットフォームです。  
Claude Code や CI/CD ツールから「今まさに悪用されているサイバー脅威」をリアルタイムに取得するために最適化されています。

詳細なドキュメントは [docs/](docs/) 配下に分離しています（本READMEはトップレベルの概要のみ）。

---

## 機能

| 機能 | 説明 |
|------|------|
| **KEV / OSV 自動クローラー** | アプリ内スケジューラが毎日 JST 00:00〜02:00 に KEV → OSV → DEPSCAN → CODESCAN などを順次実行（各フィード取得・Upsert）。GitHub Actions の cron（JST 00:05）は補完（詳細: [docs/deployment.md](docs/deployment.md)） |
| **言語・実行環境のバージョン監視（RUNTIME）** | 各リポジトリが使っている Python・Node.js・Flutter・Dart と、Android のビルド環境（targetSdk・Gradle・Android Gradle Plugin・Kotlin・Java）の版を設定ファイル（Dockerfile・CI・firebase.json・build.gradle 等）から、本番 DB の PostgreSQL の版を DB から検出し、最新版・サポート期限（endoflife.date・Flutter 公式）と突き合わせる。期限切れ・期限間近・新しい系列あり・公開の要件未満（targetSdk）を、`GET /api/runtimes` とダッシュボードの「言語・実行環境」画面で見られ、変化があったとき（新しい系列の公開・サポート終了が近い・終了）は管理者の Slack に通知する（Issue #373） |
| **Docker イメージの監視（IMAGEWATCH）** | 各リポジトリの compose ファイルと Dockerfile から Docker イメージの版を読み、セキュリティ修正を含む新しい版の有無を、ダッシュボードの「Docker イメージ」画面に出す（運用中／運用停止中で切り替え）。運用中のものは、Slack・GitHub Issue でも知らせる（`GET /api/images`）。サーバーが稼働中のイメージを報告し、`main` の宣言との違い（版が違う・動いていない・報告なし）も Slack と画面で知らせる |
| **依存ライブラリ脆弱性スキャン（DEPSCAN）** | GitHub 上の自作アプリ全リポジトリのロックファイルを OSV API とリアルタイム照合。新規検知はリポジトリへ GitHub Issue も自動起票し、解消を確認すると自動クローズ。悪意あるパッケージ（OSV `MAL-*`）は対応手順つきの緊急通知で区別する。重要度別の対応期限（CRITICAL 7日・HIGH 30日・KEV掲載7日）を超えた検知と平均対応日数（MTTR）を `GET /api/sla` とダッシュボードの「対応状況」で見られ、毎週月曜にSlackへまとめを送る |
| **自アプリコード脆弱性診断（CODESCAN）** | GitHub 上の自作アプリ全リポジトリを、Semgrep（コード）・gitleaks（シークレット）・zizmor（GitHub Actions の設定）・インフラ設定（Firebase のルール・Dockerfile・docker-compose）で診断。CVSSはベストエフォート推定。解消を確認すると、起票した GitHub Issue も自動クローズ |
| **検知の例外（受容・誤検知・影響なし）と VEX** | 理由・期限・承認者つきで検知を例外にでき、一覧・件数から外れる（ダッシュボードは初期表示で例外を隠し、「例外を含む」で表示）。期限の7日前・期限切れ・修正版の公開で自動解除して通知。OpenVEX・CycloneDX VEX を出力 |
| **セキュリティ態勢の監視** | GitHub のセキュリティアラートの取り込み（secret scanning・Dependabot・code scanning）、リポジトリ設定の監査とスコア化、公開サイトの外形監視（TLS・ヘッダー・露出ファイル・DNS）、コミットの監視（危険なパターン・強制 push）、乗っ取りの兆候の通知 |
| **GitHub Projects への自動追加（PROJSYNC）** | 全リポジトリの Open の Issue・PR を、毎日、GitHub Projects のボードへ追加（`PROJSYNC_NUMBER`。クローズ・マージで Done にするのは Project の組み込みの設定） |
| **本アプリ自身の防御** | 管理 API のレート制限とロックアウト、監査ログ、API キー等の更新期限の通知（詳細: [docs/security-hardening.md](docs/security-hardening.md)） |
| **Dependabot PR 自動運用（DEPSOPS）** | 安全性の高い Dependabot PR（マイナー/パッチ・CIあり・コンフリクトなし）のみ自動マージ、それ以外はSlack通知 |
| **DEPSCAN/CODESCAN ダッシュボードの GitHub ログイン** | 任意の GitHub アカウントでログインし、本人が所有するリポジトリの検知結果のみ閲覧可能（DEPSCAN・CODESCAN とも。他の人には見えない） |
| **AIエージェント向けリモートMCPサーバー** | `/mcp`（Streamable HTTP）で、KEV/OSV の検索と、本人所有リポジトリの DEPSCAN/CODESCAN をツールとして提供。MCPトークンはダッシュボードの設定画面から発行（期限 7/30/90 日の選択、個別失効に対応。詳細: [docs/mcp-server.md](docs/mcp-server.md)） |
| **ユーザー別 Slack 通知登録** | ダッシュボードから任意の GitHub アカウントで自分専用の Slack Webhook を登録可能（詳細: [docs/slack-notifications.md](docs/slack-notifications.md)） |
| **運用中／運用停止中の切り替え** | DEPSCAN・DEPSOPS・CODESCAN を、運用中のアプリと運用を止めたアプリ（`INACTIVE_REPOS`）に分けて表示（初期表示は運用中）。DEPSCAN・CODESCAN は「いま対応が必要な件数（CRITICAL・HIGH／重大）」を最上部に出し、左のアプリ一覧から絞り込める |
| **DB の毎日のバックアップ** | 本番の DB を毎日 OCI Object Storage へ送り、30 日で削除する。失敗は Slack に通知（詳細: [docs/resilience.md](docs/resilience.md)） |
| **削除済みリポジトリ・古いデータの自動削除** | GitHub上で削除確認できたリポジトリのデータ、保持期間超過レコードを自動削除。`SCAN_EXCLUDE_REPOS` で指定したリポジトリはスキャン対象外（データと起票済みIssueも片付ける） |
| **品質・セキュリティ検査** | ruff（bandit 相当含む）・mypy・ESLint・pytest/Vitest/Playwright、gitleaks・OSV-Scanner・pip-audit、OWASP ZAP による動的診断を CI で実行 |
| **運用監視** | Prometheus + Grafana による稼働状態（API・エラー率・応答時間・ジョブの成否・防御・鍵の期限・ホストリソース）の可視化（OCI上、任意） |
| **一覧・統計・実行ログ API** | ページネーション・検索・フィルタリング対応（詳細: [docs/api-reference.md](docs/api-reference.md)） |
| **React ダッシュボード** | 概要（対応が必要な件数を横断して集計）・公開情報（KEV・OSV）・依存ライブラリ（DEPSCAN・対応状況・依存一覧・言語のサポート期限・Dependabot）・コードと設定（CODESCAN・GitHubアラート・設定の監査）・運用（外形監視）を、画面下部固定タブと小タブで切り替え表示（Vercel デプロイ）。KEV・OSV は期間（初期は直近30日）と、使っている製品名のキーワード別の該当件数で、新しい脆弱性を先に確認できる。一覧は日付（追加日・更新日・検知日）ごとに区切って表示 |

---

## クイックスタート

```bash
# 1. クローン・仮想環境
git clone https://github.com/baby-feelings/cyberattack_info_api.git
cd cyberattack_info_api
python3.13 -m venv .venv   # Windows: py -3.13 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# 2. 環境変数の設定（.env.development を編集して DATABASE_URL・API_KEY・GITHUB_USERNAME を設定）
cp .env.example .env.development

# 3. DBマイグレーションの適用（新規マイグレーション追加時は git pull 後も毎回実行）
DATABASE_URL=sqlite:///./cyberattack_dev.db API_KEY=your-secret-key-here \
ENVIRONMENT=development GITHUB_USERNAME=your-github-username \
alembic upgrade head

# 4. 開発サーバーの起動
uvicorn app.main:app --reload --env-file .env.development
```

Swagger UI: [http://localhost:8000/docs](http://localhost:8000/docs)

開発環境（SQLite）・本番環境（PostgreSQL/Neon）の設定例、環境変数の全一覧は
[docs/environment-variables.md](docs/environment-variables.md) を参照。

---

## API リファレンス

全エンドポイント（`/health` を除く。`/health/db` は鍵が必要）で `X-API-KEY` ヘッダーが必要です。エンドポイント一覧は
[docs/api-reference.md](docs/api-reference.md)、curlの実行例・パラメータ詳細は
[.claude/skills/api-usage/SKILL.md](.claude/skills/api-usage/SKILL.md) を参照。

---

## テスト・静的解析

```bash
pytest                                # 全テスト実行（カバレッジ付き）
pytest tests/kev/ -v                  # 特定ドメインのみ実行
ruff check app/ tests/                # Linting（S = bandit 相当のセキュリティ検査を含む）
mypy app/ --ignore-missing-imports    # 型チェック
cd dashboard && npm run lint          # ESLint（警告 0 が前提）
deploy/zap/run_zap_scan.ps1           # OWASP ZAP の動的診断（Docker Desktop。docs/zap-scan.md）
```

**テスト結果（最新）:** バックエンド 2629 テスト / カバレッジ 99%（Windows は、環境に依存する2件をスキップ）、ダッシュボード 874 テスト
（Vitest）/ カバレッジ 97%、E2E 139 シナリオ

ダッシュボードのE2Eテスト（Playwright、API全モック）は `dashboard/` で `npm run e2e`。
HTMLレポートは `npm run e2e:report`、画面・機能のシナリオ網羅率（90%未満で失敗）は
`dashboard/playwright-report/scenario-coverage.html`。
並列数は `E2E_WORKERS`（数 or `50%`）で指定でき、`npm run e2e:fast`（75%）・
`npm run e2e:serial`（1。失敗の切り分け用）も使える。

---

## プロジェクト構成

`app/` はドメイン（KEV / OSV / DEPSCAN / CODESCAN / DEPSOPS / クローラーログ / 横断的
共通処理）単位のパッケージ構成。詳細なディレクトリツリーは
[docs/project-structure.md](docs/project-structure.md) を参照。

---

## デプロイ・運用

バックエンド（FastAPI）は OCI（Oracle Cloud Infrastructure）の Compute VM 上で Docker
Compose により稼働し、`deploy/deploy_to_oci.ps1` を都度手動実行してデプロイする。
ダッシュボード（Vercel）は `dashboard/` 配下に変更がある `main` マージ時に自動デプロイされる。

- セットアップ手順・GitHub Secrets: [docs/deployment.md](docs/deployment.md)
- 環境変数の全一覧: [docs/environment-variables.md](docs/environment-variables.md)
- Slack通知の登録方法・通知先ルール: [docs/slack-notifications.md](docs/slack-notifications.md)
- OWASP ZAP による API の動的診断: [docs/zap-scan.md](docs/zap-scan.md)
- IPA「安全なウェブサイトの作り方」11項目の対応表: [docs/security-checklist.md](docs/security-checklist.md)
- AIエージェント向けリモートMCPサーバー（接続方法・見える範囲）: [docs/mcp-server.md](docs/mcp-server.md)
- 開発の進め方・CI の品質チェック一覧: [docs/development-workflow.md](docs/development-workflow.md)
- code-review-graph の使い方と、誤検知の見方: [docs/code-review-graph.md](docs/code-review-graph.md)
- テスト環境・テストデータへの実データ混入の棚卸しと確認項目: [docs/test-env-audit.md](docs/test-env-audit.md)
- 障害・侵害時の縮退運転・復旧期限・初動・復旧演習: [docs/resilience.md](docs/resilience.md)
- シークレット漏えい時の失効・ローテーション手順（種類別）: [docs/secret-rotation.md](docs/secret-rotation.md)
- 対応の速さと質の指標（中央値・滞留・検証合格率）の定義: [docs/sla-metrics.md](docs/sla-metrics.md)
- Claude Code / AIエージェントからの活用例: [.claude/skills/api-usage/SKILL.md](.claude/skills/api-usage/SKILL.md)

---

## ライセンス

[GNU Affero General Public License v3.0（AGPL-3.0）](LICENSE)

AGPL-3.0 は、コードを改変してネットワーク経由で提供する場合（本 API のようなサーバー型サービスとしての利用を含む）も、改変後のソースコードを利用者に公開する義務を課す強めのコピーレフトライセンスです。無断でコードをコピーして非公開の競合サービスとして運営することを防ぐ目的で選択しています。個人利用・学習目的の閲覧・フォークは自由ですが、本コードを基にしたサービスを公開する場合はソースコードの公開が必要です。商用利用や別ライセンスでの利用を希望する場合は個別にご相談ください。
