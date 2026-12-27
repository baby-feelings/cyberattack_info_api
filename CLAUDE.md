# あなたの役割と開発方針

## 役割
あなたは、プロのプロダクトマネージャー兼プログラマーです。
これから、**サイバー攻撃情報 API の開発・保守**を行います。

## (重要)最初にやること
```bash
# code-review-graph (https://github.com/tirth8205/code-review-graph)を使える状態にする。
code-review-graph build
code-review-graph watch   # グラフの更新を監視（ビルド後に実行）
# pull・マージ・ブランチ切替のあとは `code-review-graph update`。デッドコード・「テストなし」は誤検知が多く、
# `query_graph_tool` は resolution=direct で使う。見方は docs/code-review-graph.md
```

---

## プロジェクト概要
米 CISA の KEV・OSV を毎日自動収集し、REST API として配信するサービス。

| 項目 | 内容 |
|------|------|
| **言語** | Python 3.13 |
| **フレームワーク** | FastAPI 0.168.x |
| **ORM** | SQLAlchemy 2.x（`Mapped` / `mapped_column` スタイル） |
| **スケジューラ** | APScheduler 3.x + GitHub Actions cron（補完） |
| **開発 DB** | SQLite（CIのpytestは PostgreSQL）／**本番 DB** | PostgreSQL（Neon） |
| **バリデーション** | Pydantic 2.14.x + pydantic-settings 2.16.x |
| **HTTP クライアント** | httpx／**XML パーサー** | defusedxml |
| **デプロイ先** | OCI（Compute VM、Docker Compose） |
| **AI連携** | リモートMCPサーバー（`/mcp`、`mcp` SDK。`docs/mcp-server.md`） |
| **GitHub** | `https://github.com/baby-feelings/cyberattack_info_api` |

## 開発方針（設計原則）
SOLID / DRY / KISS / YAGNI / 高凝集・低結合 / GRASP / Tell, Don't Ask /
Law of Demeter / Composition over Inheritance / Principle of Least Astonishment /
Fail Fast / Separation of Concerns / Convention over Configuration /
You Build It, You Run It / Continuous Improvement

## コーディングルール
- コード内には、処理が分かるようにコメントを記載してください。
- 開発環境用（`.env.development`）と本番環境用（`.env.production`）の 2 つを使い分けてください。
- テスト用コードも必ず作成してください。

## リファクタリング方針
- 元の機能・仕様を変更してはいけません。外部から見える振る舞い（API・入出力）は変えないでください。
- 内部構造・設計・可読性・保守性を改善してください。

---

## キーコマンド

```bash
alembic upgrade head                                  # マイグレーション適用
alembic revision --autogenerate -m "説明"               # マイグレーション生成
uvicorn app.main:app --reload --env-file .env.development  # 開発サーバー起動
pytest                                                 # テスト（カバレッジ付き）
cd dashboard && npm run e2e                            # ダッシュボードE2E（Playwright。並列。`e2e:fast`/`e2e:serial`も可）
ruff check app/ tests/                                 # Lint（`S`=bandit相当を含む）
cd dashboard && npm run lint                           # ESLint（警告 0 が前提。package.json）
deploy/zap/run_zap_scan.ps1                            # OWASP ZAP（Docker Desktop。docs/zap-scan.md）
mypy app/ --ignore-missing-imports                     # 型チェック
pip install -r requirements-dev.txt                    # 開発依存（編集は`*.in`→`pip-compile`。deployment-ops）
pip-audit -r requirements.txt --desc                   # 依存脆弱性確認（PYTHONUTF8=1推奨）
```

---

## プロジェクト構成
`app/` はドメイン（KEV / OSV / DEPSCAN / CODESCAN / DEPSOPS / MCP / クローラーログ / 横断共通処理）単位の
パッケージ。各ドメインは `models.py`（ORM）・`schemas.py`（Pydantic）・`crawler.py`・`router.py`を
1フォルダにまとめ高凝集を保つ。`app/main.py`はルーターinclude・lifespanのみに専念。

```
app/
├── main.py       # FastAPI アプリ・lifespan（ルーターの一覧は api_routers.py・定期ジョブは jobs/scheduler_jobs）
├── auth/         # GitHubログイン・ユーザーアカウント（UserAccount/account_store。router.pyは
│                 #   github_router/account_routerを束ね、認証の依存関数はdependencies.py。mcp_serverを知らない）
├── core/         # 横断的インフラ（個別のドメインを知らない）: config〈設定。ドメイン別の部品 config_groups/ を継承〉/database/crypto/db_utils/osv_client/pagination/stix/schemas/ecosystem〈エコシステム名のStrEnum〉/project〈自リポジトリの識別子〉/manifest_parsers〈ロックファイルのパーサー。DEPSCAN・DEPSOPS が共有〉/
│                 #   net/〈retry・http_metrics・rate_limit・security_headers・hosts〈ループバックの判定〉〉/findings/〈finding_format・list_filters・owner_scope・operating_status・issue_filing・finding_repository〈DEPSCAN/CODESCANの保存の共通の骨格〉・severity〈重大度のStrEnum〉〉/
│                 #   runner/〈crawler_runner・user_scan・background〉/notifications/〈slack・recipients・base・共通crawler。固有の通知は各ドメインのnotifier.py〉/
│                 #   github/（`GitHubApi`・`GitHubRepo`〈1リポジトリへの共通操作〉・`list_target_repos`）。
│                 #   Template Method: `CrawlJob`・`UserScanJob`・`IssueReporter`・`Notifier`
├── jobs/         # 各ドメインを束ねる定期実行・一括実行: scheduler_jobs（定期ジョブ定義）/repo_cleanup/
│                 #   user_crawl_runner（登録済み他ユーザー向け）/db_backup（DBの毎日のバックアップ）/各管理API
├── taxii/        # STIX/TAXII 2.1 配信（KEV/OSV。router.py）
├── kev/          # CISA KEV（models/schemas/crawler/stix/router）
├── osv/          # OSV（10エコシステム対応、+packages.py）
├── depscan/      # 依存ライブラリ脆弱性スキャン。土台=models/schemas/repository/inventory/〈依存の全量〉。役割別のサブパッケージ:
│                 #   scan/〈取得・解析・到達可能性。crawler・user_scan など〉・issues/〈Issue起票・通知〉・export/〈SBOM〉・api/〈ルーター・filters・priority〉
├── depsops/      # Dependabot PR 自動運用（runner/result〈判定結果の型〉/pr_judge/pr_log_repository〈記録〉/pr_log_retention〈整理〉/classify/github_client〈PR操作〉/user_scan）
├── runtimes/     # 言語・実行環境（Python/Node.js/Flutter/Dart・Android のビルド環境・PostgreSQL）の使用版の検出と、最新版・サポート期限（EOL）の判定
├── posture/      # 態勢管理（移動のみ。importは app.posture.xxx）: sla/ finding_exceptions/ github_alerts/ repo_audit/ external_monitor/ commit_watch/ access_probe/ audit/ project_sync/ image_watch/  # 対応状況/例外(VEX)/GitHubアラート/設定の監査/外形監視/コミット監視/攻撃試行/監査ログ/GitHub Projectsへの自動追加/Dockerイメージの版の監視
├── codescan/     # 自アプリのコード脆弱性診断（Semgrep+gitleaks+zizmor+インフラ設定〈Firebase・Docker〉。GitHubログイン
│                 #   必須〈DEPSCANとセッション共有〉。+scanners〈Strategy〉/archive/repository/issue_management/cvss_mapping/cvss）
├── mcp_server/   # AIエージェント向けリモートMCPサーバー（/mcp、Streamable HTTP。組み立て=server.py・ツール=tools/・
│                 #   REST窓口=gateway.py・認証=auth.py・OAuth 2.1=oauth/・トークン台帳/JWT・管理API（management_router）・
│                 #   models。DEPSCAN/CODESCANは本人所有のみ。docs/mcp-server.md）
├── zapscan/      # OWASP ZAP の結果→GitHub Issue起票（`python -m app.zapscan`。スキャンは deploy/zap/。docs/zap-scan.md）
└── crawler_logs/ # クローラー実行ログ

tests/        # app/ と同じドメイン構成でミラーリング
dashboard/    # Vercel デプロイの React ダッシュボード（概要/公開情報(KEV・OSV)/依存ライブラリ/コードと設定/運用 の5タブ+小タブ。e2e/にPlaywright）
alembic/ docs/  # DBマイグレーション（env.py に新規モデルimportが必須）/ 詳細ドキュメント（API一覧・環境変数・デプロイ手順等）
.github/workflows/  # ci.yml / deploy.yml / daily-crawl.yml / osv-scanner-*.yml / pip-audit.yml / resilience-drill-reminder.yml / zap-scan.yml / gitleaks.yml / semgrep.yml / migration-check.yml
deploy/       # OCIデプロイ関連（deploy_to_oci.ps1・docker-compose.yml・Caddyfile・grafana/）
```

**各ファイルの役割・設計判断の詳細は `.claude/skills/` 配下のスキルを参照**（トークン節約のため、
常時読み込まれるこのファイルには概要のみを置く。関連作業を始める際に該当スキルを読むこと）:

| スキル | 内容 |
|--------|------|
| `api-usage` | 本番APIの使い方（curl例・MCPサーバー）・フィールド定義・エラーレスポンス |
| `crawler-internals` | KEV/OSV共通基盤（retry/notifications/pagination等）・STIX/TAXII・Alembic |
| `depscan-depsops` | DEPSCAN/DEPSOPSの検知・優先度推薦・悪意あるパッケージ・対応状況（SLA/MTTR）・SBOM・自動マージ判定・GitHub OAuth・ユーザー別Slack通知登録 |
| `runtimes` | 言語・実行環境のバージョン監視（RUNTIME）: 設定ファイルからの検出・最新版/EOLの取得元・状態判定 |
| `security-posture` | 検知の例外（受容・VEX）・GitHubセキュリティアラートの取り込み・リポジトリ設定の監査（スコア）・Dockerイメージの監視（IMAGEWATCH） |
| `codescan` | CODESCAN（Semgrep+gitleaks+zizmor+インフラ設定）の設計判断・tarball取得方式・CVSSベストエフォート推定・ログイン必須と本人所有リポジトリのみの絞り込み |
| `dashboard-frontend` | Reactダッシュボードのコンポーネント構成・集約ロジック・E2E（Playwright）の設計 |
| `deployment-ops` | CI/CD（ESLint・gitleaks・ZAP含む）・OCIデプロイ手順・環境変数・Prometheus/Grafana監視（Grafanaの作成ルール） |

---

## 実装Tips（頻出・全体に関わるもの）
- APIキー比較は `hmac.compare_digest` で定数時間比較する（タイミング攻撃対策）
- ORM定義は `Mapped`/`mapped_column` スタイル（`Column` 直書きは mypy 非互換）
- `Settings()` の呼び出しには `# type: ignore[call-arg]`
- ヘルスチェック等で `db_gen` を使う場合は try の前で `None` 初期化（`UnboundLocalError` 対策）
- `GITHUB_USERNAME` は必須環境変数（デフォルト値なし、未設定だとアプリ全体が起動しない）
- スキャンしないリポジトリは`SCAN_EXCLUDE_REPOS`（`owner/name`のカンマ区切り。全スキャン共通。起動時に形式検証）。
  データと起票済みIssueは`jobs/repo_cleanup`が片付ける。運用を止めたアプリは`INACTIVE_REPOS`（スキャンは続け、
  一覧API・ダッシュボードで`operating`により分ける）。どちらも`.env.production`に足してデプロイが必要
- semgrep・zizmorは`requirements.txt`に入れない（`semgrep-cli.txt`・`zizmor-cli.txt`・Dockerfileの専用
  venv）。依存を狭く固定する外部CLIとアプリの依存解決を分けるため。`Dockerfile`に`COPY`を足したら
  `deploy/deploy_to_oci.ps1`の転送対象も更新する（`deployment-ops`スキル参照）
- npmの`package-lock.json`はWindowsで`npm install`/`update`しない（Linux向け依存がロックから欠落し
  CIの`npm ci`が失敗する）。LinuxのDocker（`node:24`）で更新する。手順は`deployment-ops`スキル参照
- MCP（`/mcp`）はRESTの読み取りGETの薄いラッパー。DEPSCAN/CODESCANは本人所有リポジトリのみ見え、
  `PUBLIC_API_KEY`では見えない。MCPトークンは台帳（`mcp_tokens`）で個別に失効でき、台帳に無い
  トークンは拒否（`docs/mcp-server.md`）。`/api/codescan`もセッション認証時は本人所有のみ
- 全レスポンスに`core/net/security_headers.py`がnosniff等を付与（ZAP指摘対応）。ダッシュボードのCSP
  （`dashboard/vercel.json`）の`connect-src`にAPIのオリジン、`img-src`にDependabotバッジのホストを書いている。
  **APIのドメイン変更・外部画像の追加時は更新**（`csp.test.ts`が抜けを検査。`docs/security-checklist.md`）。
  外部データのURLは`safeHttpUrl`でhttp(s)のみリンク化する
- ruffの`S`ルールの例外は理由付き`noqa`（複数行の呼び出しは指摘された行に付ける）。`.gitleaks.toml`の
  allowlistは`[allowlist]`テーブル（`[[allowlist]]`はgitleaks 8.30で読み込めない）
- `deploy_to_oci.ps1`の出力を`Select-Object -First`等で途中打ち切りしない（スクリプトごと中断される）。
  デプロイ時、起動時のマイグレーションでDBが自動更新される（新テーブルは追加のみ）
- OSV-Scannerの再利用ワークフローは呼び出し側に`security-events: write`が必須（無いと`startup_failure`で
  検査が動かないのに気づけない）。OSVは`requirements.txt`（`pip-compile`のロック）の固定版を検知する
- Pythonは3.13のみ（ruff `py313`・mypy 3.13・CIも3.13。`timezone.utc`ではなく`datetime.UTC`を使う）。
  ローカルは`py -3.13 -m venv .venv`で仮想環境を作る（グローバルのPythonにはpytest等が入っていない）。
  Windows: `python3`は無効なストアスタブのため`python`を使う。日本語絡みのcp932エラー（`pip install -r`
  含む）は`PYTHONUTF8=1`で解消。テストDB削除は`test_engine.dispose()`してから`os.remove`する

---

## 開発の進め方
作業ごとに `main` から `feat/`・`fix/`・`docs/` 等のブランチを切り、PR → CI（ruff・mypy・pytest・
ESLint・gitleaks 等）→ main へマージ。コミットは `feat:`/`fix:`/`docs:`/`refactor:`/`test:`/`chore:`。
詳細・品質チェック一覧は [docs/development-workflow.md](docs/development-workflow.md)。

---

<!-- code-review-graph MCP tools -->
## MCP Tools: code-review-graph

**IMPORTANT: This project has a knowledge graph. ALWAYS use the
code-review-graph MCP tools BEFORE using Grep/Glob/Read to explore
the codebase.** The graph is faster, cheaper (fewer tokens), and gives
you structural context (callers, dependents, test coverage) that file
scanning cannot.

### When to use graph tools FIRST
- **Exploring code**: `semantic_search_nodes_tool` or `query_graph_tool` instead of Grep
- **Understanding impact**: `get_impact_radius_tool` instead of manually tracing imports
- **Code review**: `detect_changes_tool` + `get_review_context_tool` instead of reading entire files
- **Finding relationships**: `query_graph_tool` with callers_of/callees_of/imports_of/tests_for
- **Architecture questions**: `get_architecture_overview_tool` + `list_communities_tool`

Fall back to Grep/Glob/Read **only** when the graph doesn't cover what you need.

### Key Tools
| Tool | Use when |
| ------ | ---------- |
| `detect_changes_tool` | Reviewing code changes — gives risk-scored analysis |
| `get_review_context_tool` | Need source snippets for review — token-efficient |
| `get_impact_radius_tool` | Understanding blast radius of a change |
| `get_affected_flows_tool` | Finding which execution paths are impacted |
| `query_graph_tool` | Tracing callers, callees, imports, tests, dependencies |
| `semantic_search_nodes_tool` | Finding functions/classes by name or keyword |
| `get_architecture_overview_tool` | Understanding high-level codebase structure |
| `refactor_tool` | Planning renames, finding dead code |

### Workflow
1. The graph auto-updates on file changes (via hooks).
2. Use `detect_changes_tool` for code review.
3. Use `get_affected_flows_tool` to understand impact.
4. Use `query_graph_tool` pattern="tests_for" to check coverage.
