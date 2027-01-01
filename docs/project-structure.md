# プロジェクト構成

[README.md](../README.md) から分離した詳細ページ。`app/` はドメイン（KEV / OSV /
DEPSCAN / CODESCAN / DEPSOPS / 態勢管理（posture）/ MCP / ZAP / クローラーログ / 横断的共通処理）単位のパッケージ構成。各ドメインが
`models.py`・`schemas.py`・`crawler.py`・`router.py` を1つのフォルダにまとめる。`tests/` も
同じドメイン構成でミラーリングする。

```
cyberattack_info_api/
├── app/
│   ├── main.py                 # FastAPI アプリ本体・lifespan のみに専念（定期ジョブ定義は jobs/scheduler_jobs.py）
│   │                           # （/admin/* は持たない。各ドメインの router.py の admin_router に定義）
│   ├── api_routers.py          # 公開するルーターの一覧（登録する順。機能を足したら 1 行足す）
│   ├── auth/                   # GitHub ログイン・ユーザーアカウント（models〈UserAccount〉・account_store・
│   │                           # session・github_oauth・dependencies〈ログイン中ユーザー〉・api_key〈X-API-KEY/公開キー/セッションの認証〉・admin_trigger〈手動実行の API の共通の登録〉）。router.py は
│   │                           # github_router〈ログイン・交換コード〉・account_router〈スキャン進捗・通知設定〉を束ねる。
│   │                           # external_login は、ログインの戻りを別機能（MCP の OAuth）が引き受ける登録口
│   │                           # （auth は mcp_server を知らない。依存は mcp_server → auth の一方向）
│   ├── core/                   # 横断的インフラ（個別のドメインを知らない。manifest_parsers/ は、ロックファイルの 10 エコシステム分のパーサー。DEPSCAN・DEPSOPS が共有）。config・database・crypto〈トークン暗号化〉・db_utils・pagination・osv_client・stix・共通 schemas
│   │                           # net/〈retry・http_metrics・rate_limit・security_headers〉
│   │                           # findings/〈finding_format・list_filters〈一覧APIの絞り込み条件の基底クラス。例外を含めるかの共通部は finding_exceptions/filters〉・owner_scope・operating_status・issue_filing=`IssueReporter`〈DEPSCAN/CODESCANのIssue起票・クローズ〉・finding_repository=`FindingRepository`〈DEPSCAN/CODESCANの保存の共通の骨格。Template Method〉〉
│   │                           # runner/〈crawler_runner=`CrawlJob`・user_scan=`UserScanJob`〈ユーザー別スキャンの骨格〉・background〉
│   │                           # notifications/〈slack・recipients・base・共通の crawler/webhook_test。ドメイン固有の通知は各ドメインの notifier.py〉・github/〈api=`GitHubApi`・repo=`GitHubRepo`・accounts=所有リポジトリ一覧・visibility=公開範囲・tree_paths=読むファイルの判定〉
│   │                           # CrawlJob・UserScanJob・IssueReporter・Notifier は Template Method
│   ├── jobs/                   # 各ドメインを束ねる定期実行・一括実行（scheduler_jobs〈定期ジョブの定義と登録〉・
│   │                           # repo_cleanup〈削除済みリポジトリのデータ削除、Issue #228〉・
│   │                           # user_crawl_runner〈登録済み他ユーザー向け定期実行、Issue #227〉・db_backup〈DB の毎日のバックアップ、Issue #787〉・各管理API）
│   ├── taxii/                  # STIX 2.1 / TAXII 2.1 配信（KEV・OSV。router.py・collections.py）
│   ├── kev/                    # CISA KEV ドメイン（models・schemas・crawler・filters〈一覧の絞り込み条件〉・router〈router + admin_router〉）
│   ├── osv/                    # OSV ドメイン（models・schemas・crawler・filters・router〈router + admin_router〉）
│   ├── depscan/                # 依存ライブラリ脆弱性スキャン（DEPSCAN）ドメイン（filters・enums〈到達可能性・優先度の理由〉含む）。APIは router〈一覧・手動実行〉・stats_router〈統計〉・asset_context_router〈資産コンテキスト〉・sbom_router〈SBOM〉に分割
│   ├── depsops/                # Dependabot PR 自動運用（DEPSOPS）ドメイン（models・schemas・router
│   │                           # 〈router + admin_router〉。crawler.py 相当は runner.py〈走査の組み立て〉・result.py〈判定結果の型〉・pr_judge.py〈PR判定〉・pr_log_repository.py〈履歴DB操作〉。
│   │                           # 登録済み他ユーザー向けのper-user実行はuser_scan.py）
│   ├── runtimes/                # 言語・実行環境（Python/Node.js/Flutter/Dart・Android のビルド環境・PostgreSQL）の使用版の検出と、最新版・サポート期限（EOL）の判定
│   ├── posture/                 # 態勢管理の10パッケージ（#682。移動のみ。importは app.posture.xxx。テストは tests/posture/）
│   │   ├── sla/                     # 脆弱性への対応状況（Issue #404）: policy〈重要度・KEVから対応期限〉・items〈検知と集計〉・report〈期限超過・MTTRの応答〉・
│   │   │                           # router〈GET /api/sla・POST /admin/sla-digest〉・digest〈週次まとめのSlack通知ジョブ〉。DBの変更なし
│   │   ├── project_sync/            # GitHub Projects への Issue・PR の自動追加（PROJSYNC）: client〈GraphQL〉・crawler〈毎日のジョブ〉・router〈POST /admin/project-sync-crawl〉
│   │   ├── audit/                   # 監査ログ（Issue #406）: models・recorder〈記録関数・ミドルウェア・掃除〉・router〈GET /api/audit-logs〉
│   │   ├── commit_watch/            # コミットの監視（Issue #405）: analysis〈危険なパターン・信頼するコミッターの判定。純粋〉・
│   │   │                           # crawler〈毎日のジョブ〉・router〈POST /admin/commit-watch-crawl〉
│   │   ├── image_watch/             # Docker イメージの監視（IMAGEWATCH）: version・reference・image_file〈共通の型。compose・dockerfile が継承〉・running〈サーバーが報告した稼働中のイメージと宣言の照合〉・releases〈判定。純粋〉・sources〈取得元。Strategy〉・catalog〈製品の対応表〉・
│   │   │                           # assessor・scanner・repository・issue_management・notifier・crawler〈毎日のジョブ〉・router〈GET /api/images〉
│   │   ├── access_probe/            # 攻撃試行（探りアクセス）の集計（Issue #588）: classify〈ログ1行の解析・探りのパス判定。純粋〉・aggregate〈日別集計・急増/集中の検出。純粋〉・
│   │   │                           # scanner〈1 日 4 回のジョブ。Caddyのログを読む〉・repository〈保存・通知済みの管理〉・notifier・router〈GET /api/access-probes（管理者のみ）〉
│   │   ├── external_monitor/        # 公開サイトの外形監視（Issue #401）: probes/〈点検。種類ごとに1ファイル: tls・headers・exposure・takeover・firestore。まとめるのは site〉・ssrf〈点検対象の安全確認〉・
│   │   │                           # targets〈対象URLの検出〉・crawler〈毎日のジョブ〉・router〈/api/site-monitor〉
│   │   ├── repo_audit/              # リポジトリの設定の監査（Issue #398）: checks〈判定・スコア・変化の差分。純粋〉・webhooks〈送信先URLの無害化・指紋〉・collector〈GitHub API〉・
│   │   │                           # crawler〈毎日のジョブ〉・router〈/api/repo-audit〉
│   │   ├── github_alerts/           # GitHubのセキュリティアラート（Issue #402）: client〈取得・正規化。シークレットの値は参照しない〉・
│   │   │                           # repository〈保存・DEPSCANとの突き合わせ〉・crawler〈毎日のジョブ〉・router〈/api/github-alerts〉
│   │   └── finding_exceptions/      # 検知の例外（Issue #403）: models〈finding_exceptions。検知とは別テーブル〉・matching〈同一性キー・除外・照合〉・filters〈一覧の「例外を含めるか」の共通部〉・
│   │                               # repository・router〈/api/exceptions・VEX〉・lifecycle〈期限切れ・修正版の公開の毎日の確認〉・issue_sync〈Issueの整合〉・vex
│   ├── codescan/                # 自アプリコード脆弱性診断（CODESCAN）ドメイン（scanners/〈1ツール1ファイル: semgrep・gitleaks・zizmor・infra〉・
│   │                           # iac_rules/〈common・firebase・dockerfile・compose〉・notifier〈リポジトリ別の概要のSlack通知〉・issue_management〈Issueの起票・自動クローズ〉・cvss_mapping含む）
│   ├── mcp_server/             # AIエージェント向けリモートMCPサーバー（/mcp、Streamable HTTP。server〈組み立て〉・
│   │                           # tools〈public/private/identity〉・gateway〈RestGateway〉・oauth/〈OAuth 2.1 認可サーバー〉・auth〈admin/public/userの認証。台帳で失効確認〉。詳細は docs/mcp-server.md）
│   ├── zapscan/                # OWASP ZAPの結果→GitHub Issue起票（`python -m app.zapscan`。docs/zap-scan.md）
│   └── crawler_logs/           # クローラー実行ログドメイン（models・schemas・writer・router）
├── tests/                      # app/ と同じドメイン構成
│   ├── conftest.py             # テスト用フィクスチャ (既定は SQLite、DATABASE_URL で PostgreSQL。全サブフォルダに自動継承)
│   ├── test_main.py            # app.main（health/root）テスト
│   ├── core/ auth/ kev/ osv/ depscan/ depsops/ runtimes/ posture/〈sla・audit・commit_watch・external_monitor・repo_audit・github_alerts・finding_exceptions・project_sync・access_probe・image_watch〉/ codescan/ mcp_server/ zapscan/ crawler_logs/
├── dashboard/               # Vercel デプロイの React ダッシュボード（App.tsx は組み立てのみ。タブ定義と
│                           # TabBar/TabPanel/HeaderMenu は components/layout/、ページ送りは shared/TableControls）（KEV・OSV（Pub 含む 10 エコシステム）・
│                           # DEPSCAN〈GitHub ログイン必須。Dependabot運用状況＝DEPSOPS の判定履歴も統合〉・
│                           # CODESCAN〈GitHub ログイン必須。DEPSCANとセッション共有。CVSSベストエフォート
│                           # 推定値・検知ツールバッジを表示〉・タブ再編後の5タブ（概要・公開情報・依存ライブラリ・コードと設定・運用。小タブあり。components/overview/・components/posture/）で切り替え表示。ヘッダーの
│                           # ハンバーガーメニュー「設定」からSlack Webhook通知を登録可能、Issue #227。各タブの見出しに、
│                           # crawler_logsから「最終取得」〈最新/遅れ/失敗〉を表示＝components/freshness/。
│                           # 各タブと、依存パッケージ・対応状況・Dependabot運用状況・言語・実行環境の画面）
│   └── e2e/                 # Playwright E2Eテスト（specs・pages/〈画面ごとのクラス。探し方と操作はここに置き、テストは screens(page) から使う〉・support/mockApi.ts・scenarios.ts〈網羅率カタログ〉・reporters/）
├── alembic/                 # DBスキーマのマイグレーション管理（app.core.migrate から呼び出す）
│   └── versions/            # マイグレーションスクリプト（Gitで追跡）
├── docs/                    # README.mdから分離した詳細ドキュメント（本ファイル含む）
├── .github/
│   ├── dependabot.yml       # Dependabot（pip・npm・docker・docker-compose・github-actions。週次・7日の cooldown。mcpのメジャー更新と、Pythonベースのマイナー・メジャー更新は除外）
│   └── workflows/
│       ├── ci.yml                    # CI: lint + type check + test (PR 時に自動実行)
│       ├── deploy.yml                # CD: Vercel デプロイ (dashboard/変更時のmainマージ時のみ自動実行。バックエンドは手動デプロイ)
│       ├── daily-crawl.yml           # 毎日クロール (単一 cron UTC 15:05 で KEV → OSV → DEPSCAN → CODESCAN → DEPSOPS 順次実行)
│       │                             # （ci.ymlにはdashboard-e2e＝PlaywrightのE2Eジョブも含む）
│       ├── osv-scanner-scheduled.yml # OSV-Scanner: 本リポジトリ自身の依存関係を週次・mainマージ時にスキャン
│       ├── osv-scanner-pr.yml        # OSV-Scanner: PRで新規導入された脆弱性のみを差分検出（security-events: write が必須）
│       ├── pip-audit.yml             # pip-audit: requirements.txtを週次・mainマージ時にスキャン
│       ├── gitleaks.yml              # gitleaks: PR/mainのコミット範囲のシークレット検出（.gitleaks.toml適用）
│       └── zap-scan.yml              # OWASP ZAP API Scan（手動＋定期。使い捨てAPIコンテナのみ対象）
├── deploy/                  # OCIデプロイ関連（deploy_to_oci.ps1・docker-compose.yml・Caddyfile・
│   │                       # Grafanaプロビジョニング設定。秘密情報を含む.env/prometheus.ymlはgit管理外）
│   ├── grafana/             # 運用監視ダッシュボードの自動プロビジョニング設定・ダッシュボードJSON
│   └── zap/                 # OWASP ZAP（docker-compose.yml・Dockerfile.api・run_zap_scan.ps1・reports/）
├── Dockerfile               # バックエンドのコンテナイメージ定義（OCI上でdocker composeがビルド）
├── .env.example         # 環境変数テンプレート
├── .python-version      # Python バージョン固定 (3.13)
├── requirements.in      # 本番の直接依存（人が編集する入力）
├── requirements.txt     # 本番依存のロック（pip-compileで生成。全て==で固定）
├── requirements-dev.in  # 開発・テストの直接依存（入力）
├── requirements-dev.txt # 開発・テスト依存のロック（本番のロックと同じ版に揃える）
├── semgrep-cli.txt      # semgrep（CODESCAN用の外部CLI）。Dockerfileの専用venvへ導入しアプリの依存と隔離
├── zizmor-cli.txt       # zizmor（CODESCANのGitHub Actions診断。外部CLI）。同じく専用venvへ導入
├── pyproject.toml       # ruff（S=bandit相当を含む）/ mypy / pytest 設定
├── .gitleaks.toml       # gitleaks の除外設定（[allowlist] テーブル書式。CODESCAN と CI で使用）
└── CLAUDE.md            # Claude Code 向け開発ガイド
```
