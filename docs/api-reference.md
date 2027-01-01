# API リファレンス（エンドポイント一覧）

[README.md](../README.md) から分離した詳細ページ。全エンドポイント（`/health` を除く。`/health/db` は鍵が必要）で
`X-API-KEY` ヘッダーが必要です。curlの実行例・パラメータ詳細・レスポンス例は
**[.claude/skills/api-usage/SKILL.md](../.claude/skills/api-usage/SKILL.md)** に集約しているので
そちらを参照（本ページでは重複を避け、エンドポイント一覧のみ示す）。ローカル開発時は
`http://localhost:8000/docs` でOpenAPI仕様（Swagger UI）も参照できる（本番は、`/docs`・`/redoc`・`/openapi.json` をすべて無効化。管理用パスを含む全仕様が、認証なしで読めないようにするため）。

| メソッド | パス | 説明 |
|---------|------|------|
| GET | `/api/vulnerabilities` | CISA KEV 一覧（検索・フィルタ・`min_epss`対応） |
| GET | `/api/vulnerabilities/{cve_id}` | CVE 個別取得（`?format=stix`でSTIX 2.1形式、Issue #134） |
| GET | `/api/vulnerabilities/recent` | 直近N日の新規KEV |
| GET | `/api/vulnerabilities/stats` | KEV統計（ベンダー別・月別トレンド） |
| GET | `/api/osv` | OSV 一覧（10エコシステム対応） |
| GET | `/api/osv/{osv_id}` | 同一osv_idの全行取得（`?format=stix`でSTIX Bundle形式、Issue #134） |
| GET | `/api/osv/stats` | OSV統計 |
| GET | `/api/depscan` | DEPSCAN検知結果一覧（`reachability`到達可能性判定・`repo_visibility`・`asset_context`・`priority_reasons`含む） |
| GET | `/api/depscan/stats` | DEPSCAN統計（リポジトリ別・重要度別。`exploited_count`は、対応が必要な未解決のうち、CISA KEVに掲載された〈悪用が確認された〉CVEを持つ件数。ダッシュボードの概要の「悪用確認済み」） |
| - | `operating=active\|inactive\|all` | 上の DEPSCAN・CODESCAN・DEPSOPS の一覧・統計共通の絞り込み。運用中／運用停止中（`INACTIVE_REPOS`）で分ける。未指定は `all`（全件） |
| - | `include_excepted=true\|false` | DEPSCAN・CODESCAN の一覧（`/api/depscan`・`/api/codescan`）の絞り込み。`false` なら、例外（受容・影響なし・誤検知）にした検知を除く（ダッシュボードの初期表示）。未指定は `true`（従来どおり含める） |
| - | `tool=<名前>` | CODESCAN の一覧（`/api/codescan`）の絞り込み。検査の種類（`semgrep`・`gitleaks`・`zizmor`・`iac`・`crypto`）。未指定はすべて。統計（`/stats`）は、この条件に関わらず、全種類の件数を返す |
| - | `resolved`・`open_total` | DEPSCAN・CODESCAN の一覧（`/api/depscan`・`/api/codescan`）。`resolved` 未指定は**解決済みも含む全件**（`total`）。応答の `open_total` は、**対応が必要な件数**（未解決かつ例外でない。`repo`・`owner`・`severity` 等は反映し、`resolved`・`include_excepted` には影響されない。`stats` の件数と同じ基準）。未解決だけを一覧にするなら `resolved=false` |
| GET | `/api/depscan/dependencies` | 使っている依存パッケージの閲覧・横断検索（`package`部分一致・`version`・`ecosystem`・`repo`・`vulnerable`・`operating`。各行に未解決の検知件数`open_vulnerabilities`。MCP: `search_dependencies`） |
| GET | `/api/depscan/dependencies/repos` | リポジトリごとの依存の数と、未解決の検知がある依存の数（`operating`で絞り込み） |
| GET | `/api/runtimes` | 使っている言語・実行環境（Python・Node.js・Flutter・Dart・Android のビルド環境・PostgreSQL）の版と状態（`below_requirement`/`eol`/`eol_soon`/`update_available`/`latest`/`reference`。`repo`・`runtime`・`needs_action`・`operating`。Issue #373） |
| GET | `/api/runtimes/repos` | リポジトリごとの検出数と、対応が必要な数 |
| GET | `/api/runtimes/releases` | 最新版とサポート期限（系列ごと。`recommended`が推奨の系列） |
| GET | `/api/images` | compose ファイル・Dockerfile の Docker イメージの版と状態（`outdated`/`ok`/`unmonitored`/`unknown`）。要更新は、勧める版・リリースの URL・CVE つき。`operating` で絞り込める（ページ分けは無く、全件を返す） |
| POST | `/api/images/running` | サーバーからの稼働中のイメージの報告（`Authorization: Bearer <報告専用の鍵>`。本文は `services`〈`service`・`image`〉。成功は 204） |
| GET | `/api/sla` | 脆弱性への対応状況（Issue #404）。DEPSCANの検知の、重要度別の対応期限（CRITICAL 7日・HIGH 30日・MEDIUM 90日・KEV掲載7日。`SLA_*`で変更）を超えた検知と、重要度別・リポジトリ別の件数、平均対応日数（MTTR）・中央値・未解決の滞留・検証合格率、影響判断の期限（CRITICAL・KEVを72時間以内。`summary.triage_overdue`・`triage_overdue`。`SLA_TRIAGE_HOURS`）を超えた検知（定義は`docs/sla-metrics.md`）。`operating`・`repo`・`owner`・`window_days`（MTTRの集計期間。既定90・最大180）。セッション認証時は本人所有のみ |
| GET | `/api/audit-logs` | 監査ログ（管理操作・認証・MCPトークン。Issue #406）。誰が・いつ・何を・結果。IP・シークレットは記録しない。`outcome`・`limit`。管理者用 API キー必須 |
| GET | `/api/site-monitor` | 公開サイトの外形監視（Issue #401）。TLS証明書の残り日数・ヘッダー・露出ファイル・宙ぶらりんのDNS・認証なしで読めるFirestoreの点検結果。`only_issues`・`operating`（`active`/`inactive`/`all`。リポジトリに紐づかないサイトは運用中として扱う）。セッション認証時は本人所有のリポジトリのサイトのみ |
| GET | `/api/access-probes` | 攻撃試行（探りアクセス。Issue #588）の日別集計（`days`=1〜90）。件数・探られたパス・接続元IPの上位・200を返した件数・要確認の件数（`review_hits`）。**管理者のみ**（`X-API-KEY`=`API_KEY`か、`GITHUB_USERNAME`のログイン） |
| GET | `/api/repo-audit` | リポジトリのセキュリティ設定の監査（Issue #398）。スコア（0〜100）・各項目の判定（`ok`/`ng`/`unavailable`〈取得不可〉/`not_enforceable`〈強制できない〉）・前回からの変化。`only_issues`・`operating`（`active`/`inactive`/`all`）。セッション認証時は本人所有のみ |
| GET | `/api/github-alerts` | GitHubのセキュリティアラート（secret scanning・Dependabot alerts・code scanning。Issue #402）。`kind`・`repo`・`resolved`・`operating`（`active`/`inactive`/`all`。取得不可の項目にも適用）。取得できない項目は`unavailable`に示す（`not_applicable`は、非公開リポジトリの有料機能を使っていないだけ）。セッション認証時は本人所有のみ。シークレットの値は含まない |
| GET | `/api/github-alerts/compare` | Dependabot alertsとDEPSCANの検知の突き合わせ（`both`・`only_github`・`only_depscan`） |
| GET | `/api/exceptions` | 検知の例外（受容・誤検知・影響なし。Issue #403）の一覧。`kind`・`repo`・`owner`・`include_ended`。セッション認証時は本人所有のみ |
| POST | `/api/exceptions` | 例外を理由つきで登録（受容は期限必須・`EXCEPTION_MAX_DAYS`日以内。同じ検知に有効な例外があれば更新）。登録後、有効な検知が0件になったリポジトリのDEPSCAN Issueを閉じる |
| DELETE | `/api/exceptions/{id}` | 例外を解除（検知は「対応中」に戻り、Issueに再び示される） |
| GET | `/api/exceptions/vex` | 有効な例外（依存ライブラリ）をVEXで出力（`repo`必須・`format=openvex`〈既定〉/`cyclonedx`） |
| GET | `/api/depscan/assets` | リポジトリ資産コンテキスト一覧（Issue #131）。公開用の鍵では取得できない（管理者の鍵は全件、ログインのセッションは本人所有のみ。#737） |
| GET | `/api/depscan/export` | DEPSCAN検知結果をCycloneDX/SPDX形式でエクスポート（`repo`必須、Issue #133。`content=inventory`で使っている依存の全量） |
| GET | `/api/codescan` | CODESCAN検知結果一覧（検査の種類は`tool`で絞り込める。Semgrep静的解析・gitleaksシークレット検知・zizmor・インフラ設定・暗号。`cvss_score`はベストエフォート推定〈Issue #203〉。GitHubログイン必須〈`X-API-KEY`またはセッションJWT、Issue #219〉） |
| GET | `/api/codescan/stats` | CODESCAN統計（リポジトリ別・重要度別・検査の種類別〈`tools`: `name`・`label`・`description`・`count`・`excepted_count`。登録された種類は0件でも含む〉。`total`・`count`は例外を除く対応が必要な件数で、例外の件数は`excepted_total`・`excepted_count`） |
| GET | `/api/depsops` | DEPSOPS判定履歴（`is_security_update`・`compatibility_badge_url`・`repo_visibility`含む）。`latest_only=true`でPRごとの最新の判定1行（現在の状態）だけを返し、`action`はその最新の状態で絞る（既定は履歴の全行） |
| GET | `/api/depsops/stats` | DEPSOPSのリポジトリ別未解決PR件数（`(repo, pr_number)`ごとの最新状態のみ集計）。`/api/depsops` と同じく、公開用の鍵では取得できない（#737） |
| GET | `/api/crawler-logs` | クローラー実行ログ。公開用の鍵には KEV・OSV の行だけを返す（ほかの種別を指定すると 403）。`error_message` は管理者の鍵のときだけ返す（#739） |
| GET | `/auth/github/login` | DEPSCANダッシュボードのGitHubログイン開始（ブラウザ専用） |
| GET | `/auth/github/callback` | GitHub OAuthのコールバック（ブラウザ専用。使い捨て交換コード付きでダッシュボードへリダイレクト） |
| POST | `/auth/exchange` | 交換コード→セッションJWT |
| POST | `/auth/refresh` | セッションJWTの有効期間を延長（スライディング更新） |
| GET | `/auth/scan-status` | オンデマンドスキャン進捗（Bearer認証） |
| POST | `/auth/mcp-token` | MCPトークンを発行（Bearer認証・ログイン本人のみ。`{"days": 7\|30\|90}`、既定30。有効10個まで、超過は409）。トークン本体は応答にだけ含まれる |
| GET | `/auth/mcp-tokens` | 自分のMCPトークンの一覧（状態・期限・最終使用。トークン本体は含まない。Bearer認証） |
| DELETE | `/auth/mcp-tokens/{id}` | 自分のMCPトークンを失効（他人のトークンは404。Bearer認証） |
| GET | `/auth/oauth-connections` | OAuth（MCP）で自分が許可した接続中のクライアントの一覧（Bearer認証。他人のものは含まない） |
| DELETE | `/auth/oauth-connections/{client_id}` | 接続を解除（許可をすべて取り消す。他人の接続・未接続は404。手動発行のMCPトークンには触れない。Bearer認証） |
| POST | `/mcp` | リモートMCPサーバー（Streamable HTTP。`X-API-KEY` または `Authorization: Bearer <MCPトークン>`。詳細は [mcp-server.md](mcp-server.md)） |
| GET/PUT/DELETE | `/auth/notification-settings` | ログイン中ユーザーのSlack Webhook通知登録・解除（Bearer認証、Issue #227）。PUTは実際にテスト送信し成功した場合のみ保存 |
| POST | `/admin/crawl` | KEV手動クロール（`?force=true`対応、Issue #239） |
| POST | `/admin/osv-crawl` | OSV手動クロール（`?days=N`・`?force=true`対応） |
| POST | `/admin/depscan-crawl` | DEPSCAN手動実行（`?force=true`対応） |
| POST | `/admin/commit-watch-crawl` | コミットの監視（見慣れないコミッター・ワークフローの危険な変更。Issue #405）をいま実行（`?force=true`対応。バックグラウンド。結果はSlack通知） |
| POST | `/admin/site-monitor-crawl` | 公開サイトの外形監視をいま実行（`?force=true`対応。バックグラウンド） |
| POST | `/admin/access-probe-scan` | アクセスログの集計をいま実行（バックグラウンド。通常は 1 日 4 回。`ACCESSPROBE_CRON_HOURS_UTC`） |
| POST | `/admin/repo-audit-crawl` | リポジトリの設定の監査をいま実行（`?force=true`対応。バックグラウンド） |
| POST | `/admin/github-alerts-crawl` | GitHubのセキュリティアラートの取り込みをいま実行（`?force=true`対応。バックグラウンド） |
| POST | `/admin/exception-lifecycle` | 例外の期限切れ・修正版の公開の確認と通知をいま実行（バックグラウンド） |
| POST | `/admin/project-sync-crawl` | Issue・PR を GitHub Projects へいま追加（PROJSYNC。`?force=true`対応。バックグラウンド。`PROJSYNC_NUMBER` が 0 だと無効） |
| POST | `/admin/sla-digest` | 対応状況の週次まとめ（Slack）をいま送る（バックグラウンド） |
| POST | `/admin/runtime-crawl` | 言語・実行環境のバージョン監視の手動実行（`?force=true`対応） |
| POST | `/admin/image-watch-crawl` | Docker イメージの監視の手動実行（`?force=true`対応。バックグラウンド） |
| PUT | `/admin/depscan/assets/{owner}/{repo}` | リポジトリ資産コンテキスト設定（Upsert、Issue #131） |
| POST | `/admin/codescan-crawl` | CODESCAN手動実行（GitHub全リポジトリをSemgrep + gitleaksで再スキャン。`?force=true`対応） |
| POST | `/admin/dependabot-ops` | DEPSOPS手動実行（安全なPRのみ自動マージ。`?force=true`対応） |
| POST | `/admin/repo-cleanup` | 削除済み・スキャン対象外（`SCAN_EXCLUDE_REPOS`）のリポジトリのDEPSCAN/CODESCAN/DEPSOPSデータ削除（対象外は起票済みIssueも閉じる）を手動実行（Issue #228・#342） |
| POST | `/admin/user-crawl` | 登録済み他ユーザー（`GITHUB_USERNAME`以外、Webhook登録済み）向けDEPSCAN/CODESCAN/DEPSOPSを手動実行（Issue #227） |
| GET | `/taxii2/*` | TAXII 2.1配信（KEV/OSV 3コレクション購読用、最小実装。Issue #134） |
| GET | `/metrics` | Prometheus用メトリクス（`Authorization: Bearer <METRICS_API_KEY>`。未設定時は503） |
| GET | `/health` | 死活の確認（認証不要。DB に触れない浅いチェックで、`db_connected` は常に `null`。#687） |
| GET | `/health/db` | DB 接続の確認（`X-API-KEY` が必要。`SELECT 1` を送る。接続できなければ 200 で `db_connected=false`） |

クロール系の`/admin/*`（`*-crawl`・`dependabot-ops`）はバックグラウンド実行で即座に202を
返す（結果は`/api/crawler-logs`で確認）。KEV/OSV/DEPSCAN/CODESCAN/DEPSOPSは
`?force=true`を付けると、直近24時間に成功実行済みでもスキップせず強制的に再実行する
（Issue #239。手動再実行用。GitHub Actionsの手動実行は`force=true`、定期実行（schedule）は`force`無しで呼ぶ。
APSchedulerの定期実行は、アプリ内で`force=True`として呼ぶ）。
`PUT /admin/depscan/assets/{owner}/{repo}`は同期的なUpsertのため200を即時返す
（バックグラウンド実行ではない）。

DEPSCANダッシュボードのGitHubログイン方式（使い捨て交換コード＋Bearerトークン、RFC 9700
対応・Safari ITP回避の経緯）や、Dependabot PRのマージ運用ルールは`CLAUDE.md`を参照。
