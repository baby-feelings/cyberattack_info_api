---
name: deployment-ops
description: CI/CD（GitHub Actions）・OCI本番デプロイ手順・環境変数一覧・Prometheus/Grafana運用監視・OCI移行の教訓を扱う。deploy/配下の変更、本番デプロイ作業、環境変数の追加・変更、GitHub Secretsの設定、監視パネルの追加時に読む。
---

# デプロイ・CI/CD・運用監視リファレンス

## CI（ci.yml）
PR 作成・main/develop へのプッシュで自動実行。先頭の`changes`ジョブが変更ファイルから対象を判定し
（バックエンド=`app/`・`tests/`・`alembic/`・`deploy/zap/`・依存・`pyproject.toml`・`Dockerfile`等、
ダッシュボード=`dashboard/`、`ci.yml`自体の変更は両方）、該当しない3ジョブは**ジョブ単位で省略**する
（ドキュメントのみの変更では何も動かない。省略はジョブ単位なので将来「必須チェック」にしても成功扱い）。
`semgrep.yml`は`paths-ignore`（`*.md`・`docs/`・`.claude/skills/`）、`gitleaks.yml`・OSVは絞らない。
Vercelのプレビューは`dashboard/vercel.json`の`ignoreCommand`でダッシュボードに差分が無ければスキップ。Dependabotのブランチ（`dependabot/*`）は、プレビューも作らない（無料プランの1日100回のデプロイ上限に達した事故の再発防止。上限はプレビューと本番で共通なので、達すると`deploy.yml`の本番反映も失敗する〈`api-deployments-free-per-day`〉。枠が空いてから失敗したジョブを`gh run rerun`で再実行する。それまで画面は前の版のまま。2026-12-24は、失敗から約5時間後の再実行で成功した。24時間待つ必要はなかった）。
3つのジョブが並列に動く。ほかに`gitleaks.yml`（PR/mainで
シークレット検出）と`zap-scan.yml`（ZAP、手動+毎週月曜）が別ワークフローで動く（下記）。

**デプロイ前後の備え**: 挙動が変わるデプロイ（Pythonのバージョン更新など）の前に、稼働中のイメージへロールバック用のタグを付け、
デプロイ後はPython・semgrep・gitleaksのバージョンとDEPSCAN・CODESCANの手動実行で確認する（手順は`docs/deployment.md`）。

**`test`（バックエンド、Python 3.13 のみ。本番Dockerfile・`.python-version`と同じ。3.10・3.11は廃止）**
1. `ruff check app/ tests/` — Linting（`S`=flake8-bandit相当を含む。testsは`S`除外）
2. `mypy app/ --ignore-missing-imports` — 型チェック
3. `pytest --cov=app --cov-fail-under=90` — テスト（カバレッジ 90% 未満で失敗）。**PostgreSQL 16**（サービスコンテナ。本番は 18。SQLite は文字数の上限・タイムゾーンを検査しないため）
4. `htmlcov/` を Artifact として 30 日間保持

**`dashboard-test`（ダッシュボードのユニットテスト・ビルド）**
`npm ci` → `npm run lint`（ESLint。警告が1件でもあれば失敗）→ `npm run test:coverage`（Vitest。statements/lines 90%・functions/branches 85%
未満で失敗、`vite.config.ts`の`thresholds`）→ `npm run build`（`tsc -b`の型チェック込み）
→ ビルド後のCSSに`data:`のフォントが無いことの検査（本番のCSPで遮断されるため。E2Eは開発サーバーで動き、検出できない）。
`dashboard/coverage/` を Artifact として 30 日間保持。

**`dashboard-e2e`（Playwright のE2E、詳細は`dashboard-frontend`スキル）**
`npm ci` → `npx playwright install --with-deps chromium` → `npm run e2e:typecheck` →
`npm run e2e`（APIは全モック。4並列〔`E2E_WORKERS`で変更可〕。約3分。シナリオ網羅率90%未満で失敗）。`dashboard/playwright-report/`
（`index.html`と`scenario-coverage.html`）を失敗時も含め Artifact として 30 日間保持。

**`gitleaks.yml`**: PR（base..head）とmainのpushで、チェックサム検証済みの公式バイナリ（Dockerfileと同じ
バージョン）を使い`gitleaks git --redact`を実行。除外は`.gitleaks.toml`（書式は`codescan`スキル参照）。

**`semgrep.yml`**: PR/mainのpushでSemgrep（`p/security-audit`・`p/secrets`＝CODESCANと同じルール、
`semgrep-cli.txt`からインストール）を`--error`で実行。導入時の検出は0件で、検出があればPRを失敗にする
（誤検知は理由付きの`# nosemgrep`）。

**`migration-check.yml`**: `alembic/`・`models.py`等の変更時、使い捨てのPostgreSQL 16で`upgrade head`→
`alembic check`（モデルとのずれ）→`downgrade -1`→再`upgrade head`を実行。テーブル・列を足すPRの不備を
本番デプロイ前に止める（ローカルでalembicを流せない場合の確認手段にもなる）。

**`zap-scan.yml`**: OWASP ZAP API Scanを`workflow_dispatch`と毎週月曜03:00 JSTで実行。使い捨てのAPI
コンテナ（SQLite・ダミー鍵・外部通信なし、`deploy/zap/`）だけを対象にし、本番には向けない。レポートを
artifactに保存し、Medium以上を`python -m app.zapscan`でIssue起票（詳細は`docs/zap-scan.md`）。
FastAPIのOpenAPIに載らない`/mcp`・OAuth 2.1のルートは、ZAP専用の起動ファイル`deploy/zap/zap_app.py`が
`app/zapscan/openapi_extras.py`の定義を足して診断対象に含める（ZAPのコンテナだけOAuthを有効化）。

**`resilience-drill-reminder.yml`**: 復旧演習を忘れないよう、毎年1月・7月の1日に、チェックリスト付きの
Issueを`gh issue create`で立てる（本文は`.github/resilience-drill-issue.md`。未完了の同名Issueがあれば
立てない。権限は`issues: write`のみ）。演習の手順と記録は`docs/resilience.md`。

**注意（dashboardの依存追加）:** Windowsで`npm install <pkg>`すると、Linux向けの
`@emnapi/*`・`tslib`（wasm系optional依存）が`package-lock.json`から欠落し、CIの`npm ci`が
`Missing: ... from lock file`で失敗する（Playwright追加時に実際に発生）。mainのロックを
`git checkout origin/main -- dashboard/package-lock.json`で戻し、追加パッケージの
エントリだけを手で足し込んで`npm ci --dry-run`で整合を確認すること。

**依存の脆弱性を直すとき（DEPSCAN・OSV-Scannerの指摘。2026-12-18 に実施）:** ロックだけを更新するなら、
Docker（`node:24`）で`npm update <pkg> --package-lock-only --ignore-scripts`を実行する（Windowsの`npm`は使わない）。
`npm install <pkg>@<版>`は`package.json`も書き換える。マイナー更新まで進めたくないときは、修正版の**パッチ版を指定**する
（`npm update`は`^`の範囲で最新まで上がる）。検証の`npm ci`は、**ワークツリーをbindマウントして動かさない**
（Windowsのマウント上では、14分たっても終わらなかった）。`tar`でコンテナ内の別の場所にコピー（`node_modules`・`.git`を除く）
してから実行すると、数分で終わる。ルートと`functions/`など、`package-lock.json`が複数あるリポジトリは、**全部**直す
（ある自作アプリは、DEPSCANの一覧に出ないルートの`semver`を、OSV-Scannerが指摘した）。

## CD（deploy.yml）— ダッシュボードのみ自動デプロイ
`dashboard/` 配下に変更がある場合のみ、main ブランチへのマージ後に自動実行。
- Vercel デプロイ: `VERCEL_TOKEN`/`VERCEL_ORG_ID`/`VERCEL_PROJECT_ID`（GitHub Secrets）
  経由のCLI実行（`vercel deploy --prod`）のみが本番デプロイを担う。Vercel側のネイティブ
  Git連携による本番自動デプロイは`dashboard/vercel.json`の`ignoreCommand`で無効化してあり、
  PRプレビューデプロイは従来通り機能する（Issue #106）。`VERCEL_TOKEN`未設定のまま放置すると
  ダッシュボードが本番に一切反映されなくなるため、明示的に`exit 1`で失敗させる
- `concurrency`（グループ`vercel-deploy-production`・`cancel-in-progress: true`）により、
  短時間に複数PRが連続マージされても最新コミットの分だけが実際にデプロイされる
- **注意:** `secrets` コンテキストは `if` 条件式で直接参照できないため、`run` ブロック内の
  シェル分岐で判定する
- バックエンド（FastAPI）は GitHub Actions からの自動デプロイは無く、
  `deploy/deploy_to_oci.ps1` を都度手動実行する運用

## 毎日クロール（daily-crawl.yml）
「ネットワーク障害等でAPSchedulerが不発火だった場合の二重バックアップ」として維持。
**単一 cron（`5 15 * * *` / JST 0:05）で KEV → OSV → DEPSCAN → CODESCAN → DEPSOPS
を順次実行**（GitHub Actions 無料プランでは複数 cron の発火が不安定なため単一 cron に統合）。

| 実行順 | ジョブ | 対象 |
|--------|--------|------|
| 1 | `wake-up` | ヘルスチェック |
| 2 | `crawl-kev` | `POST /admin/crawl` |
| 3 | `crawl-osv` | `POST /admin/osv-crawl`（timeout 600s） |
| 4 | `crawl-depscan` | `POST /admin/depscan-crawl`（timeout 600s） |
| 5 | `crawl-codescan` | `POST /admin/codescan-crawl`（timeout 600s） |
| 6 | `dependabot-ops` | `POST /admin/dependabot-ops` |

各ジョブは `always()` で前段の失敗に関わらず実行。`workflow_dispatch` で手動実行可能
（`target: kev / osv / depscan / codescan / dependabot-ops / all`）。`API_BASE_URL`は
リポジトリの変数（Settings → Secrets and variables → Actions → Variables）で持つ（インスタンスを作り直して
ドメインが変わった場合は、この変数を更新）。GitHub Secretsに`API_KEY`の設定が必要。

**重複実行の防止（Issue #239。直近24時間の成功記録で判定）**: 「二重バックアップ」という設計意図どおり、この
daily-crawl.ymlは無条件に毎日発火する。OCI移行後はAPSchedulerが確実に動作するため、
実質的にバックアップではなく常に二重実行（1日2回）になっていた。KEV/OSV/DEPSCAN/
CODESCANはUpsertのため二重実行の実害は薄いが、DEPSOPSは実行ごとに1PRにつき1行追記する
ログ設計のため件数が二重に膨れ上がっていた（本番で総件数2388件中約半数が重複）。
`app.core.runner.crawler_runner.already_succeeded_recently`（全クローラーが共通の
`CrawlJob.run`/`run_crawler`経由で呼ぶ）が、直近24時間
（UTC日付の区切りではない）に成功実行済みなら2回目の実行を自動的にスキップする（定期実行のAPSchedulerは対象外で、必ず動く）。動作確認等で
明示的に再実行したい場合は、各`/admin/*`エンドポイントに`?force=true`を付与する
（GitHub Actionsの自動トリガーは`force`無し、手動実行`workflow_dispatch`とAPSchedulerの定期実行は`force=True`で呼ぶ）。
判定を「UTCの同じ日」にすると、Actionsの補完cronが遅れて翌日の未明に動いた場合に定期実行が丸ごとスキップされ、
最新化が約2日止まった。さらにActionsが12時間を超えて遅れる（実測: 最大約16.5時間）と、12時間の窓でも翌日のAPSchedulerが
飛ばされたため、窓は24時間（`DUPLICATE_RUN_WINDOW`）にし、APSchedulerは必ず動かす（Issue対応: #684）。

**GitHub Actions の cron は大きく遅れる（2026-11〜12 の実測: JST 0:05 の設定で、実際の開始は JST 07:00〜09:00 ごろ、
最大 16:34 JST）**。以前は、遅れて動いた Actions の成功後12時間以内のAPSchedulerが飛ばされ、更新時刻がActionsの時刻になっていた
（#684で修正。APSchedulerは必ず動く）。手動の`gh workflow run daily-crawl.yml`は`force=True`で動く（成功直後も実行される）。

## OCI本番デプロイ手順（手動、都度実行）
1. **SCP転送**: `deploy/deploy_to_oci.ps1`相当の手順、または変更範囲に応じて個別に
   `scp -i <鍵> -r .\app\* <ユーザー>@<OCIのIP>:<作業ディレクトリ>/app/`
   （DBスキーマ変更があれば`alembic.ini`・`alembic/`も転送）
2. **再ビルド・起動**: `ssh` で
   `cd <作業ディレクトリ>/deploy && docker compose up -d --build api-prod caddy prometheus grafana node-exporter`
3. **ヘルスチェック・機能検証**: `curl https://168.138.213.240.nip.io/health` +
   変更に対応するエンドポイントの実データ確認
4. **ビルドキャッシュ掃除**: `docker image prune -f && docker builder prune -af`
   （デプロイのたびにビルドキャッシュ・タグなしイメージが蓄積するため。自動クリーンアップの
   crontab/systemdタイマーは意図的に設置せず、手動デプロイのたびに掃除する方式に統一）

**コンテナは非rootで動かす**（`Dockerfile`・`deploy/zap/Dockerfile.api`は`USER app`〈uid 10001〉。CODESCANのDockerfile診断が検知するため）。書き込む場所は`/app`と`/home/app`のみで、ボリュームのマウントを足すときは所有者を合わせる。

**Dockerfileの外部CLI**: gitleaks（GitHub Releasesのバイナリ）とsemgrep（専用venv
`/opt/semgrep-venv`、`semgrep-cli.txt`）・zizmor（専用venv`/opt/zizmor-venv`、`zizmor-cli.txt`。
`~=1.31`でJSON形式が変わるメジャー版を自動で取り込まない）はアプリの`requirements.txt`とは別に導入する。
依存をアプリ本体と分けることで、PyJWT等を脆弱性修正版へ自由に上げられる（詳細は`codescan`スキル）。
**`Dockerfile`に`COPY`するファイルを増やしたら、`deploy/deploy_to_oci.ps1`のscp転送対象にも
追加すること**（`semgrep-cli.txt`・`zizmor-cli.txt`の追加時は、転送漏れでOCI上のビルドが失敗しうる。
CIの変更検知（`ci.yml`の`backend_re`）にもファイル名を足す。
スクリプトは`Dockerfile`/`requirements.txt`/`app/`/`alembic/`等を個別に転送する方式）。

転送は上書きだけで、**リポジトリから消した・移動したファイルは、サーバーに残る**（イメージにも入る）。同名の
モジュールとパッケージ（`probes.py`と`probes/`）が並んだときは、Pythonはパッケージを優先して読むため、動作は変わらない。

DBマイグレーションは`Dockerfile`の`CMD`（`python -m app.core.migrate && uvicorn ...`）で
コンテナ起動時に自動適用される。ファイルが削除されたPRをデプロイする際は、SCPが削除を
反映しないため、リモート側の不要ファイルを`ssh`で手動削除すること。

**デプロイスクリプトは PowerShell 7（`pwsh`）で、`deploy/`から実行する**（BOMなしUTF-8のため、Windows PowerShell 5は
日本語を誤読して構文エラーになる。相対パスで`../.env.production`を読む）。
**デプロイスクリプト実行の注意**: `deploy_to_oci.ps1`の出力を`| Select-Object -First N`等で打ち切ると、
パイプライン停止でスクリプトごと中断され、本番が古いまま残る（実際に発生）。`| Out-String`で全体を受けて
から`Select-String`で絞る。デプロイ後は`/health`・`/mcp`（401が返れば到達）で反映を確認する。

**デプロイスクリプトはFail Fast**: 転送前に`deploy/.env`の必須キー（`BACKEND_DOMAIN`等）を検査し、
各コマンドの終了コードを`Invoke-Checked`で判定し、最後に`/health`を待って確認する（いずれも失敗で
停止）。「デプロイ完了」が出たら実際に反映されている。`deploy/.env`にキーを足すときは**既存の行を
消さない**こと（`BACKEND_DOMAIN`を落とすとcaddyが再作成されず、旧設定のまま動き続ける）。
**`deploy/Caddyfile`を変更したときは、デプロイ後にCaddyの再読み込みが必要**（`docker compose up`は
bindマウントしたファイルの変更ではcaddyを再作成しないため、旧設定のまま動き続ける。HSTS追加時に踏んだ）。
`ssh ... "cd <作業ディレクトリ>/deploy && docker compose exec -T caddy caddy reload
--config /etc/caddy/Caddyfile"`で反映し、`curl -sI https://<BACKEND_DOMAIN>/health`で確認する。
**アクセスログ**（攻撃試行〈探りアクセス〉の集計用。Issue #588）: Caddyfileの`(access_log)`が、JSONで
`/var/log/caddy/access.log`（ボリューム`caddy_logs`。20MiB×10世代・14日）に出す。**秘密を残さない**ため、
リクエストヘッダー（`X-API-KEY`・`Authorization`等）は全部消し、URIのクエリ（`?token=`等）も消す（パスだけ残る）。
フィルターを変えたら、ローカルの Caddy（`deploy/docker-compose.yml`と同じ版）で、ログに秘密が残らないことを確かめる。
**探りパスの 404**（Issue #629）: API のサイトブロックの`@probes`（`/.env*`・`/.git/*`・`/wp-*`・`/xmlrpc.php`・
`/.aws/*`・`/.ssh/*`）を、`reverse_proxy`より前で`respond 404`にする。IP の拒否ではなく、パスだけを見る（自分を締め出さない）。
404 なので、アクセスログに残り、`app/posture/access_probe`の集計はそのまま。`/.well-known/`（ACME）は含めない。
変更したら、本番と同じ版の Caddy を、疑似バックエンドと一緒にローカルで動かし、探りが 404・`/health`が 200 になることを確かめる
（`tests/test_caddyfile.py`は、設定の文字列だけを検査する。実機の確認の代わりにはならない）。

## デプロイ構成

| 役割 | サービス | 備考 |
|------|---------|------|
| **アプリサーバー** | OCI（Compute VM、Ampere A1） | Docker Compose、手動デプロイ |
| **データベース** | Neon（PostgreSQL 18） | Free プラン、0.5 GB、月 100 CU 時。compute は 0.25〜0.5 CU（最大を上げると枠を速く使う）。履歴からの復元は直近 6 時間 |
| **ダッシュボード** | Vercel | `deploy.yml`経由で自動デプロイ |
| **CI/CD** | GitHub Actions | PR → CI → Merge → Vercel自動デプロイ。バックエンドは手動 |

**稼働先**: OCIのComputeインスタンス（Ampere A1、Ubuntu、aarch64）。接続情報（IP・ユーザー・鍵の場所・
作業ディレクトリ）は、公開リポジトリに書かない。`deploy/deploy.local.ps1`（`.gitignore`済み。
`deploy.local.ps1.example`を写して作る）か、環境変数`OCI_USER`・`OCI_HOST`・`OCI_SSH_KEY`で渡す。
ssh・scpはホスト鍵を確認する（`StrictHostKeyChecking=yes`。#685。なりすましのサーバーへ本番の設定を送らないため）。
鍵が未登録・変更のときは失敗する。手で一度`ssh`接続して鍵を確かめ、`known_hosts`に登録する。理由が不明な変更なら接続しない。

### アプリの運用状態を変える（運用停止↔再開）
`.env.production`の`INACTIVE_REPOS`（運用停止中のリポジトリ。`owner/name`のカンマ区切り）を編集してデプロイする。
ポートフォリオ（`babysmile_portfolio`の`src/data/apps.ts`の`status: 'stopped'`）と同じ内容にそろえる。取得のたびに照合するため、
再起動だけで過去の検知も入れ替わる。スキャン自体を止めるときは`SCAN_EXCLUDE_REPOS`（データも片付く）。

### 環境変数（`.env.production`、OCIへ転送）
`DATABASE_URL`・`API_KEY`・`ENVIRONMENT=production`・`GITHUB_USERNAME`
（**未設定だとアプリが起動しない**）・`GITHUB_TOKEN`
（DEPSCAN/DEPSOPS/CODESCAN共用PAT。Contents: Read-only + Issues: Write + Pull requests:
Write推奨）・`GITHUB_OAUTH_CLIENT_ID`/`GITHUB_OAUTH_CLIENT_SECRET`/`SESSION_SECRET_KEY`
（DEPSCAN/CODESCAN共有のダッシュボードログイン用、未設定だと`/auth/*`が503を返すのみで
「依存ライブラリ」「コードと設定」両タブが機能しない）・`TOKEN_ENCRYPTION_KEY`（ユーザー別Slack通知登録
〈Issue #227〉用、GitHubアクセストークンをDBへ暗号化保存するFernet鍵。未設定時は登録済み
ユーザーの定期実行が機能しない）・`DASHBOARD_URL`（GitHubログイン後のリダイレクト先。旧`FRONTEND_URL`を統一）・`API_BASE_URL_FOR_OAUTH`（GitHub
OAuth Appのcallback URLとscheme含め一致させる必要あり。インスタンスを作り直した場合は
`.env.production`・GitHub OAuth Appのcallback URLの2箇所を同時に更新。コードの既定値は
開発用のlocalhostで、**本番は2つとも必須**〈localhostのままなら起動時に失敗する。Fail Fast〉）・`METRICS_API_KEY`（運用監視、任意）。`SLACK_WEBHOOK_URL`は
Issue #227でダッシュボードからのユーザー別登録方式（`UserAccount`テーブル）に移行済みで、
もはや参照されない（設定していても無害だが不要）。

### GitHub Secrets

| Secret 名 | 説明 |
|-----------|------|
| `API_KEY` | OCI の `.env.production` と同じ値（daily-crawl.yml用） |
| `VERCEL_TOKEN` | ダッシュボード本番デプロイの唯一の経路のため必須 |
| `VERCEL_ORG_ID` / `VERCEL_PROJECT_ID` | `dashboard/`で`vercel link`実行時に生成される`.vercel/project.json`から取得 |

**DB のバックアップ（Issue #787）**: `DB_BACKUP_UPLOAD_URL`（OCI の書き込み専用の事前認証リクエスト）を
`.env.production` に入れてデプロイすると、毎日 JST 1:35 にジョブが動く（未設定なら登録しない）。
復元の手順は `docs/resilience.md`、URL の更新は `docs/secret-rotation.md`。

## OCI運用上の注意点（Issue #165、移行完了済み）
- 他のアプリのインスタンスとAlways FreeのAmpere A1枠（合計4 OCPU/24GB）を
  共有するため、新規インスタンス作成前に残り容量を確認すること
- ポート80/443の開放はOCIセキュリティリストとインスタンスOS側のファイアウォールの両方が必要。
  インスタンスOS側の方式とコマンドは、公開リポジトリに書かない（リポジトリ外の運用メモを参照）
- **ディスク容量管理**: 上記デプロイ手順のステップ4で毎回掃除する（稼働中コンテナが参照
  するイメージは対象外のため安全）

**教訓（`.env.production`取り扱いの事故）**: 秘密情報ファイルを`cat`/`awk -F=`等の
全内容表示コマンドで確認すると値が露出する（`=`を含まない行はそのまま出力されるため
`awk -F=`でも防げない）。キー名だけの確認には`grep -oE '^[A-Z_]+='`、行数確認には
`grep -c '^KEY='`を使う。ファイルへの追記前は末尾に改行があるか確認する。`python3`は
この環境ではWindowsストアの無効なスタブのため使わず`python`を使う。

**教訓（`.env.prod`と`.env.production`の二重管理事故）**: 別ファイルを2つ運用すると
秘密情報ローテーション時に片方だけ更新し忘れる事故が起きる（実際に本番ログイン不能障害が
発生した）。`.env.production`を唯一の本番設定ファイルとしてそのままOCIへ転送する構成に
統一済み。同じ内容を持つはずのファイルを2つ運用しないこと（DRY原則）。

## 運用監視（Prometheus + Grafana、Issue #167）
- **`app/core/metrics.py`**: `Authorization: Bearer`（`METRICS_API_KEY`、未設定時は
  503でopt-in）で保護する`/metrics`エンドポイント。プロセスの指標・`external_api_retry_total`
  （Counter）などを公開する
- **`app/jobs/domain_metrics.py`**: 各ドメインの状態を表す指標を、**DBから求めて**`/metrics`に載せる
  （`prometheus_client`のカスタムコレクタ。coreは個別のドメインを知らない方針のためjobsに置く）。
  `crawler_last_run_success`/`_timestamp_seconds`/`_duration_seconds`/`_inserted`/`_updated`/
  `_deleted`（`crawler_logs`の種別ごとの最新の1行。`crawler_type`ラベル。新しいジョブも、実行記録を
  書けば、ダッシュボードに自動で出る）、`secret_expires_in_days`（`secret`ラベル。鍵の更新期限までの
  日数。設定から求め、DBは使わない）。
- **`app/posture/access_probe/metrics.py`**: 攻撃の試行の、直近24時間の件数。`attack_probes_24h`（`site`・`kind`）・
  `attack_probes_exposed_24h`（`site`。200を返した探り。0が正常）・`attack_login_failures_24h`（Grafanaのみ）。
  **DBに触れず**、Caddyのアクセスログ（`.gz`も含む）を5分ごとに数え直す。ログを読めないときは指標を出さない
  （0件と誤解させない）。キャッシュと登録の骨格`app/core/cached_collector.py`は`domain_metrics`と共有する
  （`CachedCollector`を継承し、`_build`と`default_ttl_seconds`を定義して、`main.py`で`クラス名.register()`を呼ぶ）
- **`app/core/net/http_metrics.py`**（`HttpMetricsMiddleware`）: `http_requests_total`（`status_class`
  ラベル=2xx〜5xx）・`http_request_duration_seconds`（Histogram）。パスはラベルにしない（種類が増え続ける
  ため）。`/metrics`自身は数えない。`core/net/rate_limit.py`は`rate_limit_rejected_total`・`auth_lockouts_total`。
  いずれもメモリ上のCounterで、再起動で0に戻るが、`rate()`/`increase()`が吸収する
  - メモリ上のGaugeを更新する方式だった頃は、**API再起動（デプロイ）のたびに消え**、次のクロール
    まで「クローラー実行結果」等のパネルが空になっていた。DBから求めるので消えない
  - **結果はキャッシュし、クローラーの記録が書かれたときだけ求め直す**（`crawler_logs.writer`の
    `add_crawl_logged_listener`→`collector.invalidate()`。書いた直後はDBが起きている）。本番DB（Neon）は、
    アクセスが無いと休止するため、スクレイプのたびに問い合わせると常時起動になる。`CACHE_TTL_SECONDS`
    （24時間）は取りこぼしに備えた保険で、**短くしない**（以前は1時間で、1日24回DBを起こしていた。#741）。
    集計に失敗したら直前の結果を返し、5分後に再試行する（`/metrics`全体は止めない）
  - コレクタは`describe()`で何も返す（何も集計しない）。Prometheusは**登録時に`collect()`を
    呼んで指標名を調べる**ため、定義しないと起動直後（DBの準備前）の結果がキャッシュされる
  - 新しい指標を足すときは、ここに`GaugeMetricFamily`を足し、ダッシュボードJSONにパネルを足す
- **Grafanaのヘッダー**: CSPはGrafana組み込み（`GF_SECURITY_CONTENT_SECURITY_POLICY=true`。`connect-src`のWebSocketを公開ドメインに合わせるため`GF_SERVER_ROOT_URL=https://$GRAFANA_DOMAIN/`も必須）、Referrer-Policyは`deploy/Caddyfile`で付与（外形監視の指摘対応）。変更後は手元のDockerでGrafanaを起動し、ログイン画面と、ログイン後の画面にCSP違反が無いことを確認する。
- **Grafanaダッシュボードの作成ルール**:
  1. **Grafanaは「本アプリが正常に稼働しているか、異常か」の把握に絞る**（API・エラー率・応答時間・ジョブの
     成否と鮮度・防御の発動・鍵の期限・サーバーのリソース）。脆弱性・依存・言語・例外・設定の監査などの
     **業務データの件数は、Webダッシュボード（とAPI・MCP）が担うため、Grafanaに出さない**（内容を重ねない）。
     攻撃の試行は、直近24時間の推移をGrafana、日別の件数・IP・パスをWebダッシュボードで見る
  2. 新しい定期ジョブは、実行記録（`crawler_logs`）を書けば、既存の「クローラー」の行に自動で出る。専用の
     パネルは足さない。異常の検知は「異常終了したジョブの数」「最終実行からの経過時間」で行う
  3. 各パネルに、`description`で「何が正常で、何を超えたら異常か」と、異常時に疑う原因を書く。閾値は、
     緑＝正常・橙＝注意・赤＝異常で、`thresholds`に入れる
  4. 指標は、ラベルの種類が増え続けないようにする（パス・ユーザー名・リポジトリ名をラベルにしない）。
     DBから求める指標は、`domain_metrics`のキャッシュ（24時間）に載せる（Neonを常時起動にしない）
  5. 行は、稼働状態／クローラー／防御と期限／攻撃の試行／サーバーのリソースの順。パネルを足したら`id`を振り直し、
     `version`を上げる。手元のGrafana（`deploy/docker-compose.yml`と同じ版）に読み込ませ、正規化の差分が
     `version`のみであることを確認してから、デプロイする
  6. **「いまの状態」を出すパネル（`stat`）は、`instant: true`・`range: false`にし、クエリを
     `last_over_time(指標[15m])`で包む**。範囲クエリ＋`lastNotNull`だと、表示期間（既定24時間）に1つでも
     値があれば、廃止したクローラー（JVNなど）が止まった値のまま残る。素の`instant`だと、デプロイ中のAPIの
     再起動や取得失敗（Prometheusが直近の値にstaleの印を付ける）で、全系列が「No data」になる。
     `[15m]`なら、廃止した系列は15分で消え、短い欠落では直前の値が出る。時系列のグラフは範囲クエリのままでよい
- **`deploy/docker-compose.yml`**: `prometheus`（30秒間隔でスクレイプ、`127.0.0.1`のみ
  バインド）・`node-exporter`・`grafana`（Caddy経由でHTTPS公開）。**`node-exporter`の
  `/:/host:ro,rslave`マウントはWindows Docker Desktop（WSL2）ではエラーになる**が、
  OCI（ネイティブLinux）では問題ない（ローカル検証時は`--no-deps prometheus grafana`で除外）
- **`deploy/grafana/`**: `provisioning/datasources/prometheus.yml`で`uid: prometheus_ds`
  を固定（自動生成uidだと再プロビジョニングのたびに変わりダッシュボードJSON側の参照が
  壊れるため）。ダッシュボード`dashboards/cyberattack-info-api-overview.json`は**スキーマ42**
  （Grafana 13）。行の順は、上の作成ルール5
- **イメージの版は固定**（`deploy/docker-compose.yml`の Caddy・Grafana・Prometheus・node-exporter、
  `deploy/zap/docker-compose.yml`の ZAP、`Dockerfile`の Python ベース）。Dependabot（`docker`・`docker-compose`。
  7日の cooldown。Python ベースはパッチ更新だけ）が更新の PR を出し、マージしても、**デプロイするまで本番には入らない**
  （デプロイで、版の文字列が変わったコンテナだけ再作成される）。Grafana・Prometheus の更新は、デプロイ後に表示を確認する。
  更新するときは、①`grafana_data`ボリュームを退避してから
  `docker compose up -d`する、②Prometheus 3系は`Content-Type`を厳密に見る（本アプリの
  `/metrics`は`CONTENT_TYPE_LATEST`で問題ない）
- **イメージのセキュリティ修正は、Dependabot を待たずに手動で上げる**: Docker イメージの脆弱性は GitHub の
  アラートに出ず、更新の PR も週次 + 7日の cooldown で遅れる（2026-12-22 公開の Grafana 13.4.1〈CVE-2026-142621
  ほか〉で、アラート 0 件・PR なしのまま、本番が脆弱な 13.4.0 だった）。「アラート 0 件」を、イメージが安全な根拠に
  しない。同じ時期に Prometheus も、2026-12-11 公開の 3.17.0（CVE-2026-111943 ほか）が未適用だった。1 つ見つけたら、
  compose の全イメージを調べる。修正の有無は GitHub のリリースノートの「Security」で確認する。
  毎日の確認は IMAGEWATCH が行い、Slack・Issue で知らせる（`security-posture`スキル）。更新とデプロイは手動
  稼働中の版は、Grafana は `https://<GRAFANA_DOMAIN>/api/health`、外部に公開していない Prometheus・node-exporter は、
  デプロイの出力（作り直したコンテナのイメージ）で見る。上げる前に、手元の使い捨てボリュームで旧版→新版の順に
  起動し、データ（Grafana はダッシュボードとデータソース、Prometheus は過去の指標）が引き継がれることを確かめる
- **ダッシュボードJSONを直すとき**: Grafanaを手元のDockerで起動し、`POST /api/dashboards/db`で
  読み込ませ、`GET /apis/dashboard.grafana.app/v1beta1/namespaces/default/dashboards/<uid>`の
  `spec`と比べる。差分が無い形（基準の閾値の`value: null`を省く、空の`fieldConfig`を省く、
  `fiscalYearStartMonth`・`weekStart`・`timepicker`を入れる）にしておくと、Grafana側の
  正規化で勝手に変わらない。見た目の確認には、Prometheusに実際のコレクタの出力を取り込ませる
- **Grafana管理者ユーザー名の変更**: `GF_SECURITY_ADMIN_USER`は初回シードのみに効くため、
  既存adminユーザーの改名にはGrafana API（`PUT /api/users/:id`）が必要

## 環境ファイル

| ファイル | 用途 | Git 管理 |
|---------|------|---------|
| `.env.example` | テンプレート（値なし） | ✅ 追跡 |
| `.env.development` | ローカル開発（SQLite） | ❌ gitignore |
| `.env.production` | 本番設定（Neon PostgreSQL） | ❌ gitignore |
| `.env.test` | テスト実行用 | ❌ gitignore |

## 依存パッケージの脆弱性スキャン（OSV-Scanner / pip-audit）とセキュリティピン留め
**OSV-Scannerの落とし穴（2026-10に判明）**: ①`osv-scanner-pr.yml`が呼ぶ再利用ワークフローは最上位で
`security-events: write`を要求するため、呼び出し側が許可していないと`startup_failure`（ワークフローが起動
すらしない）になり、PRの差分スキャンが動いていないのに気づけない（`gh run list --workflow=osv-scanner-pr.yml`で
`startup_failure`が並んでいないか定期的に見る）。②（ロック導入前の話）OSV-Scannerは下限を検知し、pip-auditは
実インストール版を見るため、片方だけ失敗した。今は`requirements.txt`が**確定版のロック**なので、両者が同じ版を見る。

### Python 依存のロック（requirements.in → requirements.txt。Issue #606）
- **入力は`requirements.in`・`requirements-dev.in`（人が編集）、`requirements.txt`・`requirements-dev.txt`は
  `pip-compile`が作るロック（`==`で全て固定。直接も間接も）**。Dockerfile・CI・pip-audit・OSV-Scannerが読むのはロック。
  開発のロックは`-c requirements.txt`で、本番と同じ版に揃う。Dependabotは`.in`とロックの組を更新する（ヘッダーで判定するため、`--no-header`にしない）。
- **再生成はLinuxのPython 3.13で行う**（Windowsで作ると`uvloop`等の環境依存が欠ける）。Docker Desktopのマウントが失敗する
  ことがあるので、`docker create`→`docker cp`で入れて、`pip-compile --generate-hashes --strip-extras --annotation-style=line -o requirements.txt requirements.in`
  （開発は`--allow-unsafe`も付ける。無いと`pip`がロックから外れ、OSV-Scannerが`pip-api`の要求から最古の`pip 9.0.3`と推定して失敗する）を実行し、`docker cp`で戻す。`pip-tools`は`pip<26`が要る（pip 26で`allow_editables`のエラー）。
- **ハッシュ検証とダイジェスト固定（Issue #668）**: ロックは`--generate-hashes`で、全パッケージに`--hash=sha256:`が付く
  （ヘッダーのコマンドに残るので、Dependabotも同じ指定で再生成する。**初回のDependabot PRで、ハッシュが更新されるか確認する**）。
  `Dockerfile`・`deploy/zap/Dockerfile.api`は`pip install --require-hashes`で入れ、`FROM`は`python:3.13.18-slim@sha256:…`
  （マルチアーキのindexダイジェスト。OCIのarm64・CIのamd64の両方で同じ）。`tests/test_supply_chain_pins.py`が、
  ハッシュ欠落・ダイジェスト無しの`FROM`・`--require-hashes`の欠落をCIで落とす。`semgrep-cli.txt`・`zizmor-cli.txt`は
  範囲指定（`>=`・`~=`）の入力で、ロックではないため、ハッシュ固定の対象外（ロック化は別の判断）。
- `uvloop`は`.in`で`sys_platform != "win32"`を明示している（ロックに環境条件が残り、Windowsの手元でも`pip install -r`が通る）。
- 間接依存の「セキュリティピン留め」は、ロックが版を固定するので、**下限の役目は終わった**。ただし`.in`に残している（理由コメントつき）。
  脆弱性を直すときは、`.in`の下限を上げてから再生成する。

`osv-scanner-pr.yml`（PRで新規導入された脆弱性のみ差分検出）・`osv-scanner-scheduled.yml`/
`pip-audit.yml`（本リポジトリ自身の`requirements.txt`を週次・mainマージ時にスキャン）が
CIで自動実行される。間接依存（他パッケージ経由で入る依存）に明示的なバージョン下限が無いと、
スキャナーが「理論上インストールされ得る最古のバージョン」を対象に既知CVEを検出することがある
（実際に`pip`が解決するバージョンがそれより新しくても指摘される）。対応方針は`requirements.txt`
末尾の「セキュリティピン留め」セクションに、実際にpipが解決するバージョンを下限として明示的に
追加し、なぜそのパッケージ・バージョンが必要かをコメントで残すこと（例: `anyio>=4.14.2`は
`httpx`/`starlette`経由の間接依存でGHSA-5p39-cfhj-2xmp対策、`python-multipart>=0.0.32`は
`fastapi`の`python-multipart`extra経由の間接依存対策）。

**他パッケージが依存を狭く固定していて上げられない場合**（実例: `semgrep`が`pyjwt~=2.13.0`・
`mcp`・`click`を厳密に固定し、PyJWT 2.13.0の脆弱性26件を修正版2.15.1へ上げられなかった）。
(1) 上限を付けて両立する範囲に収める → 修正版へ上げられず脆弱性が残る、(2) 固定する側を
古い版へ下げる → 別の依存（`mcp`/`click`）の脆弱性に置き換わるだけ（`pip-audit`で実測）、
(3) **固定する側が外部CLIなら専用venvへ隔離する**（採用。`semgrep-cli.txt`・`Dockerfile`）。
まず`pip-audit -r requirements.txt`で修正前後を比較し、別の脆弱性が増えないか確認すること。

**注（アプリ自身の`mcp`依存）:** 上記の「別の依存（`mcp`/`click`）」はsemgrepの依存の話で、semgrepは
専用venvのため影響しない。アプリ自身はリモートMCPサーバー用に`requirements.txt`で`mcp==1.30.0`を直接ピン
留めしている（更新時は`pip-audit`で前後比較）。mcp 2.xは`mcp.server.fastmcp`が無くなり書き換えが要るため、
`dependabot.yml`の`ignore`でメジャー更新の提案を止めている（移行はIssue #466。完了時に`ignore`を外す）。

## CORS・Swagger の本番制限
- CORS: 本番は**設定の`DASHBOARD_URL`**（`.env.production`で必須。コードの既定は開発用の`http://localhost:5173`）のみ許可。開発時は localhost も追加。
  Slack通知・GitHub Issueのリンクも同じ設定を使う。ダッシュボードのドメインを変えたら、`DASHBOARD_URL`を変える
- Swagger UI / ReDoc: `settings.ENVIRONMENT != "production"` の場合のみ有効
- **`allow_methods`に新しいHTTPメソッドを使うエンドポイントを追加したら必ず更新する**:
  `PUT/DELETE /auth/notification-settings`（Issue #227）追加時、CORSミドルウェアの
  `allow_methods`に`GET`/`POST`しか含まれておらず、ブラウザからのプリフライト
  （OPTIONS）が失敗しダッシュボードから呼び出せない不具合が本番で実際に発生した
  （`app/main.py`）。新しいメソッドを使うエンドポイントを追加する際は、ローカルの
  `pytest`だけでは検知できない（`TestClient`はブラウザのCORS制約を再現しないため）
  ことに注意し、`allow_methods`/`allow_headers`も忘れず更新すること
