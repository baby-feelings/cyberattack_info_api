# デプロイ（OCI + Neon）

[README.md](../README.md) から分離した詳細ページ。バックエンド（FastAPI）はOracle Cloud
Infrastructure（OCI）のCompute VM（Always Free、Ampere A1）上でDocker Composeにより
稼働する（旧Renderから移行済み）。デプロイは`deploy/deploy_to_oci.ps1`を都度手動実行する
運用で、GitHub Actions経由の自動デプロイは無い（ダッシュボード＝Vercelのみ、`dashboard/`
配下に変更がある`main`マージ時にのみ自動デプロイされる）。

## Step 1: Neon で PostgreSQL を作成

1. [Neon](https://neon.tech) でアカウント作成・プロジェクト作成
2. **Project name:** `cyberattack-info-api`、**Postgres version:** `18`（`Dockerfile` の `PG_CLIENT_MAJOR` と合わせる）、**Region:** `Singapore`
3. 接続文字列（`postgresql://...`）をコピー

## Step 2: OCI で Compute インスタンスを作成

1. [OCI コンソール](https://cloud.oracle.com/)で `Compute > Instances > Create Instance`
2. **Image:** Canonical Ubuntu（最新版）、**Shape:** `VM.Standard.A1.Flex`（Always Free対象。
   本APIは低負荷なため 1 OCPU / 6GB 程度で十分）
3. パブリックIPv4アドレスを割り当てる、SSHキーペアを生成してダウンロード
4. OCIセキュリティリストとインスタンスOS側のファイアウォールの両方で、80/443番ポートを開放する
   （22番は、自分のIPだけに絞ることを勧める。方式とコマンドの具体は、公開リポジトリに書かない）
5. SSH接続し、Docker Engine + Composeプラグインをインストール
   （`curl -fsSL https://get.docker.com | sh`）

## Step 3: デプロイ設定ファイルを準備

1. `deploy/.env.example` を `deploy/.env` にコピーし、`BACKEND_DOMAIN`（例:
   `<インスタンスのパブリックIP>.nip.io`。Let's EncryptのHTTPS自動化にドメイン名が必要な
   ため、IPアドレスをそのまま解決してくれる無料DNS `nip.io` を利用する）・
   `GRAFANA_DOMAIN`・`GRAFANA_ADMIN_PASSWORD` を設定する
2. `.env.example`（リポジトリルート）を元に `.env.production` を作成する
   （ローカル開発と同じファイルをそのままOCIへ転送して使う。本番専用の別ファイルは作らない）。
   設定する変数の一覧は [environment-variables.md](environment-variables.md) を参照。
   **`DASHBOARD_URL`・`API_BASE_URL_FOR_OAUTH` は本番で必須**（開発用の localhost のままだと、起動時に失敗する）
3. `deploy/prometheus.yml.example` を `deploy/prometheus.yml` にコピーし、
   `credentials` に `METRICS_API_KEY` と同じ値を設定する（運用監視を使う場合）

## Step 4: デプロイ実行

サーバーの接続情報（IP・ユーザー・鍵の場所）は、公開リポジトリに書かない。
`deploy/deploy.local.ps1.example` を `deploy/deploy.local.ps1`（`.gitignore` 済み）にコピーして値を設定する
（環境変数 `OCI_USER`・`OCI_HOST`・`OCI_SSH_KEY` でも渡せる。欠けていれば、スクリプトは止まる）。そのうえで実行する:

```powershell
cd deploy
.\deploy_to_oci.ps1
```

**PowerShell 7（`pwsh`）で実行する。** スクリプトは BOM なしの UTF-8 のため、Windows PowerShell 5
（`powershell.exe`）は日本語を誤読して構文エラーで止まる。`deploy/` ディレクトリから実行する
（相対パスで `../.env.production` を読む）。

SCPでコード一式を転送し、OCI上で `docker compose up -d --build` を実行する
（`api-prod`・`caddy`・`prometheus`・`grafana`・`node-exporter`）。
`deploy/Caddyfile` を変えたときは、デプロイ後に Caddy の再読み込みが別途必要
（`docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile`。
bind マウントの変更では caddy が再作成されない）。
Caddy のアクセスログは `/var/log/caddy/access.log`（JSON・ローテーションあり。クエリとヘッダーは記録しない）。
API（非 root）が読めるよう、既存のファイルが `600` なら `chmod 644` が要る（新しいファイルは `mode 0644` で作られる）。
集計は `app/posture/access_probe/`（1 日 4 回。管理者のみ。詳細は `docs/api-reference.md`）。
探りパス（`/.env*`・`/.git/*`・WordPress 系など。無差別スキャンの定型）は、Caddy が、アプリに渡さず 404 で返す
（`@probes`。Issue #629）。404 のため、ログと集計は変わらない。新しい定型が集計に出たら、`@probes` に足す。
`/.well-known/`（証明書の更新）は、塞がない。検査は `tests/test_caddyfile.py`。

スクリプトは Fail Fast で動く: ①転送の前に `deploy/.env` の必須キー（`BACKEND_DOMAIN`・
`GRAFANA_DOMAIN`・`GRAFANA_ADMIN_PASSWORD`）と `../.env.production` を確認し、欠けていれば止まる
②ssh/scp/docker compose のいずれかが失敗したら、その場で止まる ③最後に
`https://<BACKEND_DOMAIN>/health` を最大約1分待って確認し、応答しなければ失敗で終了する
（以前は docker compose が失敗しても「デプロイ完了」と表示していた）。

### イメージの版を更新するときの完了条件（Issue #793）

`docker-compose.yml` の版を直しただけでは完了にしない。**稼働中の実物を確認して、完了とする。**
IMAGEWATCH は、設定ファイルの宣言に加えて、サーバーが報告した稼働中のイメージを `main` の宣言と比べる
（下の「稼働中のイメージの報告」）。

- デプロイのスクリプトは、起動の後に `deploy/verify_running_images.sh` を実行し、宣言と違うイメージが
  動いていれば（または動いていなければ）失敗する
- デプロイせずに確かめるときは、サーバーの `deploy/` で `bash verify_running_images.sh`

### 稼働中のイメージの報告

- サーバーの cron が毎日 JST 0:30 に `report_running_images.sh` を実行し、サービス名とイメージ名だけを
  `POST /api/images/running` に送る（記録は `deploy/running-report.log`）。
- 鍵と送り先は `deploy/running-report.env`（`REPORT_URL`・`REPORT_TOKEN`。git の管理外）。同じ鍵を
  `.env.production` の `RUNNING_IMAGE_REPORT_TOKENS` に書く。このファイルがあれば、デプロイが転送して
  cron を登録し、`/health` の確認が通ったあとに 1 回送る（起動前に送ると 502 になる）。
- 次の IMAGEWATCH（JST 0:58）が比べ、「版が違う」「動いていない」「報告なし」をダッシュボードと Slack で知らせる。
  マージからデプロイまでの間は「版が違う」になる（デプロイ忘れに気づくため）。
- `NG` が出たら `docker compose up -d <サービス名>` で作り直し、もう一度確認する
- 確認した日と結果を、更新の Issue か PR に残す

### 挙動が変わるデプロイの前に: ロールバック用のタグ

スクリプトは最後に `docker image prune -f` で古いイメージを消すため、Python のバージョン更新など、
挙動が変わる変更をデプロイする前に、稼働中のイメージへタグを付けて残しておく（2026-10-26、Python 3.13 化で実施）:

```bash
ssh -i <鍵> <ユーザー>@<OCIのIP> 'docker tag $(docker inspect cyberattack-api-prod --format "{{.Image}}") cyberattack-api-prod:rollback-<メモ>'
```

戻すときは、`docker-compose.yml` は書き換えず、サーバーの `deploy/` で `image:` だけを上書きするファイルを足して起動する
（2026-12-27 の演習で確認。切り替え・戻しとも、`/health` が 200 になるまで約 20 秒）:

```bash
printf 'services:\n  api-prod:\n    image: cyberattack-api-prod:rollback-<メモ>\n' > /tmp/rollback.yml
docker compose -f docker-compose.yml -f /tmp/rollback.yml up -d --no-deps --no-build api-prod
# 通常の構成（最新のイメージ）へ戻す
docker compose up -d --no-deps --no-build api-prod
```

安定稼働を確認できたら `docker rmi cyberattack-api-prod:rollback-<メモ>` で消す。
デプロイ後は、Python のバージョン（`docker exec cyberattack-api-prod python --version`）、`semgrep --version`・`gitleaks version`、
DEPSCAN・CODESCAN の手動実行（`?force=true`）で、起動とクローラーの動作を確認する。

## GitHub Secrets の設定

| Secret 名 | 説明 |
|-----------|------|
| `API_KEY` | OCI の `.env.production` に設定した API キーと同じ値（`.github/workflows/daily-crawl.yml` 用） |
| `VERCEL_TOKEN` | [Vercelのアカウント設定](https://vercel.com/account/tokens)で発行したトークン（`.github/workflows/deploy.yml` 用。ダッシュボードの本番デプロイの唯一の経路のため必須） |
| `VERCEL_ORG_ID` / `VERCEL_PROJECT_ID` | Vercelプロジェクトの識別子（`dashboard/`で`vercel link`実行時に生成される`.vercel/project.json`から取得） |

同じ画面の Variables に、`API_BASE_URL`（本番 API の URL。`daily-crawl.yml` 用）も登録する。

ダッシュボード（Vercel）は `dashboard/` 配下に変更がある `main` ブランチへのマージで
自動デプロイされる（`.github/workflows/deploy.yml`。Vercel側のネイティブGit連携による
本番自動デプロイは無効化済みで、GitHub Actions経由のデプロイのみが本番に反映される）。

## データ更新スケジュール

| タイミング | 処理 |
|----------|------|
| 毎日 JST 00:05（UTC 15:05）| GitHub Actions 単一 cron で KEV → OSV → DEPSCAN → CODESCAN → DEPSOPS を順次実行 |
| アプリ起動時 | DB テーブルの自動作成 |
| `POST /admin/*-crawl` 実行時 | 各クローラーをバックグラウンド取得（詳細は [api-reference.md](api-reference.md)） |

> **Note:** APScheduler（アプリ内スケジューラ）が主経路（OCIは常時稼働のためスリープしない）。実行時刻（UTC。
> 既定値で、`*_CRON_HOUR_UTC`・`*_CRON_MINUTE_UTC` で変えられる）は次のとおり:
> 15:00 KEV / 15:05 OSV / 15:10 DEPSCAN / 15:30 コミット監視 / 15:40 CODESCAN / 15:45 外形監視 /
> 15:50 リポジトリ設定の監査 / 15:55 RUNTIME / 15:58 IMAGEWATCH / 16:00 GitHubアラート / 16:05 例外の期限確認 / 16:10 DEPSOPS /
> 16:25 削除済みリポジトリ掃除 / 16:35 DB のバックアップ（送信先を設定した場合）/ 16:40 登録済み他ユーザー向け実行・PROJSYNC（GitHub Projects への追加）/
> 16:50 API キー等の更新期限の通知 / 16:55 MCP トークンの期限前通知 / 17:00 OAuth の掃除（JST 0:00〜2:00）/
> 毎週月曜 00:00 対応状況（SLA）の週次まとめ。
> GitHub Actions の単一 cron（KEV〜DEPSOPSのみ）は、ネットワーク障害等で APScheduler が不発火だった
> 場合の二重バックアップとして維持している（削除済みリポジトリ掃除・登録済み他ユーザー向け実行は
> APScheduler側のみ）。アプリ内の定期実行は、直近に成功していても**必ず動く**（`force=True`。毎日 JST 0:00 の更新を、
> 遅れた Actions に飛ばされないため）。Actions 側（補完）は、KEV/OSV/DEPSCAN/CODESCAN/DEPSOPSなどが直近24時間
> （UTC日付の区切りではない）に成功実行済みなら自動的にスキップするため、二重トリガーは無害（Issue #239）。
>
> **GitHub Actions の cron は、大きく遅れることがある**（2026-11〜12 の実測: JST 0:05 の設定に対し、実際の開始は
> JST 07:00〜09:00 ごろ、最大で 16:34 JST）。以前は、遅れて動いた Actions が成功すると、その後 12 時間以内の
> APScheduler の定期実行がスキップ判定で飛ばされ、更新時刻が Actions の実際の時刻になっていた（2026-12-12 に修正。
> 定期実行は force にし、Actions 側の窓は 24 時間にした）。手動実行（`workflow_dispatch`）は `force=true` で呼ぶ。

### CODESCAN などを単独で再スキャンする
`gh workflow run daily-crawl.yml -f target=codescan`（`target` は kev / osv / depscan / codescan /
dependabot-ops / all）。手動実行は `force=true` で呼ぶため、直近に成功済みでも再実行される。定期実行（schedule）は
`force` を付けず、直近24時間に成功済みの種別はスキップされる。個別に確実に再実行するなら
管理API `POST /admin/codescan-crawl?force=true`（`X-API-KEY` 必須）を使う。DEPSCAN・DEPSOPSも同様
（`/admin/depscan-crawl?force=true`・`/admin/dependabot-ops?force=true`。202で開始し、完了は
`/api/crawler-logs`で確認する。全リポジトリの走査にDEPSCANは約3分、CODESCANは約4分かかる）。
