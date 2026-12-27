# 障害・侵害時の縮退運転と復旧期限（Issue #616）

完全な防御は難しい前提で、障害・侵害が起きたあとも続ける機能（維持）、縮退して続ける機能、一時停止する機能を
あらかじめ決め、復旧の期限と手順を定める。個人運用のため、期限は「通知を見て、手動で対応する」前提の目安。

## 1. 機能の区分と復旧期限

| 区分 | 機能 | 許容水準 | 復旧期限（目安） |
|------|------|----------|------------------|
| **維持** | KEV/OSV の配信（`/api/vulnerabilities`・`/api/osv`・TAXII）、`/health` | 読み取りが応答する（最新でなくてよい） | **24 時間以内** |
| **縮退** | 収集（KEV・OSV・DEPSCAN・CODESCAN の定期実行）、MCP（`/mcp`）、ダッシュボード | 収集を止めて、既存データの配信だけを続けてよい | 72 時間以内 |
| **一時停止** | 管理 API（`/admin/*`）、Slack 通知、GitHub への Issue 起票・自動マージ | 侵害が疑われる間は、止めてよい | 7 日以内（原因の特定と鍵の更新のあと） |

- 配信の中身はデータベース（Neon）にあり、API は読み取りだけで足りる。縮退では、収集のジョブを止めても配信は続けられる。
- ダッシュボード（Vercel）は、API が落ちると表示できないが、Vercel 側の障害ではない。API の復旧で戻る。

## 2. 検知から復旧までの流れ

1. **検知**: pi-watcher が「サイバー情報API」「サイバー情報ダッシュボード」の死活を監視し、停止を通知して Issue を起票する
   （対象は pi-watcher リポジトリの `targets.conf`）。アプリ側の外形監視（`/api/site-monitor`）・Grafana のエラー通知も併用する。
2. **切り分け**（5 分）: `https://<BACKEND_DOMAIN>/health` を確認する。
   - 応答しない → サーバー（OCI）・コンテナの問題。`ssh` で `docker ps` を見る（`restart: always` で通常は自動で戻る）。
   - 応答する → API は生きている（`/health` は DB に触れず、`db_connected` は `null`）。DB は、鍵つきで
     `/health/db` を呼び、`db_connected` が `false` なら DB 接続の問題（Neon）。Neon のコンソールで状態を見る。
3. **復旧**（原因ごと）:
   - **直近のデプロイが原因**: デプロイ前に付けたタグがあれば、ロールバック（`docs/deployment.md` の
     「ロールバック用のタグ」）。タグが無ければ、古いイメージは残らないので、直前の正常なコミットを
     チェックアウトして `deploy_to_oci.ps1` で再デプロイする（DB のマイグレーションは追加のみ）。
   - **コンテナの停止**: `docker compose up -d`（`deploy/` で）。
   - **DB の破損・誤削除**: Neon の履歴（Point-in-time restore）で、別ブランチへ復元して中身を確かめてから切り替える。
     Free の履歴は直近 6 時間。それより前は、下の毎日のバックアップから戻す。
   - **サーバーの喪失**: ブートボリュームのバックアップ（週次・14 日保持）から新しいインスタンスを作り、
     `deploy/deploy_to_oci.ps1` で再デプロイする。IP が変わるときは `BACKEND_DOMAIN`・ダッシュボードの `VITE_API_BASE_URL`
     ・CSP の `connect-src`（`dashboard/vercel.json`）・pi-watcher の対象 URL を更新する。
4. **確認**: `/health` が 200、`/api/vulnerabilities/recent` が返る、Grafana にメトリクスが戻る、収集のジョブが次の実行で成功する。

### DB のバックアップ（毎日。Issue #787）

`pg_dump`（custom 形式）を毎日 JST 1:35 に OCI Object Storage の非公開バケットへ送り、30 日で削除する
（削除はバケットのライフサイクル・ルール）。失敗は Slack に通知し、`crawler_logs` の `DBBACKUP` に残る。
送信先の設定は `docs/secret-rotation.md`。手動で1回: `docker exec cyberattack-api-prod python -m app.jobs.db_backup`。

**復元**（手元の PostgreSQL 18 で中身を確かめてから、本番に切り替える）:

1. OCI の画面で、戻したい日の `neon-YYYYMMDD-HHMMSS.dump` をダウンロードする（利用者の情報を含む。
   リポジトリの外に置き、確認が済んだら削除する）。
2. `docker run -d --name restore-check -e POSTGRES_PASSWORD=<手元だけの値> postgres:18-alpine` のあと、
   `docker exec restore-check pg_isready -h 127.0.0.1` が成功するまで待つ。
3. `docker cp <ファイル> restore-check:/tmp/b.dump` のあと、
   `docker exec restore-check pg_restore -U postgres -d postgres --no-owner --no-privileges --exit-on-error /tmp/b.dump`
   （PowerShell は `<` で入力を渡せないため、ファイルをコピーする）。
4. テーブルごとの件数と最新の日時を確かめ、終わったらコンテナを停止して削除する。
5. 本番へ戻すときは、空の DB（Neon の新しいブランチなど）へ同じ `pg_restore` で入れ、`DATABASE_URL` を切り替える。

## 3. 侵害が疑われるときの初動

判断の目安: 見覚えのない管理操作（監査ログ）、探りへの `200` 応答（Caddy のアクセスログ）、鍵の漏えいの疑い、
想定しない外向き通信・負荷。**疑ったら、先に止める**（復旧より証拠の保全と封じ込めを優先）。

1. **証拠を残す**（再起動・再作成の前に）: `docker logs cyberattack-api-prod`・`cyberattack-caddy` と、
   `/var/log/caddy/access.log`（Caddy コンテナ内）、監査ログ（`GET /api/audit-logs`）をサーバーの外へ控える。
   コンテナを作り直すと `docker logs` は消える。
2. **封じ込め**: 公開を止める（`docker stop cyberattack-caddy`。API・Grafana の外部公開が止まる）。収集を止めるだけなら
   `docker stop cyberattack-api-prod`。
   `restart: always` のため、止めたコンテナは Docker やサーバーの再起動でまた動く。止めたままにするなら
   `docker update --restart=no <コンテナ名>` も実行し、再開するときに `--restart=always` へ戻す。
3. **鍵を無効化する**（`deploy` で `.env.production` を更新して再デプロイ。更新したら `*_EXPIRES_ON` も更新する）:

   | 対象 | 方法 |
   |------|------|
   | `API_KEY`・`PUBLIC_API_KEY`・`METRICS_API_KEY` | 新しい値に差し替える（ダッシュボードの `VITE_PUBLIC_API_KEY` も更新して再ビルド） |
   | `SESSION_SECRET_KEY` | 入れ替えると、全セッションと全 MCP トークンが失効する（最終手段。`docs/mcp-server.md`） |
   | MCP トークン・OAuth 接続 | 設定画面で個別に失効・接続解除する |
   | `GITHUB_TOKEN`・OAuth の Client Secret | GitHub で再発行する |
   | Slack の Webhook URL | Slack 側で再作成する |
   | DB の接続文字列（`DATABASE_URL`） | Neon でパスワードを再設定する |
   | Grafana の管理者パスワード | `GRAFANA_ADMIN_PASSWORD` を更新する |
   | `TOKEN_ENCRYPTION_KEY` | 新しい鍵にする（登録済みの利用者は、再登録が要る） |
   | DB のバックアップの送信先（`DB_BACKUP_UPLOAD_URL`） | OCI のバケットで事前認証リクエストを削除して作り直す |
   | 稼働中のイメージの報告の鍵（`RUNNING_IMAGE_REPORT_TOKENS`） | 新しい値にし、各サーバーの `running-report.env` も差し替える |
   | GitHub Actions の Secret（`API_KEY`・`VERCEL_TOKEN` など） | 作り直して `gh secret set` で更新する |
   | OCI への SSH | 鍵の入れ替え、セキュリティ・リストの 22 番（`oci-ssh-ip-change` の手順） |

4. **原因の調査**: アクセスログと監査ログから、入口・時刻・影響の範囲を特定する。DEPSCAN・CODESCAN の最新の検知も見る。
5. **再開**: 信頼できる `main` のコミットから再デプロイし、鍵を更新したうえで、縮退区分から順に戻す
   （配信 → 収集 → 管理 API・通知）。

## 4. 復旧の検証（演習）

| 演習 | 内容 | 頻度 | 本番への影響 |
|------|------|------|--------------|
| Neon の復元テスト | 履歴から別ブランチへ復元し、件数・最新日時を本番と比べる。終わったらブランチを消す | 半年に 1 回 | なし |
| ロールバック | タグを付けたイメージへ切り替えて `/health` を確認し、戻す（手順は `docs/deployment.md`） | 半年に 1 回 | 切り替え・戻しで各 20 秒ほどつながらない |
| 初動の机上確認 | 第 3 節の手順が、現在の構成（鍵・コンテナ名）と合っているか読み合わせる | 構成を変えたとき | なし |

### 演習の忘れ防止

GitHub Actions（`resilience-drill-reminder.yml`）が、毎年 1 月・7 月の 1 日に、チェックリスト付きの Issue を自動で立てる
（本文は `.github/resilience-drill-issue.md`）。前回の Issue が開いたままなら、重複して立てない。
実施したら、下の記録表を埋めて、その Issue を閉じる。

### 演習の記録

| 日付 | 演習 | 結果 | 所要時間 | 気づき |
|------|------|------|----------|--------|
| 2026-12-25 | 毎日のバックアップからの復元（手元の PostgreSQL 18） | 成功。27 テーブルが一致（差はダンプ後に書かれる記録 1 行） | 未計測 | Neon の履歴からの復元とは別の手段 |
| 2026-12-27 | 初動の机上確認 | 手順を修正 | 未計測 | 鍵の抜け、停止したコンテナの再起動、タグが無いと戻せないことを追記 |
| 2026-12-27 | Neon の復元テスト（約 1 時間前から `restore-test` ブランチを作成） | 成功。KEV 1,867・OSV 3,555 件が本番と一致。ログは 1 件少ない（復元時点より後の分） | ブランチの作成は 10 秒以内 | 作成時に 1 日後の自動削除が選ばれている |
| 2026-12-27 | ロールバック（今のイメージにタグを付けて切り替え、戻す） | 成功。切り替え・復帰とも `/health` が 200、DB も接続 | 各 20 秒ほど | 前の版のイメージは残っていないため、確認できたのは手順まで。compose を書き換えず、追加の `-f` ファイルで `image:` を上書きすると戻しやすい |

## 5. 関連

- 死活監視・Issue 起票: pi-watcher（そのリポジトリの `docs/claude-watch-spec.md` の対象表）
- ロールバック・デプロイ: `docs/deployment.md`
- 防御の対応状況（DB のバックアップを含む）: `docs/security-hardening.md`
- 攻撃試行の記録: Caddy のアクセスログ（`.claude/skills/deployment-ops/SKILL.md`、Issue #588）
