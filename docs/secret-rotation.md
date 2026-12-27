# シークレットの失効・ローテーション手順

シークレット（鍵・トークン・パスワード）の漏えいを疑ったときの手順を、1 か所にまとめる（Issue #667）。
検知（gitleaks・GitHub の secret scanning）の通知・画面から、ここへ来る。

## 基本の順序（どのシークレットでも同じ）

1. **本物か確かめる**: テスト用の値・例（`.env.example` の `your-secret-api-key-here` など）・誤検知なら、
   失効は要らない。誤検知は、`.gitleaks.toml` の `[allowlist]` か、検知の例外（理由・期限つき）で扱う。
2. **発行元で、先に無効化する**（下の表）。コードやファイルから消すだけでは、Git の履歴・フォーク・キャッシュから
   読み取れる。**無効化が先、履歴の整理は後**。
3. **再発行して、反映する**: 新しい値を作り、`.env.production`（OCI）・GitHub Actions の Secret・Vercel の
   環境変数のうち、その値を使う場所をすべて更新する。OCI は `deploy/deploy_to_oci.ps1` で反映する。
4. **旧い値が拒否されることを確かめる**（下の「失効の確認」）。反映しただけでは、失効したとは言えない。
5. **使われた形跡を調べる**（下の「影響の確認」）。
6. **更新期限を直す**: `API_KEY_EXPIRES_ON`・`GITHUB_TOKEN_EXPIRES_ON`・`DB_BACKUP_UPLOAD_URL_EXPIRES_ON` を、新しい期限にする（期限前に、Slack に通知される）。
7. **GitHub のアラートを閉じる**: secret scanning のアラートは、無効化したあと「revoked（失効済み）」で閉じる。

## シークレットごとの手順

| シークレット | 無効化・再発行する場所 | 反映先 | 注意 |
|---|---|---|---|
| `API_KEY`（管理者） | 自分でランダム文字列を作り直す | OCI の `.env.production`・Actions の Secret `API_KEY` | ダッシュボードには置かない。Actions の毎日実行も、この Secret を使う |
| `PUBLIC_API_KEY` / `VITE_PUBLIC_API_KEY` | 同上 | OCI の `.env.production`・Vercel の環境変数 `VITE_PUBLIC_API_KEY` | 読み取り専用で、ダッシュボードの配布物に入る前提の値。漏えいの意味は小さい。変えたら、ダッシュボードを再デプロイする |
| `GITHUB_TOKEN`（PAT） | GitHub の Settings → Developer settings → Personal access tokens で削除し、作り直す | OCI の `.env.production` | 権限は、Contents Read・Issues Write・Pull requests Write（fine-grained）。Actions の組み込みの `GITHUB_TOKEN` は別物（自動で発行・失効する） |
| `GITHUB_OAUTH_CLIENT_SECRET` | GitHub の OAuth App の設定で、Client secret を再生成し、古い方を削除する | OCI の `.env.production` | 反映後に、ダッシュボードで「GitHub でログイン」が通るか確かめる |
| `SESSION_SECRET_KEY` | 32 文字以上のランダム文字列を作り直す | OCI の `.env.production` | **全ユーザーのログインセッションと、全 MCP トークンが失効する**（再ログイン・再発行が要る）。最終手段 |
| `TOKEN_ENCRYPTION_KEY`（Fernet 鍵） | 新しい鍵を作る | OCI の `.env.production` | **鍵は 1 つだけで、切り替えると、保存済みのユーザー別トークンが読めなくなる**（復号は `None`。そのユーザーの定期実行はスキップされる）。登録ユーザーは、再登録が要る |
| `DB_BACKUP_UPLOAD_URL` | OCI の Object Storage のバケットで、事前認証リクエスト（書き込み専用・期限つき）を削除して作り直す | OCI の `.env.production` | URL は作成直後にだけ表示される。反映後、`python -m app.jobs.db_backup` で1回実行して、バケットにファイルができるか確かめる |
| `RUNNING_IMAGE_REPORT_TOKENS` | サーバーごとに、32 文字以上のランダム文字列を作り直す | OCI の `.env.production`・各サーバーの `running-report.env` | 両方をそろえる。そろうまで報告は拒否される。反映後、各サーバーで `report_running_images.sh` を1回実行して確かめる |
| `METRICS_API_KEY` | 自分でランダム文字列を作り直す | OCI の `.env.production` | Prometheus の設定は、デプロイスクリプトが同じ値で作り直す |
| `DATABASE_URL`（Neon） | Neon のコンソールで、ロールのパスワードをリセットする | OCI の `.env.production` | 接続文字列に、パスワードが含まれる。反映後に、`/health/db`（`X-API-KEY` が必要）の `db_connected` が `true` か確かめる |
| `SLACK_WEBHOOK_URL` | Slack アプリの設定で、Webhook を削除し、作り直す | OCI の `.env.production` | ユーザー別の Webhook は、本人が設定画面で解除・登録する |
| MCP トークン | 設定画面の「発行済みのトークン」で「失効」を押す | 不要（新しく発行する） | 個別に失効できる。全部なら `SESSION_SECRET_KEY` の入れ替え |
| `VERCEL_TOKEN` など | Vercel のアカウント設定で、トークンを削除して作り直す | Actions の Secret（`VERCEL_TOKEN`・`VERCEL_ORG_ID`・`VERCEL_PROJECT_ID`） | |

Actions の Secret は、`gh secret set <名前>` か、リポジトリの Settings → Secrets で更新する（値は、コマンドの履歴に残さない。標準入力から渡す）。

ランダム文字列の作り方（例）:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Fernet 鍵（`TOKEN_ENCRYPTION_KEY`）は、次で作る:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

## 失効の確認（旧い値が拒否されること）

| 種類 | 確認 | 期待する結果 |
|---|---|---|
| `API_KEY` | 旧い値を `X-API-KEY` に付けて、管理者用の API（例: `/api/audit-logs`）を呼ぶ | `403` |
| `GITHUB_TOKEN`（PAT） | 旧い値を `Authorization: Bearer` に付けて `https://api.github.com/user` を呼ぶ | `401` |
| MCP トークン | 失効したトークンで、`/mcp` に接続する | `401` |
| セッション | 旧い JWT を `Authorization: Bearer` に付けて、`/auth/scan-status` などを呼ぶ | `401` |
| `DATABASE_URL`（Neon） | 旧い接続文字列で接続する | 認証の失敗 |
| Slack Webhook | 旧い URL に、空のメッセージを POST する | 成功（`ok`）以外 |

確認のときは、旧い値を、チャットや Issue に貼らない。確認の結果（日時・種類・期待どおりか）だけを残す。

## 履歴に残ったときの判断

- **公開リポジトリ（本リポジトリを含む）では、コミットした時点で取得されたものとみなす。** 公開から削除コミットまでの間に、
  機械的に走査されるため。**履歴を書き換えても、失効の代わりにはならない。**
- 履歴の書き換え（`git filter-repo` 等と force push）は、①通知のノイズ（同じ検知が出続ける）を消したい、
  ②値が、本物のまま残っていて失効できない、のときだけ検討する。ただし、フォーク・キャッシュ・クローン済みの
  コピーには効かない。書き換える場合は、**無効化したあと**に行い、共同作業者がいれば、再クローンを知らせる。
- 無効化の確認が取れていれば、履歴に値が残っていても、実害はない（旧い値は、もう使えない）。

## 影響の確認（使われた形跡）

- 本アプリの管理 API: 監査ログ（`app/posture/audit/`。誰が・いつ・何を）と、Caddy のアクセスログ（`/var/log/caddy/access.log`。クエリ・ヘッダーは記録しない）。
- GitHub: アカウントの Security log（トークンの使用・作成）と、リポジトリの Audit。
- Neon: コンソールの接続・クエリの履歴。
- 不審な利用があれば、被害の範囲（読み取りのみか、書き込みか）を記録し、必要なら DB を復元する（`docs/resilience.md`）。

## 記録

対応したら、日時・シークレットの種類（値は書かない）・無効化の確認の結果・影響の有無を、対応した Issue か、
このリポジトリの Issue（非公開にしたい内容は書かない）に残す。

## 関連

- 環境変数の一覧: `docs/environment-variables.md`
- OCI へのデプロイ: `docs/deployment.md`
- MCP トークン: `docs/mcp-server.md`
- 復旧（侵害時の初動）: `docs/resilience.md`
- 本アプリ自身の防御（鍵の更新期限・監査ログ）: `docs/security-hardening.md`
