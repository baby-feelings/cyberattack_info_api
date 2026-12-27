# ユーザー別Slack通知登録とDEPSCAN/CODESCAN/DEPSOPSの定期実行（Issue #227、app/auth/、app/jobs/user_crawl_runner.py）

`SKILL.md`（DEPSCAN/DEPSOPS）の補足。本文から分けたもの（行数の上限のため）。

DEPSCANのGitHubログインを土台に、任意のユーザーが自分専用のSlack Webhookを登録し、
自分自身のリポジトリに対するDEPSCAN/CODESCAN/DEPSOPSの検知結果を受け取れる機能。

- **`UserAccount`テーブル**（`app.auth.models`）: `github_username`を主キーに、
  `github_access_token_encrypted`（Fernet暗号化、`app.core.crypto`。
  `TOKEN_ENCRYPTION_KEY`未設定時は暗号化に失敗しトークン保存自体をスキップする
  ソフトフェイル方針）・`slack_webhook_url`・`notifications_enabled`を持つ。
  **ログインのたびに**`upsert_user_token`（`app.auth.account_store`）でトークンを
  最新化する（従来はログイン直後のオンデマンドスキャン1回にしか使わず保存して
  いなかったが、登録済みユーザー向けの定期実行に使うため永続化するよう変更した）
- **`GET/PUT/DELETE /auth/notification-settings`**: Webhook登録・解除API。
  `PUT`は`send_test_notification`で実際にテスト送信し、成功した場合のみDBへ保存する
  （不正なURLを誤登録する事故を防ぐ）。バリデーションは`https://hooks.slack.com/`
  プレフィックスの簡易チェックのみ（本物かどうかはテスト送信の成否で判断する）
- **通知先の解決**（`app.core.notifications.recipients.resolve_recipients`）: `SLACK_WEBHOOK_URL`
  環境変数は廃止し、`UserAccount`から動的解決する方式に移行した。KEV/OSV
  （リポジトリに紐づかないグローバルな脅威情報）は通知有効な全登録ユーザーへ
  ブロードキャスト、DEPSCAN/DEPSOPS/CODESCANの`GITHUB_USERNAME`向け毎日クロールは
  `GITHUB_USERNAME`自身の登録Webhookにのみ送る。**`notify_error`だけは例外**で、
  crawler_typeに関わらず常に管理者（`GITHUB_USERNAME`）自身のWebhookにのみ送る
  （`recipients.resolve_admin_recipient`。クローラー内部エラーは運用担当者向けの情報であり、
  グローバル種別でも全登録ユーザーへ通知するとノイズ・情報漏洩になるため）
- **`app.core.user_crawl_runner.run_user_crawls_for_all_accounts`**:
  `GITHUB_USERNAME`以外で、かつSlack Webhookを登録・有効化しているユーザーのみを
  対象に、本人のトークンでDEPSCAN→CODESCAN→DEPSOPSを順に実行し、削除済みリポジトリの
  掃除（`app.jobs.repo_cleanup`）も行う。Webhook未登録者は対象外とする設計（通知先が
  無いままDEPSOPSの自動マージのようなリポジトリ変更操作を行うのは想定外の驚きになる
  ため、Webhook登録をopt-inのゲートとして使う）。`USER_CRAWL_CRON_HOUR_UTC`/
  `USER_CRAWL_CRON_MINUTE_UTC`で毎日実行、`POST /admin/user-crawl`で手動実行も可能
- **Issue起票・PRマージの権限分離**: `app.depscan.issues.issue_management.DEPSCAN_ISSUES.file_issues`・
  `app.codescan.issue_management.CODESCAN_ISSUES.file_issues`・`app.depsops.runner._process_repo`（判定は`PrJudge`）
  にいずれも`token`引数（省略時`settings.GITHUB_TOKEN`）を追加した。`GITHUB_TOKEN`
  （baby-feelings専用PAT）には他ユーザーのプライベートリポジトリへの書き込み権限が
  無いため、登録済み他ユーザー向けの実行では必ず本人のトークンを明示的に渡す
- **per-user版クロールのファイル名は`user_scan.py`に統一**: DEPSCAN/CODESCANの
  per-user版はもともと`user_scan.py`だったが、DEPSOPSのper-user版だけ`user_runner.py`
  という別名だった（同じ「登録ユーザー自身のリポジトリに対する daily crawl のper-user版」
  という設計にファイル名が揃っていなかった）。命名一貫性のため`app.depsops.user_runner`を
  `app.depsops.user_scan`にリネームした（`run_dependabot_ops_for_user`関数自体は変更なし）
- **GitHub API呼び出しは`app/core/github/`に集約**: `api.py`の`GitHubApi`（接続・認証ヘッダー・
  リトライ方針。`with GitHubApi(token, timeout=...) as api:`で`api.get/put/patch`=冪等なのでリトライ、
  `api.post/delete`=重複リスクがあるためリトライしない。`post`は`raise_for_status`、`delete`は例外にしない）、
  `repo.py`の`GitHubRepo(owner, name, token)`（1リポジトリへの共通操作: `exists`・`tree`・`file_content`・
  `tarball`・Issue操作。`(owner, repo, token)`の3点セットを引数で受け渡していたデータの塊を値オブジェクト化。
  tokenはreprに出さない）、`accounts.py`の`list_target_repos`。ドメイン固有の処理は各ドメインに残し
  `GitHubRepo`の`api()`/`path()`で組み立てる（DEPSOPSのPR操作=`depsops/github_client.py`は`repo: GitHubRepo`を
  受け取る、DEPSCANのソース収集=`depscan/scan/source_files.py`）。CODESCAN→DEPSCANの依存は無い
  （`tests/test_dependency_rules.py`で検査）。テストは`httpx.Client`、または`GitHubRepo`のメソッド
  （`patch("app.core.github.repo.GitHubRepo.find_open_issue", autospec=True)`で第1引数にrepoが入る）をpatchする。
- **ドメイン間で使う関数は公開名にする**: `user_scan`/`router`が他モジュールから呼ぶ15関数
  （`scan_repo`・`build_findings`・`scan_target_repos`・`IssueReporter.file_issues`等）は`_`始まりの
  private名のままimportされていた（カプセル化の破れ）ため、`_`を外して公開名にした。
