# Slack 通知の設定（Issue #227：ユーザー別登録制）

[README.md](../README.md) から分離した詳細ページ。固定の `SLACK_WEBHOOK_URL` 環境変数は
廃止し、**各ユーザーがダッシュボードから自分の Slack Webhook を登録する方式**に変更した。

1. [Slack App Directory](https://your-workspace.slack.com/apps/A0F7XDUAZ-incoming-webhooks) で「Incoming WebHooks」を追加し、通知先チャンネルを選択して Webhook URL を取得
2. ダッシュボードのヘッダー右上のハンバーガーメニュー →「設定」から GitHub アカウントでログインし、取得した Webhook URL を貼り付けて「テスト送信して保存」を押す（実際にテスト通知を送信し、成功した場合のみ登録される）
3. `GITHUB_USERNAME`（`baby-feelings`）自身の毎日クロールの通知を引き続き受け取りたい場合も、`GITHUB_USERNAME` と同じ GitHub アカウントでログインしてこの画面から登録が必要（過去の `SLACK_WEBHOOK_URL` の値は自動移行されない）

## 通知先の解決ルール

| クローラー種別 | 送信先 |
|---------------|--------|
| KEV / OSV（リポジトリに紐づかないグローバルな脅威情報） | 通知を有効にしている**全登録ユーザー**へブロードキャスト |
| DEPSCAN / DEPSOPS / CODESCAN の毎日クロール（`GITHUB_USERNAME` 自身のリポジトリ対象） | `GITHUB_USERNAME` 自身が登録した Webhook にのみ送信 |
| DEPSCAN / DEPSOPS / CODESCAN の登録済み他ユーザー向け定期実行 | 本人が登録した Webhook にのみ送信 |
| **クローラーエラー発生時**（`:warning:`、KEV/OSV/DEPSCAN/DEPSOPS/CODESCAN 共通） | crawler_type に関わらず**常に管理者（`GITHUB_USERNAME`）自身の Webhook にのみ**送信（全登録ユーザーへはブロードキャストしない） |

通知内容:

| タイミング | 通知内容 |
|-----------|---------|
| CISA KEV クロール完了（新規追加・更新あり） | `:shield: CISA KEV 更新通知`（新規・更新件数） |
| OSV クロール完了（新規・更新あり） | `:package: OSV 脆弱性データ更新通知`（新規・更新・削除件数） |
| DEPSCAN（毎日クロール・登録済み他ユーザー向け実行）で新規検知あり | `:rotating_light: 依存ライブラリ脆弱性を検知`（リポジトリ別グルーピング・パッケージ単位に集約したダイジェスト1通） |
| DEPSCANで**悪意あるパッケージ**（OSV `MAL-*`）を新規検知（#399） | `:skull_and_crossbones: 【緊急】悪意あるパッケージを検知`（脆弱性のダイジェストとは**別の1通を先に**送る。対応手順＝削除・認証情報の再発行つき。GitHub Issueにも同じ節を先頭に載せる） |
| DB のバックアップ（`DB_BACKUP_*`。管理者のみ。#787）が失敗 | ほかの定期ジョブの失敗と同じエラー通知（成功のときは通知しない。DB に接続できない障害のときは届かないことがある） |
| 毎日（`SECRET_EXPIRY_*`。管理者のみ。#406）で、API_KEY・GITHUB_TOKEN・バックアップの送信先 URL（`DB_BACKUP_UPLOAD_URL`）の**更新期限**が近い（または過ぎた） | `:key: 本アプリの鍵の更新期限が近づいています`（期限・残り日数・更新の手順。鍵の値は含まない） |
| 毎日（`COMMITWATCH_*`。管理者のみ。#405）で、**履歴の書き換え（force push）**・**見慣れないコミッター**のコミット・**ワークフローへの危険な内容の追加**（シークレットの参照・外部URLへの送信・`pull_request_target`等） | `:detective: リポジトリのコミットに、通常と違う変更があります`（作者・署名の有無・危険な行の抜粋・確認の手順つき。自分のふつうの変更では通知しない） |
| 1 日 4 回（`ACCESSPROBE_*`。管理者のみ。#588）で、**探りのアクセスに200（成功）を返した**とき、および、前日の探りが直近7日の中央値の`ACCESSPROBE_SPIKE_FACTOR`倍以上（かつ`ACCESSPROBE_SPIKE_MIN`件以上）に**急増**、または1つのIPが`ACCESSPROBE_IP_THRESHOLD`件以上に**集中**したとき | `:rotating_light:`／`:mag:` 探られたパス・接続元IPつき。探りの件数そのものは通知しない（大半は無差別bot） |
| 毎日（`EXTMON_*`。管理者のみ。#401）で、公開サイトの点検に**新しい問題**（ERROR・WARNING。証明書の期限・`.env`の露出・宙ぶらりんのDNS等） | `:globe_with_meridians: 公開サイトの点検で、新しい問題が見つかりました`（重大なものが先。初回は通知しない） |
| 毎日（`REPOAUDIT_*`。管理者のみ。#398）で、デプロイキー・Webhook・共同編集者の**追加・削除** | `:warning: リポジトリの設定に、変化がありました`（乗っ取りの兆候の確認を促す） |
| 毎日（`IMAGEWATCH_*`。管理者のみ）で、使っている Docker イメージに**セキュリティ修正を含む新しい版**がある、または**監視できないイメージ**が増えた | 使用中の版・勧める版・CVE・リリースの URL を 1 通にまとめる。同じ内容は 1 回だけ。要更新は、該当するリポジトリに Issue も起票し、更新すると自動で閉じる |
| 同上（稼働中のイメージが `main` の宣言と違う・動いていない・報告が届かない。内容が変わったときだけ） | 管理者 |
| 毎日（`GHALERT_*`。管理者のみ。#402）で、GitHubが**新規に検知したシークレットの漏えい** | `:rotating_light: GitHub が、リポジトリにシークレットの漏えいを検知しました`（有効なものを先に。無効化・再発行と履歴の書き換えの手順つき） |
| 毎日（`EXCEPTION_*`。管理者のみ。#403）で、受容の期限の7日前・期限切れ・修正版の公開による自動解除 | `:white_check_mark:`/`:rotating_light:`/`:hourglass_flowing_sand: 受容の…`（種類ごとの見出し。リポジトリ・検知・理由・期限） |
| 毎週月曜（`SLA_DIGEST_*`。管理者のみ。#404） | `:warning:`/`:white_check_mark: 脆弱性への対応状況（週次）`（未解決・期限超過・MTTR・対応期限・期限超過の上位10件）。期限超過が0件でも送る。手動送信は`POST /admin/sla-digest` |
| CODESCAN（毎日クロール・登録済み他ユーザー向け実行）で新規検知あり | `:mag: 自アプリコード脆弱性を◯件検知（Nリポジトリ）`（リポジトリごとに、重要度別・ツール別の件数だけの概要。個別の内容はダッシュボードとIssueで確認。新規検知がなければ送らない） |
| DEPSOPS実行完了（自動マージ・要確認いずれかが1件以上） | `:robot_face: Dependabot PR 自動運用`（リポジトリごとの自動マージ件数・要確認の理由別の件数だけの概要。PRの個別の内容は載せない） |

> **Note:** Webhook未登録のユーザーがダッシュボードにログインしただけでは、従来通り一切通知・GitHub Issue起票を行わない（Principle of Least Astonishment）。登録済み他ユーザー（`GITHUB_USERNAME`以外）向けのDEPSCAN/CODESCAN/DEPSOPSは、Webhook登録をopt-inのゲートとして使い、`USER_CRAWL_CRON_HOUR_UTC`で毎日定期実行される（本人のGitHubトークンでスキャン・Issue起票・Dependabot PRマージを行う）。

## GitHub Issue 自動起票（DEPSCAN / CODESCAN）

Slack 通知に加えて、DEPSCAN・CODESCAN の新規検知は検知されたリポジトリ自身に GitHub Issue としても自動起票される。

- タイトル固定。DEPSCAN: `🚨 依存ライブラリの脆弱性が検出されました (DEPSCAN)` / CODESCAN: `🔎 自アプリのコード脆弱性が検出されました (CODESCAN)`（両者は文字列で区別され混同しない）。同名の Open な Issue が既にあればコメントを追記し、無ければ新規作成する（1リポジトリにつき常に1つの Open Issue に集約）
- DEPSCANの本文は Slack と同じくパッケージ単位に集約した形式。CODESCANの本文はファイル・行・ルールID・CVSS単位（重要度降順）に整形
- `GITHUB_TOKEN` に `Issues: Write` 権限が無い場合、Issue 作成のみ失敗しログに警告が残る（DEPSCAN/CODESCAN 自体は成功扱い）

**Issue の自動クローズ（DEPSCANのみ）:** その後の再スキャンで、対象リポジトリの未解決 finding が実際に0件に
なったことを確認できると、Open な DEPSCAN Issue へ解決を報告するコメントを追加した上で自動的に
クローズする。トリガーは DEPSCAN の再スキャンでの検証後であり、Dependabot PR をマージした
直後には（本当に解消されたか未検証のため）クローズしない。CODESCANも、スキャンのたびに、対応が必要な検知（受容などの例外を除く）が0件になった
リポジトリのOpen Issueを、自動でクローズする（ツールが一部失敗したスキャンでは、閉じない）。
