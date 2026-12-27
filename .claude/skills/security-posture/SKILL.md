---

name: security-posture

description: 各アプリのセキュリティ態勢を保つ機能の内部設計。検知の例外（受容・誤検知・影響なし。理由・期限・VEX。app/posture/finding_exceptions/）・GitHubのセキュリティアラートの取り込み（secret scanning・Dependabot・code scanning。app/posture/github_alerts/）・リポジトリ設定の監査とスコア化（app/posture/repo_audit/）を扱う。これらの変更・拡張時に読む。

---



# セキュリティ態勢の機能（例外・GitHubアラート・設定の監査）



DEPSCAN/CODESCANの検知を補い、運用を回すための機能。検知そのものの設計は`depscan-depsops`・`codescan`スキル。

**配置**: 態勢管理の9パッケージ（sla・finding_exceptions・github_alerts・repo_audit・external_monitor・
commit_watch・access_probe・audit・project_sync）は`app/posture/`の下にある（Issue調査→#682。移動のみで挙動は同じ）。
テストも`tests/posture/`に同じ構成で置く。取り込みは`app.posture.<名前>`。`tests/test_posture_layout.py`が配置と
旧パスの残りを検査する。新しい態勢管理のパッケージも、ここに置く。



## 検知の例外（受容・誤検知・影響なし。Issue #403。`app/posture/finding_exceptions/`）



修正版が無い・到達できない検知を、理由・期限・承認者つきで「例外」にし、通知・「要対応」の件数・SLAから外す（一覧では確認できる）。

DEPSCAN（`dependency`）とCODESCAN（`code`）の両方が対象。



- **別テーブル`finding_exceptions`**: 検知の行は、スキャンのたびに更新・解決済み化・削除されるため、例外は同一性キーで結び付ける。

  キー: dependency=`ecosystem|package|osv_id`（版を含めない）/ code=`file_path|rule_id`（**行番号を含めない**＝行がずれても外れない。

  同じファイル・ルールの全行がまとめて例外になる）。キーは`matching.py`（`key_of_finding`。依存キーの分解は`split_dependency_key`）に1か所

- **有効の条件**: `ended_at IS NULL`かつ（期限なし or 期限が未来）。期限切れは、定期ジョブが終了にする前でも、クエリ上で有効に数えない

- **状態**: `accepted`（受容。期限必須・`EXCEPTION_MAX_DAYS`以内）/`false_positive`/`not_affected`（期限は任意）。解除は行を消さず

  `ended_at`・`ended_reason`（`expired`/`fix_available`/`revoked`）を記録する。同じ検知の有効な例外は1件（再登録は更新）

- **反映先**: 一覧API（`exception_key`・`exception`を付与。検知は消さない）/ 統計（`not_excepted`のNOT EXISTS）/ SLA（`exception_map`）/

  新規検知の通知・Issue起票（クローラーで`drop_excepted`）/ DEPSCAN Issueのクローズ判定（有効な検知＝未解決−例外が0件で閉じる。

  IssueはリポジトリごとなのでIssue単位でなくこの判定に乗せた。CODESCANも同じ判定で閉じる）/ CycloneDX SBOMの`analysis`

- **毎日の`lifecycle.py`**（UTC 16:05）: 修正版が公開された受容（`fixed_versions`あり）を自動解除・期限切れを終了・期限の

  `EXCEPTION_EXPIRY_NOTICE_DAYS`日前に1度だけ通知（`expiry_notified_at`）。解除・期限切れの検知は`issue_sync.refile_issues`でIssueに

  再び示す。通知・Issueは**管理者（`GITHUB_USERNAME`）のリポジトリのみ**（他ユーザー分は状態の更新だけ）

- **VEX**: `vex.py`。受容=affected（`action_statement`に理由と期限）・誤検知/影響なし=not_affected（`impact_statement`）。

  OpenVEX 0.2.0とCycloneDX 1.5（`analysis.state`: 受容=exploitable＋`will_not_fix`）。依存ライブラリのみ

- **認可**: `require_api_key_or_session`。セッション認証時は本人所有のリポジトリのみ（他人の例外IDは404）。承認者＝ログインユーザー

  （APIキーは`GITHUB_USERNAME`）。ダッシュボードは検知の展開部の`ExceptionControl`（登録後は一覧を読み直すため行が閉じる）。

  一覧API（DEPSCAN・CODESCAN）は`include_excepted=false`で例外を除ける（既定は含める＝MCP等の従来の利用を変えない）。

  ダッシュボードは初期表示で例外を隠し、`shared/ExceptedToggle`（「例外を含む」）で表示する。件数・グラフは従来どおり例外を除く

  E2EはDEP-28・COD-14



## GitHubのセキュリティアラートの取り込み（Issue #402。`app/posture/github_alerts/`）



tarball方式のCODESCANは現在のツリーしか見えないため、GitHub自身のアラートで補う。



- **取得**: `client.fetch_alerts`が、secret scanning・Dependabot alerts・code scanningの未解決（open）を、リポジトリごと・種類ごとに取得

  （ページング・最大10ページ）。**403・404は「取得不可」**（機能が無効・権限不足）として`None`で返し、0件と区別する

  （0件と見なすと既存のアラートを解決済みにしてしまう）。取得不可は`github_alert_sources`に理由つきで記録し、APIの`unavailable`に出す
- **対象外**: 非公開リポジトリのシークレット・コードスキャン（GitHubでは有料）で、GitHubが「機能が無効」と答えた場合は`not_applicable`。
  APIは`unavailable[].not_applicable`、画面は一覧から分けて件数にまとめる。権限不足・公開リポジトリでの無効・Dependabotは、従来どおり取得不可

- **シークレットの値は保存・通知しない**: secret scanningの応答には値（`secret`）が含まれるが、`normalize_secret`は参照しない

  （種類・有効性・公開状況だけ）。有効（`validity=active`）はCRITICAL・それ以外はHIGH

- **保存**: `github_alerts`（kind・repo・numberで一意）。今回の結果に無い未解決は解決済み（GitHub側で修正・却下）。取得不可のときは触らない

- **DEPSCANとの突き合わせ**: `repository.dependabot_vs_depscan`が(リポジトリ・エコシステム・パッケージ・勧告ID)で、`both`（重複は1件）・

  `only_github`・`only_depscan`に分ける。`GET /api/github-alerts/compare`

- **通知**: 新規のsecret scanningだけ、管理者のWebhookへ（`github_alerts/notifier.py`。有効なものが先・無効化と再発行・

  履歴の書き換えの手順つき）。毎日UTC 16:00（`GHALERT_*`）。クローラー種別は`GHALERT`

- **トークン**: 現状は`repo`スコープの classic PAT（secret scanning・Dependabot・code scanningの読み取りを含む）。fine-grainedに

  する場合は、Secret scanning alerts・Dependabot alerts・Code scanning alertsの読み取りが要る

- 認可は他のAPIと同じ（`require_api_key_or_session`・セッション認証時は本人所有のみ）。ダッシュボードの画面は未実装



## リポジトリの設定の監査（Issue #398。`app/posture/repo_audit/`）



- **点検項目**（`checks.py`。重み。Webhook の URL の無害化・指紋・危険判定は`webhooks.py`に分離）: Secret scanning(3)・Push protection(2)・Dependabot alerts(3)・Dependabot security updates(2)・

  既定ブランチの保護(3。必須レビュー・必須チェック)・フォークの許可(1。非公開のみ)・デプロイキー(2。書き込み権限つき)・Webhook(2。http・SSL検証なし)

- **状態の区別**: `ok`/`ng`（スコアの分母）と、`unavailable`（取得不可＝権限不足・プランの対象外）・`not_enforceable`（強制できない＝

  **非公開の無料リポジトリのブランチ保護**は403「Upgrade」、**個人所有の非公開リポジトリのフォーク許可**は GitHub が変更させない〈`owner.type`が`User`〉）。後者2つは不備と区別し、分母に含めない。スコア＝重み付きの達成率。**ブランチ保護は、従来の保護（`/branches/{b}/protection`）が無いとき、ルールセット（`/rules/branches/{b}`）の`pull_request`・`required_status_checks`も、必須のレビュー・チェックとして数える**（Rulesetsは従来のAPIに出ないため）

- **収集**（`collector.py`）: 403・404は例外にせず`None`（取得不可）。`GitHubApi.get`の`allow`に403・404を渡す`_fetch`に集約。**回数制限の403は例外のまま**（権限不足と取り違えると、点検できていない項目を除いたスコアを保存してしまう）。「保護されていない」と「見えない」は404のメッセージで区別。

  5xx・通信は例外で伝わり、そのリポジトリは飛ばして続ける。**1件も点検できなかったときは`RepoAuditError`**（0件の成功にせず、error の記録と Slack 通知）

- **変化の検知**: デプロイキー・Webhook・共同編集者の名前を`snapshot`に持ち、前回との追加・削除を`changes`に出す。**初回は変化なし**

  （全件が追加になり通知が溢れるため）。取得不可の種類は比べない。変化は管理者のSlackへ（乗っ取りの兆候の確認）

- **保存**: `repo_audits`（リポジトリごとに最新の1行）。クローラー種別`REPOAUDIT`・毎日UTC 15:50（`REPOAUDIT_*`）

- **トークン**: `repo`スコープのclassic PATで、所有リポジトリの設定を読める。fine-grainedにする場合は、Administration（読み取り）が要る。

  最小権限化は、この点検で取れる範囲に影響するため、ユーザー判断

- API: `GET /api/repo-audit`（スコアの低い順・`only_issues`）。認可は他のAPIと同じ。ダッシュボードの画面は未実装



## 公開サイトの外形監視（Issue #401。`app/posture/external_monitor/`）



全アプリの公開サイトを、毎日、**非侵入**（GETのみ・少数のパス・リダイレクトを辿らない）で点検する（ZAPは月1回・手動・一部のみのため）。



- **対象URL**（`targets.py`）: リポジトリのHomepage欄・Firebase（`.firebaserc`の**全環境**〈開発・本番など。既定が先頭〉のプロジェクトID→`https://<id>.web.app`。既定の1つだけだと本番用のサイトが漏れる。Firestoreの確認先も）・

  GitHub Pages（`has_pages`→`https://<owner>.github.io`）を自動検出し、`EXTERNAL_MONITOR_URLS`（https・カンマ区切り。`URL=owner/repo`で所有リポジトリに紐づけると、運用画面にも出る。`.web.app`はFirestoreの確認先も付く）で追加できる（`.firebaserc`に無い本番・このAPI自体・Grafanaなど）。

  URLは`normalize_url`でスキーム＋ホストに整える。**自分の所有するドメインのみ**（リポジトリの情報由来か、明示した設定）

- **SSRF対策**（`ssrf.is_safe_target`（`ssrf.py`））: https以外・IPの直接指定・**内部アドレス**（プライベート・ループバック・リンクローカル・予約）に

  解決されるホスト（1つでも）は、点検しない。リポジトリのHomepage等は外部入力のため、点検の直前に毎回検査する

- **点検**（`probes/`。点検の種類ごとに1ファイルで、`site.probe_site`がまとめる。判定は純粋な`evaluate_*`・`looks_like_exposure`。SSRF の防御〈`resolve_host`・`is_public_ip`・`is_safe_target`〉は`ssrf.py`に分離）: TLS証明書の残り日数（30日以内=WARNING・7日以内/期限切れ/検証失敗=ERROR。接続はTLS 1.2以上に固定）・

  セキュリティヘッダー（CSP・HSTSが無い=WARNING、nosniff・frame・Referrer-Policyは INFO）・露出ファイル（`/.env`・`/.git/HEAD`・`/.git/config`・

  `/firebase.json`・`/backup.zip`。**内容で判定**し、何でも200のHTMLを返すSPAを誤検知しない。内容は記録しない=ERROR）・宙ぶらりんのDNS

  （名前が解決できない・サービス側のリソースが無い表示=ERROR）・Firestore RESTの認証なし読み取り（WARNING。意図した公開範囲か確認）

- **保存**: `site_checks`（URLごとに最新の1行）。クローラー種別`EXTMON`・毎日UTC 15:45（`EXTMON_*`）

- **通知**（`external_monitor/notifier.py`）: **前回より増えた**ERROR・WARNING（INFOは一覧で確認）だけ、管理者のSlackへ。**初回は通知しない**

  （既存の問題が溢れるため）。外部由来の文字列は`escape_mrkdwn`で無害化

- API: `GET /api/site-monitor`（問題の重いサイトが先・`only_issues`）。セッション認証時は本人所有のリポジトリに紐づくサイトのみ

  （設定で足したサイトは管理者のみ）。ダッシュボードの画面は未実装



## コミットの監視（Issue #405。`app/posture/commit_watch/`）



アカウント・リポジトリが侵害されたときの足場（ワークフローの書き換え・見慣れないコミッター）を、毎日、早期に検知する。



- **役割分担**: デプロイキー・Webhook・共同編集者の追加・削除は`repo_audit`（#398）。ここは**コミット**を見る

- **検知**（`analysis.py`の純粋な判定）: ①信頼するユーザー（管理者・`TRUSTED_COMMITTERS`・`dependabot[bot]`・`github-actions[bot]`）以外の

  コミッター（署名の有無も示す。**アカウントに紐づかない作者も信頼しない**）、②ワークフロー（`.github/workflows/`）の**追加行**に含まれる危険な内容

  （`secrets.*`の参照・`curl`/`wget`の外部URL・`pull_request_target`・`write-all`・`base64 -d`）。**自分のふつうの変更では通知しない**

  （信頼するユーザーでも、危険な内容を追加したら通知）

- **仕組み（SHA基準）**: リポジトリごとに、既定ブランチの先頭のSHAを`commit_watch_states`に記録し、次回、前回のSHA→今のHEADを`compare`で調べる

  （上限100件。各コミットの差分を取る）。**時刻を基準にしない**＝コミットの日時は作者が偽れ、過去の日付でpushすると「前回以降」をすり抜けるため。

  **初回はSHAを記録するだけで通知しない**。失敗したリポジトリは基準を進めない。対象は既定ブランチのみ

- **force pushの検知**: 前回のSHAが今の履歴の祖先でない（`compare`が`behind`/`diverged`・404）＝履歴の書き換えとして通知。

  確認の上限を超えたら、黙って進めず「未確認のコミットがある」と通知する

- **なりすましの限界**: 作者名はコミットのメール欄から決まり、他人のメールを名乗れる。確実に防げるのは署名のみ。既定は通知が増えすぎないよう

  名前で信頼する。自分のコミットをすべて署名しているなら`COMMITWATCH_REQUIRE_SIGNATURE=true`（署名のないコミットは、信頼するユーザーでも通知）

- **通知**（`commit_watch/notifier.py`）: 管理者のSlackへ。作者・署名・危険な行の短い抜粋（シークレットは**名前の参照**であり値ではない）と、

  確認の手順（失効・再発行・履歴の確認）つき。外部由来の文字列は`escape_mrkdwn`で無害化。通知した内容はDBに溜めない

- **対象外**（理由）: OAuthアプリ/GitHub Appsの追加は、GitHubの監査ログ（Enterprise等）が要り、通常のPATでは取得できない。

  既定ブランチ以外へのpushも見ない

- 毎日UTC 15:30（`COMMITWATCH_*`）。手動は`POST /admin/commit-watch-crawl`



## 本アプリ自身の防御（Issue #406。`app/core/net/rate_limit.py`・`app/posture/audit/`・`docs/security-hardening.md`）



各項目の**対応状況（実施・未実施・不要の理由）は`docs/security-hardening.md`に記録**している。変更したら、その表も更新する。



- **レート制限・ロックアウト**（`core/net/rate_limit.py`）: **厳しい枠**は`/admin/`・`/auth/`・`/oauth/`・`/token`・`/register`・`/authorize`・`/health/db`
  （`is_strict_limited_path`。`/health/db`は公開用キーがJSから取り出せ、1回ごとにNeonを起こすため）。1分あたりの上限（429・`Retry-After`）と、
  認証失敗（401・403）の連続によるロック。**公開の読み取り**（`/api/*`・`/taxii2/*`）は別枠`RATE_LIMIT_PUBLIC_PER_MINUTE`（600。ロックなし。
  未ログインの403で全体を止めないため）。`/mcp`・`/health`は対象外。**監査ログの範囲は`is_limited_path`（`/health/db`を含まない）**:
  キー無しの403をDBに書くと、DBに触れさせない設計に反するため。ZAPの使い捨てコンテナは制限を切る（429で診断が浅くなる。`docs/zap-scan.md`）

  状態はメモリ（1コンテナ前提）。**クライアントの識別は`X-Forwarded-For`の最後の値**（先頭はクライアントが偽れる）。

  テストでは`RATE_LIMIT_ENABLED=false`（conftest）。制限の検証は、専用の小さなアプリで行う（`tests/core/net/test_rate_limit.py`）

- **監査ログ**（`audit/`）: `AuditMiddleware`が、`/admin/`・`/auth/`の変更系（POST・PUT・PATCH・DELETE）と、認証の失敗・429を記録。

  **記録するのはパス・操作・誰（api-key/session/anonymous）・結果だけ**（IP・ヘッダーの値・クエリ・本文は記録しない）。MCPトークンの発行・失効は

  `record_audit`でユーザー名つきに記録し、ミドルウェアでは二重に記録しない（`_EXPLICIT_PREFIXES`）。記録の失敗は、本来の処理を止めない

- **セッションJWTの`aud`**（`auth/session.py`）: MCPトークン・OAuth stateと署名鍵（`SESSION_SECRET_KEY`）を共有するため、用途`aud`で
  明示的に区別（ライブラリの既定の拒否に頼らない）。`aud`の無い旧形式は、認可（`decode_session_token`）には使えず、更新（`/auth/refresh`）でだけ移行できる

- **ミドルウェアの順序**（`main.py`）: 監査（外側）→レート制限（内側）。制限で拒否した要求（429）も、監査に残る

- **鍵の更新期限**（`jobs/secret_expiry.py`）: `API_KEY_EXPIRES_ON`・`GITHUB_TOKEN_EXPIRES_ON`を設定すると、期限の`SECRETS_EXPIRY_NOTICE_DAYS`日前から毎日、

  管理者のSlackへ（鍵の値は扱わない）。毎日UTC 16:50に、保持期間を過ぎた監査ログの掃除も行う

## GitHub Projects への自動追加（PROJSYNC。`app/posture/project_sync/`）

全対象リポジトリのOpenのIssue・PRのうち、Projectにまだ無いものを毎日UTC 16:40に追加する（Projectの組み込みAuto-addは、リポジトリごとの画面設定が要るため、本アプリが同期する）。
`PROJSYNC_NUMBER`（`GITHUB_USERNAME`所有のProject番号。0=無効）。Projectの操作はGraphQLのみで、Issue・PRのノードID（RESTの`node_id`）で追加する。
**トークンに`project`権限が必要**（無いとGraphQLが200のまま`INSUFFICIENT_SCOPES`を返す→`ProjectScopeError`でジョブを失敗にし、0件の同期と見なさない）。
クローズ・マージで「Done」へ動かすのは、Projectの組み込みの設定。追加だけを行う（削除・状態の変更はしない）。クローラー種別は`PROJSYNC`（列が10文字までのため短くしている）。

## Docker イメージの監視（IMAGEWATCH。`app/posture/image_watch/`）

Docker イメージの脆弱性は GitHub のアラートに出ないため、全リポジトリの compose ファイルと Dockerfile の`FROM`を毎日 UTC 15:58（RUNTIME の直後。DB を起こす回数を
増やさないため）に読み、使用中より新しい版にセキュリティ修正があるかを調べる。設計は`docs/superpowers/specs/2026-12-23-image-watch-design.md`。

- **読み取るファイル**: 種類ごとに`ImageFile`のサブクラス（`ComposeFile`・`Dockerfile`）を作り、`scanner.py`の`IMAGE_FILE_TYPES`に足す。
  Dockerfile は、前の行のステージの参照と`scratch`を除く。`ARG`で渡す版は推測せず`unmonitored`にする。`COPY --from`の外部イメージは見ない
- **製品の追加**: `catalog.py`の`IMAGE_CATALOG`に1件足すだけ。取得元（Strategy）は、リリースノートに修正の有無が書かれる`GitHubReleaseSource`
  （「CVE-」か「security」を含むリリースをセキュリティ修正とみなす）と、系列ごとの最新版だけが分かる`EndOfLifeSource`
  （PostgreSQL・Python。「内容は要確認」と知らせる。系列の単位は`ReleaseLine`で渡す: PostgreSQL は 16、Python は 3.13）
- **状態**（`ImageState`）: `outdated`／`ok`／`unmonitored`（対応表に無い・`latest`や`2.11`のように版が固定されていない）／`unknown`
  （取得の失敗、または使用中の版が取得した範囲に無い）。**確認できないものを`ok`にしない**
- **運用停止中（`INACTIVE_REPOS`）も調べて一覧に出すが、Slack・Issue で知らせるのは運用中だけ**。再開すると、次の実行で知らせる
- **別の系列の版は公開日も見る**: 同じ修正が同じ日に複数の系列へ出るため、版だけで比べると、修正済みの版を「要更新」と誤る
- **知らせるのは1回だけ**: Slack と Issue に知らせた内容を`notified_key`・`issue_key`に別々に記録し、失敗した方だけを翌日やり直す
  （手で閉じた Issue を毎日作り直さない）。Issue は該当するリポジトリに起票し、要更新が0件になると閉じる
- 空のリポジトリ（コミットが無い。GitHub は 409 を返す）は、失敗ではなく「ファイル0件」として扱う（`GitHubRepo.tree`。ほかの 409 は失敗のまま）
- 一部の取得に失敗しても、残りは保存・通知し、最後にジョブを失敗にする。取得できなかった製品の行は、前回の判定を残す
- **稼働中の版**: サーバーが `POST /api/images/running` で報告し（鍵が対象の compose を決める）、毎日の
  ジョブが `running.py`（`RunningComparison`）で宣言と比べて `repo_images.running_state` に保存する。
  通知は内容が変わったときだけ（`RunningImageNotifier`）。Issue は作らない。
  対象は報告するサーバーの compose のイメージだけで、サーバーでビルドするアプリのイメージは比べない。
  デプロイの直後は`deploy/verify_running_images.sh`でも照合する（完了条件は`docs/deployment.md`）。
- **限界**: 版の新旧は設定ファイルとリリース情報で判断する。
  リリースノートに書かれない修正と、イメージの中の OS パッケージの脆弱性は対象外
- **Dependabot との分担**: 更新の PR は Dependabot、公開の翌日までに知らせる安全網は IMAGEWATCH。Dependabot の PR が開いていても起票する
  （週次 + 7日の cooldown で PR が遅れるため。更新をマージすると、次の実行で Issue を閉じる）
