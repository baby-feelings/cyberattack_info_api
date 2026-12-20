---
name: depscan-depsops
description: DEPSCAN（GitHub全リポジトリの依存ライブラリ脆弱性スキャン）とDEPSOPS（Dependabot PR自動運用）の内部設計。到達可能性判定・資産コンテキスト・優先度推薦・SBOMエクスポート・GitHub Issue自動起票/クローズ・DEPSOPSの自動マージ判定ロジック・GitHub OAuthログイン・ユーザー別Slack通知登録（UserAccount、Issue #227）と登録済みユーザー向け定期実行を扱う。app/depscan/・app/depsops/・app/auth/・app/jobs/user_crawl_runner.py配下の変更時に読む。
---

# DEPSCAN / DEPSOPS 内部実装リファレンス

## 構成（役割ごとのモジュール）
`app/depscan/`は、共通の土台（`models.py`・`schemas.py`・`repository.py`・`inventory/`）を直下に置き、
残りは役割ごとのサブパッケージに分かれる（移動のみ。importは`app.depscan.scan.crawler`の形）。
`scan/`〈crawler・user_scan・manifests・finding_builder・reachability・reachability_scan・registry_client・
source_files〉・`issues/`〈issue_management・notifier〉・`export/`〈sbom・sbom_router〉・
`api/`〈router・stats_router・asset_context_router・filters・priority〉。`tests/depscan/test_package_layout.py`が配置を固定する。
テストも同じ構成（`tests/depscan/{scan,issues,export,api,inventory}/`）。以下のファイル名は、この配置の中のモジュール名で読む。
`crawler.py`はジョブの組み立てだけ（`_DepscanJob`=`CrawlJob`のTemplate Method・`fetch_and_scan_dependencies`）。
実装は役割ごとに分かれる: `manifests.py`（ロックファイルの収集とパース。`collect_dependencies`）・
`finding_builder.py`（OSV照合と検知レコードの構築。`FindingBuilder`/`build_findings`）・
`reachability_scan.py`（到達可能性の付与。判定自体の純粋な解析は`reachability.py`）・
`repository.py`（`DependencyFindingRepository`: `sync`=Upsert+検知されなくなったものを解決済みに。
`upsert`・`delete_old_resolved`は基底`app.core.findings.finding_repository.FindingRepository`〈Template Method。
CODESCANと共有〉にあり、ここは`_key_of_record`・`_find_existing`・`_refresh_open`・`_retention_days`と、
再発時のフック`_on_reopen`〈`reopened_at`を記録〉だけを書く。`repo_owner_prefix`で他人のリポジトリを解決済みにしない）。
APIは`router.py`〈一覧・手動実行〉・`stats_router.py`〈統計〉・`asset_context_router.py`〈資産コンテキスト〉・
`sbom_router.py`〈SBOM〉に分かれ、すべて`main.py`で登録する。新しい`/api/depscan`系のルーターを足したら
`main.py`と`tests/mcp_server/test_mcp_server.py`の組み立てにも足す（`tests/depscan/api/test_router_paths.py`がパスを固定）。
毎日クロールと`user_scan.py`（オンデマンド・ユーザー別。`app.core.runner.user_scan.UserScanJob`の
サブクラス`DepscanUserScan`）が同じ部品を使う。
OSVがパッケージに紐付けないKEV勧告の「要確認の候補」は、検知に混ぜず管理者へ通知する（`unmatched-kev.md`）。

## DEPSCAN はリアルタイムで OSV API に照合する（事前クロール済みデータには頼らない）
既存の `OsvVulnerability` テーブルは `POPULAR_PACKAGES`（各エコシステム50〜60件の主要パッケージ）しか
収録していないため、GitHub 上の自作アプリが依存する任意のパッケージを検知するには不十分。
そのため DEPSCAN は `app.core.osv_client.query_versions_batch` で **バージョン指定の OSV API を
その場でクエリ**し、既存 DB とは独立して脆弱性を判定する。GitHub リポジトリの列挙は
`GITHUB_USERNAME`（fork・archived は自動除外。`SCAN_EXCLUDE_REPOS`で指定したリポジトリも対象外にし、DB のデータと起票済み Issue は`jobs/repo_cleanup`が片付ける〈Issue #342〉）、認証は `GITHUB_TOKEN`（fine-grained PAT,
Contents: Read-only + **Issues: Write** 推奨）を使用する。

`list_target_repos` は `GET /user/repos`（`affiliation=owner`）を使う（`GET /users/{username}/repos`
は公開リポジトリのみ返す仕様のため、プライベートリポジトリを含めるにはこちらが必須。PR #72で修正）。
引数は`token`のみ（以前の`username`は使っておらず、紛らわしいため削除した）。

**所有者による絞り込みは`app/core/findings/owner_scope.py`**（`restrict_to_owner`・`is_owned_by`）に集約している。
依存の検索・言語バージョンの閲覧・一覧の絞り込み・SBOMエクスポートが共通で使う。前方一致で判定する
（`LIKE`だと`_`がワイルドカードになり、`a_b`が`aXb`に一致する）。**ファイルツリーの除外ディレクトリ**
は`app/core/github/tree_paths.py`（`VENDORED_DIR_SEGMENTS`）で共通にし、用途ごとの違いだけを足す。

ロックファイル検出は `GitHubRepo.tree`（`app.core.github.repo`）で `git/trees/{branch}?recursive=1`
を使い、サブディレクトリ（monorepo）も含めて全ファイルパスを1回のAPI呼び出しで取得する。
対応する10エコシステムのロックファイル名は `app.core.manifest_parsers.LOCKFILE_FILENAMES` で判定する。

## OSVに`fixed`が無く`last_affected`だけの脆弱性は、レジストリの最新版で修正版を補う
OSVは影響範囲の上限（`last_affected`）しか載せない脆弱性があり（例: accelerateの
PYSEC-2026-3804は「〜1.14.0」）、`fixed`イベントだけを見ると`fixed_versions`が空になって
「修正版なし」と誤表示される（実際はPyPIの1.15.0へ上げれば解消した）。`build_findings`は
`fixed`が空のときだけ`_infer_fixed_versions`で補う: 対象パッケージ（エコシステム一致・
PyPI流の名前正規化）の`last_affected`を集め、`app.depscan.scan.registry_client.fetch_latest_version`
（PyPI・npm・RubyGems・crates.io・Pub）で最新版を引き、**全ての`last_affected`より新しい
場合のみ**それを`fixed_versions`にする。版の大小は数値のみの表記（1.2.3）に限って比較し、
プレリリース等は補わない（誤って「修正版」と示すより安全）。最新版は「影響を受けない版の目安」で
最小の修正版とは限らない（npmはメジャーを跨ぐことがある）。レジストリ取得失敗・未対応
エコシステム（Maven/Go/NuGet/Packagist/Hex）は従来どおり空。レジストリはパッケージ単位で
1スキャン内キャッシュする。既存の未解決findingへも、補完できた回にのみ`fixed_versions`を
反映する（一時的に引けなかった回に空で上書きして既知の修正版を消さないため）。

## DEPSCAN の新規検知は GitHub Issue としても自動起票する（issue_management.py）
`app.depscan.issues.issue_management.file_github_issues`（実体は`DepscanIssueReporter`。共通の手順は
`app.core.findings.issue_filing.IssueReporter`の Template Method）が、新規検知を検知された
リポジトリ自身に Issue として起票する（Slack通知と同じ `new_snapshots` を使用）。「リポジトリ単位でグルーピング
→ タイトル固定文字列でOpen Issueを検索 → あれば `add_issue_comment` で追記、無ければ
`create_issue` で新規作成（1リポジトリにつき常に1つの Open Issue に集約）→ GitHub API 呼び出し
失敗はリポジトリ単位で `except httpx.HTTPError` により握りつぶす」という手順自体は CODESCAN
（`app.codescan.issue_management`）と完全に同一のため、`app.core.findings.issue_filing
.file_or_update_repo_issues` に共通化してある。各ドメインは Issue タイトル・本文整形関数
（クロージャ）・ログ接頭辞のみを渡す（DRY原則。差分はここに集約する）。本文の整形ロジック
（`format_package_lines`）自体は Slack 通知（`app.depscan.issues.notifier`）と共有するため
`app.core.findings.finding_format` に切り出してある。

`close_resolved_repo_issues` が、DEPSCAN の再スキャンで「そのリポジトリの未解決 finding が
実際に0件になったこと」を確認できたタイミングで Open な DEPSCAN Issue を自動的にクローズする。
トリガーを **DEPSCAN の再スキャン検証後**とし、DEPSOPS の PR マージ直後に即座にクローズしない
設計（マージしただけでは本当に脆弱性が解消されたか未検証のため）。`DependencyFindingRepository.resolve_stale`
が返す `affected_repos`（今回1件以上解決したリポジトリの集合）を候補として受け取り、そのリポジトリ
に絞って再度 DB に問い合わせてから判定する（無関係なリポジトリへの無駄な GitHub API 呼び出しを
避けるため）。クローズ前に `add_issue_comment` で解決報告コメントを追加してから `close_issue`
（PATCH `state=closed`）を呼ぶ。

## DEPSCAN の到達可能性（reachability）ヒューリスティック判定
「脆弱な依存が存在すること」と「実際に到達・悪用可能であること」は別問題（依存スキャナの
偽陽性の主因は到達不能コードの検知）。`app.depscan.scan.reachability`が、脆弱なパッケージが
リポジトリのソースコード内で実際に**import/require/useされているか**（importレベルのみ。
関数呼び出しレベルの解析はスコープ外）を判定する。エコシステムごとの規則（拡張子・候補名・import の正規表現）は
`EcosystemRule`に1件ずつまとめてあり、エコシステムの追加はここに足すだけ。名前は`Ecosystem`
（`app/core/ecosystem.py`。StrEnum。値はOSVの表記）で、到達可能性・purl（`sbom.py`）・OSVの人気パッケージ
（`osv/packages.py`）の表のキーに使う。表は束ねず、足し忘れは`tests/core/test_ecosystem.py`が検出する
（最新版を引くレジストリ`registry_client.py`は5件のみの部分集合）。重大度は`Severity`
（`app/core/findings/severity.py`。CRITICAL〜LOW。並び順・SLAの期限に使う）。判定結果を`DependencyFinding.reachability`
（`"reachable"`/`"unreachable"`/`"unknown"`）へ格納する。対応は全10エコシステム。
パッケージ名からソース内識別子への変換精度はエコシステムにより差が大きく、Maven・
Packagist・Hexは最も精度が低いbest-effort。`get_source_files`が対象リポジトリの
ソースを取得（`_MAX_SOURCE_FILES=200`件・`_MAX_SOURCE_FILE_SIZE=300_000`バイト上限）し、
`reachability_scan.apply_reachability`がリポジトリ×エコシステムごとに1回だけ使い回す。取得失敗は
`"unknown"`のまま残す。再スキャンのたびに既存レコードの`reachability`も再計算・上書きする。

## DEPSCAN の資産コンテキスト（Issue #131：多層リスク優先度づけ）
「脆弱性そのものの深刻度」＋「実際にどの資産に影響するか」＋「その資産がインターネットに
露出しているか」を組み合わせてこそ、対応の優先度を正しく判断できる（SSVC的な意思決定支援）。

- **`DependencyFinding.repo_visibility`**（`"public"`/`"private"`）: GitHub APIの
  `private`フィールドから`manifests.collect_dependencies`が自動導出し、スキャンのたびに上書き
  （手動設定不要）
- **`RepoAssetContext`テーブル**（`app/depscan/models.py`）: `is_production`・
  `is_internet_facing`・`importance`（`"high"`/`"medium"`/`"low"`）を管理者が
  `PUT /admin/depscan/assets/{owner}/{repo}`で手動設定（Upsert）。低頻度更新のため
  DB＋管理API方式を採用し、静的設定ファイル方式（変更にデプロイが必要）は見送った
- `GET /api/depscan`のレスポンスには`repo_visibility`（フラット）・`asset_context`
  （ネスト、未設定なら`null`）として埋め込む。`app.depscan.api.priority.fetch_asset_context_map`
  が一覧取得のたびに該当リポジトリ群をまとめて1回で問い合わせる（N+1回避）
- `GET /api/depscan/assets`で設定済みの資産コンテキストを一覧取得できる（未設定は含まれない）

## DEPSCAN の説明可能な優先度推薦（Issue #135：priority_reasons、app/depscan/api/priority.py）
#131・#127（EPSS）・#132（到達可能性）の実装完了を前提に、「なぜその脆弱性の優先度が
高いと判断されたか」を機械可読な理由コード配列として提示する。

- `DependencyFinding.cve_ids`（JSON配列）: OSVエントリの`aliases`から`CVE-`始まりの
  IDのみ抽出して保存する（`build_findings`が設定）。OSV ID単独ではKEVテーブルの
  `cve_id`と直接対応しないため、突合用に別途保持する
- `GET /api/depscan`のレスポンスの`priority_reasons`は`app.depscan.api.priority
  .compute_priority_reasons`が判定する（複数該当可）:
  - `kev_listed`: `cve_ids`のいずれかがCISA KEVに掲載されている
  - `epss_high`: KEV側マッチレコードの`epss_score`が`_EPSS_HIGH_THRESHOLD`（0.5）以上
  - `reachable` / `public_repo` / `internet_facing_asset` / `production_asset` /
    `high_importance_asset`: それぞれ`reachability`/`repo_visibility`/`asset_context`
    から導出
  - `malicious_package`: OSV IDが`MAL-*`（下記「悪意あるパッケージ」）
  - KEV突合は`fetch_kev_map`が一覧取得のたびに該当CVE群をまとめて1回で問い合わせる
- **書き込み時ではなく読み取り時に計算する**設計（KEV掲載・EPSSスコアはDEPSCANの
  スキャンとは独立して毎日更新されるため、再スキャンなしで常に最新状態を反映できる）
- ダッシュボード（`DepscanGroupRow.tsx`）では、いずれかのCVEが`kev_listed`の場合に
  赤い「KEV」バッジを行レベルで表示し、それ以外は展開時のCVE単位の内訳でバッジ表示する

## 悪意あるパッケージ（OSV `MAL-*`。Issue #399）
OpenSSF malicious-packages 由来の勧告は、**脆弱性ではなくマルウェア**で、対応が「更新」ではなく
「該当バージョンの削除と、実行した環境の認証情報の再発行」になる。通常の脆弱性と区別して扱う。
- 判定は`is_malicious_advisory(osv_id)`（`app/core/osv_client.py`。`MAL-`始まり）の1か所。
  DBの列は増やさず、OSV IDから都度導出する（`DependencyFindingOut.is_malicious`は計算フィールド）
- `FindingBuilder`は`MAL-*`の重要度を**CRITICAL**にする（CVSSが付かないため、そのままだと最上位にならない）
- 通知: `notify_dependency_findings`が`split_malicious`で分け、悪意ありは**ダイジェストに混ぜず**、対応手順
  （`MALICIOUS_RESPONSE_STEPS`）つきの専用の緊急通知（`MaliciousPackageNotifier`）を先に1通送る
- Issue本文も、悪意ありの節（対応手順つき）を脆弱性の一覧より前に置く。文言は`app/core/findings/finding_format.py`に集約
- ダッシュボードは、グループ行に「🛑 悪意あり」バッジ（`MaliciousBadge`）。E2EはDEP-26
- 履歴: 検知〜解決は通常の検知と同じく`detected_at`/`resolved_at`で残る

## 対応状況（SLA・MTTR。Issue #404、`app/posture/sla/`）
検知から解決までの日数を測り、重要度ごとの**対応期限**を超えた検知と、平均対応日数（MTTR）を示す。
`detected_at`/`resolved_at`/`reopened_at`から、読み取り時に計算する（指標の定義は`docs/sla-metrics.md`）。対象はDEPSCANのみ
（CODESCANの重要度〈ERROR/WARNING/INFO〉には、期限との対応の根拠が無いため）。
- 期限（`SlaPolicy`。`SLA_*`で変更）: CRITICAL 7日・HIGH 30日・MEDIUM 90日。**LOW・重要度不明は期限なし**。
  **KEV掲載済みは重要度によらず7日に短縮**（`min`を取る。LOWでもKEVなら期限がつく）。悪意あるパッケージはCRITICALなので7日
- `report.py`の`build_report`: 未解決すべてと、直近`window_days`（既定90・最大180＝解決済みの保持期間）に解決した検知が対象。
  期限超過・重要度別・リポジトリ別・MTTR（解決済みの平均日数）を返す。日時はSQLiteがtzを持たないため`_as_utc`でそろえる
- **指標（Issue #615。`metrics.py`）**: 中央値・未解決の滞留（7日以内/8〜30日/31〜90日/91日以上と最長）・検証合格率（解決した検知が
  再発しなかった割合）。**再発は`dependency_findings.reopened_at`**（`upsert`が再発時に記録。導入前の再発は記録が無く合格に数える）
- **受容した検知の除外**: 有効な例外（次節。#403）のある未解決の検知は、期限の計算から外す（解決済みは、MTTRのため残す）。
  除外中のOSV IDはレスポンスの`policy.excluded_osv_ids`と画面に出る（旧`SLA_EXCLUDE_OSV_IDS`は廃止）
- 影響判断の期限（#708）: CRITICAL・KEV掲載済みを検知から72時間（`SLA_TRIAGE_HOURS`・`SlaPolicy.triage_hours_for`）。
  判断=解決 or 例外登録（例外は`SlaItem`から外れる）。`triage_overdue`・週次まとめ・画面に出る
- API: `GET /api/sla`（`DepscanListFilter`を再利用。セッション認証時は`restrict_to_owner`で本人所有のみ）。手動送信は`POST /admin/sla-digest`
- 週次まとめ: `app/posture/sla/digest.py`の`run_sla_digest`を、`ScheduledJob`の`day_of_week`（毎週月曜 UTC 0:00）で実行。
  **管理者（`GITHUB_USERNAME`）自身の運用中リポジトリだけ**を集計し、管理者のWebhookにだけ送る
  （`SlaDigestNotifier`。期限超過が0件でも送る）。登録済み他ユーザー向けは対象外
- ダッシュボードは、「依存ライブラリ」タブの小タブ「対応状況」（`SlaPanel`）。E2EはDEP-27

## DEPSCAN のSBOMエクスポート（Issue #133：CycloneDX/SPDX、app/depscan/export/sbom.py）
OWASP Top 10:2025「ソフトウェアサプライチェーンの失敗」対策。**対応範囲はエクスポート
（読み取り専用）のみ**で、外部SBOMの入力受け付け・VEX拡張はスコープ外。

- **`build_purl`**: パッケージ情報からpurlをbest-effortで組み立てる。Maven
  （`groupId:artifactId`）・Packagist（`vendor/name`）・npm（`@scope/name`）は
  namespace/nameに分解、それ以外はパッケージ名をそのまま`name`として扱う
- **`GET /api/depscan/export`**: `repo`（必須）・`format`（`cyclonedx`/`spdx`）・
  `resolved`で絞り込み・`content`（`findings`=検知された依存のみ〔既定。従来どおり〕／
  `inventory`=使っている依存の全量）。認証は`GET /api/depscan`と同じ`_resolve_access`
  （`inventory`でも本人所有リポジトリ以外は403）
- **CycloneDX**: `components`は`(ecosystem, package_name, version)`単位で重複排除、
  `vulnerabilities`は元のfindingごとに1件。1パッケージに複数CVEが紐づく場合、
  componentは1つにまとまり`vulnerabilities`だけ複数件になる。`content=inventory`では
  脆弱性の無い依存もcomponentsに入り、`vulnerabilities`は検知された依存だけに紐づく
- **SPDX**: コア仕様（2.3）には脆弱性を表現する概念が無いため、`packages`のみを返す
- レスポンスの`Content-Type`は`application/vnd.cyclonedx+json`・`application/spdx+json`

### 依存の全量（インベントリ。`app/depscan/inventory/`パッケージ、`repo_dependencies`テーブル）
**`inventory/`は、依存の全量に関する処理を1つにまとめたパッケージ**: `repository.py`（保存。`RepoDependencyRepository`）・
`filters.py`（検索条件）・`search.py`（検索・集計）・`router.py`（閲覧のAPI）。SBOMの出力は`depscan/export/sbom.py`のまま。
`DependencyFinding`は脆弱な依存だけを持つため、SBOMとして必要な「使っている依存の全量」は
別テーブルに保存する（`RepoDependency`: repo・ecosystem・package_name・version・manifest_path）。

- **保存のタイミング**: `collect_dependencies`の直後に`RepoDependencyRepository.replace`を呼ぶ
  （毎日の定期実行`crawler.py`とオンデマンド`user_scan.py`の両方）。OSVへの照合には依存しない
- **全置換**: スキャンしたリポジトリ（`repo_visibility`のキー。依存が0件だったものも含む）の
  既存行を消して入れ直す（ロックファイルが現在の正）。スキャン対象外のリポジトリには触れない。
  削除と挿入は同一トランザクションで、失敗時はロールバックして古い行を残す
- **失敗してもスキャンは止めない**（try/exceptでログと、管理者のSlackへのエラー通知`notify_error("DEPSCAN", …)`。
  ログだけでは気づけないため。他の任意ステップと同じく、スキャンは成功扱いで続ける）
- 一時的なGitHub APIの失敗でロックファイルを取得できなかったリポジトリは、その回だけ
  依存が0件に見えて行が消える（次回のスキャンで復元される）
- **public/privateの注意**: private リポジトリの依存一覧は機密のため、SBOMをファイルとして
  コミットしない（本リポジトリはpublic）。DBに保存し、既存の認証で守る
- テストの後始末（`tests/conftest.py`の`clean_db`）に新テーブルの`DELETE`を足すこと

### 依存パッケージの閲覧・横断検索（`inventory/search.py`・`router.py`、`GET /api/depscan/dependencies`）
新しい脆弱性が公表されたとき「どのリポジトリが、そのパッケージのどの版を使っているか」を引く。
何を検索すればよいか分からなくても使えるよう、リポジトリごとに依存を一覧する閲覧にも使う
（`repo`で絞り、`package`等は省略可。`vulnerable=true`で未解決の検知がある依存だけ）。

- **検索条件は値オブジェクト`DependencyFilter`**（`inventory/filters.py`。frozen dataclass）。ルーターが
  クエリパラメータから作り（`dependency_filter`）、`for_owner(forced_owner)`で所有者の制限を加え、
  `search_dependencies(db, flt, page=, per_page=)`・`summarize_repos(db, flt)`に渡す。DBやリクエストに
  依存しないため、テストでは`DependencyFilter(package="undici")`のように直接作れる。`list_filters`と同じ設計
- **検索対象は`RepoDependency`（全量）**。`package`は部分一致（大文字小文字を区別しない。`%`・`_`は
  リテラル扱い＝`autoescape`）、`version`・`ecosystem`・`repo`は完全一致。並びは固定（ページ間で安定）
- **`GET /api/depscan/dependencies/repos`**: リポジトリごとの依存の数（`total`）と、未解決の検知がある
  依存の数（`vulnerable`。同じ依存への複数の検知は1件）。検知がある順→リポジトリ名順。左のアプリ一覧用
- **`operating`**（`active`/`inactive`/`all`）は両エンドポイントで使える（`INACTIVE_REPOS`。DEPSOPSと同じ）
- **各行の`open_vulnerabilities`**: その(リポジトリ, エコシステム, パッケージ, 版)に対する**未解決**の
  `DependencyFinding`の件数（ページ内の行だけ1クエリで集計。無ければ0）
- **認可**: `GET /api/depscan`と同じ`_resolve_access`。セッション認証では`forced_owner`で本人所有のみ
  （`{owner}/`の前方一致。`alice`が`alice2/…`に当たらない）。公開キーは不可
- **MCP**: `search_dependencies`ツール（`mcp_server/tools/private.py`）。応答の`data[].repo_full_name`を
  `RestGateway.enforce_owner`が再検証するため、応答は`data`配列に`repo_full_name`を持つ形を保つこと
- **`RepoDependencyOut`の計算フィールド**（`purl`・`open_vulnerabilities`）は`| None`にする。
  `OrmDatetimeModel`はORMに無い属性を`None`で渡すため、`int`のままだと500になる（実際に踏んだ）
- **ダッシュボード**: 「依存ライブラリ」タブの小タブ「依存パッケージ」（旧・全画面モーダル）。左にアプリ一覧
  （検知がある依存の数を赤バッジ）、右に一覧と、パッケージ名・版・エコシステムの検索、「脆弱性ありのみ」
  （`components/depscan/DependenciesPanel.tsx`・`DependenciesSections.tsx`。Dependabot運用状況と同じ作り）

## DEPSCAN の解決済みレコードは保持期間超過で自動削除する（未解決は対象外）
基底`FindingRepository.delete_old_resolved`（`DependencyFindingRepository`が使う）が、`resolved_at` が
`DEPSCAN_RETENTION_DAYS`（既定180日）より古いレコードのみを削除する。**未解決のレコードは
経過期間に関わらず削除しない**（対応が必要な情報のため履歴として残す）。

`CrawlerLog`（`crawler_type="DEPSCAN"`）の意味: `inserted`=新規検知件数、`deleted`=今回の
スキャンで解決済みにした件数（削除ではない）、`updated`=保持期間超過の**実削除**件数
（DEPSCANの`updated`は元々常に0だったため、新カラムを追加せずここへ格納している）。

## DEPSCAN/DEPSOPSの重複実行防止（Issue #239、`app.core.runner.crawler_runner.already_succeeded_recently`）
`fetch_and_scan_dependencies`・`run_dependabot_ops`は`CrawlJob`のサブクラス
（`_DepscanJob`/`_DepsopsJob`）で、`CrawlJob.run`が`already_succeeded_recently`を呼び、直近24時間
（UTC日付の区切りではない）に成功実行済みなら`(0, 0, 0)`を返してスキップする（APSchedulerの定期実行は`force=True`で必ず動く。他のクローラーも同じ判定を
共通で行う。詳細は`crawler-internals`スキル参照）。`CrawlCounters`への対応付け: DEPSCANは
inserted=新規検知・updated=保持期間超過の実削除・deleted=解決済み、DEPSOPSは
inserted=自動マージ・updated=要確認・deleted=解消済み。
**DEPSOPSはこの対策が特に重要**: 履歴テーブルへ実行ごとに記録するログ設計のため、APScheduler
とGitHub Actions（daily-crawl.yml）の二重トリガーで1日2回実行されると件数が二重化する
（本番で総件数2388件中約半数が重複していた。現在は同内容のflaggedは1行に集約される）。`force=True`（`/admin/dependabot-ops
?force=true`）で明示的にバイパス可能。

## DEPSOPS（app/depsops/）: Dependabot PR の安全な自動マージ運用層
DEPSCAN（検知）・Dependabot（修正PR作成）に続く3層目として、**安全性が高いPRだけを
自動マージする**運用層。`POST /admin/dependabot-ops`から`run_dependabot_ops`を呼ぶ
（`DEPSOPS_CRON_HOUR_UTC`＝既定UTC 16:10=JST 1:10、DEPSCANの後段で自動実行）。
責務は3つに分離している: **`runner.py`**＝走査の組み立てのみ（`_DepsopsJob`〈`CrawlJob`〉・
リポジトリ単位の`_process_repo`・全体走査の`scan_target_repos`）、**`pr_judge.py`**＝PR判定
（`PrJudge`クラス。所有者・リポジトリ名・トークン・CI有無・alert名集合をインスタンスに保持し、
`judge(pr)`はPRだけを受け取る。マージ・リベース依頼の副作用もここに閉じ込める）、
**`pr_log_repository.py`**＝履歴DBの記録・検索（`PrLogRepository(db)`の`record`/`find_resolved_flagged`）。
**`pr_log_retention.py`**＝保持期間の整理（`PrLogRetention(db)`の`cleanup`〈旧closed行の削除
`purge_legacy_closed`・重複集約`collapse_duplicate_flagged`・保持期間超過`delete_expired`〉）。
記録と整理は変わる理由が別のため、クラスを分けている。
コンフリクトでマージできなかったPRは、翌日以降リベースが完了していれば自動的に
再判定・マージされる（複数日にまたがる自己修復）。

**判定ロジック**（`PrJudge.judge`、上から順に評価）:
1. `mergeable_state == "dirty"`（コンフリクト）→ `@dependabot rebase`をコメントしflagged
2. 対象リポジトリにCI（`.github/workflows`）が無い → 常にflagged
3. `classify_bump`の判定が`"major"`または`"unknown"` → flagged。**0.x系はminorの変化も
   major扱い**（semverの慣習）
4. `mergeable_state != "clean"`（CI失敗・レビュー待ち等）→ flagged
5. **新規パッケージを加える／解析できないロックファイルを含む**（Issue #656）→ flagged。
   `new_dependency.new_dependency_reason`が、PRの変更ファイルを1回取得し、①base/headのロックファイルを
   `core/manifest_parsers`（DEPSCANと同じパーサー）で読んで「前に無く、後にある」パッケージ名
   （`エコシステム/名前`。版は無視）を出し、②パーサーのない既知のロックファイル（`yarn.lock`・
   `pnpm-lock.yaml`・`poetry.lock`等。`_UNPARSED_LOCKFILES`）の変更は、見えないため安全側で要確認にする。
   悪意パッケージ（DevGating等）は間接依存として紛れ込むため、人が確認する
   （手順は`docs/depsops-new-package-review.md`）。**取得に失敗したら例外のまま上へ送り、そのPRは
   マージしない**（確認不能を「新規なし」にしない。`_process_repo`がエラー件数に数え、翌日再判定）
6. いずれにも該当しない（マイナー/パッチ・CIあり・コンフリクトなし・新規パッケージなし）→ 自動マージ。
   **確認した head の SHA だけをマージする**（`merge_pull_request(head_sha=…)`。確認後に差し替えられると
   GitHub が 409 で拒否する＝確認と実行の間の改ざんを防ぐ）

**悪意パッケージ（OSV `MAL-*`）の照合**: DEPSCANは、OSVの照合で`MAL-`も拾い（`core/osv_client.
is_malicious_advisory`）、重要度を最上位にし、Slack・Issueに「脆弱性ではなくマルウェア」の専用の節と
対応手順（削除・秘密情報のローテーション）を載せる（`core/findings/finding_format`）。

マージ・flaggedいずれも毎回Slack通知（0件同士のみスキップ）。判定結果は
`DependabotPrLog`テーブルへ1PR1行で永続化し、`GET /api/depsops`で参照する。
ダッシュボードにはDEPSOPS専用のタブは作らず、「依存ライブラリ」タブの小タブ「Dependabot運用」で開く
全画面モーダル（`DependabotOpsModal.tsx`）として統合している。

**一覧は「PRごとに最新の状態の1行」**（`GET /api/depsops?latest_only=true`）。履歴は同じPRに複数行
（例: 12/04は要確認、12/05に自動マージ）を持つため、全行を出すと、マージ済みのPRの古い「要確認」の行が
未解決に見えた。`latest_only`は、`(repo, pr_number)`ごとの最新1行（`_latest_rank`。統計と共通）に絞ってから
`action`で絞る（順序が逆だと、最新がmergedのPRの古いflagged行が未解決に混ざる）。既定（指定なし）は、
従来どおり履歴の全行。画面のフィルターは「すべて・未解決（flagged）・マージ済み（merged）」で、初期表示は未解決。
各行は`repo_visibility`（public/private。runnerがGitHubの`private`から記録。マイグレーション`c4f1a9d27b30`が既存行を
`dependency_findings`から補う。検知が無いリポジトリはnull）を持ち、非公開のPRリンクには、サインインしないと404になる旨を注記する。

**リポジトリ別未解決PR件数は`GET /api/depsops/stats`で集計済みの値を返す**。
`DependabotPrLog`は同じPRに複数行（理由が変わった履歴・自動マージの記録）を持ち得るため、
「未解決」の判定には`(repo_full_name, pr_number)`ごとの最新1件のみを見る必要がある。
これをダッシュボード側で全件（本番で2000件超）をページングしながら取得して
集計していたところ、履歴が増えるにつれて往復回数が増え表示に10秒近くかかる
ようになった。集計自体を`ROW_NUMBER() OVER (PARTITION BY repo_full_name,
pr_number ORDER BY processed_at DESC)`を使ったSQLに移し、1回のリクエストで
返すようにした（`app.depsops.router.get_depsops_stats`）。旧来のクライアント側
集計（`fetchAllDepsOpsEntries`/`computeUnresolvedRepoStats`）は削除済み。

**`is_security_update`**: `list_open_dependabot_alerts`でリポジトリのOpenなDependabot
alert対象パッケージ名を取得し、PRタイトルと単語境界一致で照合する。`GITHUB_TOKEN`に
Dependabot alertsの読み取り権限が必要（classic PAT: `security_events` / fine-grained
PAT: 「Dependabot alerts: Read-only」）。無い場合は`null`のまま記録され、**過去の記録は
遡って再判定されない**。

**`compatibility_badge_url`**: DependabotがPR本文に埋め込む「Compatibility score」
バッジ画像URLを正規表現で抽出し保存する（GitHub側に数値取得APIが無いため）。

**解決済みPRは履歴ごと削除する**: `flagged`記録したPRが、Dependabotの自動クローズや
人手によるマージ等DEPSOPSの関知しないところで解消されると、ダッシュボードの「未解決」件数が
実態と乖離する不具合があった（ある自作アプリで発覚）。`_find_resolved_flagged_prs`が、
直近`flagged`記録されたPRのうち今回のOpen PR一覧に含まれなくなったものを検出し、
`PrLogRepository.record`がそのPRの**全行を削除**する（旧実装は`action="closed"`行を追記していたが、
解決済みは履歴に残す価値が低く行数が膨らむだけのため廃止。`action`は`merged`/`flagged`の2種のみ）。
自動マージ`merged`の行は「システムが何を自動マージしたか」の唯一の事後記録なので残す。
`CrawlerLog`（`crawler_type="DEPSOPS"`）の`deleted`フィールドはこの解決済みPR件数を表す。

**行数の抑制（毎日追記しない）**: 同じ理由（`reason`・`is_security_update`）で`flagged`のまま
続くPRは、`PrLogRepository.record`が新しい行を足さず既存行の`processed_at`を更新する（以前は毎日1行
追記され、解決済みを含め総件数が約2,700行まで膨らんでいた）。理由が変わった場合のみ履歴として
新しい行を足す。`PrLogRetention.cleanup`が実行のたびに(1)旧`closed`行の削除
（`purge_legacy_closed`）(2)連続する同一内容`flagged`行の最新1行への集約
（`collapse_duplicate_flagged`）(3)保持期間超過分の削除（`delete_expired`）を行い、既存データも
マイグレーション無しで新方針へ収束する（いずれも冪等）。

## Dependabot の有効化（本リポジトリ + DEPSCAN対象の全リポジトリ）
GitHub の Dependabot には独立した2つの機能があり、**`dependabot.yml` を置くだけでは
「Dependabot version updates」しか有効にならない**。DEPSCANが検知したような脆弱性に
即座に修正PRを出す「Dependabot security updates」は、各リポジトリの
`Settings → Code security` で個別にON（`Dependency graph`・`Dependabot alerts`・
`Dependabot security updates`）にする必要がある。
**Dependabot PR は内容を確認せず自動マージしないこと。** メジャーバージョンアップは
非互換な依存衝突を起こしうる（実例: `typescript` 6.0.3→7.0.2が`typescript-eslint`の
peer依存と衝突しVercelビルドが失敗）。マージ前にCIに加え、フロントエンド変更は
Vercelプレビューデプロイの完了を確認する。

**マージ時のチェックリスト**:
1. `mergeable: MERGEABLE`を確認（`gh pr view <num> --json mergeable`）
2. メジャーバージョンアップはマージ後のデプロイ結果を確認してから次に進む
3. 連続マージで`package-lock.json`等の競合が起きたら`@dependabot rebase`とコメント
4. リベース後、別PRのマージで既に修正済みバージョンに達していた場合Dependabotが
   PRを自動クローズすることがある（異常ではない）
5. **本番反映方法はリポジトリごとに異なる**（Vercel連携ありはマージ時自動、
   Firebase Hosting のアプリはマージ後に手動`firebase deploy`が必要）

**新規リポジトリ作成時のチェックリスト**（`baby-feelings`は個人アカウントのため
Organization全体への一括デフォルト設定が無い）:
1. `.github/dependabot.yml`を追加（対応エコシステムは`app.core.manifest_parsers.LOCKFILE_FILENAMES`参照）
2. `Dependabot alerts`・`Dependabot security updates`を有効化:
   ```bash
   gh api -X PUT repos/baby-feelings/<repo>/vulnerability-alerts
   gh api -X PUT repos/baby-feelings/<repo>/automated-security-fixes
   ```

## GITHUB_USERNAME は必須環境変数（デフォルト値なし）
`GITHUB_TOKEN`（未設定でもアプリは起動しDEPSCANだけがエラー終了）とは異なり、
`GITHUB_USERNAME` は `Settings` でデフォルト値を持たない必須項目。未設定だと
`Settings()` のインスタンス化（アプリ起動時）に失敗し、**アプリ全体が起動できない**。
ローカル開発・CI 双方で明示的に設定する必要がある（`tests/conftest.py` の
`os.environ.setdefault` と `.github/workflows/ci.yml` の `env:` を参照）。

## DEPSCAN ダッシュボードの GitHub ログイン・アクセス制御（Issue #107、app/auth/）
任意の GitHub アカウントで OAuth ログインし、**本人が所有するリポジトリの検知結果のみ**
表示する（UIゲートではなくバックエンド側で強制するアクセス制御）。

- **OAuthフロー**: `/auth/github/login` → GitHub認可（scope `repo`）→
  `/auth/github/callback` で `code` を `access_token` に交換しログインユーザー名取得 →
  セッションJWT（PyJWT、`SESSION_SECRET_KEY`でHS256署名、7日有効、`aud`で用途を区別）発行。
  **スライディング更新**（Issue #337）: `POST /auth/refresh`で有効期間を7日延長した新JWTに交換する
  （`session.refresh_session_token`）。ログイン時刻`login_at`は引き継ぎ、ログインから30日を超えると
  401（GitHubで再認証）。ダッシュボードは`useGithubSession`が表示前（起動時）とタブ復帰時（1時間に1回）に呼ぶ
  （同時に開いた複数画面の延長は1リクエストに共有。起動時の延長は描画前に済ませ、パネルの再取得を防ぐ）
- **セッションJWTの受け渡しは使い捨て交換コード方式**: JWT本体をURLクエリに載せるのは
  RFC 9700違反、Cookie方式はSafari ITPがクロスサイトCookieをブロックしiOS PWAでログイン
  できない不具合が実際に発生した（過去2回の設計変更を経て現方式に到達）。現在は
  `/auth/github/callback` が数十秒だけ有効な使い捨て交換コードを`?depscan_code=...`で
  フロントエンドへ渡し、フロントエンドが即座に`POST /auth/exchange`でセッションJWTと
  交換、以降`Authorization: Bearer <token>`を`localStorage`経由で使う
- **`/api/depscan`系の認証**: `_resolve_access`（`app.depscan.api.router`。統計・SBOMの各ルーターも同じ依存を使う）が
  `X-API-KEY`（フルアクセス）または `Authorization: Bearer <セッションJWT>` を検証。
  セッション認証時は`owner`を強制的にログインユーザー名で上書きし、`repo`パラメータで
  他人のリポジトリを直接指定しても403。**検証ロジック自体（`hmac.compare_digest`での
  APIキー比較、`decode_session_token`でのBearerトークン検証）は
  `app.auth.api_key.require_api_key_or_session`に共通化されている**（Issue #219。CODESCAN
  もGitHubログインを必須にする際、DEPSCAN固有の「オーナー絞り込み」とコアの検証ロジック
  を分離する必要があったため切り出した。DRY原則）。`_resolve_access = 
  require_api_key_or_session` という単純なエイリアスで、DEPSCANの外部から見える
  振る舞い・レスポンス形式は一切変えていない。CODESCAN（`app.codescan.router`）は
  同じ共通関数を使うが、戻り値を絞り込みには使わず「ログイン済みかどうか」のみを
  ゲートとして使う（詳細は`.claude/skills/codescan/SKILL.md`）
- **オンデマンドスキャン**（`run_depscan_for_user`）: 毎日クロールは`GITHUB_USERNAME`
  専用のため、任意アカウントはログイン時にその場でスキャンする。`crawler_logs`記録は
  行わない。進捗は`UserScan`テーブルに記録し`/auth/scan-status`でポーリング取得。
  直近24時間以内に完了済みなら再スキャンをスキップ。Slack通知・GitHub Issue起票は、
  本人がSlack Webhookを登録して通知を有効にしている場合のみ行う（Issue #227、詳細は
  下記セクション）。未登録のまま単にログインしただけでは一切通知・起票しない
- **`DependencyFindingRepository.resolve_stale`のクロスユーザー事故防止**: `repo_owner_prefix`引数で
  そのユーザーのリポジトリのみに絞り込む（無絞り込みだと他ユーザーのfindingを誤って
  解決済み扱いにする）
- **フロントエンド**（`DepscanAuthGate.tsx`）: ネットワーク瞬断等の一時的エラーでは
  ログアウトさせず、セッションが実際に無効（401）な場合のみログアウト扱いにする
  （`UnauthorizedError`で区別）

## ユーザー別Slack通知登録とDEPSCAN/CODESCAN/DEPSOPSの定期実行（Issue #227、app/auth/、app/jobs/user_crawl_runner.py）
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
  （`_resolve_admin_recipient`。クローラー内部エラーは運用担当者向けの情報であり、
  グローバル種別でも全登録ユーザーへ通知するとノイズ・情報漏洩になるため）
- **`app.core.user_crawl_runner.run_user_crawls_for_all_accounts`**:
  `GITHUB_USERNAME`以外で、かつSlack Webhookを登録・有効化しているユーザーのみを
  対象に、本人のトークンでDEPSCAN→CODESCAN→DEPSOPSを順に実行し、削除済みリポジトリの
  掃除（`app.jobs.repo_cleanup`）も行う。Webhook未登録者は対象外とする設計（通知先が
  無いままDEPSOPSの自動マージのようなリポジトリ変更操作を行うのは想定外の驚きになる
  ため、Webhook登録をopt-inのゲートとして使う）。`USER_CRAWL_CRON_HOUR_UTC`/
  `MINUTE_UTC`で毎日実行、`POST /admin/user-crawl`で手動実行も可能
- **Issue起票・PRマージの権限分離**: `app.depscan.issues.issue_management.file_github_issues`・
  `app.codescan.issue_management.file_github_issues`・`app.depsops.runner._process_repo`（判定は`PrJudge`）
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
  （`scan_repo`・`build_findings`・`scan_target_repos`・`file_github_issues`等）は`_`始まりの
  private名のままimportされていた（カプセル化の破れ）ため、`_`を外して公開名にした。

## 公開ダッシュボード用キー（PUBLIC_API_KEY）と管理者用キー（API_KEY）の分離
Vite の `VITE_` 接頭辞の環境変数はビルド時にJSバンドルへ平文で埋め込まれるため、
ダッシュボードに管理者用`API_KEY`（`/admin/*`も保護する単一キー）を設定すると、
誰でもバンドルから抽出して管理操作を実行できてしまう（実際に本番でこの状態が発生し、
キーローテーションで対応したインシデントあり）。読み取り専用エンドポイント
（KEV/OSV/crawler-logs）だけは`require_public_api_key`（`API_KEY`または
`PUBLIC_API_KEY`のいずれか）で保護し、ダッシュボードの`VITE_PUBLIC_API_KEY`には
`PUBLIC_API_KEY`の値のみを設定する。`/admin/*`は`require_api_key`（`API_KEY`のみ）
のまま。DEPSCANはダッシュボードから`X-API-KEY`を一切送らずセッショントークンのみを
使うため、この分離の対象外。

リポジトリ名・PRタイトル・資産の重要度を返す`/api/depsops`・`/api/depsops/stats`・
`/api/depscan/assets`は、公開キーでは取得できない（Issue #737）。`require_api_key_or_session`
（管理者キーは全件、ログインのセッションは本人所有のリポジトリだけ）で保護し、ダッシュボードは
セッショントークンで呼ぶ。`/api/crawler-logs`は、公開キーには KEV・OSV の行だけを返す（DEPSCAN など内部ジョブの行は、
管理者キーかログインのセッションだけ。公開キーで他の種別を指定すると 403）。`error_message`は、
管理者キーのときだけ返す（内部のリポジトリ名などが混ざるため）。認証は`resolve_read_access`
（'admin'/'session'/'public'）。ダッシュボードの「最終取得」は、保存済みのセッショントークンが
あればそれで呼び、拒否されたら公開キーで取り直す（Issue #739）。
ownerの絞り込みは、すべて`owner_scope.restrict_to_owner`（`startswith`+`autoescape`）に統一。
MCPの`enforce_owner`は、決まったキーに加えて、応答の深い位置の`repo_full_name`も検証する。

## 未解決が残る典型パターンと修正の手順（2026-10の一括対応で判明）
- **修正版なし**（`fixed_versions`が空）: `braces`・`sprintf-js`等。更新では直らない。ライブラリ側の
  新版待ち。**GitHub Pagesの`rubyzip`**は`github-pages` gemの固定依存でGitHub側の更新待ち。
- **すでにDependabotが直していてもIssue/検知が翌日以降まで残る**: 検知はスキャン時点のmainを見る。
  修正前に対象リポジトリのロックの実バージョンを確認し、本番で`POST /admin/depscan-crawl?force=true`を
  実行して反映する（実行完了後に解決済みになり、Issueは再スキャンで自動クローズされる）。
- **推移的依存のnpmロック更新**（`proxy-addr`等）: `npm update <pkg>`が"up to date"で変更しない
  ことがある。依存関係が同一なら`package-lock.json`の該当エントリの`version`/`resolved`/`integrity`の
  3行を直接書き換え、LinuxのDocker（`node:24`）で`npm ci --dry-run`して整合を確認する。Windowsで
  `npm install`するとwasm系optional依存がロックから消える。
- 他リポジトリの修正は、作業中のローカルを避けて`gh repo clone --depth 1`の新規クローンで行う。

## 検知の例外・GitHubアラート・設定の監査

`security-posture`スキルを参照（例外は`app/posture/finding_exceptions/`・GitHubアラートは`app/posture/github_alerts/`・設定の監査は`app/posture/repo_audit/`）。SLAの「受容した検知の除外」は、この例外が元になる。
