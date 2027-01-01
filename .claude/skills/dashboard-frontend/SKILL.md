---
name: dashboard-frontend
description: Reactダッシュボード（dashboard/）のアーキテクチャ設計判断。タブ切り替えUI、態勢タブ（POSTURE。アラート・設定の監査・外形監視。components/posture/）、KEV/OSV/DEPSCAN/CODESCAN共通パーツ（VulnPanelParts）、DepscanPanelの集約・オーナーフィルター、DEPSCAN/CODESCAN共有GitHubログイン（useGithubSession）、ハンバーガーメニューからのユーザー別Slack通知登録画面（SettingsPanel、Issue #227）、CSSカスケードレイヤーの注意点、環境表示の日本語化を扱う。dashboard/配下のコンポーネント変更時に読む。
---

# ダッシュボード（React）内部実装リファレンス

## 認証付きAPI呼び出しの共通化（`api/auth/request.ts`）
ログイン中ユーザーとして呼ぶAPIは、どれも「Bearerヘッダー→401ならUnauthorizedError→他の失敗はError」の同じ形だったため
`authorizedFetch(path, authToken, errorLabel, {method, body, explain})`に集約した。`explain`は、サーバーの説明文
（`detail`）をそのまま画面に出してよいステータス（上限超過409・登録できないWebhook=`'any'`）だけに指定する
（それ以外は固定文言で、内部の詳細を出さない）。交換コードの交換（`exchangeAuthCode`）はまだログイン前なので使わない。
テスト用の`jsonResponse`は`src/test/http.ts`（カバレッジの対象外）。

## タブ切り替え UI（App.tsx）
**概要 / 公開情報 / 依存ライブラリ / コードと設定 / 運用** の 5 タブ（`TabKey`）を、画面下部固定のタブバーで切り替える
（最初は概要）。各タブの中は小タブ（`SubTabBar`。`TabDefinition.subTabs`。選択は`App.tsx`が持ち、タブを離れて戻っても残る）:
公開情報＝KEV・OSV／依存ライブラリ＝検知（DEPSCAN）・対応状況・Dependabot運用（PRごとに最新の状態の1行。初期表示は未解決。`latest_only=true`）・依存パッケージ・言語・実行環境・アラート／
コードと設定＝検知（CODESCAN）・アラート（コード・シークレット）・設定の監査／運用＝外形監視・攻撃試行（`components/probes/`。`GET /api/access-probes`。管理者以外は403→「管理者だけが見られます」。日別の表・探られたパスとIPの上位〈`topEntries`〉・200応答の警告と要確認の表示。小タブの`crawlerType: null`で最終取得を出さない＝取得時刻の記録が無いため。E2E PRB-01〜03）。ログインが要るタブは、
`login`を指定すると`TabPanel`が`GithubLoginGate`で包む（小タブ全体で1回）。旧モーダル4つは、枠なしの`…Panel`
（`shared/PanelFrame`）として小タブの中身になった（以下の「モーダル」の記述は、パネルと読み替える）。
**概要タブ**（`components/overview/`）: `OverviewMetric`（値・単位・状態。nullは「不明」で0と区別）・`overviewConfig`
（指標の一覧・文言・色・移動先。ハードコードはここだけ）・`useOverviewData`（指標ごとに独立取得。運用中のみ）・`OverviewPanel`
（カードを押すと`navigate`で該当のタブ・小タブへ）。
**未ログインの概要**（Issue #593）: ログインのゲート（`shared/GithubLoginGate`）は、任意の`preview`を案内の下に出せる（`TabDefinition.login.preview`）。概要は`overview/OverviewLockedPreview`（指標の名前だけを、グループごとに並べた見本。数値は出さず、押せない。E2E OVW-05）を渡す。ログインのボタンは、紫の塗りに`shared/GithubMark`（lucide-react 1.xにブランドのアイコンが無いため、SVGを直接描く）を添える。下部ナビのアイコンは、見出し用の個別の色を`[&_svg]:!text-current`で打ち消し、選択中=紫・他=灰に統一する（個別の色は、見出しの中だけ）。サーバー稼働状況の状態の文字は`text-base`（概要の見出し`text-xl`より小さく。階層が逆転しないように）。
**直接リンク**: URL の `?tab=<タブのキー>&sub=<小タブのキー>` で、該当のタブ・小タブを開く（`layout/deepLink.ts`の`parseDeepLink`。
知らない値は無視して概要）。Slack通知・Issueのリンクは、バックエンドの`app/core/notifications/dashboard_links.py`
（`DashboardTarget`）が作る。**タブ・小タブのキーを変えたら、両方を合わせる**。OAuth復帰（`?depscan_code`）が優先。
小タブは`sticky top-14`でヘッダーの下に固定（スクロール位置の補正で、画面内の位置が動くのを防ぐ）。以下は旧構成の経緯。「依存パッケージ」
（`DependenciesPanel.tsx`。`GET /api/depscan/dependencies`）も同じ作りで、左のアプリ一覧（`RepoRail`）で
アプリごとに閲覧し、パッケージ名・版は「検索」ボタン／Enterで確定する（入力のたびには取得しない）。
取得は`useEffect`の中で非同期に行い、`setState`は完了時（`.then`）だけにする（効果内で同期的に
`setState`するとESLint警告`react-hooks/set-state-in-effect`になり、警告ゼロの前提（`--max-warnings 0`）でCIが失敗する）。
一覧・統計の取得は、共通フック`hooks/useFetched.ts`を使う（末尾のESLintの項を参照）。
「言語・実行環境」（`RuntimesPanel.tsx`。`GET /api/runtimes`・`/repos`・`/releases`。Issue #373）も同じ作りで、
左のアプリ一覧には対応が必要な数、表には版・状態（サポート終了／期限間近／更新あり／最新／参考）・
推奨の版・サポート終了日を出す。上に言語ごとの推奨の版を出し（取得に失敗しても一覧は出す）、その下に推奨より新しい系列
（`NewerSeriesNote`。公開直後で推奨にならないもの。Slackの「新しい版が公開されました」と取り違えないため。Issue #503）を別の行で出す。
「更新が必要なものだけ」・言語・運用状態で絞る。状態の文言と色は`STATE_BADGE`（E2E DEP-25で検査）。
「Docker イメージ」（`ImagesPanel.tsx`。`GET /api/images`）は、件数が少ないため運用状態（初期表示は運用中）ごとに全件を取得し、アプリ・「対応が必要なものだけ」（要更新と、稼働中の版の違い。判断は`TrackedImage`）の絞り込みは
`useImages`が手元で行う。文言と色は`imagesConfig.ts`。「稼働中」の列は、比べない行（Dockerfile の土台・開発用・診断用など）を「対象外」と表示する。イメージ名・版・ファイルは折り返さない。「確認できていない」（unknown）は「問題なし」と別の文言・色にする。概要の指標`dep-images`は、
対応が必要な件数（要更新と稼働中の版の違い。1 イメージ 1 件）で、0件でも、確認できていないイメージがある・まだ1件も調べていない（導入直後）ときは「不明」（null）にする（E2E DEP-33・34）。
「対応状況」（`SlaPanel.tsx`。`GET /api/sla`。Issue #404）も同じ作りで、概要の下に`SlaMetricsSection`（中央値・未解決の最長・検証合格率・滞留の分布。#615）を置き、上に概要（期限超過・未解決・直近の解決・平均対応日数〈MTTR〉）
と対応期限、期限超過の検知の表（超過日数・KEV/悪意ありの印）、重要度別・リポジトリ別の表を出す。運用状態で絞る（E2E DEP-27）。
DEPSCANの一覧には、悪意あるパッケージ（`MAL-*`）に「🛑 悪意あり」バッジ（`MaliciousBadge`。E2E DEP-26）。
DEPSCANパネルのヘッダーは、1段目をタイトルと再読み込み、2段目を操作ボタン（`flex-wrap`・`whitespace-nowrap`）
にする（1行に詰めると、スマホ幅でボタンの文字が縦に折り返される。E2E DEP-24で検査）。
**再読み込みのボタン**: 各画面の見出しの右に、共通の`shared/ReloadButton`（アイコン・読み込み中は回して無効）を置く
（KEV・OSV・DEPSCAN・CODESCAN・依存パッケージ・言語・対応状況・Dependabot運用・態勢の3セクション・概要）。
`PanelFrame`は`onReload`/`reloading`を渡すと、`PostureSection`は`onRetry`で、ボタンを出す（名前は「〇〇を再読み込み」）。
取得のフックは、`attempt`（再読み込みの回数）を取得の条件に含めて取り直す（結果にも`attempt`を持たせ、違えば「取得中」）。
新しい画面を足したら、ボタンも付ける（E2E OVW-04・DEP-32・POS-12・KEV-06）。
`App.tsx`（約70行）は組み立てのみ。タブごとの定義（キー・ラベル・アイコン・見出し・サブタイトル・
枠線色・本体パネル）は `components/layout/tabs.tsx` の `TAB_DEFINITIONS` に集約しており
（新しいタブはここに1件足す。以前は`App.tsx`にタブ数×約20行の同じ構造が並んでいた）、
`TabBar.tsx`（下部固定タブバー。列数は`TAB_DEFINITIONS.length`から決める。固定値だとタブの増減で右側が空く）・`TabPanel.tsx`（見出し＋本体）・`HeaderMenu.tsx`
（ハンバーガーメニュー）が描画する。`activeTab` state で選択中のパネルのみを条件レンダリングし、
サーバー稼働状況（`HealthStatus`）とエラーバナーは全タブ共通で常に表示する。
タブには `role="tablist"/"tab"/"tabpanel"` と `aria-selected`/`aria-controls`/`aria-labelledby` を付与済み。

## KevPanel/OsvPanel の共通パーツと分割構成
`dashboard/src/components/shared/` に、各パネルで共通の`Badge.tsx`（`SeverityBadge`）・
`ChartParts.tsx`（`ChartCard`/`SeverityPieChart`/`MonthlyBarChart`）・
`TableControls.tsx`（`TableLoadingSkeleton`/`EmptyState`/`Pagination`/
`SeverityFilterButtons`/`SearchBox`/`SortSelector`）に切り出し済み
（`VulnPanelParts`は元々これら全てを持つ単一ファイルだったが、責務分割のため3ファイルに分割し、
今は再exportだけの`.ts`。グラフのツールチップ整形・既定の色は`shared/chartFormat.ts`。部品の`.tsx`に
関数・定数を混ぜるとESLintのreact-refreshが警告する）。
`Pagination`は6画面（KEV/OSV/DEPSCAN/CODESCAN/DEPSOPSモーダル）で共通で、「« 最初」「← 前へ」
「次へ →」「最後 »」の4ボタンとページ番号の直接入力（入力欄+「移動」。Enter可・範囲外は1〜最終ページに
丸める・数字以外は入力不可）を持つ。既存のボタン名（`← 前へ`/`次へ →`）と`1 / 3`の表示テキストは
E2Eのロケーターが依存しているため変えないこと。スマホ幅（sm未満）では最初/最後を記号のみ（`«`/`»`、
アクセシブルネームは`最初のページへ`/`最後のページへ`）にし、現在位置・件数・入力欄を2段目へ折り返す
（ボタンは`whitespace-nowrap`で折り返さない）。
深刻度の値・配色（OSV: CRITICAL/HIGH/MEDIUM/LOW、CODESCAN:
ERROR/WARNING/INFO）はドメイン固有のため `classMap`/`colorMap` として呼び出し側から渡す。
`SeverityBadge`/`SeverityFilterButtons`には任意の`labels`propsも追加済みで、値そのもの
（フィルタでAPIに送る値・データ本体）は変えずに表示テキストだけ上書きできる。CODESCANの
ERROR/WARNING/INFOは「ERRORがシステムエラーのように見えて紛らわしい」という指摘を受け、
CODESCANの呼び出し側だけで`labels={{ ERROR: '重大', WARNING: '警告', INFO: '情報' }}`を
渡して日本語表示にしている（DEPSCAN/OSV/KEVは`labels`未指定のまま、既存の英語表示を維持）。

行コンポーネント（`KevRow`/`OsvRow`）とグラフコンポーネント
（`VendorBarChart`/`EcosystemBarChart`）はドメイン固有のため、`DepscanGroupRow`/`RepoBarChart`
（`components/depscan/`）に倣い `components/{kev,osv}/` 配下に切り出している。
行を押すと詳細が開く動きは、`shared/ExpandableRow`（開閉の状態と印）と`shared/DetailRow`（全列の詳細行）に
まとめ、KEV・OSV・DEPSCAN・CODESCANの4つの行が使う。OSVの詳細表示は`osv/OsvRowDetail`。深刻度バッジの
配色（`SEVERITY_CLS`。`shared/severityStyle.ts`）は各 Panel の重要度フィルターボタンでも使い、Row
コンポーネントには `severityClassMap` として props で渡す。Recharts の Tooltip `formatter` は
jsdom 上でホバーをシミュレートしてもテストから呼び出されないため、
`formatVendorTooltipValue` のように名前付き関数として切り出しテストから直接呼び出す。

`ChartCard` の `footer` スロットは高さ固定領域の**外側**に描画されるため、円グラフの凡例のように
高さ制約に含めたくないコンテンツはここに渡すこと。

`DepscanPanel`/`OsvPanel`は、データ取得・ポーリング・フィルタ状態管理のロジックをそれぞれ
`components/depscan/useDepscanData.ts`・`components/osv/useOsvData.ts`（カスタムフック）に
抽出済み。Panel本体はUIレンダリングに専念する。ページ番号は`shared/usePaging.ts`（条件を変える関数を
`resettingPage`で包むと、1ページ目に戻る）。`components/depscan/`の Docker イメージ・言語・対応状況は、
`images/`・`runtimes/`・`sla/`に分けている。
新しいクロールの完了の確認は`hooks/useNewCrawlNotice.ts`、`DepscanGroupRow`のバッジは`DepscanBadges.tsx`、
開いたときのCVEの一覧は`DepscanGroupDetail.tsx`にある。

**画面（パネル）は3分割が基本**（挙動を変えず、長大化を防ぐ）: ①取得・状態＝`use〇〇.ts`（`useSlaReport`・`useRuntimes`・
`useDependencies`・`useDependabotOps`・`useMcpTokens` など）、②文言・色・既定値・列見出し＝`〇〇Config.ts`（`slaConfig`・
`runtimesConfig`・`dependenciesConfig`・`dependabotOpsConfig`・`depscanPanelConfig`・`codescanPanelConfig`・`osvPanelConfig`・
`kevPanelConfig`・`mcpTokenConfig`）、③描画の部品＝`〇〇Sections.tsx`（表・バッジ・絞り込みなど）。Panel本体は、これらを
並べるだけ（約40〜140行）。新しい画面・文言は、まず Config に足す。取得の古い結果を捨てる処理（`cancelled`）は、フックの中に置く。

## DepscanPanel のオーナーフィルターは repo_full_name から導出
`GET /api/depscan` にリポジトリオーナー絞り込み用の `owner` クエリパラメータがある
（`repo_full_name LIKE '{owner}/%'`。既存の `repo`（完全一致）とは別軸）。オーナーの選択肢
自体は `useDepscanData.ts` 側で `stats.repos`（`/api/depscan/stats` が返す未解決リポジトリ一覧）
から `repo_full_name.split('/')[0]` を抽出して動的に生成しており、専用の一覧APIは無い。
これは DEPSCAN が実際にスキャンした（＝DB に保存済みの）リポジトリのみを反映するため、
`GITHUB_TOKEN` の権限外のリポジトリ情報が混入することはない。オーナーが1種類のみの場合は
フィルターボタン自体を非表示にする（現状 `baby-feelings` のみのため）。

## DepscanPanel はパッケージ×バージョン単位に集約して表示する（クライアント側集約）
`GET /api/depscan` は「パッケージ×CVE」単位で1件返す仕様（`DependencyFinding` の
ユニークキーが `(repo_full_name, ecosystem, package_name, osv_id)` のため）。1パッケージに
複数の CVE が紐づく場合、そのままテーブル表示すると「実際のパッケージ数よりずっと多い件数」
に見えてしまい、Dependabot の PR 数（パッケージ単位で1PR）と数字が食い違って見える問題が
あった。これを解消するため、`fetchAllDepscanFindings`（`per_page=200` でページングしながら
現在のフィルタ条件に一致する全件を取得）でデータを丸ごと取得し、
`(repo_full_name, package_name, installed_version)` 単位にクライアント側でグルーピングして
から表示する。ページネーションもグルーピング後の配列に対してクライアント側で行う
（サーバー側の `page`/`per_page` はこの集約目的にのみ使う）。ヘッダーの件数表示は
「CVE総数 / パッケージ数」の両方を出す。

## DEPSCAN/CODESCANのGitHubログインセッション共有（useGithubSession）
DEPSCAN・CODESCANはともにGitHubログイン必須（要件、Issue #219）で、どちらのタブで
ログインしても両方閲覧できるようセッションを共有する。共通のOAuthコールバック消費・
`localStorage`読み書き（キー名`depscan_session_token`/`depscan_session_user`。
CODESCAN追加後もキー名はあえて変更せず両ドメインで共有する）は
`dashboard/src/hooks/useGithubSession.ts`に抽出済み。ログインの案内は共通のゲート
`shared/GithubLoginGate.tsx`（`TabPanel`が小タブ全体を包む）が担い、本体へ`session`と`logout`を渡す。
DEPSCANだけは`DepscanScanView.tsx`がオンデマンドスキャンの進捗をポーリングし、完了後に`DepscanPanel`を表示する
（セッション失効〈401〉のときだけ`onSessionExpired`＝`logout`を呼ぶ）。**渡すコールバックは参照を安定させること**。
毎レンダリングで参照が変わると、ポーリングの`useEffect`が再実行されて`tick()`が多重に走る（実際に、CIのテストの
断続的なクラッシュとして発生した）。`CodescanPanel`はスキャンの概念が無いため、ログイン後すぐに表示する。

`SettingsPanel.tsx`（Issue #227: ユーザー別Slack通知登録画面）も同じ`useGithubSession()`
を引数無しで呼ぶ第三の利用箇所。ヘッダー右上のハンバーガーメニュー（`HeaderMenu.tsx`の
`menuOpen` state と`App.tsx`の`settingsOpen` state）から開くモーダルとして実装しており、タブ切り替えとは
独立した表示（下部固定タブバーとは別のUI階層）。`api/auth/`（`session.ts`）の
`fetchNotificationSettings`/`putNotificationSettings`/`deleteNotificationSettings`を使い、
登録（PUT）はバックエンド側で実際にテスト送信されるため、フォーム側は成功/失敗メッセージを
そのまま表示するだけでよい（クライアント側でのURL妥当性検証はプレフィックスチェックのみ）。

同じ設定画面の下段に`McpTokenSection.tsx`（リモートMCPサーバー用トークンの発行欄）がある。
`api/auth/mcpTokens.ts`の`issueMcpToken(authToken, days)`（`POST /auth/mcp-token`、有効期限は7/30/90日の選択式）・
`listMcpTokens`・`revokeMcpToken`を使い、`claude mcp add ...`の登録コマンドと有効期限を**発行時の1回だけ**
表示する（トークン本体はサーバーに保存されない）。下段に発行済みトークンの一覧（状態・期限・最終使用日）と
有効なものへの「失効」ボタン（`window.confirm`で確認。表示中のコマンドのトークンを失効したらコマンドも消す）を出す。
上限（有効10個）超過の409だけはサーバーの説明文をそのまま表示し、他のエラーは固定文言（詳細を漏らさない）。
一覧の日付ごとの区切り行は、全一覧で共通の`shared/DateDividerRow`（行の`aria-label`は「〜の区切り」、`data-divider`付き）と、
日を比べる`shared/dateDay`（`isNewDay`。行に表示する日付と同じ基準（`shared/dateFormat`の`formatRowDate`））を使う。区切りを出す条件:
KEV=追加日順（常時）・OSV=**更新日順のときだけ**（CVSS順は日付が混ざるため出さない）・CODESCAN=検知日の新しい順（API側の並び。常時）・
DEPSCAN=並び順を「検知日」にしたときだけ（`depscan/DepscanSortSelector`。既定は重要度順で、対応が必要なものが上）。
E2Eの画面の部品の探し方と操作は`e2e/pages/`（Page Object）に置き、テストは`screens(page).<画面>`から使う。確認（`expect`）はテストに残す。
E2Eで行数・位置を見るときは、区切りを除く`dataRows(table)`（`e2e/support/test.ts`）を使う（OSV-13・DEP-30・COD-16・KEV-13）。
画面全体のモーダル（依存パッケージ・言語・対応状況・Dependabot運用状況）は、`shared/FullScreenModal`（dialog・ヘッダー・閉じるボタン・Escで閉じる）を使う。
DEPSCAN・CODESCANの一覧は、初期表示で例外（受容・影響なし・誤検知）を隠し（`include_excepted=false`で取得）、`shared/ExceptedToggle`（「例外を含む」）で表示する。
件数・グラフ・左のアプリ一覧は従来どおり例外を除き、CODESCANは灰色の「+N」で例外を併記する。
どれか1つを選ぶ見出し付きの切り替えは`shared/SegmentedControl`（期間・運用状態・並び順・解決状態）、オン・オフのボタンは`shared/ToggleButton`、
状態のバッジは`shared/StatusBadge`を使い、色は`tone`か設定ファイルで選ぶ（ボタンのクラスを画面ごとに書かない）。
バッジの色の組は`shared/tones.ts`（`TONE_CLS`）、重要度の配色は`shared/severityStyle.ts`（DEPSCAN・OSV共通）、日付の書式とロケールは`shared/dateFormat.ts`、共通の文言は`shared/messages.ts`。
コピーは`navigator.clipboard`。DEPSCAN・DEPSOPS（モーダル）・CODESCANは、`shared/OperatingFilter`で運用中／運用停止中／すべてを切り替える（初期表示は運用中。
APIの`operating`パラメータで絞る。`all`は付けない＝従来どおり。E2Eのモックは`state.inactiveRepos`で再現。表示名はポートフォリオと同じ）。
DEPSCAN・CODESCANは「いま対応が必要な運用中の脆弱性は何件で、どのアプリか」を最初に答える構成:
上に`shared/ActionSummary`（対応が必要＝未解決のCRITICAL・HIGH〈CODESCANは重大〉の件数を大きく。0件は緑の完了表示）、
その下を左右に分け、左に`shared/RepoRail`（アプリ一覧。要対応の多い順。狭い画面は横並びのチップ）、右に選んだアプリの表。
DEPSCANは取得済みの検知を`depscan/repoSummary`でアプリ別に集計し、選択は画面側で絞る（重要度フィルターはサーバー側のまま
＝一覧は現在の絞り込み結果を反映）。CODESCANはサーバー側ページ分割のため、一覧は統計の`repos`、選択は一覧APIの`repo`で絞る。
アプリを選ぶと表のリポジトリ列を隠す（`showRepo`）。グラフ（重要度別・リポジトリ別）は**従来どおり画面の上部（ヘッダーの直下）に、
最初から表示**し、見出しを押すと閉じられる（`shared/CollapsibleSection`。閉じている間は描画しない＝開いたとき大きさ0でグラフが崩れるのを避ける。
開閉は画面を開いている間だけ。統計は運用状態で絞られる）。
KEV・OSVは「新しく出たものを先に」の構成: `shared/PeriodFilter`（期間。初期は直近30日。KEVは7/30/90日＋すべて、OSVは7/30/90/180日。
OSVは一覧・統計APIの`days`、KEVは新着API`/recent`で期間内の全件を取得し、検索・ページ分割は画面側〈同じ期間なら取り直さない。
「すべて」だけサーバー側のページ分割〉）、`shared/StatBand`（期間内の件数と、注目すべき件数＝KEVはEPSS10%以上〈`min_epss`〉・OSVはCRITICAL・HIGH）、
`shared/WatchKeywords`（自分のスタックのキーワードごとの該当件数のチップ。0件は緑。押すと検索語に入れて絞る。キーワードは
`hooks/useWatchKeywords`でlocalStorageに保存〈最大10個・端末ごと〉、件数は`shared/useKeywordCounts`で取得し、条件が変わったら古い件数を捨てる）。
KEVの表は追加日ごとに区切り、EPSSに小さな棒を添える。グラフは5画面とも上部に最初から表示し、`CollapsibleSection`で閉じられる。月別トレンドは3画面とも直近6ヶ月で統一
（OSVは、選んだ期間に関わらず180日分の統計を別に取得して使う〈期間を絞ると月が2つしか出ないため。期間を切り替えても取り直さず、
再読み込みでは取り直す〉。KEVは全期間の月別から`kev/trend`の`recentMonths`で直近6ヶ月を切り出す）。KEVのデータ取得は`kev/useKevData`。
OSVの「詳細」はGitHub Advisory由来のマークダウンのため、`shared/Markdown`（ブロックの解析は`shared/parseMarkdown.ts`、文中の装飾は`shared/parseInline.ts`）で整えて表示する
（見出し・段落・箇条書き・表・コード・強調・リンク・引用・区切り線。外部ライブラリは足さず、React要素へ直接変換＝HTMLを埋め込まないのでXSSが起きない。
リンクはhttp(s)のみ、画像は読み込まない）。**ファイル名は大文字小文字だけが違う組（`Markdown.tsx`と`markdown.ts`）にしない**（Windowsで同じ名前になり、
自分自身をimportしてしまう）。展開行が表の最小幅（700px）で横に長くなり、スマホで右が切れて見えるのは、横スクロールで見る設計。
本番の`vercel.json`のCSPは外部のオリジン（API・DEPSOPSのバッジ画像）を許可する必要があり、`src/csp.test.ts`が
抜けを検査する（E2Eは同一オリジンのモックで動くため気づけない）。外部データ（OSVの参照URL）は`safeHttpUrl`（`shared/safeUrl.ts`）で
http(s)のみリンクにする（`javascript:`等を弾くXSS対策）。
セッション（7日・利用で延長。ログインから30日で再認証）が切れていると401→「再ログインしてください」を表示する
設定画面の並びは**OAuth欄が先、MCPトークン欄が後**（`SettingsPanel.tsx`。OAuthが推奨の接続方法で、トークンは「OAuth非対応のクライアント向け」）。`OAuthConnectionsSection.tsx`は、OAuth 2.1の登録コマンド（`claude mcp add --scope user --transport http ...`、トークン不要）を**接続が0件でも常に表示**し、接続中のアプリの一覧と「接続解除」を出す（`listOAuthConnections`・`disconnectOAuthClient`。一度も使われない接続は「未使用」と強調し、7日で自動解除される旨を添える=サーバーの`oauth/cleanup`ジョブ。アプリ名は登録時の自己申告のため、必ずReactのテキストとして出す）。`McpTokenSection.tsx`は失効済み・期限切れを折りたたみ、標準では有効なトークンだけを表示する（切替ボタン「失効済み・期限切れを表示（N件）」）。E2Eは`SET-13`・`SET-15`〜`SET-17`（GitHubログインをやり直してから発行）。一覧の初回取得は`setTimeout`経由で呼び、effect内の同期setStateによるESLint警告を増やさない。

## index.css の CSS カスケードレイヤーに関する注意
`*, *::before, *::after` の余白リセットは必ず `@layer base` の中に書くこと。
`@layer` の外（unlayered）に書くと、CSS カスケードレイヤーの仕様上どんな `@layer utilities`
（Tailwind の padding/margin ユーティリティ含む）よりも優先されてしまい、
`px-*`/`py-*`/`pb-*` 等のユーティリティが軒並み無効化される（過去に実際に発生したバグ）。

## 各タブの「最終取得」（`components/freshness/`）
タブ見出し（`TabPanel`）の右に、そのタブのデータを最後に取得した時刻を出す（狭い画面では見出しの下に折り返す）。
言語・実行環境・依存パッケージ・対応状況・Dependabot運用状況のモーダルにも同じ部品を置く。データは`GET /api/crawler-logs`（成功時刻の記録）。
- **ハードコードを避ける**: 種別は、タブは`TabDefinition.crawlerType`（タブ定義の1か所）、モーダルは`SCREEN_FETCH_SOURCE`
  （`freshnessConfig.ts`。依存パッケージ・対応状況＝DEPSCAN、Dependabot運用状況＝DEPSOPS、言語・実行環境＝RUNTIME、Docker イメージ＝IMAGEWATCH）。しきい値（実行間隔24時間＋余裕6時間）・
  文言・状態ごとの色・更新間隔は`freshnessConfig.ts`に置く。しきい値は環境変数`VITE_CRAWL_INTERVAL_HOURS`・
  `VITE_STALE_GRACE_HOURS`で上書きできる（不正な値は既定値）。「○時間前」は`Intl.RelativeTimeFormat`で作り、手書きしない
- **状態**: fresh（最新）・stale（成功から実行間隔＋余裕を超えた）・failed（直近の実行が失敗。最終成功も併記。成功の記録が無ければ最終実行）・
  unknown（実行履歴が無い・取得失敗。画面は壊さない）。判定は純粋関数（`freshness.ts`）で、時刻は引数で受ける。
  色だけに頼らず文言でも示し、異常のときだけ点が脈打つ（`motion-safe`）
- **日時の読み方**: APIの日時はUTCだが、開発用のSQLiteはタイムゾーン無しで返す。`parseApiDate`が、指定が無ければUTCとして読む
  （そのまま読むと、ブラウザが現地時間とみなして数時間ずれる）。相対時間は「昨日」ではなく「1 日前」（24時間ごと）
- **基準時刻**: 履歴を取得した時点で更新する（画面を開いた時刻のままだと、経過時間を短く表示する）。履歴は10分ごとに取り直す

## サーバー稼働状況（HealthStatus.tsx）
「API」と「DB 接続」を、行を分けて表示する（#687）。「API」は `/health`（正常／エラー。DEGRADED などは値をそのまま出す。DB に触れない）、
「DB 接続」は `/health/db`（正常／エラー。鍵が必要）。文言は、2 行とも「正常」「エラー」でそろえる。
同じ文字が 2 行に出るため、各行は `role="group"`＋名前（label）で、テストは行ごとに探す。2 つは `Promise.allSettled` で別々に取るため、片方が失敗しても
もう片方は表示する（DB の確認が失敗したら「DB 接続」だけエラー）。`/health/db` は Neon を起こすため、画面を開いたときと
「再確認」を押したときだけ呼び、定期の再取得はしない。**「実行環境」の行は表示しない**
（本番では常に「本番環境」で情報にならず、常に緑のチェックが付いて稼働の判定と紛らわしかったため削除）。
`HealthResponse.environment` は、API の応答の型として残している（画面では使わない）。

## 態勢の部品（`components/posture/`。旧POSTUREタブは解体し、依存ライブラリ・コードと設定・運用の小タブになった。設計書: `docs/superpowers/specs/2026-11-18-posture-tab-design.md`）
GitHub のセキュリティアラート（`/api/github-alerts`）・リポジトリ設定の監査（`/api/repo-audit`）・公開サイトの外形監視
（`/api/site-monitor`）を、1タブで見る。DEPSCAN と同じ GitHub ログイン（共通部品`shared/GithubLoginGate`）。
- **責務の分離**: 取得＝`api/posture.ts`と`usePostureData`（3つの取得元を**独立**に取り、`Source<T>`＝loading/ready/error。
  1つ失敗しても、ほかは表示し、`reload(その元)`で再試行）／判断＝`model/`の小さな不変クラス（継承なし。`AuditMatrix`・
  `RepoAudit`・`AuditCheck`・`AuditStatus`・`AlertList`・`GithubAlert`・`AlertKind`・`SiteCheck`）／
  画面＝セクション（`AuditMatrixSection`・`AlertsSection`・`SiteMonitorSection`）。画面はクラスの結果を描くだけ。
- **ハードコードしない**: 文言・配色・順位は`postureConfig.ts`だけ。**点検項目の名前・直し方は、APIの`label`・`fix`**
  （マトリクスの列は、全リポジトリの項目の和集合）。外形監視の判定は、APIの`findings`に従い、画面で再計算しない。
- **取得できない項目と対象外**（`AlertList`）: `failures()`は「取得できなかった項目」の枠、非公開リポジトリの有料機能（`not_applicable`）は
  `notApplicableByRepo()`でまとめ、折りたたみに件数で出す（不具合に見せない）。
- **0と不明を区別**: 取得できなかった元は、0件とは区別する（`Source`の状態が`error`）。
- **見せ場はマトリクス**（リポジトリ×点検項目）: 状態は色と記号（✓ ✕ －）と文言。セルは`button`（名前＝リポジトリ・項目・状態）。
  項目が無いリポジトリは「取得不可」（押せない）。初期は「改善が必要なものだけ」・運用中のみ（`operating`は、3つのAPIが対応）。
- **落とし穴**: ①`tsconfig`の`erasableSyntaxOnly`のため、コンストラクタの引数でのプロパティ宣言（`constructor(private x)`）は不可。
  ②横スクロールの入れ物（`overflow-x-auto`）には**`relative`を付ける**。付けないと、`sr-only`（絶対配置）の隠し文字が入れ物の外に
  はみ出し、スマホ幅でページが横に広がる（E2E POS-10が検出）。③`useSource`は、取得の条件（key）を結果に添え、条件が変わった
  直後は古い結果を出さない（効果内で同期的に`setState`せず、ESLintの警告を増やさない）。
- **テスト**: クラスはVitestの単体テスト、画面はコンポーネントテスト（`testFixtures.ts`）、E2Eは`POS-01〜11`（`e2e/posture.spec.ts`）。

## APIクライアントの分割構成（dashboard/src/api/）
`client.ts`（元は451行の単一ファイル）は、ドメインごとに `shared.ts`/`kev.ts`/`osv.ts`/
`depscan.ts`/`depsops.ts`/`codescan.ts`/`crawlerLogs.ts`/`auth/`（`session`・`notifications`・`mcpTokens`・`oauthConnections`の4モジュール+共通の`request.ts`）に分割し、
`client.ts`自体はバーレル（re-export）として残している。既存の`import { xxx } from
'../api/client'`は全て動き続ける。新しいAPI呼び出し関数を追加する場合は対応ドメインの
ファイルに追加すること。

- **API の向き先（`BASE_URL`）は`VITE_API_BASE_URL`だけで決める**（`shared.ts`）。開発・単体テストで
  未設定ならローカル（`http://localhost:8000`）、**本番ビルドで未設定なら、どこにも接続せず**
  コンソールにエラーを出す（以前は、移行済みの旧サーバーへ静かに接続していた）。URL を
  コンポーネントに直書きしない（ログインのリンクは`githubLoginUrl()`）
- **単体テストの接続先は`vite.config.ts`の`test.env`で固定**している（開発者の手元の`.env.local`に
  別のURLがあっても、結果が変わらないように）
- **外部サイト（NVD・OSV・GitHub）へのリンクは`components/shared/externalLinks.ts`**
  （`nvdUrl`・`osvUrl`・`githubRepoUrl`・`githubPullUrl`）で組み立てる。1ページあたりの既定の件数は
  `shared.ts`の`DEFAULT_PER_PAGE`

## E2Eテスト（Playwright、dashboard/e2e/）
`npm run e2e`（`dashboard/`で実行）。Vitest（`src/**/*.test.*`）とは別系統で、`vite.config.ts`の
`test.include`を`src/`に限定してPlaywrightのspecを拾わないようにしている。

- **並列実行**: `fullyParallel: true`（テストは独立。共有状態なし）。ワーカー数は`E2E_WORKERS`（数 or `50%`）で
  上書き。既定はCI=4・ローカル=Playwright既定（論理コアの半分）。`npm run e2e:fast`（75%）・`e2e:serial`
  （1。失敗の切り分け用）。**ジョブ分割（シャーディング）は未導入**: 網羅率レポーターが全結果を1か所で集計するため、
  やるならblobレポーター＋マージジョブでレポーターを動かし直す必要がある（`ci-gate`の必須チェックも更新）。

- **バックエンドAPIは全てモック**。`playwright.config.ts`の`webServer`が`VITE_API_BASE_URL`を
  同一オリジンの`/__api`に向けてviteを起動し、`e2e/support/mockApi.ts`が`page.route`で傍受する
  （CORSプリフライトなし・本番API/キー不要）。クエリ（検索・フィルター・ページ）に実際に反応する。
  上書きは`api.override(method, path, handler)`、リクエスト検証は`api.requestsTo`/`lastQuery`。
- **`api`フィクスチャは`{ auto: true }`必須**。テストが引数に取らないとモックが有効化されず、
  実サーバーのSPAフォールバックHTMLを`res.json()`して「API」の行が「エラー」になる（実際にハマった）。
- **ESLint**: `npm run lint`をCIで実行する（`--max-warnings 0`。警告ゼロが前提）。`react-hooks/set-state-in-effect`と
  `react-refresh/only-export-components`は警告に下げてあるが、既存の分は解消済み（#716・本PR）。新しく出したら直す。
  一覧・統計の取得は、共通フック`hooks/useFetched.ts`を使う（取得関数を`useCallback`で包み、条件を依存に入れる。
  再読み込みは`reloadKey`を増やす。取得中は状態に持たず、結果と現在の関数の違いから導く。同じ取得は重複して走らせず、
  失敗は前の結果を残して`error`を返す。再読み込みの回数は`hooks/useReloadKey.ts`、左のアプリ一覧は`depscan/useOperatingRepos.ts`。
  取得の`useEffect`を各フックに書かない。`useKevData`・`useOsvData`・`useCodescanData`・`useDepscanData`・`useDependabotOps`・`HealthStatus`）。
  `coverage/`等の生成物は対象外。
- **シナリオ網羅率**: 網羅率の指標は「画面・機能・状態遷移のシナリオ」。`e2e/support/scenarios.ts`が
  カタログで、各テストは`scenario('KEV-01', ...)`でIDに紐づく。`scenario-coverage-reporter.ts`が
  合格数/総数を`playwright-report/scenario-coverage.html`に出力し、**90%未満なら全体を失敗**にする。
  画面・機能を足したらまずカタログに行を追加してからテストを書く（`--grep`等の一部実行は判定しない）。
- **セマンティクス**: ロケーターは`getByRole`/`getByLabel`中心。そのために本体側へ`aria-pressed`
  （フィルター/ソート/切替ボタン）・`role="group"`（フィルター群）・`<nav aria-label>`（ページ送り上下）・
  `<table aria-label>`・行の`aria-expanded`・設定ダイアログの`role="dialog"`を付与済み。新しい
  フィルターUIにも同様に付けること。タブUIは`toMatchAriaSnapshot`でアクセシビリティツリーを検証する。
- 開発モードはReact StrictModeで初回取得が2回走るため、「N回目だけ失敗」ではなくフラグで切り替える。
- 時間依存（DEPSCANの2分ごとの新着確認）は`page.clock.install()`＋`runFor()`で進める。
- E2Eで発見・修正した不具合: ハンバーガーメニューの外側クリックが効かなかった。透明オーバーレイ
  （`fixed inset-0`）が親ヘッダーの`backdrop-blur`（containing blockになる）の影響でヘッダー内しか
  覆えなかったため、`HeaderMenu.tsx`はドキュメントの`pointerdown`/Escapeで閉じる方式に変更した。

## 刷新（Issue #726）: 見た目のトークンと概要の予報
- **見た目の土台**（ダークのみ。明るいテーマは作らない）: `theme/tokens.css`の意味のトークン（`canvas`・`surface`・`line`・`ink`・`ink-muted`・
  `accent`〈蛍光の緑。強調・正常・範囲内で0件・フォーカスだけ〉・`sev-info/notice/high/alert/critical`・`scan-*`・角丸は`rounded-ui`の1種類）。
  クラスは意味のトークン（`bg-surface`・`text-sev-alert`）で書く。**Tailwindの色名の直指定・`rounded-2xl`・`uppercase tracking-*`は戻さない**
  （`theme/noLegacyStyles.test.ts`が検査）。文字と地のコントラストは4.5:1以上（`tokens.contrast.test.ts`・`contrastPairs.ts`）。
  グラフの色は`theme/chartColors.ts`の`ChartPalette`（`var(--color-…)`）、ロゴなど絵の色は`brandColors.ts`
- **書体**: 自前配信（`@fontsource`。CSPの`font-src 'self'`のまま。`data:`で埋め込むと本番だけ遮断されるため、`vite.config.ts`の`assetsInlineLimit: 0`で別ファイルにし、CIがビルド後のCSSを検査）。本文はBIZ UDPGothic、数字・CVE・ルールID・パス・日時は等幅（`font-mono`。BIZ UDGothic）
- **表の折り返し**: 見出し・バッジ・識別番号（CVEなど）はスマホ幅でも1行（`whitespace-nowrap`）。はみ出す分は表の側を横にスクロールする。見出しの`TH`・`HEAD_ROW`と番号の`ID_LINK`は`shared/tableStyles.ts`の1か所だけ。E2Eの`APP-12`が全画面の表を検査するので、表のある画面を足したら`TABLE_SCREENS`にも足す
- **見出し**: `shared/PromptHeading`（頭に`>`。読み上げからは外す）。動きは`theme/motion.css`の1つだけ（予報の1文が、最初に1度だけ打たれるように出る。
  `OnceFlag`＝`sessionStorage`。`prefers-reduced-motion`では止めて即表示）。実装は文字ごとの表示（`motion.css`）で、幅の切り抜きにしない（折り返す幅で右端が欠ける。#735）。読み上げ用に全文のラベルを付ける
- **概要の予報**（`components/overview/`）: 判定はクラスに集める（`Forecast`＝未解決の重大〈依存のCRITICAL・HIGH＋コードのERROR。例外を除く〉＋期限切れの合計。
  取得できない出所があれば`unknown`で、0と言い切らない／`ThreatSnapshot`＝予報・重要度の4段〈情報・警告・重大・悪用確認済み〉・新しい脅威）。
  画面（`ForecastBand`・`SeverityLadder`・`ThreatList`）は描くだけ。件数・文言・しきい値は`overviewConfig.ts`
- **二重取得を避ける**: `useThreatSnapshot`が、DEPSCAN・CODESCANの統計とSLAを取り、`snapshot.sharedMetrics()`を`useOverviewData(token, shared)`へ渡す
  （`SHARED_METRIC_IDS`の指標は、`useOverviewData`が取得しない）。同じAPIを2回取ると、E2Eの`OVW-04`（再読み込みで1回取り直す）が失敗する
- ログイン前の見本（`OverviewLockedPreview`）にも、予報と4段の帯の枠（数値は出さない）を出す
