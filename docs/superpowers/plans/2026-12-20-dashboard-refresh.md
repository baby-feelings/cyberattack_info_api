# ダッシュボード刷新と CODESCAN の検査の帯 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 全タブを「今朝の予報 × ハッカー風（控えめ）・ダークのみ」に刷新し、CODESCAN に検査の種類の帯（絞り込み・「範囲内で 0 件」）を足す（#726）。

**Architecture:** 色・書体は意味を持つトークン（`theme/tokens.css`）に集め、画面は直書きせずトークンを使う。種類・予報の構成要素は設定とクラス（`ScanToolCatalog`・`Forecast`）が持ち、画面は描くだけにする。PR は 5 つに分け、各 PR でテストと E2E が通る。

**Tech Stack:** FastAPI・SQLAlchemy（バックエンド）／React・Tailwind v4（`@theme`）・Vitest・Playwright・recharts（ダッシュボード）。

**Spec:** `docs/superpowers/specs/2026-12-20-dashboard-refresh-design.md`

## Global Constraints

- オブジェクト指向で書く（振る舞いは、値を持つクラスに置く）。**ハードコードしない**: 色・文言・件数のしきい値・種類名・ID は設定ファイル（`*Config.ts`・トークン・`Scanner` の属性）の 1 か所に置く。
- テーマはダークのみ（切り替え・`theme-init.js` は作らない）。CSP は `font-src 'self'`・`script-src 'self'`（外部フォント・インライン script 不可）。
- npm の依存を足すときは、`search_osv` で脆弱性を確認し、`package-lock.json` は Linux の Docker（`node:24`）で更新する（Windows で `npm install` しない）。
- ESLint は警告 0。データ取得は `useFetched`。既存の文言（重大・警告・情報）は変えない。API は追加のみ。
- WCAG AA（本文 4.5:1・大きい文字 3:1）。動きは `prefers-reduced-motion` で止める。動きは「予報の 1 文が最初に 1 度だけ打たれる」の 1 つだけ。
- 行数: スキル 500・CLAUDE.md 200・README と docs 200 以内。コミットは `feat:`/`refactor:`/`test:`/`docs:`、末尾に `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`。

## Review Focus

1. 取得できない値（`null`）があるとき、予報は「0 件・対応なし」と言い切らず、「一部不明」を示す（`Forecast`・Task 8）。
2. 登録にない `tool` の古い検知がある場合、一覧の件数と帯の合計がずれうる（Task 3 で `unlisted` を数えず、注意書きに頼らない。テストで固定）。
3. 幅 320px で、帯・予報・ラベルが折り返し、横にはみ出さない（Task 8・11）。
4. 書体の読み込みに失敗しても、フォールバックで読める（Task 5）。
5. ログイン前の概要の見本（`OverviewLockedPreview`）も、新しい配色・部品になる（Task 8）。

---

## PR A — バックエンド: 検査の種類の登録・絞り込み・集計（#726）

### Task 1: 検査の種類の登録 `ScanToolCatalog`

**Files:**
- Modify: `app/codescan/scanners/base.py`（`label: str`・`description: str` を `Scanner` に足す）、各スキャナー（`semgrep.py`・`crypto.py`・`gitleaks.py`・`zizmor.py`・`infra.py`）が宣言
- Create: `app/codescan/tool_catalog.py`
- Test: `tests/codescan/test_tool_catalog.py`

**Interfaces:**
- Produces: `@dataclass(frozen=True) class ScanToolInfo(name: str, label: str, description: str)`／`class ScanToolCatalog(scanners: Sequence[Scanner])` の `infos() -> tuple[ScanToolInfo, ...]`（スキャナーの登録順）・`names() -> frozenset[str]`・`require(name: str) -> str`（無ければ `ValueError`）／`default_catalog() -> ScanToolCatalog`（`default_scanners()` から作る）。

- [ ] **Step 1: テストを書く** — `test_infos_follow_scanner_order`（`["semgrep","crypto","gitleaks","zizmor","iac"]`）、`test_every_scanner_declares_label_and_description`（空でない）、`test_require_rejects_unknown`（`pytest.raises(ValueError)`）。
- [ ] **Step 2: 失敗を確認** — `pytest tests/codescan/test_tool_catalog.py -v` → FAIL。
- [ ] **Step 3: 実装** — ラベルと説明は、各スキャナーのクラス属性（日本語。例: crypto は `label="暗号"`・`description="MD5・ECB・TLS 検証の無効化など"`）。種類の一覧を、別に持たない。
- [ ] **Step 4: 通過を確認** → PASS。
- [ ] **Step 5: コミット** — `feat: CODESCAN の検査の種類を登録する（ScanToolCatalog）`。

### Task 2: 一覧の `tool` 絞り込み

**Files:** Modify `app/codescan/filters.py`／Test `tests/codescan/test_router.py`

**Interfaces:** Consumes `default_catalog().require`。Produces `GET /api/codescan?tool=<name>`。

- [ ] **Step 1: テスト** — `test_tool_filter_returns_only_that_tool`、`test_unknown_tool_is_422`、`test_tool_filter_with_session_owner_scope`（ログイン本人の絞り込みと併用）。
- [ ] **Step 2: 失敗を確認** → FAIL。
- [ ] **Step 3: 実装** — `CodescanListFilter.__init__` に `tool: str | None = Query(None, description=...)`。登録にない値は `HTTPException(422)`（`require` の `ValueError` を変換）。`apply` で `CodeFinding.tool == tool`。
- [ ] **Step 4: 通過を確認** → PASS。 **Step 5: コミット** — `feat: CODESCAN の一覧に tool の絞り込みを足す`。

### Task 3: 統計に `tools` を足す

**Files:** Create `app/codescan/tool_stats.py`／Modify `app/codescan/schemas.py`・`app/codescan/router.py`（`get_codescan_stats`）／Test `tests/codescan/test_tool_stats.py`・`tests/codescan/test_router.py`

**Interfaces:**
- Produces: `class ToolStat(BaseModel)`（`name`・`label`・`description`・`count: int`・`excepted_count: int`）。`CodeFindingStatsResponse.tools: list[ToolStat] = []`。`class ToolStatsBuilder(catalog: ScanToolCatalog)` の `build(all_counts: Mapping[str, int], action_counts: Mapping[str, int]) -> list[ToolStat]`（純粋関数。**登録された種類を、0 件でも必ず含める**。`excepted_count = all - action`）。

- [ ] **Step 1: テスト** — `test_build_includes_zero_tools`、`test_excepted_count_is_difference`、`test_order_follows_catalog`、`test_stats_endpoint_tools_respect_owner_and_operating`、`test_unlisted_tool_rows_are_not_counted`（Review Focus 2）。
- [ ] **Step 2: 失敗を確認**。 **Step 3: 実装** — ルーターの `_count_by_repo` と同じ形の `_count_by_tool(query)` を足し、`ToolStatsBuilder.build` に渡す。条件（ログイン本人・運用状態・例外）は既存の `base` を再利用。
- [ ] **Step 4: 通過を確認**。 **Step 5: コミット** — `feat: CODESCAN の統計に検査の種類ごとの件数を足す`。

### Task 4: DEPSCAN の統計に `exploited_count` を足す（設計書の差分。要確認）

設計書は「新しい API を作らない」だが、概要の帯「悪用確認済み」の件数は、既存 API に無い（`kev_listed` は一覧で動的に算出）。追加のみで足す。

**Files:** Modify `app/depscan/schemas.py`（`DepscanStatsResponse.exploited_count: int = 0`）・統計のルーター／Test `tests/depscan/`

- [ ] **Step 1: テスト** — `test_stats_counts_unresolved_kev_listed_findings`（例外は除く・解決済みは除く）。
- [ ] **Step 2〜5:** 失敗確認 → 実装（`app/depscan/api/priority.py` の `kev_listed` の判定と同じ述語を再利用。重複させない）→ 通過 → コミット `feat: DEPSCAN の統計に悪用確認済みの件数を足す`。

**PR A の締め:** `pytest`・`ruff check app/ tests/`・`mypy app/ --ignore-missing-imports` が通る。PR → CI → マージ → デプロイ（`deploy/` から `pwsh ./deploy_to_oci.ps1`）→ `/health`・`/health/db` を確認 → 本番で `GET /api/codescan/stats` の `tools` を確認し、#726 に初回結果（0 件でも「範囲内での 0 件」）を記録。

---

## PR B — 土台: トークン・書体・コントラストのテスト

### Task 5: 書体を自前で配信する

**Files:** Modify `dashboard/package.json`・`package-lock.json`（Docker `node:24` で更新）・`src/main.tsx`（`@fontsource` の CSS を import）／Create `src/theme/fonts.css`（`--font-sans`・`--font-mono`）／Test `src/theme/fonts.test.ts`

**Interfaces:** Produces トークン `--font-sans: 'BIZ UDPGothic', system-ui, sans-serif`・`--font-mono: 'BIZ UDGothic', ui-monospace, monospace`。

- [ ] **Step 1: 確認** — `npm view @fontsource/biz-udpgothic @fontsource/biz-udgothic` で存在とライセンス（OFL）を確認し、`search_osv` で脆弱性を確認する。無ければ、別の OFL の日本語書体を提案して止める。
- [ ] **Step 2: テスト** — `fonts.test.ts`: `fonts.css` が両方のフォールバックを持つ。`csp.test.ts`（既存）が通る（`font-src 'self'` のまま）。
- [ ] **Step 3: 実装**、**Step 4: ビルドして、読み込む書体ファイルの総量を測り（dist）、PR に書く**。
- [ ] **Step 5: コミット** — `feat: ダッシュボードの書体を自前で配信する`。

### Task 6: トークンとコントラストの検査

**Files:** Create `dashboard/src/theme/tokens.css`（`@theme` の色: `--color-canvas`・`surface`・`line`・`ink`・`ink-muted`・`accent`・`sev-info/notice/alert/critical`・`scan-*`）・`src/theme/contrast.ts`・`src/theme/contrastPairs.ts`／Modify `src/index.css`（`@import './theme/tokens.css'`）／Test `src/theme/tokens.contrast.test.ts`

**Interfaces:**
- Produces: `class ContrastRatio { static between(foreground: string, background: string): number }`／`parseCssTokens(css: string): Record<string, string>`／`CONTRAST_PAIRS: readonly { foreground: string; background: string; min: number }[]`（本文・補助・ラベル・重要度の文字と、地・面の組）。

- [ ] **Step 1: テスト** — `ContrastRatio.between('#000000','#ffffff')` が `21`、同色が `1`。`tokens.css` を `fs.readFileSync` で読み、`CONTRAST_PAIRS` の全組が `min` 以上（設計書の値: 地 `#0A0F14`・面 `#101820`・線 `#1F2D38`・文 `#D6E4EC`・補助 `#7F93A3`・強調 `#3DDC97`・重要度 `#6FA8DC`/`#F0BE4A`/`#F2685C`/`#D17BE6`）。
- [ ] **Step 2〜4:** 失敗確認 → 実装（満たさない値は、色相を保ち明度を調整）→ 通過。
- [ ] **Step 5: コミット** — `feat: 色のトークンとコントラストの検査を足す`。

**PR B の締め:** `npm run lint`・`npx tsc --noEmit`・`npx vitest run`・`npm run build`。

---

## PR C — 置き換え: 共通部品とグラフをトークンへ

### Task 7: 色クラスの置き換え

**Files:** 非テストの tsx（約 75 ファイル）と、クラスを検証する 8 つのテスト。

- [ ] **Step 1: 対応表を決める** — `slate-950/900` → `canvas`/`surface`、`slate-800/700` → `line`、`slate-100〜300` → `ink`、`slate-400〜600` → `ink-muted`、`red` → `sev-alert`、`amber/yellow` → `sev-notice`、`emerald/green` → `accent`、`sky/blue` → `sev-info`、`violet` → `sev-critical`（上は出発点。見た目は目視で調整）。
- [ ] **Step 2: 置き換えの補助（コミットしない）** — Node の一時スクリプトで、対応表に従い、クラス名を機械的に置換。実行後に `git diff --stat` と目視で確認。
- [ ] **Step 3: テストを直す** — クラスを検証する既存テストを、新しいクラスに合わせる。`npx vitest run` が全件通る。
- [ ] **Step 4: E2E** — `npm run e2e`（135 件）が通る。
- [ ] **Step 5: コミット** — `refactor: 色のクラスを、意味を持つトークンに置き換える`。

### Task 8 は PR D。Task 7 の次:

### Task 7b: グラフの色の対応表

**Files:** Create `dashboard/src/theme/chartColors.ts`／Modify `KevPanel.tsx`・`VendorBarChart.tsx`・`EcosystemBarChart.tsx`・`DepsOpsRepoBarChart.tsx`・`depscan/grouping.ts`・`osv/osvPanelConfig.ts`・`shared/chartFormat.ts`・`AppLogo.tsx`・`App.tsx`・`layout/TabBar.tsx`・`SubTabBar.tsx`／Test `src/theme/chartColors.test.ts`

**Interfaces:** Produces `class ChartPalette { color(key: 'info' | 'notice' | 'alert' | 'critical' | 'accent'): string; series(index: number): string }`（`var(--color-…)` を返す）。直書きの `#rrggbb` を、すべてここへ。

- [ ] **Step 1: テスト** — `color('alert')` が `'var(--color-sev-alert)'`。`series` は、5 色を循環。ソースに `#[0-9a-f]{6}` が残らない（`grep` 相当のテスト、`theme/` と SVG アセットを除く）。
- [ ] **Step 2〜4:** 失敗 → 実装 → 通過。recharts の `fill`/`stroke` に `var()` が効くことを、ブラウザで目視。
- [ ] **Step 5: コミット** — `refactor: グラフと図の色を、1 か所の対応表にまとめる`。

### Task 7c: 共通部品の組み直し

**Files:** Modify `shared/PanelFrame.tsx`・`Badge.tsx`・`StatBand.tsx`・`ReloadButton.tsx`・`layout/TabBar.tsx`・`SubTabBar.tsx`・`HeaderMenu.tsx`／Create `shared/PromptHeading.tsx`／Test `PromptHeading.test.tsx`・各部品の既存テスト

**Interfaces:** Produces `PromptHeading({ as?: 'h2'|'h3', children })` — 先頭に `<span aria-hidden="true">&gt;</span>` を付ける（読み上げない）。`PanelFrame` の見出しを `PromptHeading` に。角丸を 1 種類（`rounded-sm` 相当のトークン `--radius-ui`）にし、見出しと罫線で区切る。大文字・字間の広いラベル（`uppercase tracking-wider`）を、すべてやめる。

- [ ] **Step 1: テスト** — `PromptHeading` は、記号が `aria-hidden`、アクセシブルな名前に `>` を含まない。
- [ ] **Step 2〜4:** 失敗 → 実装 → 通過。 **Step 5: コミット** — `refactor: 共通部品を新しい見た目に組み直す`。

**PR C の締め:** lint・tsc・vitest・build・E2E が通る。実機のブラウザで各タブを目視（PC・スマホ幅）し、スクリーンショットを PR に貼る。

---

## PR D — 概要の「今朝の予報」と各タブの仕上げ

### Task 8: 予報（`Forecast`）と帯・一覧

**Files:** Create `overview/Forecast.ts`・`overview/ForecastBand.tsx`・`overview/SeverityLadder.tsx`・`overview/ThreatList.tsx`・`overview/OnceFlag.ts`・`theme/motion.css`／Modify `overview/overviewConfig.ts`・`useOverviewData.ts`・`OverviewPanel.tsx`・`OverviewLockedPreview.tsx`／Test 各 `*.test.ts(x)`

**Interfaces:**
- Produces: `interface ForecastPart { id: string; label: string; value: number | null }`／`class Forecast { constructor(parts: readonly ForecastPart[]); get total(): number; get hasUnknown(): boolean; get tone(): 'ok' | 'unknown' | 'attention'; sentence(): string }`（文言は `OVERVIEW_TEXT`。不明があれば `ok` と言い切らず `unknown`）。
- `FORECAST_PARTS`（`overviewConfig.ts`）: `depscan-action`（`fetchDepscanStats` の `severities` のうち `CRITICAL`・`HIGH`）・`codescan-action`（`ERROR`）・`sla-overdue`（既存 `dep-overdue` と同じ取得）。severity 名は、`LADDER_BANDS`（`{key, label, tone, severities: {depscan: string[], codescan: string[]}}`）に置く。
- `class OnceFlag { constructor(storageKey: string); consume(): boolean }`（最初の 1 回だけ `true`。`sessionStorage`）。

- [ ] **Step 1: テスト** — `Forecast`: 全部 0 → `ok`・`いま対応が必要なものはありません`／合計 3 →「いま対応が必要: 3 件」・`attention`／1 つが `null` → `unknown`（Review Focus 1）。`SeverityLadder`: 4 枚（情報・警告・重大・悪用確認済み。`exploited_count` は Task 4）。`ThreatList`: `fetchRecent(7)` の新しい順に件名と日付（判定は出さない）。`OnceFlag`: 1 回目 `true`、2 回目 `false`。`OverviewLockedPreview` が新しい部品を使う（Review Focus 5）。幅 320px 相当で折り返す（クラスの検査）。
- [ ] **Step 2: 失敗を確認**。
- [ ] **Step 3: 実装** — 件数・文言・しきい値は設定から読む。打たれる動きは CSS（`@keyframes` と `steps(var(--chars))`、`--chars` はインラインの `style`）。`@media (prefers-reduced-motion: reduce)` で `animation: none`。`OnceFlag.consume()` が `false` のときは、動きのクラスを付けない。
- [ ] **Step 4: 通過を確認**。 **Step 5: コミット** — `feat: 概要に「今朝の予報」・重要度の帯・新しい脅威を足す`。

### Task 9: ほかのタブの仕上げ

**Files:** `KevPanel`・`OsvPanel`・`DepscanPanel`・各小タブ・`SettingsPanel`・`HeaderMenu`（Task 7c の部品で組み直し）

- [ ] **Step 1: 一覧を作る** — 旧クラス（`rounded-2xl`・`uppercase tracking`・直書きの色）が残る箇所を `grep` し、0 件にする（テストで固定: `noLegacyStyles.test.ts`）。
- [ ] **Step 2〜4:** 実装 → vitest・E2E が通る → 目視。 **Step 5: コミット** — `refactor: 各タブを新しい部品・トークンにそろえる`。

---

## PR E — CODESCAN の検査の帯と文書

### Task 10: 帯と絞り込み

**Files:** Create `components/codescan/ScanToolStrip.tsx`・`ScanToolTile.tsx`・`shared/ToolBadge.tsx`（`CodescanRow` の `TOOL_BADGE` を移す。色は `scan-*` トークン）／Modify `api/codescan.ts`（`tool` 引数・`ScanToolStat` 型）・`useCodescanData.ts`・`CodescanPanel.tsx`・`codescanPanelConfig.ts`・`CodescanRow.tsx`／Test `ScanToolStrip.test.tsx`・`useCodescanData` のテスト・`e2e/codescan.spec.ts`

**Interfaces:**
- Consumes: Task 3 の `stats.tools`。Produces: `ScanToolStrip({ tools: ScanToolStat[]; selected: string | null; onSelect: (name: string | null) => void; loading: boolean })`／`useCodescanData` が `tool`・`handleTool(name | null)` を返す（変えたら `page` を 1 に戻す。選択中のアプリは保つ）。
- 文言は `CODESCAN_TEXT`: `zeroInScope: '範囲内で 0 件'`・`excepted: (n) => \`例外 ${n} 件\``・`scopeNote`（設計書の注意書き）・`filtering: (label) => \`絞り込み: ${label}\``。

- [ ] **Step 1: テスト** — 0 件かつ例外 0 →「範囲内で 0 件」／例外のみ →「例外 N 件」／押すと `onSelect(name)`、もう一度で `onSelect(null)`／`aria-pressed`／帯の注意書きが 1 度だけ。フック: `handleTool` で `fetchCodescanList` に `tool` が渡り、`page` が 1 に戻る。E2E: 帯を押すと一覧が絞られ、解除で戻る。
- [ ] **Step 2〜4:** 失敗 → 実装（見出しは「コードと設定の検査」・長い説明文は 2 文に）→ 通過。
- [ ] **Step 5: コミット** — `feat: CODESCAN に検査の種類の帯と絞り込みを足す (#726)`。

### Task 11: 文書

**Files:** `.claude/skills/dashboard-frontend/SKILL.md`・`codescan/SKILL.md`・`docs/api-reference.md`・`README.md`（テスト件数）

- [ ] **Step 1:** `tool`・`stats.tools`・`exploited_count`・トークン・`PromptHeading`・`Forecast` を書く。**Step 2:** `wc -l` で上限を確認。**Step 3:** `pytest --collect-only -q`・`vitest`・E2E の件数を実測して README に反映。**Step 4: コミット** — `docs: ダッシュボード刷新と検査の帯を文書に反映する`。

**PR E の締め:** 全 CI が通る → マージ → pull。ダッシュボードは Vercel が自動で出す。本番の画面（概要・CODESCAN）を、ブラウザで目視し、スクリーンショットを残す。#726 を、初回結果とあわせて閉じる。

---

## Self-Review

- 設計書の各節を、Task に対応させた: トークン（6）・書体（5）・予報（8）・画面の作り（7・7b・7c・9）・ハッカー風（7c・8）・帯（1〜3・10）・文書（11）。
- 設計書との差分: Task 4（`exploited_count`）。帯「悪用確認済み」の件数の取得元が、設計書の「新しい API は作らない」と食い違うため、追加のみで足す。承認が要る。
- 型と名前の整合: `ScanToolInfo`/`ToolStat`/`ScanToolStat`、`Forecast`/`ForecastPart`、`LADDER_BANDS`、`OnceFlag`、`ChartPalette` を、定義した Task と使う Task で揃えた。
