# 検知リポジトリの基底クラス化と小さな整理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `upsert` と `delete_old_resolved` の重複を基底クラスにまとめ、`depscan/router.py` を分割し、OAuth の state クッキーの寿命に名前を付ける。外から見える挙動は変えない。

**Architecture:** `core/findings/finding_repository.py` に Template Method の `FindingRepository[M]` を置く。DEPSCAN・CODESCAN のリポジトリが継承し、キー検索と「未解決の更新項目」だけを書く。`resolve_stale`・`sync` は各ドメインに残す。

**Tech Stack:** Python 3.13, SQLAlchemy 2.x, FastAPI, pytest, ruff, mypy

**Spec:** `docs/superpowers/specs/2026-12-11-finding-repository-base-design.md`

## Global Constraints

- 外から見える挙動(API の URL・パラメータ・応答、DB の更新結果)を変えない。
- PR は 3 つ(Task 1-2 / Task 3 / Task 4)。各 PR の前に、ruff・mypy・pytest を新しく実行する。
- `upsert` の戻り値は `tuple[int, list[dict[str, Any]]]`(新規件数、新規のスナップショット)のまま。
- CODESCAN の再発時に `reopened_at` を書かない(モデルに列が無い)。DEPSCAN は書く。
- コメントは日本語で、処理が分かるように書く。

## Review Focus

- 同じバッチに同一キーが 2 件: 1 件だけ挿入される(両ドメイン。既存テストあり)。
- 再発(解決済み → 検知): `resolved_at` が `None` に戻り、DEPSCAN は `reopened_at` が入る(Task 1 で固定)。
- 未解決の既存: 更新してよい項目だけが変わり、他は変わらない(両ドメイン。既存テストあり)。
- `rec["tool"]` が無い CODESCAN のレコード: 既存値を保つ(`rec.get("tool", existing.tool)`。Task 1 で固定)。
- ルーター分割後に、`app.depscan.router.run_in_background` を差し替える既存テストが壊れない(Task 3 で確認)。

---

### Task 1: 現在の挙動を固定するテストを足す

**Files:**
- Modify: `tests/depscan/test_repository.py`(`TestUpsertFindings` の末尾)
- Modify: `tests/codescan/test_repository.py`(`TestUpsertRepoFindings` の末尾)

**Interfaces:**
- Produces: 基底クラス化の前後で同じく通る、再発と `tool` 省略の特性テスト。

- [ ] **Step 1: DEPSCAN に 1 件足す** `test_reopened_finding_records_reopened_at`: 解決済みのレコードを同じキーで `upsert` し直すと、`resolved_at is None` かつ `reopened_at is not None`。
- [ ] **Step 2: CODESCAN に 2 件足す** `test_reopened_finding_clears_resolved_at`(再発で `resolved_at is None`)、`test_open_finding_keeps_tool_when_record_omits_it`(`tool` キー無しのレコードで更新しても、`finding.tool` が元のまま)。
- [ ] **Step 3: 実行して、現在の実装で通ることを確認** `pytest tests/depscan/test_repository.py tests/codescan/test_repository.py -q` → すべて PASS(特性テストなので、最初から通る)。
- [ ] **Step 4: コミット** `test: 検知リポジトリの再発・tool 省略の挙動を固定する`

### Task 2: 基底クラスへ移す(PR 1)

**Files:**
- Create: `app/core/findings/finding_repository.py`
- Modify: `app/depscan/repository.py`(`upsert`・`delete_old_resolved` を基底へ)
- Modify: `app/codescan/repository.py`(同上)
- Test: `tests/core/findings/test_finding_repository.py`

**Interfaces:**
- Produces: `class FindingRepository(Generic[M])`(`M` は `Base` を継承した ORM モデル)。
  - クラス属性: `model: type[M]`、`retention_days_setting: str`(`settings` の属性名)、`label: str`(ログ用。`"DEPSCAN"`・`"CODESCAN"`)。
  - 抽象メソッド: `_key_of_record(rec: dict[str, Any]) -> tuple`、`_find_existing(rec: dict[str, Any]) -> M | None`、`_refresh_open(existing: M, rec: dict[str, Any]) -> None`。
  - フック: `_on_reopen(existing: M) -> None`(既定は何もしない)。
  - 具象: `upsert(records) -> tuple[int, list[dict[str, Any]]]`、`delete_old_resolved() -> int`。
  - コンストラクタ: `__init__(self, db: Session)`(`self._db` を持つ)。

- [ ] **Step 1: 失敗するテストを書く**(`test_finding_repository.py`)。最小のダミーモデルは作らず、`CodeFindingRepository` と `DependencyFindingRepository` が `FindingRepository` のサブクラスであること(`issubclass`)と、`_on_reopen` が既定で何もしないことを確かめる。
- [ ] **Step 2: 実行して、`ImportError` で失敗することを確認** `pytest tests/core/findings/test_finding_repository.py -q`
- [ ] **Step 3: `FindingRepository` を実装** 既存の 2 つの `upsert` の骨格(重複除去 → `_find_existing` → 新規は `self._db.add(self.model(**rec))`・件数とスナップショットを足す → 解決済みなら全項目を `setattr` して `resolved_at = None`、`_on_reopen` → 未解決なら `_refresh_open` → `commit`)。`delete_old_resolved` は `getattr(settings, self.retention_days_setting)` の日数で、`resolved_at < cutoff` のものを削除し、`"{label} old resolved records deleted: %d (resolved_at < %s)"` をログに出す。
- [ ] **Step 4: 2 つのリポジトリを継承に書き換える** DEPSCAN は `_on_reopen` で `existing.reopened_at = now_utc()`、`_refresh_open` に現在の 4 項目(`reachability`・`repo_visibility`・`cve_ids`・`fixed_versions` の「空でなければ」)。CODESCAN は現在の 9 項目。`resolve_stale`・`sync` は変えない。
- [ ] **Step 5: 全テストを実行** `pytest tests/depscan tests/codescan tests/core -q` → すべて PASS(Task 1 の特性テストを含む)。
- [ ] **Step 6: 変異確認** `upsert` の `_refresh_open` 呼び出しを一時的に外して、両ドメインのテストが落ちること、元に戻して通ることを確認する。
- [ ] **Step 7: 検証とコミット** `ruff check app/ tests/`、`mypy app/ --ignore-missing-imports`、`pytest -q` が通ったら、`refactor: 検知リポジトリの upsert と保持期間の削除を基底クラスにまとめる`。PR を作り、CI の完了後にマージ(取り決めどおり)。

### Task 3: `depscan/router.py` を分割する(PR 2)

**Files:**
- Create: `app/depscan/stats_router.py`、`app/depscan/asset_context_router.py`、`app/depscan/sbom_router.py`
- Modify: `app/depscan/router.py`(一覧とトリガーを残す)、`app/main.py`(新しいルーターを `include_router`)
- Test: `tests/depscan/test_router_paths.py`

**Interfaces:**
- Consumes: 現在の `router`・`admin_router` のエンドポイント(一覧 `list_depscan`、統計 `get_depscan_stats`、資産コンテキスト `list_asset_contexts`・`set_asset_context`、SBOM `export_depscan_sbom`)。
- Produces: 各モジュールの `router: APIRouter`(prefix・tags は元のまま)。

- [ ] **Step 1: 失敗するテストを先に書く** `test_router_paths.py`: 分割前に `app.openapi()["paths"]` から (パス, メソッド) の集合を取り、`EXPECTED_DEPSCAN_PATHS` として固定(分割前に生成して貼る)。分割後も `==` で一致すること。
- [ ] **Step 2: 分割前の状態でテストが通ることを確認**(特性テスト)。
- [ ] **Step 3: 分割する** 一覧・管理のトリガーは `router.py` に残す(既存テストが `app.depscan.router.run_in_background`・`fetch_and_scan_dependencies` を差し替えているため、これらを使う関数は動かさない)。統計・資産コンテキスト・SBOM を新しいファイルへ。共有する認証の補助(`_resolve_access` など)は、`router.py` に残して、新しいモジュールから import する。
- [ ] **Step 4: 全テストを実行** `pytest -q` → PASS(`test_router_paths` と、差し替えを使う既存テストを含む)。
- [ ] **Step 5: 検証とコミット** ruff・mypy・pytest。`refactor: depscan/router.py を一覧・統計・資産コンテキスト・SBOM に分ける`。PR → マージ。

### Task 4: OAuth の state クッキーの寿命に名前を付ける(PR 3)

**Files:**
- Modify: `app/auth/github_router.py:102`

**Interfaces:**
- Produces: モジュール定数 `_STATE_COOKIE_MAX_AGE_SECONDS = 600`。

- [ ] **Step 1: 失敗するテストを書く** 既存の認可テストに、`set-cookie` の `Max-Age=600` を検査する 1 件を足す(現状で通る特性テスト)。
- [ ] **Step 2: 定数を足し、`max_age=_STATE_COOKIE_MAX_AGE_SECONDS` に置き換える**(コメントに、CSRF 対策の短命クッキーであることを書く)。
- [ ] **Step 3: 全テスト・ruff・mypy を実行** → PASS。コミット `refactor: OAuth の state クッキーの寿命に名前を付ける`。PR → マージ。
- [ ] **Step 4: ドキュメント** 構成が変わった箇所(`core/findings/finding_repository`、`depscan` のルーター分割)を `CLAUDE.md`(200 行以内)と該当スキルに 1 行ずつ反映する。PR にまとめる。

## 自己点検
- スペックの 4 項目(基底クラス・delete の共通化・ルーター分割・定数)は、Task 2・2・3・4 が持つ。
- 型・名前: `FindingRepository`・`_refresh_open`・`_on_reopen` は Task 2 の中だけで定義し、Task 1・3・4 は参照しない。
