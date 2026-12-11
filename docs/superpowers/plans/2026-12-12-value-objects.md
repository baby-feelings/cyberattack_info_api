# 値オブジェクトの列挙型化と態勢パッケージの整理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 重大度・クロール結果・エコシステムの名前の直書きを列挙型にまとめ、態勢管理の 9 パッケージを `app/posture/` に移す。外から見える挙動は変えない。

**Architecture:** 値はすべて `StrEnum`（DB・JSON では文字列のまま）。表は束ねず、キーだけを列挙型にして、足し忘れを検査するテストで守る。フォルダー移動は、コード変更と分けた別の PR にする。

**Tech Stack:** Python 3.13（`enum.StrEnum`）・pytest・ruff・mypy

**Spec:** `docs/superpowers/specs/2026-12-12-value-objects-design.md`

## Global Constraints

- DB の列・API のレスポンス・マイグレーションは変えない（列挙型の値は、今の文字列と同一）
- 4 段階の重大度は `CRITICAL`・`HIGH`・`MEDIUM`・`LOW`。codescan・外形監視の `ERROR`/`WARNING`/`INFO` は別の尺度なので、対象外
- クロール結果の値は `"success"`・`"error"`
- ruff の `S` ルール・mypy が通ること。コメントは日本語で、処理が分かるように書く
- 各 PR は、変更前に特性テストで挙動を固定し、変異確認（変更を戻すとテストが落ちる）を行う

## Review Focus

- 未知の重大度（`None`・小文字・`"N/A"`）の並び順と期限が、今と同じ（最後に回る／期限なし）
- 列挙型の値を DB に書くとき、`str` と等しい（`Severity.HIGH == "HIGH"`、SQL の比較・JSON 出力）
- エコシステムを足したとき、到達可能性の規則と purl の種類の足し忘れをテストが検出する
- フォルダー移動後も、`unittest.mock.patch("app.xxx...")` の文字列パスが新しい場所を指す
- `alembic/env.py` が、移動後のモデルを取り込む（`alembic upgrade head` と migration-check が通る）

---

### Task 1: Severity（StrEnum）

**Files:**
- Create: `app/core/findings/severity.py`
- Modify: `app/core/findings/finding_format.py`、`app/sla/report.py`、`app/sla/policy.py`、`app/core/osv_client.py`
- Test: `tests/core/findings/test_severity.py`

**Interfaces:**
- Produces: `class Severity(StrEnum)`（`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`。値は同名の文字列）、`Severity.parse(value: str | None) -> Severity | None`（大文字小文字を無視。未知は `None`）、`Severity.rank` プロパティ（0〜3）、`SEVERITY_ORDER: tuple[Severity, ...]`（深刻な順）

- [ ] **Step 1: 特性テストを書く** `test_severity.py`: `severity_rank(None/"unknown"/"critical"/"LOW")`・`SlaPolicy.days_for_severity("high"/"LOW"/None)`・`Severity.parse` の結果を、現状の値で固定する（`rank` は 0〜3、未知は 4）。`Severity.HIGH == "HIGH"` と `json.dumps` の出力が `"HIGH"` であることも検査する
- [ ] **Step 2: 失敗を確認** `pytest tests/core/findings/test_severity.py -q --no-cov`（`ModuleNotFoundError`）
- [ ] **Step 3: `severity.py` を実装** 上記のインターフェース。コメントで「CVSS 4 段階。DB・JSON では文字列」と書く
- [ ] **Step 4: 4 か所の直書きを置き換える** `finding_format._SEVERITY_ORDER` と `severity_rank`、`sla/report._SEVERITY_ORDER`、`sla/policy.days_for_severity` の辞書キー、`osv_client` の `("CRITICAL","HIGH","MEDIUM","LOW")` と戻り値。公開関数のシグネチャは変えない
- [ ] **Step 5: 検証** `pytest -q`（全体）・`ruff check app/ tests/`・`mypy app/ --ignore-missing-imports` が通る。変異確認として、`SEVERITY_ORDER` の順序を入れ替えると `test_severity.py` と SLA のテストが落ちることを確かめ、戻す
- [ ] **Step 6: コミット** `refactor: 重大度を Severity（StrEnum）にまとめる`

### Task 2: CrawlStatus（StrEnum）

**Files:**
- Create: `app/crawler_logs/status.py`
- Modify: `app/core/runner/crawler_runner.py:65,146,157`、`app/jobs/domain_metrics.py:61`、`app/jobs/repo_cleanup.py:188,196`、`app/crawler_logs/writer.py`（`status` の型注釈と docstring）、`app/crawler_logs/models.py`（コメント）
- Test: `tests/crawler_logs/test_status.py`

**Interfaces:**
- Produces: `class CrawlStatus(StrEnum)`（`SUCCESS = "success"`、`ERROR = "error"`）。`write_crawler_log(..., status: CrawlStatus | str, ...)` は、受け取った値を `str` として保存する（既存の呼び出しを壊さない）

- [ ] **Step 1: テスト** `CrawlStatus.SUCCESS == "success"`、`str(CrawlStatus.ERROR) == "error"`、書き込んだログを DB から読むと `"success"`（文字列）であることを固定する
- [ ] **Step 2: 失敗を確認** → **Step 3: 実装**（`status.py`）→ **Step 4: 直書き 6 か所を置き換え**。`user_scan.py` の `"error"` は別の状態（ユーザー別スキャン）なので、**変えない**
- [ ] **Step 5: 検証** 全体テスト・ruff・mypy。変異確認: `crawler_runner` の成功側を `ERROR` にすると既存の重複実行防止のテストが落ちる
- [ ] **Step 6: コミット** `refactor: クロール結果を CrawlStatus（StrEnum）にまとめる`

### Task 3: Ecosystem（StrEnum）と整合性テスト

**Files:**
- Create: `app/core/ecosystem.py`
- Modify: `app/depscan/reachability.py`（`_RULES`）、`app/depscan/registry_client.py`（`_RESOLVERS`）、`app/depscan/sbom.py`（`_ECOSYSTEM_TO_PURL_TYPE` と分岐）、`app/osv/packages.py`（`POPULAR_PACKAGES`）、`app/core/manifest_parsers/*.py`（`DependencyRef("npm", ...)` など）
- Test: `tests/core/test_ecosystem.py`

**Interfaces:**
- Produces: `class Ecosystem(StrEnum)`（`PYPI="PyPI"`、`NPM="npm"`、`GO="Go"`、`MAVEN="Maven"`、`RUBYGEMS="RubyGems"`、`NUGET="NuGet"`、`CRATES_IO="crates.io"`、`PACKAGIST="Packagist"`、`HEX="Hex"`、`PUB="Pub"`）。値は OSV のエコシステム名と同一

- [ ] **Step 1: 整合性テスト** `Ecosystem` の全値が、`reachability._RULES`・`sbom._ECOSYSTEM_TO_PURL_TYPE`・`osv.packages.POPULAR_PACKAGES` のキーに含まれること。`registry_client._RESOLVERS` は部分集合（5 件）であること（5 件より増減したら意図を確かめる）。全キーが `Ecosystem` の値であること
- [ ] **Step 2: 失敗を確認** → **Step 3: `ecosystem.py` を実装** → **Step 4: 4 つの表のキーと、パーサー・`sbom.py` の分岐を、`Ecosystem.X` に置き換える**（表の中身・値は変えない）
- [ ] **Step 5: 検証** 全体テスト・ruff・mypy。変異確認: `reachability._RULES` から 1 件消すと整合性テストが落ちる
- [ ] **Step 6: コミット** `refactor: エコシステム名を Ecosystem（StrEnum）にまとめ、表の整合性をテストで守る`

### Task 4: 小さな重複の定数化

**Files:**
- Modify: `app/auth/api_key.py:19`、`app/mcp_server/gateway.py:51,53`、`app/main.py:156`（`X-API-KEY`）、`app/auth/github_oauth.py:70`（GitHub の `Accept`）
- Test: `tests/auth/test_header_constants.py`

**Interfaces:**
- Produces: `API_KEY_HEADER = "X-API-KEY"`（`app/auth/api_key.py`）、`GITHUB_ACCEPT = "application/vnd.github+json"`（`app/core/github/api.py`）。`github_oauth.py` は後者を取り込む

- [ ] **Step 1: テスト** 2 つの定数の値を固定し、`gateway`・`main` の CORS が `API_KEY_HEADER` を含むことを検査する
- [ ] **Step 2〜5:** 失敗確認・実装・置き換え・全体テスト/ruff/mypy
- [ ] **Step 6: コミット** `refactor: X-API-KEY と GitHub の Accept ヘッダーを定数にする`

### Task 5: PR ① の出荷（Task 1〜4）

- [ ] **Step 1:** ブランチ `refactor/value-objects-enums` を push し、PR を作る（本文に Review Focus の確認結果を書く）
- [ ] **Step 2:** CI が全項目通るのを待ち、マージ → `main` を pull → ブランチ削除
- [ ] **Step 3:** OCI へデプロイし、`/health` が 200、コンテナ内に `app/core/ecosystem.py` があることを確認する

### Task 6: 態勢管理 9 パッケージを `app/posture/` へ移す（PR ②。移動のみ）

**Files:**
- Move: `app/{sla,finding_exceptions,github_alerts,repo_audit,external_monitor,commit_watch,access_probe,audit,project_sync}` → `app/posture/<同名>`、`tests/<同名>` → `tests/posture/<同名>`（`git mv`）
- Modify: すべての `from app.<pkg>` / `import app.<pkg>` / `"app.<pkg>..."`（`patch` の文字列を含む）、`alembic/env.py`、`app/main.py`、`app/jobs/scheduler_jobs.py`、`CLAUDE.md`・`README.md`・`docs/`・`.claude/skills/` のパス、`.github/workflows/` のパス、`pyproject`/`pytest.ini` の設定
- Test: `tests/test_posture_layout.py`

**Interfaces:**
- Produces: `app/posture/__init__.py`（空）。各パッケージの公開名は、親が変わるだけで変わらない

- [ ] **Step 1: 配置のテスト** `app/posture/<9 つ>` が存在し、旧 `app/<9 つ>` が存在しないこと。`alembic/env.py` が `app.posture.` 配下のモデルを取り込んでいること（旧パスの文字列が残っていないこと）
- [ ] **Step 2: 失敗を確認**
- [ ] **Step 3: `git mv` で移動し、`sed` で参照を一括置換する**（`app.sla` → `app.posture.sla` のように、パッケージ名の境界を `\b` で守る。置換前後の件数を数えて、203 か所が漏れなく変わったことを確認する）。テストのディレクトリも同様に移し、`__init__.py` を置く
- [ ] **Step 4: 残骸の検査** `grep -rE "app\.(sla|...)\b" --include=*.py --include=*.md --include=*.yml --include=*.toml --include=*.ini` が 0 件（`app.posture.` を除く）
- [ ] **Step 5: 検証** 全体テスト・ruff・mypy・`alembic upgrade head`（SQLite）・`alembic check` で、モデルの差分が出ないこと。Docker ビルドの `COPY` が `app/` 全体であることを確認する
- [ ] **Step 6: ドキュメント** `CLAUDE.md`（200 行以内）の構成図とスキルのパスを直す
- [ ] **Step 7: コミット・PR・CI・マージ・pull・ブランチ削除・デプロイ** デプロイ後、`/health` 200、コンテナ内に `app/posture/sla/` があること、起動時のマイグレーションが成功したことを確認する

---

## Self-Review

- **範囲の網羅:** 設計書の 1〜4 は Task 3・1・2・4・6 に対応する。
- **型の整合:** `Severity`・`CrawlStatus`・`Ecosystem` は、Task 内で定義し、同じ Task だけで使う。
- **比率:** 設計書の数倍だが、変更箇所の特定が主で、コードの本体は書いていない。
- **リスク:** 最大の山は Task 6（203 か所の置換）。特性テスト（全体テスト 2000 件超）と、残骸の grep が安全網。
