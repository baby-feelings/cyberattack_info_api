# Docker イメージのセキュリティ修正の通知 Implementation Plan

> **For agentic workers:** superpowers:executing-plans で、上から順に進める。

**Goal:** 全リポジトリの compose ファイルの Docker イメージを毎日調べ、セキュリティ修正のある新しい版を、Issue・Slack・ダッシュボードで知らせる。

**Architecture:** `app/posture/image_watch/` に 1 ドメインとして足す。判定は `ReleaseHistory`、取得は `ReleaseSource`、製品は `ImageCatalog` が持ち、`ImageWatchJob`（`CrawlJob`）が束ねる。画面は `/api/images` を 1 回読む小タブ。

**Tech Stack:** FastAPI・SQLAlchemy・httpx・PyYAML／React・Vitest・Playwright

**Spec:** `docs/superpowers/specs/2026-12-23-image-watch-design.md`

## Global Constraints

- オブジェクト指向で書く。**ハードコードしない**: 製品は `catalog.py`、状態は `ImageState`（StrEnum）、画面の文言・色は `imagesConfig.ts` の 1 か所だけに置く
- リリースノートの文章は転載しない（CVE 番号・版・URL だけ）。公開リポジトリの文書・テストに、ほかのアプリの実名を書かない
- DB を起こす時間帯を増やさない（既存のジョブの時間帯の中、UTC 15:58）
- ruff・mypy・ESLint の指摘 0。文書の行数の上限を守る

## Review Focus

1. リリースの取得に失敗した日に、要更新の行が「問題なし」に変わらない（Task 3）
2. Slack の送信に失敗した翌日に、Issue のコメントが二重に付かない（Task 3）
3. レジストリのポート・ダイジェスト・環境変数を含む `image:` で落ちない（Task 1）
4. 壊れた YAML が 1 つあっても、ほかのリポジトリは調べ終える（Task 3）
5. セッション認証で、他人のリポジトリのイメージが見えない（Task 4）

## Task 1: 版・イメージ・compose の読み取り

**Files:** Create `version.py`・`compose.py`／Test `test_version.py`・`test_compose.py`

**Produces:** `ImageVersion.parse(text) -> ImageVersion | None`（2 つ以上の数字で固定された版だけ）・`.series`・比較・`str()`／`ImageReference.parse(text)`（`.name`・`.tag`・`.version`）／`ComposeFile.is_candidate(path)`・`ComposeFile(path, content).images() -> list[ImageReference]`（読めなければ `ComposeParseError`）

- [ ] テスト（`2.9 < 2.10`、`v3.17.0`、`2.11.9-alpine`、`15-alpine`・`latest` は None、`docker.io/library/` の除去、`build:` つきの除外）→ 失敗 → 実装 → 通過

## Task 2: リリースの判定と取得元

**Files:** Create `releases.py`・`sources.py`・`catalog.py`／Test `test_releases.py`・`test_sources.py`

**Consumes:** `ImageVersion`・`ImageReference`

**Produces:** `Release(version, published_on, url, cves, is_security)`／`ReleaseHistory.assess(current) -> Assessment`（`state`・`recommended`・`url`・`cves`）／`ReleaseSource.fetch() -> ReleaseHistory`／`ImageCatalog.find(ref) -> ImageProduct | None`

- [ ] テスト（設計書「テスト」の判定の例）→ 失敗 → 実装 → 通過

## Task 3: 保存・起票・通知・ジョブ

**Files:** Create `models.py`・`repository.py`・`scanner.py`・`issue_management.py`・`notifier.py`・`crawler.py`、マイグレーション 1 本／Modify `core/types.py`・`notifications/base.py`・`dashboard_links.py`・`config_groups/posture.py`・`jobs/scheduler_jobs.py`・`jobs/repo_cleanup.py`・`alembic/env.py`・`tests/conftest.py`

**Produces:** `RepoImage`・`RepoImageRepository.replace(...)`・`fetch_and_watch_images(*, force=False)`

- [ ] テスト（Review Focus 1・2・4、初回も通知、更新で Issue を閉じる、一部の失敗で error）→ 失敗 → 実装 → 通過 → 手元の使い捨ての SQLite でマイグレーションを確認

## Task 4: 閲覧 API と手動実行

**Files:** Create `router.py`・`schemas.py`／Modify `app/main.py`／Test `test_router.py`

**Produces:** `GET /api/images`（`total`・`needs_action`・`data[]`）・`POST /admin/image-watch-crawl`

- [ ] テスト（403、本人のみ、要更新が先頭、202）→ 失敗 → 実装 → 通過

## Task 5: ダッシュボード

**Files:** Create `api/images.ts`・`depscan/ImagesPanel.tsx`・`imagesConfig.ts`・`ImagesSections.tsx`・`useImages.ts`／Modify `tabs.tsx`・`tabsConfig.ts`・`freshnessConfig.ts`・`overviewConfig.ts`・`useOverviewData.ts`・`e2e/support/*`・`e2e/depscan.spec.ts`

- [ ] テスト → 失敗 → 実装 → 通過 → 画面を目視

## Task 6: 文書と PR

**Files:** `security-posture` スキル・`deployment-ops`・`docs/api-reference.md`・`environment-variables.md`・`slack-notifications.md`・`CLAUDE.md`・`README.md`

- [ ] 全検査（pytest・ruff・mypy・Vitest・ESLint・build・E2E）→ PR
