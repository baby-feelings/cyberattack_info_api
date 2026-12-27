# Android のビルド環境と本番 PostgreSQL の版の監視 Implementation Plan

**Goal:** 言語・実行環境の監視に targetSdk・Gradle・AGP・Kotlin・Java・本番 PostgreSQL を足す。
**Architecture:** 今の RUNTIME（検出 → 取得 → 判定 → 画面・通知）に種類を足す。新しい仕組みは作らない。
**Tech Stack:** FastAPI / SQLAlchemy / httpx / defusedxml / React
**Spec:** docs/superpowers/specs/2026-12-27-android-build-runtimes-design.md

## Global Constraints
- 識別子: `android_target_sdk` `gradle` `agp` `kotlin` `java` `postgresql`（DB の列は 20 文字以内）
- `ANDROID_MIN_TARGET_SDK` の既定は 36。targetSdk 未満の画面の文言は「要件未満」
- 系列: Gradle・Java・targetSdk・PostgreSQL はメジャーのみ、Kotlin・AGP はメジャー.マイナー
- 4 アプリの `targetSdk` は 36（今のビルドの値と同じ）

## Review Focus
- 数字でない指定（`flutter.targetSdkVersion`・`${{ matrix.java }}`・版の変数）は、検出しない
- AGP のテスト版（alpha・rc）を最新にしない
- 本番の DB が SQLite・問い合わせに失敗: 他の検出は続く
- 最低値が上がったら、同じアプリでも再び通知する（通知のキーに必要な値を含める）
- AGP の取得に失敗しても、他の取得元は更新する

## Task 1: 検出（`app/runtimes/enums.py`・`detector.py`）
- [ ] `tests/runtimes/test_detector_android.py`: 書き方ごとの検出と、数字でない指定
- [ ] `Runtime` に 6 種類。`detect_runtimes` が build.gradle(.kts)・settings.gradle(.kts)・gradle-wrapper.properties・workflow の `java-version` を読む

## Task 2: 取得（`eol_client.py`）
- [ ] endoflife.date の gradle・kotlin・eclipse-temurin・postgresql、Google Maven の AGP（安定版のみ、7 系以降）

## Task 3: 判定・通知（`status.py`・`alerts.py`・`notifier.py`・設定）
- [ ] `RuntimeState.BELOW_REQUIREMENT`（対応が必要）、`RuntimeAlertKind.BELOW_REQUIREMENT`、Java の推奨は LTS のみ

## Task 4: 本番 DB の版（`app/runtimes/database_version.py`）
- [ ] `detect_database_runtime(db) -> DetectedRuntime | None`。このリポジトリの検出結果に足す

## Task 5: 画面・API の説明・文書
- [ ] 絞り込みの種類、状態「要件未満」、概要の件数、API と MCP の説明、skills

## Task 6: 4 アプリ
- [ ] `targetSdk = flutter.targetSdkVersion` → `targetSdk = 36`
