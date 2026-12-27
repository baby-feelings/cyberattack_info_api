# Running Image Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans.

**Goal:** 各サーバーの稼働中のイメージを API に報告し、`main` の宣言と照合して知らせる。

**Spec:** docs/superpowers/specs/2026-12-27-running-image-report-design.md

## Global Constraints
- 報告はサービス名とイメージ名だけ。50 件・200 文字まで。鍵は 32 文字以上で、ログ・エラーに出さない。
- `RUNNING_IMAGE_REPORT_TOKENS` = `owner/name:compose のパス=鍵` のカンマ区切り。
  （設計からの変更: compose のパスは本文ではなく設定に書く。一度も報告がないときも対象が分かるため）
- 36 時間より古い報告は `stale`。自動の作り直し・Issue の起票はしない。非公開アプリの名前を書かない。

## Review Focus
- 版を上げてマージしたがデプロイしていない → `mismatch`
- 報告が一度も届かない → 対象の compose の行だけ `stale`
- 開発用の compose・Dockerfile の行 → 状態なし
- 同じ内容の違いが翌日も続く → 再通知しない
- 鍵の設定が空 → 受け口は 401、照合は何もしない

## Tasks
1. 設定・受け口: `app/posture/image_watch/running.py`（`ReportTarget`、`report_targets()`、`RunningState`）、
   `models.py`（`RunningImageReport`）、`router.py`（`POST /api/images/running` → 204）、マイグレーション。
   テスト: `tests/posture/image_watch/test_running_report_api.py`
2. 照合・通知: `running.py`（`compare_running(rows, reports, targets, now)`）、`notifier.py`
   （`RunningImageNotifier`）、`crawler.py` の `_report`、`schemas.py`。テスト: `test_running_compare.py`
3. サーバー側: `deploy/report_running_images.sh`、`deploy_to_oci.ps1`（転送と cron）。
4. 画面: `dashboard` の Docker イメージの表に稼働中の状態。文書（スキル・docs）。
5. 2 台目のアプリ（別リポジトリ）: 報告のスクリプトと cron、リリースの最後の照合。
