# リファクタリング計画（2026-12-14）

外から見える動き（API・入出力）は変えない。1 つずつ PR にして、CI を通してからマージする。

| PR | 内容 | 状態 |
|---|---|---|
| A+B | 重複した定数・通知の「…ほか N件」・名前のない数値と URL を 1 か所に集める。未使用の 3 件を削除 | 完了（#689） |
| E | 60 行台の関数 4 件を分ける | この PR |
| D | `Settings`（`core/config.py`）をドメイン別に分ける。環境変数名は変えない | 実装済み（PR で反映） |
| C | `app/depscan/` の 21 ファイルをサブパッケージに分ける（移動のみ） | 予定 |

## A+B の判断
- **ループバック**: `core/net/hosts.py`（`LOOPBACK_HOSTS`・`is_loopback_host`）。`config.py` は `[::1]` の書き方で別に解析していたため、角括弧を外して比べる関数で吸収した。
- **「…ほか N件」**: `core/notifications/base.py` の `overflow_lines(total, shown)`。7 つの通知が同じ書式で使う。表示件数（10・15）は、通知ごとに違うため、各通知に残した。
- **クライアント名の最大長**: `oauth/clients.py` の `MAX_CLIENT_NAME_CHARS`（80。`connections`・`consent` が共有）。Slack 通知の 50 は、用途が違うため、そのまま。
- **自リポジトリ**: `core/project.py`（`PROJECT_REPO`・`PROJECT_REPO_URL`）。手順書のリンクと、ZAP の既定の起票先が使う。
- **名前をつけた値**: `TOP_VENDORS_LIMIT`（KEV の統計）・`SPDX_NAMESPACE_BASE`（SBOM）・`_INTERNAL_BASE_URL`（MCP の内部呼び出し）。
- **削除（参照が 0 件）**: `osv/crawler.py` の `TARGET_ECOSYSTEMS`、`finding_exceptions/models.py` の `STATUSES`、`dashboard_links.py` の `DEPS_ALERTS`。

## 確認
pytest（新規 13 件を含む）・ruff・mypy が通ること。既存のテストが、動きが変わっていないことの根拠。

## E の判断
- 分けた関数: `osv/crawler._upsert_osv_records`（重複除去・1 件の Upsert・コミットの 3 つ）、`depscan/sbom.build_cyclonedx_sbom`（vulnerability の組み立て）、`depsops/pr_log_repository.record`（行の作成・直近の行の取得・「要確認」の記録・履歴の削除）、`depsops/runner._process_repo`（PR の判定を `_judge_prs` に）。
- 戻り値・例外・ログ・DB の書き込み順は、変えない（既存のテストが根拠）。`_process_repo` の戻り値は、呼び出し元が使う 4 つ組のまま。
