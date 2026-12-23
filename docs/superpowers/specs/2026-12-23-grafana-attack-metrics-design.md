# Grafana に攻撃試行の状況を表示する（設計）

## 目的
探りアクセスと Grafana のログイン失敗を、直近 24 時間の件数として Grafana に数分遅れで表示する。
Web ダッシュボードの「攻撃試行」は日別・1 日 4 回の集計で、時間ごとの動きが見えないため。

## 案の比較
| 案 | 内容 | 判断 |
|---|---|---|
| A | API がアクセスログを 5 分ごとに数え、`/metrics` に出す | **採用**。DB を使わず、判定処理を再利用できる |
| B | crypto_forecast と同じ、ホストの cron と textfile | 判定処理が二重になり、サーバーの設定も増える |
| C | Loki などのログ基盤 | コンテナが増えて重い |

## 決めたこと
- **DB（Neon）に触れない**（Issue #741）。ログだけを読み、結果を 5 分キャッシュする
- 指標: `attack_probes_24h{site,kind}`・`attack_probes_exposed_24h{site}`（200 を返した探り。0 が正常）・
  `attack_login_failures_24h{site="grafana"}`（`POST /login` への 401・429）
- IP とパスは指標に出さない（値の種類が増え続ける・弱点の手がかりになる）。管理者用の画面で見る
- ログを読めないときは、0 件とせず、指標を出さない（「データなし」。安全だと誤解させない）
- 圧縮済みのログ（`.gz`）も読む。読まないと、ログの切り替え直後に件数が急に減る
- 日別集計（`access_probe_daily`）・Slack 通知の振る舞いは変えない

## 対象外
SSH の遮断数（ホスト側の仕組みが要る）、Grafana からの通知（Slack の既存の通知が担う）、
API の認証失敗（既存の「レート制限・ロックアウト」のパネルで見る）。

## 構成
- `access_probe/classify.py`: 探りの種類（`ProbeKind`）を返す。`LogHit` にホスト名とメソッドを足す
- `access_probe/log_reader.py`: ログの読み取り（`scanner.py` から分ける）
- `access_probe/metrics.py`: 直近 24 時間の集計と、Prometheus のコレクタ
- `core/cached_collector.py`: キャッシュ付きコレクタの共通の骨格（`jobs/domain_metrics.py` と共有）
