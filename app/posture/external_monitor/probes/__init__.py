"""公開サイトの点検（TLS 証明書・セキュリティヘッダー・露出ファイル・DNS・Firestore）。

点検の種類ごとに 1 ファイルに分け、`site.probe_site` が 1 サイト分をまとめて実行する。
判定は純粋な関数（`evaluate_*`・`looks_like_*`）に分け、ネットワークに触れる処理（`check_tls`・
`probe_*`）は薄く保つ。いずれも **非侵入**（GET のみ・少数のパス・リダイレクトを辿らない）。

【SSRF 対策】点検の対象 URL は、リポジトリの情報や設定から来るため、https 以外・
ホスト名が内部アドレス（プライベート・ループバック・リンクローカル等）に解決されるものは、
点検しない（`app.posture.external_monitor.ssrf.is_safe_target`）。
"""
from app.posture.external_monitor.probes.finding import ERROR, INFO, WARNING
from app.posture.external_monitor.probes.site import probe_site

__all__ = ["ERROR", "INFO", "WARNING", "probe_site"]
