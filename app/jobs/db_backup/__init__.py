"""本番 DB の毎日のバックアップ（pg_dump を OCI Object Storage へ送る。Issue #787）。"""


class BackupError(Exception):
    """バックアップの失敗。

    文面は、そのまま `crawler_logs`・ログ・Slack に出るため、接続情報や送信先の URL を含めない。
    """
