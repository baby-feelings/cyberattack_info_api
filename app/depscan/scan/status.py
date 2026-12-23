"""オンデマンドスキャンの状態（depscan_user_scans.status 列・API に使う文字列）。"""
from enum import StrEnum


class ScanStatus(StrEnum):
    """オンデマンドスキャンの進み具合。"""

    RUNNING = "running"
    DONE = "done"
    ERROR = "error"

    @property
    def is_finished(self) -> bool:
        """終わった状態（成功・失敗）か。"""
        return self is not ScanStatus.RUNNING
