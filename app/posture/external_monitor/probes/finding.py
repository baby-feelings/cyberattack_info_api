"""点検で見つけた問題の形と、重要度。"""

ERROR = "ERROR"
WARNING = "WARNING"
INFO = "INFO"


def finding(rule: str, severity: str, message: str) -> dict[str, str]:
    """問題 1 件を作る。"""
    return {"rule": rule, "severity": severity, "message": message}
