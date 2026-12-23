"""セキュリティヘッダーの点検。"""
from collections.abc import Mapping

from app.posture.external_monitor.probes.finding import INFO, WARNING, finding


def evaluate_headers(headers: Mapping[str, str]) -> list[dict[str, str]]:
    """応答ヘッダーから、不足しているセキュリティヘッダーを判定する。"""
    lowered = {k.lower(): v for k, v in headers.items()}
    csp = lowered.get("content-security-policy", "")
    findings = []
    if not csp:
        findings.append(finding(
            "missing-csp", WARNING,
            "Content-Security-Policy がありません（XSS の被害を抑えられません）",
        ))
    if not lowered.get("strict-transport-security"):
        findings.append(finding(
            "missing-hsts", WARNING,
            "Strict-Transport-Security がありません（https への固定ができません）",
        ))
    if lowered.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(finding(
            "missing-nosniff", INFO, "X-Content-Type-Options: nosniff がありません",
        ))
    # クリックジャッキング対策は、X-Frame-Options か、CSP の frame-ancestors のどちらか
    if not lowered.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        findings.append(finding(
            "missing-frame-protection", INFO,
            "X-Frame-Options（または frame-ancestors）がありません",
        ))
    if not lowered.get("referrer-policy"):
        findings.append(finding("missing-referrer-policy", INFO, "Referrer-Policy がありません"))
    return findings
