"""1 サイト分の点検（各点検をまとめて実行する）。"""
import time
from urllib.parse import urlsplit

import httpx

from app.posture.external_monitor import ssrf
from app.posture.external_monitor.probes.exposure import probe_exposure
from app.posture.external_monitor.probes.fetch import TIMEOUT_SECONDS, fetch_limited
from app.posture.external_monitor.probes.finding import WARNING, finding
from app.posture.external_monitor.probes.firestore import probe_firestore
from app.posture.external_monitor.probes.headers import evaluate_headers
from app.posture.external_monitor.probes.takeover import evaluate_takeover
from app.posture.external_monitor.probes.tls import check_tls

# 1サイトの点検に使う時間の上限（秒）。超えたら、残りの確認は行わない
_SITE_BUDGET_SECONDS = 40.0


def probe_site(url: str, project_id: str | None = None) -> tuple[int | None, list[dict[str, str]]]:
    """1サイトを点検する。(TLS の残り日数, 問題の一覧) を返す。"""
    parts = urlsplit(url)
    host = parts.hostname or ""
    base = f"https://{parts.netloc}"
    findings: list[dict[str, str]] = []
    deadline = time.monotonic() + _SITE_BUDGET_SECONDS

    addresses = ssrf.resolve_host(host)
    days_left: int | None = None
    tls_findings: list[dict[str, str]] = []
    if addresses is not None:
        days_left, tls_findings = check_tls(host, parts.port or 443)
    findings += tls_findings

    status: int | None = None
    body = ""
    if addresses is not None:
        with httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False,
                          headers={"User-Agent": "cyberattack-info-api-monitor/1.0",
                                    # 圧縮させない（伸長後のサイズを、上限で守れないため）
                                    "Accept-Encoding": "identity"}) as client:
            try:
                status, headers, body = fetch_limited(client, base + "/", deadline=deadline)
                findings += evaluate_headers(headers)
            except httpx.HTTPError as exc:
                findings.append(finding("unreachable", WARNING, f"サイトに接続できません: {exc}"))
            # 露出の判定は、内容を見る（何でも index.html を返す SPA を、誤検知しない）
            findings += probe_exposure(client, base, deadline)
            if project_id:
                findings += probe_firestore(client, project_id, deadline)
    findings += evaluate_takeover(host, addresses, status, body)
    return days_left, findings
