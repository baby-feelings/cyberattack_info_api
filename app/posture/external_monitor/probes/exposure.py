"""露出ファイル（.env・.git など）の点検。"""
import time
from http import HTTPStatus

import httpx

from app.posture.external_monitor.probes.fetch import fetch_limited
from app.posture.external_monitor.probes.finding import ERROR, finding

# 露出を確認するパス: (パス, ルール名, 内容の判定)。GET のみ・少数に限る
_EXPOSURE_PATHS: tuple[tuple[str, str], ...] = (
    ("/.env", "exposed-env"),
    ("/.git/HEAD", "exposed-git"),
    ("/.git/config", "exposed-git"),
    ("/firebase.json", "exposed-firebase-json"),
    ("/backup.zip", "exposed-backup"),
)


def looks_like_exposure(rule: str, content_type: str, body: str) -> bool:
    """応答の内容が、本当にそのファイルか。

    SPA の「何でも index.html を返す」挙動を、誤検知しない。
    """
    head = body.lstrip()[:2000]
    is_html = "html" in content_type.lower() or head.lower().startswith(("<!doctype", "<html"))
    if rule == "exposed-env":
        lines = [ln for ln in head.splitlines() if ln.strip() and not ln.startswith("#")]
        return not is_html and bool(lines) and all(
            "=" in ln and ln.split("=", 1)[0].replace("_", "").isalnum() for ln in lines[:5]
        )
    if rule == "exposed-git":
        return not is_html and (head.startswith("ref:") or "[core]" in head)
    if rule == "exposed-firebase-json":
        return not is_html and '"hosting"' in head
    if rule == "exposed-backup":
        return "zip" in content_type.lower() or "octet-stream" in content_type.lower()
    return False


def probe_exposure(
    client: httpx.Client, base_url: str, deadline: float | None = None,
) -> list[dict[str, str]]:
    """露出してはいけないファイルを、GET で確認する（リダイレクトは辿らない）。"""
    findings: list[dict[str, str]] = []
    reported: set[str] = set()
    for path, rule in _EXPOSURE_PATHS:
        if rule in reported:
            continue
        if deadline is not None and time.monotonic() > deadline:
            break
        try:
            # バックアップ（zip）は、種類（Content-Type）だけで判定できるため、本文は読まない
            status, headers, text = fetch_limited(
                client, f"{base_url}{path}", read_body=rule != "exposed-backup",
                deadline=deadline,
            )
        except httpx.HTTPError:
            continue
        content_type = headers.get("content-type", "")
        if status == HTTPStatus.OK and looks_like_exposure(rule, content_type, text):
            reported.add(rule)
            findings.append(finding(
                rule, ERROR,
                f"`{path}` が、誰でも取得できます（内容は記録していません）。直ちに公開を止め、"
                "含まれていた認証情報を、無効化・再発行してください",
            ))
    return findings
