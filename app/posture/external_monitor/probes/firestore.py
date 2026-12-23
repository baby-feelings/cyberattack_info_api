"""Firestore の公開範囲の点検。"""
from http import HTTPStatus

import httpx

from app.posture.external_monitor.probes.fetch import fetch_limited
from app.posture.external_monitor.probes.finding import WARNING, finding


def probe_firestore(
    client: httpx.Client, project_id: str, deadline: float | None = None,
) -> list[dict[str, str]]:
    """Firestore の REST API を、認証なしで読めるか。読めるなら、意図した公開範囲か確認を促す。"""
    url = (
        f"https://firestore.googleapis.com/v1/projects/{project_id}"
        "/databases/(default)/documents"
    )
    try:
        status, _, _ = fetch_limited(client, url, read_body=False, deadline=deadline, pageSize=1)
    except httpx.HTTPError:
        return []
    if status == HTTPStatus.OK:
        return [finding(
            "firestore-public-read", WARNING,
            f"Firestore（{project_id}）を、認証なしで読めます。意図した公開範囲か確認してください"
            "（firestore.rules を、認証と所有者の確認を条件にする）",
        )]
    return []
