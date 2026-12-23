"""DNS（宙ぶらりんのレコード・サブドメインの乗っ取り）の点検。"""
from http import HTTPStatus

from app.posture.external_monitor.probes.finding import ERROR, finding

# 乗っ取りが可能になった（サービス側のリソースが無い）ときに表示される、典型の文言
_TAKEOVER_FINGERPRINTS = (
    "there isn't a github pages site here",
    "nosuchbucket",
    "no such app",
    "the specified bucket does not exist",
    "project not found",
)


def evaluate_takeover(
    host: str, addresses: list[str] | None, status: int | None, body: str,
) -> list[dict[str, str]]:
    """名前が解決できない、またはサービス側のリソースが無い表示のとき、乗っ取りの危険として判定する。"""
    if addresses is None:
        return [finding(
            "dangling-dns", ERROR,
            f"`{host}` の名前が解決できません。DNS のレコードが残っているなら、削除してください"
            "（サブドメインの乗っ取りの危険）",
        )]
    lowered = body.lower()
    takeover_statuses = (HTTPStatus.NOT_FOUND, HTTPStatus.GONE, HTTPStatus.OK)
    if status in takeover_statuses and any(fp in lowered for fp in _TAKEOVER_FINGERPRINTS):
        return [finding(
            "subdomain-takeover", ERROR,
            f"`{host}` は、サービス側のリソースが無い表示です。"
            "第三者に、このドメインを使われる危険があります",
        )]
    return []
