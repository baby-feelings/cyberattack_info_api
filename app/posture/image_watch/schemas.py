"""イメージの監視の Pydantic スキーマ。"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.posture.image_watch.models import RunningState
from app.posture.image_watch.releases import ImageState


class RepoImageOut(BaseModel):
    """使っている Docker イメージ 1 件と、その判定。"""

    model_config = ConfigDict(from_attributes=True)

    repo_full_name: str
    source_path: str = Field(description="由来の設定ファイル（compose・Dockerfile）のパス")
    image: str = Field(description="イメージの名前（例: grafana/grafana）")
    tag: str = Field(description="書かれているタグ")
    state: ImageState = Field(
        description="outdated（要更新）/ ok（問題なし）/ unmonitored（監視できない）"
        "/ unknown（確認できていない）",
    )
    recommended_version: str | None = Field(None, description="勧める版（要更新のときだけ）")
    release_url: str | None = Field(None, description="勧める版のリリースの URL")
    cve_ids: list[str] = Field(description="勧める版までに修正された CVE")
    checked_at: datetime | None = Field(None, description="最後に判定できた日時")
    running_state: RunningState | None = Field(
        None,
        description="稼働中の状態: match（宣言どおり）/ mismatch（版が違う）"
        "/ not_running（動いていない）"
        "/ stale（報告が届いていない）。報告の対象でなければ null",
    )
    running_tag: str | None = Field(None, description="サーバーで動いているタグ")


class RepoImageListResponse(BaseModel):
    """使っている Docker イメージの一覧。"""

    total: int
    needs_action: int = Field(description="うち、要更新の件数")
    data: list[RepoImageOut] = Field(description="要更新が先頭")


# 1 回の報告で受け付ける上限（サービスの数と、名前の長さ）
MAX_REPORTED_SERVICES = 50
MAX_REPORTED_NAME_LENGTH = 200
# 受け付ける名前の文字（Docker の参照の書式）。外から来た値を、そのまま保存・通知しないため
_SERVICE_NAME_PATTERN = r"^[A-Za-z0-9._-]+$"
_IMAGE_REFERENCE_PATTERN = (
    r"^(?:[A-Za-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._/-]+"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$"
)


class RunningServiceIn(BaseModel):
    """稼働中のサービス 1 つ。"""

    service: str = Field(max_length=MAX_REPORTED_NAME_LENGTH, pattern=_SERVICE_NAME_PATTERN)
    image: str = Field(
        max_length=MAX_REPORTED_NAME_LENGTH, pattern=_IMAGE_REFERENCE_PATTERN,
        description="コンテナのイメージ名",
    )


class RunningReportIn(BaseModel):
    """サーバーからの、稼働中のイメージの報告。"""

    services: list[RunningServiceIn] = Field(max_length=MAX_REPORTED_SERVICES)
