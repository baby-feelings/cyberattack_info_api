"""イメージの監視の Pydantic スキーマ。"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.posture.image_watch.releases import ImageState


class RepoImageOut(BaseModel):
    """使っている Docker イメージ 1 件と、その判定。"""

    model_config = ConfigDict(from_attributes=True)

    repo_full_name: str
    source_path: str = Field(description="由来の compose ファイルのパス")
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


class RepoImageListResponse(BaseModel):
    """使っている Docker イメージの一覧。"""

    total: int
    needs_action: int = Field(description="うち、要更新の件数")
    data: list[RepoImageOut] = Field(description="要更新が先頭")


class ImageWatchCrawlResponse(BaseModel):
    """手動実行のレスポンス。"""

    message: str
