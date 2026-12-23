"""ジョブを手動で始める API（`POST /admin/...`）の、共通の登録。

どのジョブも「管理者用キーを確認し、裏で始めて、202 を返す」が同じで、違うのは、パス・説明・
実行する関数だけ。その違いだけを、各ドメインのルーターが渡す。
（独自の引数があるもの〈OSV の `days`〉は、`TriggerResponse` だけを使い、自分で書く）
"""
import logging
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Query, Security, status
from pydantic import BaseModel

from app.auth.api_key import require_api_key
from app.core.runner.background import run_in_background

logger = logging.getLogger(__name__)

FORCE_DESCRIPTION = "今日すでに成功実行済みでも強制的に再実行する（Issue #239）"


class TriggerResponse(BaseModel):
    """手動実行を受け付けたことの応答（結果は /api/crawler-logs で確認する）。"""

    message: str


def add_crawl_trigger(
    router: APIRouter, path: str, *, name: str, source: str,
    run: Callable[[bool], object], message: str,
    summary: str, description: str | None = None,
) -> None:
    """クロールの手動実行を登録する。`?force=true` を受け取り、`run` に渡す。"""
    # 関数の docstring は OpenAPI の説明として公開されるため、内側の関数には書かない
    def trigger(force: bool = Query(False, description=FORCE_DESCRIPTION)) -> TriggerResponse:
        logger.info("Manual %s triggered via %s (force=%s)", source, path, force)
        run_in_background(source, lambda: run(force))
        return TriggerResponse(message=message)

    _register(router, path, trigger, name, summary, description)


def add_task_trigger(
    router: APIRouter, path: str, *, name: str, source: str,
    run: Callable[[], object], message: str,
    summary: str, description: str | None = None,
) -> None:
    """引数のないジョブの手動実行を登録する。"""
    def trigger() -> TriggerResponse:
        logger.info("Manual %s triggered via %s", source, path)
        run_in_background(source, run)
        return TriggerResponse(message=message)

    _register(router, path, trigger, name, summary, description)


def _register(
    router: APIRouter, path: str, endpoint: Callable[..., Any], name: str, summary: str,
    description: str | None,
) -> None:
    # name は、OpenAPI の operationId（公開している識別子）の元になる。後から変えない
    router.add_api_route(
        path, endpoint, name=name, methods=["POST"], status_code=status.HTTP_202_ACCEPTED,
        dependencies=[Security(require_api_key)], summary=summary, description=description,
    )
