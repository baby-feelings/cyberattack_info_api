"""app.auth.admin_trigger（手動実行の API の共通の登録）のテスト。"""
from unittest.mock import MagicMock, patch

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from app.auth.admin_trigger import add_crawl_trigger, add_task_trigger
from tests.conftest import TEST_API_KEY

HEADERS = {"X-API-KEY": TEST_API_KEY}
RUN_IN_BACKGROUND = "app.auth.admin_trigger.run_in_background"


@pytest.fixture
def jobs():
    return MagicMock()


@pytest.fixture
def trigger_client(jobs):
    router = APIRouter()
    add_crawl_trigger(
        router, "/admin/x-crawl", name="trigger_x", source="X",
        run=lambda force: jobs.crawl(force=force),
        message="X started in background", summary="X",
    )
    add_task_trigger(
        router, "/admin/y", name="trigger_y", source="Y",
        run=lambda: jobs.task(),
        message="Y started in background", summary="Y",
    )
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


@pytest.mark.parametrize("path", ["/admin/x-crawl", "/admin/y"])
def test_requires_the_admin_key_and_does_not_start(trigger_client, path):
    with patch(RUN_IN_BACKGROUND) as run:
        assert trigger_client.post(path).status_code == 403
    run.assert_not_called()


@pytest.mark.parametrize(("query", "force"), [("", False), ("?force=true", True)])
def test_crawl_accepts_and_forwards_force(trigger_client, jobs, query, force):
    with patch(RUN_IN_BACKGROUND, side_effect=lambda name, fn: fn()) as run:
        res = trigger_client.post(f"/admin/x-crawl{query}", headers=HEADERS)
    assert res.status_code == 202
    assert res.json() == {"message": "X started in background"}
    assert run.call_args.args[0] == "X"
    jobs.crawl.assert_called_once_with(force=force)


def test_task_runs_without_arguments(trigger_client, jobs):
    with patch(RUN_IN_BACKGROUND, side_effect=lambda name, fn: fn()):
        res = trigger_client.post("/admin/y", headers=HEADERS)
    assert res.status_code == 202
    jobs.task.assert_called_once_with()


def test_name_decides_the_public_operation_id(trigger_client):
    paths = trigger_client.get("/openapi.json").json()["paths"]
    assert paths["/admin/x-crawl"]["post"]["operationId"] == "trigger_x_admin_x_crawl_post"
    assert paths["/admin/y"]["post"]["operationId"] == "trigger_y_admin_y_post"
