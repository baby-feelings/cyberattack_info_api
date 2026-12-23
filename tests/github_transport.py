"""GitHub の応答だけを差し替え、本物の `GitHubApi`（リトライ・例外の送出を含む）を通すための部品。

`GitHubRepo.api()` ごとモックすると、4xx が例外になることを再現できず、届かない分岐に気づけない。
"""
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any
from unittest.mock import patch

import httpx

_RealClient = httpx.Client


def github_responds(
    handler: Callable[[httpx.Request], httpx.Response],
) -> AbstractContextManager[Any]:
    """`with` の間、GitHub への通信に `handler` の応答を返す。"""
    transport = httpx.MockTransport(handler)
    return patch("httpx.Client", lambda **kwargs: _RealClient(transport=transport, **kwargs))
