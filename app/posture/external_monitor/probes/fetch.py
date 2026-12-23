"""点検用の GET（本文の大きさと、時間に上限を付ける）。"""
import time

import httpx

# 1 回の通信のタイムアウト（秒）
TIMEOUT_SECONDS = 8.0
# 応答の本文を読む上限（バイト）。悪意あるサイトが、巨大な応答を返しても、メモリを使い切らない
MAX_BODY_BYTES = 65_536


def fetch_limited(
    client: httpx.Client, url: str, *, read_body: bool = True, deadline: float | None = None,
    **params: str | int,
) -> tuple[int, httpx.Headers, str]:
    """GET して (ステータス, ヘッダー, 本文) を返す。本文は、`MAX_BODY_BYTES` までしか読まない。

    `client.get` は、本文をすべてメモリに読み込む。ストリームで受け、上限で打ち切る。
    `read_body=False` のときは、本文を読まない（ステータスとヘッダーだけで判定できるとき）。

    - 圧縮（gzip 等）の応答は、伸長すると上限を超えて膨らむ（圧縮爆弾）ため、**伸長しない**。
      クライアントは `Accept-Encoding: identity` を送り、それでも圧縮されていたら、本文は読まない
    - `deadline`（`time.monotonic()` の時刻）を過ぎたら、読み取りの途中でも打ち切る
      （接続のタイムアウトは、1回の読み取りごとのため、少しずつ送り続ける応答に、時間の上限を守れない）
    """
    with client.stream("GET", url, params=params or None) as response:
        encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if not read_body or encoding not in ("", "identity"):
            return response.status_code, response.headers, ""
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_raw():
            if deadline is not None and time.monotonic() > deadline:
                raise httpx.ReadTimeout("point-in-time budget exceeded for the site check")
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BODY_BYTES:
                break
        text = b"".join(chunks)[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
        return response.status_code, response.headers, text
