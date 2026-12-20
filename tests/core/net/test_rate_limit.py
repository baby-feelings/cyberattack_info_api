"""app.core.net.rate_limit（レート制限・ロックアウト・クライアントの識別。Issue #406）のテスト。"""
# ruff: noqa: E501 - 試験データの表（1行に1件）を、読みやすい形で並べるため
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

from unittest.mock import patch  # noqa: E402

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.net import rate_limit  # noqa: E402
from app.core.net.rate_limit import (  # noqa: E402
    RateLimiter,
    RateLimitMiddleware,
    client_id,
    is_limited_path,
    is_public_read_path,
    is_strict_limited_path,
)


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _limiter(clock, per_minute=3, failures=3, lockout=900.0):
    return RateLimiter(per_minute, failures, lockout, failure_window_seconds=600.0, clock=clock)


class TestRateLimiter:
    def test_requests_over_the_per_minute_limit_are_refused_until_the_window_passes(self):
        clock = _Clock()
        limiter = _limiter(clock)

        assert [limiter.check("a") for _ in range(3)] == [None, None, None]
        retry = limiter.check("a")
        assert retry is not None and 1 <= retry <= 60

        clock.now += 61
        assert limiter.check("a") is None

    def test_clients_are_limited_independently(self):
        limiter = _limiter(_Clock(), per_minute=1)
        assert limiter.check("a") is None and limiter.check("a") is not None
        assert limiter.check("b") is None

    def test_consecutive_failures_lock_the_client_out_for_a_while(self):
        clock = _Clock()
        limiter = _limiter(clock, per_minute=100)

        assert [limiter.record_failure("a") for _ in range(3)] == [False, False, True]
        # ロック中は、すべて拒否する
        assert limiter.check("a") is not None
        clock.now += 899
        assert limiter.check("a") is not None
        clock.now += 2
        assert limiter.check("a") is None
        # ロックが明けたら、失敗の数は、数え直し
        assert limiter.record_failure("a") is False

    def test_old_failures_expire(self):
        clock = _Clock()
        limiter = _limiter(clock)
        limiter.record_failure("a")
        limiter.record_failure("a")
        clock.now += 601                       # 失敗の集計期間（10分）を過ぎる
        assert limiter.record_failure("a") is False

    def test_memory_is_bounded(self):
        limiter = _limiter(_Clock())
        with patch.object(rate_limit, "_MAX_TRACKED_CLIENTS", 5):
            for i in range(20):
                limiter.check(f"c{i}")
                limiter.record_failure(f"c{i}")
        assert len(limiter._requests) <= 5 and len(limiter._failures) <= 5


class TestClientId:
    def test_uses_the_last_forwarded_value_not_the_spoofable_first(self):
        scope = {"headers": [(b"x-forwarded-for", b"6.6.6.6, 1.2.3.4")], "client": ("10.0.0.1", 1)}
        assert client_id(scope) == "1.2.3.4"

    def test_falls_back_to_the_direct_peer_then_unknown(self):
        assert client_id({"headers": [], "client": ("10.0.0.1", 1)}) == "10.0.0.1"
        assert client_id({"headers": [(b"x-forwarded-for", b" , ")], "client": ("10.0.0.2", 1)}) == "10.0.0.2"
        assert client_id({"headers": []}) == "unknown"

    def test_limited_paths(self):
        for path in ("/admin/depscan-crawl", "/auth/mcp-token", "/oauth/consent", "/token", "/register", "/authorize"):
            assert is_limited_path(path) is True, path
        for path in ("/api/kev", "/mcp", "/health", "/metrics", "/administrator"):
            assert is_limited_path(path) is False, path

    def test_strict_limit_adds_the_db_waking_check_but_the_audit_scope_stays_the_same(self):
        assert is_strict_limited_path("/health/db") is True
        assert is_strict_limited_path("/admin/crawl") is True
        assert is_strict_limited_path("/health") is False
        # 監査ログ（is_limited_path を使う）に、/health/db を載せない
        assert is_limited_path("/health/db") is False

    def test_public_read_paths_are_the_api_and_taxii_reads_only(self):
        for path in ("/api/vulnerabilities", "/api/osv/GHSA-x", "/taxii2/", "/taxii2/root/collections/"):
            assert is_public_read_path(path) is True, path
        for path in ("/mcp", "/health", "/health/db", "/metrics", "/admin/crawl", "/apixyz"):
            assert is_public_read_path(path) is False, path


def _app(limiter, public_limiter=None):
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, limiter=limiter, public_limiter=public_limiter)

    @app.get("/admin/ping")
    def ping():
        return {"ok": True}

    @app.get("/admin/secret")
    def secret():
        raise HTTPException(status_code=403, detail="no")

    @app.get("/api/open")
    def open_():
        return {"ok": True}

    @app.get("/api/denied")
    def denied():
        raise HTTPException(status_code=403, detail="no")

    @app.get("/health/db")
    def health_db():
        return {"db_connected": True}

    return TestClient(app)


class TestMiddleware:
    def _enabled(self):
        return patch.object(rate_limit.settings, "RATE_LIMIT_ENABLED", True)

    def test_excess_requests_get_429_with_retry_after_and_other_paths_are_untouched(self):
        client = _app(_limiter(_Clock(), per_minute=2))
        with self._enabled():
            codes = [client.get("/admin/ping").status_code for _ in range(4)]
            blocked = client.get("/admin/ping")
            open_codes = {client.get("/api/open").status_code for _ in range(10)}

        assert codes == [200, 200, 429, 429]
        assert blocked.json()["detail"].startswith("Too many requests") and int(blocked.headers["retry-after"]) >= 1
        assert open_codes == {200}

    def test_repeated_authentication_failures_lock_the_client_out(self):
        client = _app(_limiter(_Clock(), per_minute=100, failures=3))
        with self._enabled():
            failed = [client.get("/admin/secret").status_code for _ in range(3)]
            # 正しい要求も、ロック中は、拒否する
            locked = client.get("/admin/ping").status_code

        assert failed == [403, 403, 403] and locked == 429

    def test_a_spoofed_first_forwarded_value_does_not_bypass_the_limit(self):
        client = _app(_limiter(_Clock(), per_minute=1))
        with self._enabled():
            first = client.get("/admin/ping", headers={"X-Forwarded-For": "1.1.1.1, 9.9.9.9"})
            # 先頭の値を変えても、プロキシが付けた最後の値は同じ → 同じクライアント
            second = client.get("/admin/ping", headers={"X-Forwarded-For": "2.2.2.2, 9.9.9.9"})

        assert (first.status_code, second.status_code) == (200, 429)

    def test_it_can_be_disabled(self):
        client = _app(_limiter(_Clock(), per_minute=1))
        with patch.object(rate_limit.settings, "RATE_LIMIT_ENABLED", False):
            assert {client.get("/admin/ping").status_code for _ in range(5)} == {200}

    def test_non_http_scopes_pass_through_and_the_default_limiter_uses_settings(self):
        limiter = rate_limit.build_limiter()
        assert limiter._per_minute == rate_limit.settings.RATE_LIMIT_PER_MINUTE
        assert limiter._lockout_failures == rate_limit.settings.RATE_LIMIT_LOCKOUT_FAILURES
        assert isinstance(RateLimitMiddleware(app=None)._limiter, RateLimiter)

    def test_health_db_is_limited_like_the_admin_paths(self):
        # 公開用キーはブラウザの JS から取り出せるため、キーだけでは DB（Neon）を起こす連打を防げない
        client = _app(_limiter(_Clock(), per_minute=2))
        with self._enabled():
            codes = [client.get("/health/db").status_code for _ in range(3)]
        assert codes == [200, 200, 429]

    def test_public_reads_get_their_own_larger_limit_and_do_not_touch_the_strict_bucket(self):
        client = _app(_limiter(_Clock(), per_minute=1), _limiter(_Clock(), per_minute=3))
        with self._enabled():
            public = [client.get("/api/open").status_code for _ in range(4)]
            # 厳しい側（/admin）の枠は、公開の読み取りで消費されない
            strict = client.get("/admin/ping").status_code

        assert public == [200, 200, 200, 429] and strict == 200

    def test_public_reads_are_never_locked_out_by_authentication_failures(self):
        # 未ログインのダッシュボードが 403 を受けても、公開の読み取り全体を止めない（ロックは厳しい側のみ）
        client = _app(_limiter(_Clock(), per_minute=100, failures=2), _limiter(_Clock(), per_minute=100, failures=2))
        with self._enabled():
            denied = [client.get("/api/denied").status_code for _ in range(5)]
            after = client.get("/api/open").status_code

        assert denied == [403] * 5 and after == 200

    def test_the_default_public_limiter_uses_its_own_setting(self):
        limiter = rate_limit.build_public_limiter()
        assert limiter._per_minute == rate_limit.settings.RATE_LIMIT_PUBLIC_PER_MINUTE
        assert limiter._per_minute > rate_limit.settings.RATE_LIMIT_PER_MINUTE
