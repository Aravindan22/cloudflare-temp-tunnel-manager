"""Tests for authentication, session cookies, CSRF protection, and login rate limiting."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.auth import SESSION_COOKIE_NAME, LoginRateLimiter
from app.config import Settings


class TestAuthGateAndCookies:
    def test_unauthenticated_ui_redirects_to_login(self, client: TestClient) -> None:
        for path in ["/", "/tunnels/new", "/tunnels/does-not-exist"]:
            resp = client.get(path, follow_redirects=False)
            assert resp.status_code == 303
            assert resp.headers["location"] == "/login"

    def test_unauthenticated_api_returns_401(self, client: TestClient) -> None:
        resp = client.get("/api/tunnels")
        assert resp.status_code == 401

    def test_login_sets_httponly_samesite_lax_cookie(
        self, client: TestClient, test_settings: Settings
    ) -> None:
        resp = client.post(
            "/login",
            data={"password": test_settings.dashboard_password},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"

        set_cookie = resp.headers.get("set-cookie", "")
        assert f"{SESSION_COOKIE_NAME}=" in set_cookie
        lower = set_cookie.lower()
        assert "httponly" in lower
        assert "samesite=lax" in lower

        # Authenticated root now succeeds
        home = client.get("/", follow_redirects=False)
        assert home.status_code == 200

    def test_wrong_password_returns_401(self, client: TestClient) -> None:
        resp = client.post(
            "/login",
            data={"password": "wrong-password"},
            follow_redirects=False,
        )
        assert resp.status_code == 401


class TestCsrfProtection:
    def test_missing_or_wrong_csrf_rejected_on_mutating_routes(
        self, authed_client
    ) -> None:
        client, csrf_token = authed_client

        # Missing CSRF header on POST /api/tunnels
        resp = client.post(
            "/api/tunnels",
            json={"name": "t1", "target_url": "http://127.0.0.1:8000"},
        )
        assert resp.status_code == 403

        # Wrong CSRF header on POST /api/tunnels
        resp = client.post(
            "/api/tunnels",
            json={"name": "t1", "target_url": "http://127.0.0.1:8000"},
            headers={"X-CSRF-Token": "wrong-token"},
        )
        assert resp.status_code == 403

        # Wrong CSRF on PATCH / DELETE / start / stop / logout
        assert (
            client.patch(
                "/api/tunnels/abc",
                json={"name": "t2"},
                headers={"X-CSRF-Token": "bad"},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/tunnels/abc",
                headers={"X-CSRF-Token": "bad"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/tunnels/abc/start",
                headers={"X-CSRF-Token": "bad"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/tunnels/abc/stop",
                headers={"X-CSRF-Token": "bad"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/logout",
                data={"csrf_token": "bad"},
                follow_redirects=False,
            ).status_code
            == 403
        )

        # Valid CSRF works on logout
        logout_resp = client.post(
            "/logout",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert logout_resp.status_code == 303
        assert logout_resp.headers["location"] == "/login"


class TestLoginRateLimiter:
    def test_http_login_returns_429_with_retry_after(self, client: TestClient) -> None:
        for _ in range(5):
            resp = client.post(
                "/login",
                data={"password": "wrong"},
                follow_redirects=False,
            )
            assert resp.status_code == 401

        blocked = client.post(
            "/login",
            data={"password": "wrong"},
            follow_redirects=False,
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert int(blocked.headers["Retry-After"]) >= 1

    def test_unit_per_minute_and_per_hour_limits(self) -> None:
        limiter = LoginRateLimiter(per_minute=5, per_hour=15)
        ip = "127.0.0.1"
        t = 1000.0

        # 5 attempts allowed in first minute
        for i in range(5):
            allowed, retry = limiter.check_and_record(ip, now=t + i)
            assert allowed is True
            assert retry == 0

        # 6th within minute blocked
        allowed, retry = limiter.check_and_record(ip, now=t + 10)
        assert allowed is False
        assert retry >= 1

        # Next two minutes (5 each -> total 15 in hour)
        for batch_start in (t + 70, t + 140):
            for i in range(5):
                allowed, _ = limiter.check_and_record(ip, now=batch_start + i)
                assert allowed is True

        # 16th within hour blocked even after minute window passed
        allowed, retry = limiter.check_and_record(ip, now=t + 300)
        assert allowed is False
        assert retry >= 1
