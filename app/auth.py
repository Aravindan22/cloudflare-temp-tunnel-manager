"""Authentication, session cookies, CSRF protection, and login rate limiting."""

from __future__ import annotations

from collections import defaultdict, deque
import hmac
import logging
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any

from fastapi import HTTPException, Request, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import Settings


logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "tunnel_dash_session"
SESSION_MAX_AGE = 43200  # 12 hours
_SESSION_SALT = "tunnel-dash-session-v1"


def get_secret_key(settings: Settings) -> str:
    """Return SECRET_KEY from settings or persist a random key in 0600 file next to DB."""
    if settings.secret_key:
        return settings.secret_key

    db_dir = Path(settings.db_path).resolve().parent
    db_dir.mkdir(parents=True, exist_ok=True)
    key_path = db_dir / ".secret_key"

    if key_path.exists():
        existing = key_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    generated = secrets.token_urlsafe(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, generated.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(key_path, 0o600)
    return generated


def _serializer(secret_key: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key, salt=_SESSION_SALT)


def create_session_cookie(secret_key: str) -> tuple[str, str]:
    """Create a signed session cookie value and associated CSRF token."""
    csrf_token = secrets.token_urlsafe(32)
    payload = {"auth": True, "csrf": csrf_token}
    signed = _serializer(secret_key).dumps(payload)
    return signed, csrf_token


def verify_session_cookie(
    secret_key: str,
    cookie_value: str | None,
    max_age: int = SESSION_MAX_AGE,
) -> dict[str, Any] | None:
    """Verify signed session cookie and return payload dict or None."""
    if not cookie_value:
        return None
    try:
        payload = _serializer(secret_key).loads(cookie_value, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None

    if not isinstance(payload, dict):
        return None
    if payload.get("auth") is not True:
        return None
    csrf = payload.get("csrf")
    if not isinstance(csrf, str) or not csrf:
        return None
    return payload


def verify_password(provided: str, expected: str) -> bool:
    """Constant-time password check; rejects all attempts if DASHBOARD_PASSWORD is unset."""
    if not expected:
        logger.warning("DASHBOARD_PASSWORD is not configured; rejecting login attempt")
        return False
    if not isinstance(provided, str):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def verify_csrf_token(session_csrf: str, provided_csrf: str | None) -> bool:
    """Constant-time CSRF token comparison."""
    if not session_csrf or not provided_csrf:
        return False
    return hmac.compare_digest(
        session_csrf.encode("utf-8"), provided_csrf.encode("utf-8")
    )


def set_session_cookie(response: Response, cookie_value: str) -> None:
    """Set the HttpOnly SameSite=Lax session cookie on a response."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=cookie_value,
        max_age=SESSION_MAX_AGE,
        path="/",
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response) -> None:
    """Clear the session cookie on a response."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


class LoginRateLimiter:
    """In-memory sliding-window rate limiter per IP (5/min, 15/hour)."""

    def __init__(self, per_minute: int = 5, per_hour: int = 15) -> None:
        self.per_minute = per_minute
        self.per_hour = per_hour
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, dq: deque[float], now: float) -> None:
        hour_cutoff = now - 3600.0
        while dq and dq[0] <= hour_cutoff:
            dq.popleft()

    def check(self, ip: str, now: float | None = None) -> tuple[bool, int]:
        """Check whether IP is currently allowed. Returns (allowed, retry_after_seconds)."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            dq = self._attempts[ip]
            self._prune(dq, ts)

            minute_cutoff = ts - 60.0
            minute_attempts = [t for t in dq if t > minute_cutoff]
            if len(minute_attempts) >= self.per_minute:
                retry_after = max(1, int(minute_attempts[0] + 60.0 - ts) + 1)
                return False, retry_after

            if len(dq) >= self.per_hour:
                retry_after = max(1, int(dq[0] + 3600.0 - ts) + 1)
                return False, retry_after

            return True, 0

    def record_attempt(self, ip: str, now: float | None = None) -> None:
        """Record a login attempt timestamp for IP."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            dq = self._attempts[ip]
            self._prune(dq, ts)
            dq.append(ts)

    def check_and_record(self, ip: str, now: float | None = None) -> tuple[bool, int]:
        """Atomically check rate limit and record attempt if allowed."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            dq = self._attempts[ip]
            self._prune(dq, ts)

            minute_cutoff = ts - 60.0
            minute_attempts = [t for t in dq if t > minute_cutoff]
            if len(minute_attempts) >= self.per_minute:
                retry_after = max(1, int(minute_attempts[0] + 60.0 - ts) + 1)
                return False, retry_after

            if len(dq) >= self.per_hour:
                retry_after = max(1, int(dq[0] + 3600.0 - ts) + 1)
                return False, retry_after

            dq.append(ts)
            return True, 0

    def reset(self, ip: str) -> None:
        """Clear recorded attempts for IP."""
        with self._lock:
            self._attempts.pop(ip, None)


def get_client_ip(request: Request) -> str:
    """Extract remote client IP from request."""
    return request.client.host if request.client else "unknown"


def _resolve_secret_key(request: Request) -> str:
    secret = getattr(request.app.state, "secret_key", None)
    if secret:
        return secret
    settings: Settings = request.app.state.settings
    secret = get_secret_key(settings)
    request.app.state.secret_key = secret
    return secret


def get_current_session(request: Request) -> dict[str, Any] | None:
    """Return verified session payload for request, or None if unauthenticated."""
    cached = getattr(request.state, "session", None)
    if cached is not None:
        return cached
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    session = verify_session_cookie(_resolve_secret_key(request), cookie_val)
    if session is not None:
        request.state.session = session
        request.state.csrf_token = session["csrf"]
    return session


def require_auth_ui(request: Request) -> dict[str, Any]:
    """FastAPI dependency for HTML routes: redirects to /login if unauthenticated."""
    session = get_current_session(request)
    if session is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return session


def require_auth_api(request: Request) -> dict[str, Any]:
    """FastAPI dependency for JSON API routes: returns 401 if unauthenticated."""
    session = get_current_session(request)
    if session is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return session


async def require_csrf(request: Request) -> dict[str, Any]:
    """FastAPI dependency verifying both authentication and CSRF token."""
    session = require_auth_api(request)
    provided = request.headers.get("X-CSRF-Token")
    if not provided:
        content_type = request.headers.get("content-type", "")
        if (
            "application/x-www-form-urlencoded" in content_type
            or "multipart/form-data" in content_type
        ):
            form = await request.form()
            raw = form.get("csrf_token")
            if isinstance(raw, str):
                provided = raw
    if not verify_csrf_token(session["csrf"], provided):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
    return session
