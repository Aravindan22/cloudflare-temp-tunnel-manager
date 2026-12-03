"""Input validation helpers for tunnel-dash."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from urllib.parse import urlsplit


_ALLOWED_SCHEMES = {"http", "https"}
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
_NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]+$")


def validate_target_url(url: str) -> str:
    """Validate that target_url is an http(s) loopback URL with an explicit port in 1..65535."""
    if not isinstance(url, str):
        raise ValueError("target_url must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("target_url is required")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError("target_url is not a valid URL") from exc

    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError("target_url must use http:// or https://")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("target_url must not contain credentials")

    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        raise ValueError("target_url host must be 127.0.0.1, localhost, or ::1")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("target_url port must be an integer in 1..65535") from exc

    if port is None or not (1 <= port <= 65535):
        raise ValueError("target_url must include an explicit port in 1..65535")

    return cleaned


def validate_name(name: str) -> str:
    """Validate tunnel name (1..64 chars, alphanumeric, spaces, '.', '_', '-')."""
    if not isinstance(name, str):
        raise ValueError("name must be a string")
    cleaned = name.strip()
    if not (1 <= len(cleaned) <= 64):
        raise ValueError("name must be between 1 and 64 characters")
    if not _NAME_RE.fullmatch(cleaned):
        raise ValueError(
            "name may only contain letters, digits, spaces, '.', '_', and '-'"
        )
    return cleaned


def clamp_ttl(ttl_seconds: int | None, default_ttl: int, max_ttl: int) -> int:
    """Clamp TTL seconds into [60, max_ttl], falling back to default_ttl if None."""
    val = default_ttl if ttl_seconds is None else ttl_seconds
    return max(60, min(int(val), max_ttl))


def validate_ttl(ttl_seconds: int | None, default_ttl: int, max_ttl: int) -> int:
    """Validate ttl_seconds (min 60, max max_ttl), using default_ttl when None."""
    if ttl_seconds is None:
        return clamp_ttl(default_ttl, default_ttl, max_ttl)
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("ttl_seconds must be an integer")
    if ttl_seconds < 60 or ttl_seconds > max_ttl:
        raise ValueError(f"ttl_seconds must be between 60 and {max_ttl}")
    return ttl_seconds


def validate_notes(notes: str | None) -> str | None:
    """Validate optional notes (<= 500 characters)."""
    if notes is None:
        return None
    if not isinstance(notes, str):
        raise ValueError("notes must be a string")
    if len(notes) > 500:
        raise ValueError("notes must be at most 500 characters")
    return notes


def validate_expires_at(expires_at: str, max_ttl: int | None = None) -> str:
    """Validate ISO8601 UTC timestamp string and normalize to '%Y-%m-%dT%H:%M:%SZ'."""
    if not isinstance(expires_at, str) or not expires_at.strip():
        raise ValueError("expires_at must be a non-empty ISO8601 string")
    raw = expires_at.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError("expires_at must be a valid ISO8601 timestamp") from exc

    if dt.tzinfo is None:
        raise ValueError("expires_at must include a UTC timezone offset or 'Z'")

    dt_utc = dt.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    if dt_utc <= now:
        raise ValueError("expires_at must be in the future")
    if max_ttl is not None and dt_utc > now + timedelta(seconds=max_ttl + 5):
        raise ValueError(f"expires_at cannot exceed {max_ttl} seconds from now")

    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
