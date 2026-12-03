"""Tests for app.validator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.validator import (
    clamp_ttl,
    validate_expires_at,
    validate_name,
    validate_notes,
    validate_target_url,
    validate_ttl,
)


class TestValidateTargetUrl:
    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1:8000",
            "https://127.0.0.1:8443",
            "http://localhost:3000",
            "https://localhost:443",
            "http://[::1]:8080",
            "https://[::1]:1",
            "http://127.0.0.1:65535",
            "http://localhost:5000/api/v1",
            "  http://127.0.0.1:9000  ",
        ],
    )
    def test_accepts_valid_loopback_urls(self, url: str) -> None:
        result = validate_target_url(url)
        assert result == url.strip()

    @pytest.mark.parametrize(
        "url",
        [
            "",
            "   ",
            "ftp://127.0.0.1:21",
            "ws://127.0.0.1:8080",
            "javascript:alert(1)",
            "http://127.0.0.1",
            "https://localhost",
            "http://[::1]",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:-1",
            "http://127.0.0.1:abc",
            "http://0.0.0.0:8080",
            "http://192.168.1.1:8080",
            "http://10.0.0.1:8080",
            "http://example.com:8080",
            "http://127.0.0.2:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://user@localhost:8080",
        ],
    )
    def test_rejects_invalid_urls(self, url: str) -> None:
        with pytest.raises(ValueError) as exc_info:
            validate_target_url(url)
        assert str(exc_info.value)

    def test_rejects_non_string(self) -> None:
        with pytest.raises(ValueError, match="string"):
            validate_target_url(12345)  # type: ignore[arg-type]


class TestValidateName:
    @pytest.mark.parametrize(
        "name,expected",
        [
            ("my-api", "my-api"),
            ("dev_server 1.0", "dev_server 1.0"),
            ("  trimmed  ", "trimmed"),
            ("a" * 64, "a" * 64),
        ],
    )
    def test_accepts_valid_names(self, name: str, expected: str) -> None:
        assert validate_name(name) == expected

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "   ",
            "a" * 65,
            "bad/name",
            "bad:name",
            "hello<script>",
            "name@host",
        ],
    )
    def test_rejects_invalid_names(self, name: str) -> None:
        with pytest.raises(ValueError):
            validate_name(name)


class TestValidateNotes:
    def test_accepts_none_and_up_to_500_chars(self) -> None:
        assert validate_notes(None) is None
        assert validate_notes("") == ""
        note_500 = "x" * 500
        assert validate_notes(note_500) == note_500

    def test_rejects_over_500_chars(self) -> None:
        with pytest.raises(ValueError, match="500"):
            validate_notes("x" * 501)


class TestTtlValidationAndClamping:
    def test_clamp_ttl(self) -> None:
        assert clamp_ttl(None, default_ttl=7200, max_ttl=43200) == 7200
        assert clamp_ttl(10, default_ttl=7200, max_ttl=43200) == 60
        assert clamp_ttl(60, default_ttl=7200, max_ttl=43200) == 60
        assert clamp_ttl(999999, default_ttl=7200, max_ttl=43200) == 43200
        assert clamp_ttl(3600, default_ttl=7200, max_ttl=43200) == 3600

    def test_validate_ttl(self) -> None:
        assert validate_ttl(None, default_ttl=7200, max_ttl=43200) == 7200
        assert validate_ttl(60, default_ttl=7200, max_ttl=43200) == 60
        assert validate_ttl(43200, default_ttl=7200, max_ttl=43200) == 43200

        with pytest.raises(ValueError, match="60"):
            validate_ttl(59, default_ttl=7200, max_ttl=43200)
        with pytest.raises(ValueError, match="43200"):
            validate_ttl(43201, default_ttl=7200, max_ttl=43200)
        with pytest.raises(ValueError, match="integer"):
            validate_ttl(True, default_ttl=7200, max_ttl=43200)  # type: ignore[arg-type]


class TestValidateExpiresAt:
    def test_accepts_future_utc_timestamp(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        assert validate_expires_at(future, max_ttl=43200) == future

    def test_rejects_past_or_naive_or_too_far(self) -> None:
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with pytest.raises(ValueError, match="future"):
            validate_expires_at(past, max_ttl=43200)

        with pytest.raises(ValueError, match="timezone"):
            validate_expires_at("2099-01-01T00:00:00")

        too_far = (datetime.now(timezone.utc) + timedelta(hours=20)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with pytest.raises(ValueError, match="exceed"):
            validate_expires_at(too_far, max_ttl=3600)
